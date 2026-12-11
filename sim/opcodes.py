"""OPCODES-V0: the ASCII opcode language and its 5-bit brownout tier (research/OPCODES-V0.md).

Normal tier, one text message (at most MAX_TEXT printable ASCII characters):

    "0:" instr (" " instr)* ["/" auth] "." crc

    instr  = opcode operands       opcode: one core uppercase letter, or category uppercase + action lowercase
    operands: joined by ",", typed by the table only: decimal int ("-"? digits) or base-85 (RFC 1924 alphabet)
    auth   = base-85 of selector (9 B) || TESLA tag (24 B), S4 Table S4.1 / D3; the tag covers the instruction text
    crc    = 4 uppercase hex digits, CRC-16/CCITT-FALSE over everything before the "."

Brownout tier: operand-less request/status opcodes only, as 5-bit numbers; two per 12-bit word with a 2-bit
sequence number, each word Golay(24,12)-coded (3 B) and repeated across packets.

The receiver is a lookup table. Nothing in a message is ever evaluated: an opcode selects a handler, the table fixes
the operand count, types and ranges, and anything else rejects the whole message.
"""
import base64
import binascii
import itertools
import re
from dataclasses import dataclass, field

from . import tesla
from .params import SELECTOR, TAG

VERSION_MARK = "0:"
MAX_TEXT = 200          # one Meshtastic text message, with margin under the 233 B Data.payload cap (pack 01)
INSTR_SEP, OPERAND_SEP, AUTH_MARK, END_MARK = " ", ",", "/", "."
AUTH_B85 = 42           # 33 B selector + tag, unpadded base-85: ceil(33 * 5 / 4)

ACT, REQ, REP = "act", "req", "rep"

# ---------------------------------------------------------------- base-85 (RFC 1924 alphabet)
B85_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"
_B85_SET = frozenset(B85_ALPHABET)


def b85(data: bytes) -> str:
    """4 bytes -> 5 characters; a short final group of m bytes -> m + 1 characters (no padding on the air)."""
    return base64.b85encode(data).decode("ascii")


def unb85(s: str) -> bytes:
    if not set(s) <= _B85_SET or len(s) % 5 == 1:
        raise ValueError("bad base-85")
    return base64.b85decode(s)


def b85_len(nbytes):
    return -(-nbytes * 5 // 4)


# ---------------------------------------------------------------- the table
@dataclass(frozen=True)
class Operand:
    name: str
    kind: str                    # "i" decimal int, "b" base-85 bytes
    lo: int = 0                  # int range, or byte-length range for "b"
    hi: int = 0
    optional: bool = False


def I(name, lo, hi, optional=False):
    return Operand(name, "i", lo, hi, optional)


def B(name, lo, hi=None, optional=False):
    return Operand(name, "b", lo, lo if hi is None else hi, optional)


@dataclass(frozen=True)
class Op:
    name: str                    # the ASCII opcode, 1 or 2 characters
    label: str
    cls: str                     # ACT needs a TESLA tag; REQ / REP never act
    category: str
    operands: tuple = ()
    brownout: int = 0            # 5-bit code, 0 = not in the brownout set

    @property
    def required(self):
        return sum(not o.optional for o in self.operands)


U32 = 2 ** 32 - 1
CATEGORIES = {"L": "link control", "Q": "query", "C": "command", "R": "report", "E": "emergency / roll-call",
              "P": "PQ housekeeping"}

OPS = (
    # core, one character (frequent, emergency): uppercase letters that are not categories
    Op("A", "ACK", REP, "link", (I("id", 0, U32, True),), brownout=1),
    Op("N", "NAK", REP, "link", (I("id", 0, U32, True), I("reason", 0, 99, True)), brownout=2),
    Op("S", "SOS", REP, "emergency", brownout=3),
    Op("K", "all OK", REP, "emergency", brownout=4),
    # L: link control
    Op("Lr", "resend message id", REQ, "link", (I("id", 0, U32),)),
    Op("Ll", "repeat your last message", REQ, "link", brownout=5),
    Op("Lg", "link good (I hear you well)", REP, "link", brownout=6),
    Op("Ld", "link degraded (I hear you badly)", REP, "link", brownout=7),
    Op("Lh", "link health", REP, "link", (I("snr_qdb", -100, 60), I("rssi", -200, 0))),
    Op("Lp", "switch modem preset (at interval)", ACT, "link", (I("preset", 0, 15), I("at", 0, U32, True))),
    Op("Lc", "switch channel slot", ACT, "link", (I("slot", 0, 7),)),
    Op("Lq", "go quiet for s seconds", ACT, "link", (I("seconds", 1, 86400),)),
    # Q: queries (all operand-less, all in the brownout set)
    Op("Qb", "battery?", REQ, "query", brownout=8),
    Op("Qp", "position?", REQ, "query", brownout=9),
    Op("Qt", "temperature?", REQ, "query", brownout=10),
    Op("Qs", "RSSI/SNR of my packets?", REQ, "query", brownout=11),
    Op("Qu", "uptime?", REQ, "query", brownout=12),
    Op("Qn", "node list?", REQ, "query", brownout=13),
    # C: commands (all act)
    Op("Cn", "relay on", ACT, "command", (I("relay", 0, 7),)),
    Op("Cf", "relay off", ACT, "command", (I("relay", 0, 7),)),
    Op("Cm", "set mode", ACT, "command", (I("mode", 0, 15),)),
    Op("Ci", "set report interval", ACT, "command", (I("seconds", 10, 86400),)),
    Op("Cb", "reboot", ACT, "command"),
    # R: reports (answers to Q, and sensor events)
    Op("Rb", "battery", REP, "report", (I("mv", 0, 10000), I("pct", 0, 100, True))),
    Op("Rp", "position (1e-5 deg, m)", REP, "report",
       (I("lat", -9000000, 9000000), I("lon", -18000000, 18000000), I("alt", -500, 9000, True))),
    Op("Rt", "temperature (0.1 C)", REP, "report", (I("dC", -500, 1500),)),
    Op("Rs", "RSSI/SNR heard from you", REP, "report", (I("rssi", -200, 0), I("snr_qdb", -100, 60))),
    Op("Ru", "uptime (s)", REP, "report", (I("seconds", 0, U32),)),
    Op("Rn", "node list (4 B node numbers)", REP, "report", (B("nodes", 4, 40),)),
    Op("Rv", "sensor value", REP, "report", (I("sensor", 0, 255), I("value", -U32, U32))),
    Op("Ra", "alarm", REP, "report", (I("code", 0, 99, True),), brownout=14),
    Op("Rl", "battery low", REP, "report", brownout=15),
    Op("Ro", "door open", REP, "report", brownout=16),
    Op("Rc", "door closed", REP, "report", brownout=17),
    Op("Rm", "motion", REP, "report", brownout=18),
    # E: emergency / roll-call (SOS and all-OK are the core S and K)
    Op("Er", "roll call: everyone check in", REQ, "emergency", brownout=19),
    Op("Ec", "check-in (here)", REP, "emergency", brownout=20),
    Op("Em", "moving (heading deg, speed km/h)", REP, "emergency",
       (I("heading", 0, 359, True), I("kmh", 0, 300, True)), brownout=21),
    Op("Ex", "SOS cancelled", REP, "emergency", brownout=22),
    # P: PQ housekeeping (S1-S4). Pieces and keys themselves ride the private portnum, not text.
    Op("Pa", "request anchor piece", REQ, "pq", (B("anchor", 4), I("piece", 0, 254))),
    Op("Pm", "request missing anchor pieces (bitmap)", REQ, "pq", (B("anchor", 4), B("bitmap", 1, 32))),
    Op("Pk", "key K_j disclosed (pointer)", REP, "pq", (I("epoch16", 0, 65535), I("j", 1, 65535),
                                                         I("where", 0, 1, True))),
    Op("Pd", "next key disclosure due at interval", REP, "pq", (I("epoch16", 0, 65535), I("j", 1, 65535))),
    Op("Pe", "current epoch and anchor", REP, "pq", (I("epoch", 0, U32), B("anchor", 4))),
    Op("Pn", "time-sync nonce request", REQ, "pq", (B("nonce", 16),)),
    Op("Pr", "time-sync reply (nonce, time, HMAC)", REP, "pq", (B("reply", 48),)),
    Op("Pq", "I need the current anchor", REQ, "pq", brownout=23),
    Op("Pt", "I need a time sync", REQ, "pq", brownout=24),
)
TABLE = {o.name: o for o in OPS}
BROWNOUT = {o.brownout: o for o in OPS if o.brownout}
BROWNOUT_NAME = {o.name: o.brownout for o in OPS if o.brownout}
NOP = 0                 # 5-bit code 0: padding when a word carries one opcode


# ---------------------------------------------------------------- normal tier
@dataclass(frozen=True)
class Instr:
    op: str
    args: tuple = ()

    @property
    def spec(self):
        return TABLE[self.op]


@dataclass(frozen=True)
class Message:
    instrs: tuple
    auth: bytes = None           # selector || tag, or None
    body: str = ""               # the text the tag covers

    @property
    def acting(self):
        return [x for x in self.instrs if x.spec.cls == ACT]


class OpcodeError(ValueError):
    pass


def crc16(s: str) -> str:
    return f"{binascii.crc_hqx(s.encode('ascii'), 0xFFFF):04X}"


def _enc_operand(o: Operand, v):
    if o.kind == "i":
        if not isinstance(v, int) or not o.lo <= v <= o.hi:
            raise OpcodeError(f"{o.name}={v!r} out of range")
        return str(v)
    if not isinstance(v, (bytes, bytearray)) or not o.lo <= len(v) <= o.hi:
        raise OpcodeError(f"{o.name}: need {o.lo}..{o.hi} bytes")
    return b85(bytes(v))


def encode_instr(op, *args):
    spec = TABLE.get(op)
    if spec is None:
        raise OpcodeError(f"unknown opcode {op!r}")
    if not spec.required <= len(args) <= len(spec.operands):
        raise OpcodeError(f"{op}: wrong operand count")
    return op + OPERAND_SEP.join(_enc_operand(o, v) for o, v in zip(spec.operands, args))


def encode_body(instrs):
    return INSTR_SEP.join(encode_instr(x.op, *x.args) if isinstance(x, Instr) else encode_instr(*x) for x in instrs)


def frame(body, auth=None):
    head = VERSION_MARK + body + (AUTH_MARK + b85(auth) if auth is not None else "")
    text = head + END_MARK + crc16(head)
    if len(text) > MAX_TEXT:
        raise OpcodeError(f"{len(text)} characters > {MAX_TEXT}")
    return text


def encode(instrs):
    """Untagged message. Refuses acting opcodes: those go through attach()."""
    body = encode_body(instrs)
    msg = parse_body(body)
    if msg.acting:
        raise OpcodeError("acting opcodes need a tag: use attach()")
    return frame(body)


_INT = re.compile(r"-?[0-9]+\Z")


def _dec_operand(o: Operand, s):
    if o.kind == "i":
        if not _INT.match(s) or (len(s.lstrip("-")) > 1 and s.lstrip("-")[0] == "0") or s == "-0":
            raise OpcodeError(f"{o.name}: bad int {s!r}")         # one spelling per value
        v = int(s)
        if not o.lo <= v <= o.hi:
            raise OpcodeError(f"{o.name}={v} out of range")
        return v
    try:
        v = unb85(s)
    except ValueError:
        raise OpcodeError(f"{o.name}: bad base-85") from None
    if not o.lo <= len(v) <= o.hi or b85(v) != s:
        raise OpcodeError(f"{o.name}: bad length")
    return v


def decode_instr(s):
    if not s or not s[0].isupper():
        raise OpcodeError(f"bad instruction {s!r}")
    n = 2 if s[0] in CATEGORIES else 1
    op = s[:n]
    spec = TABLE.get(op)
    if spec is None:
        raise OpcodeError(f"unknown opcode {op!r}")
    rest = s[n:]
    parts = rest.split(OPERAND_SEP) if rest else []
    if not spec.required <= len(parts) <= len(spec.operands):
        raise OpcodeError(f"{op}: wrong operand count")
    return Instr(op, tuple(_dec_operand(o, p) for o, p in zip(spec.operands, parts)))


def parse_body(body):
    if not body:
        raise OpcodeError("empty")
    return Message(tuple(decode_instr(s) for s in body.split(INSTR_SEP)), None, body)


def decode(text):
    """Text -> Message. Raises OpcodeError on anything outside the grammar or the table."""
    if len(text) > MAX_TEXT or not text.isascii() or not text.isprintable():
        raise OpcodeError("not a printable ASCII message of at most MAX_TEXT characters")
    if not text.startswith(VERSION_MARK):
        raise OpcodeError("no version mark")
    head, sep, crc = text.rpartition(END_MARK)
    if not sep or len(crc) != 4 or crc != crc16(head):
        raise OpcodeError("bad end / checksum")
    content = head[len(VERSION_MARK):]
    if END_MARK in content:
        raise OpcodeError("stray end mark")
    body, sep, auth = content.partition(AUTH_MARK)
    msg = parse_body(body)
    if not sep:
        return msg
    if len(auth) != AUTH_B85:
        raise OpcodeError("bad auth length")
    try:
        raw = unb85(auth)
    except ValueError:
        raise OpcodeError("bad auth") from None
    return Message(msg.instrs, raw, body)


# ---------------------------------------------------------------- TESLA tag (S1, D3): attach and verify
def attach(sender, t, instrs, to=0xFFFFFFFF):
    """Tag a message with the sender's TESLA key for time t. Returns (text, packet): the packet carries the Meshtastic
    header fields (from, to, id) the tag binds; its payload is the instruction text."""
    body = encode_body(instrs)
    parse_body(body)
    pkt = sender.send(t, body.encode("ascii"), to=to)
    return frame(body, pkt.selector + pkt.tag), pkt


@dataclass
class OpcodeReceiver:
    """Wraps a sim.node.Receiver. Requests and reports go to `handlers` at once; acting opcodes run only after the
    message's TESLA tag verifies (after key disclosure, ~d intervals later). `handlers` maps opcode -> callable(args);
    an opcode without a handler is ignored. Nothing else is ever called."""
    rcv: object
    handlers: dict = field(default_factory=dict)
    log: list = field(default_factory=list)          # (event, opcode or None, detail)
    waiting: dict = field(default_factory=dict)      # id(packet) -> Message

    def __post_init__(self):
        self.rcv.on_result = self._on_result

    def _run(self, x: Instr, how):
        self.log.append((how, x.op, x.args))
        h = self.handlers.get(x.op)
        if h is not None:
            h(*x.args)

    def on_text(self, text, frm, to, pid, local):
        try:
            msg = decode(text)
        except OpcodeError as e:
            self.log.append(("rejected", None, str(e)))
            return "rejected"
        for x in msg.instrs:
            if x.spec.cls != ACT:
                self._run(x, "advisory")
        acting = msg.acting
        if not acting:
            return "advisory"
        if msg.auth is None:
            for x in acting:
                self.log.append(("untagged", x.op, x.args))
            return "untagged"
        pkt = tesla.Packet(frm, to, pid, msg.auth[:SELECTOR], msg.auth[SELECTOR:SELECTOR + TAG],
                           msg.body.encode("ascii"))
        self.waiting[id(pkt)] = (pkt, msg)
        self.rcv.on_packet(pkt, local)
        return self.rcv.status_of(pkt)          # "pending" until the key arrives; a rejection has already been logged

    def on_key(self, kp, local):
        return self.rcv.on_key(kp, local)

    def _on_result(self, status, pkt, local, extra):
        item = self.waiting.pop(id(pkt), None)
        if item is None:
            return
        _, msg = item
        for x in msg.acting:
            if status == "verified":
                self._run(x, "executed")
            else:
                self.log.append((status, x.op, x.args))

    def executed(self):
        return [(op, args) for ev, op, args in self.log if ev == "executed"]


# ---------------------------------------------------------------- Golay(24,12)
# Extended binary Golay code: the cyclic (23,12) code with g(x) = x^11 + x^10 + x^6 + x^5 + x^4 + x^2 + 1, plus an
# overall parity bit. Minimum distance 8: corrects every pattern of <= 3 bit errors, detects 4.
GOLAY_POLY = 0xC75


def _golay23_parity(data12):
    r = data12 << 11
    for b in range(22, 10, -1):
        if r >> b & 1:
            r ^= GOLAY_POLY << (b - 11)
    return r                                  # 11 bits


def golay_encode(data12):
    """12 data bits -> 24-bit codeword: data (high 12) | 11 check bits | overall parity bit."""
    if not 0 <= data12 < 4096:
        raise ValueError("12 bits")
    w23 = data12 << 11 | _golay23_parity(data12)
    return w23 << 1 | bin(w23).count("1") & 1


def _syndrome(word24):
    data, chk = word24 >> 12, word24 & 0xFFF
    return golay_encode(data) & 0xFFF ^ chk


def _build_table():
    tab = {}
    for w in range(4):
        for bits in itertools.combinations(range(24), w):
            e = sum(1 << b for b in bits)
            s = _syndrome(e)
            assert s not in tab
            tab[s] = e
    return tab


_SYN = _build_table()


def golay_decode(word24):
    """24-bit word -> (12 data bits, bits corrected) or None if uncorrectable (>= 4 errors detected; >= 5 errors
    may miscorrect, as for any distance-8 code)."""
    e = _SYN.get(_syndrome(word24 & 0xFFFFFF))
    if e is None:
        return None
    return (word24 ^ e) >> 12, bin(e).count("1")


# ---------------------------------------------------------------- brownout tier
def brownout_word(op1, op2=None, seq=0):
    """Two opcode names (or one, padded with NOP) and a 2-bit sequence number -> 3-byte Golay codeword."""
    c1 = BROWNOUT_NAME.get(op1)
    c2 = NOP if op2 is None else BROWNOUT_NAME.get(op2)
    if c1 is None or c2 is None:
        raise OpcodeError("not in the brownout set")
    return golay_encode((seq & 3) << 10 | c1 << 5 | c2).to_bytes(3, "big")


def brownout_read(b3):
    """3 bytes -> (seq, [opcode names], bits corrected) or None. An unassigned 5-bit code rejects the word."""
    r = golay_decode(int.from_bytes(b3, "big"))
    if r is None:
        return None
    d, fixed = r
    codes = (d >> 5 & 31, d & 31)
    if codes[0] == NOP or any(c != NOP and c not in BROWNOUT for c in codes):
        return None
    return d >> 10, [BROWNOUT[c].name for c in codes if c != NOP], fixed


def brownout_table():
    return [(c, BROWNOUT[c].name, BROWNOUT[c].label, BROWNOUT[c].cls) for c in sorted(BROWNOUT)]


def text_frame_bytes(text, mesh_header=16, proto=8):
    """On-air frame for a TEXT_MESSAGE_APP packet carrying `text` (header + Data protobuf + UTF-8 = ASCII bytes)."""
    return mesh_header + proto + len(text)
