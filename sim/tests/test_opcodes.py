import itertools
import os
import random

import pytest

from sim import opcodes as oc
from sim import tesla
from sim.clock import TimeBound
from sim.node import Receiver, Sender
from sim.opcodes import ACT, OpcodeError


# ---------------------------------------------------------------- table
def test_every_opcode_unique_and_well_formed():
    names = [o.name for o in oc.OPS]
    assert len(names) == len(set(names))
    for o in oc.OPS:
        if len(o.name) == 1:
            assert o.name.isupper() and o.name not in oc.CATEGORIES
        else:
            assert len(o.name) == 2 and o.name[0] in oc.CATEGORIES and o.name[1].islower()
        opt = [p.optional for p in o.operands]
        assert opt == sorted(opt)                       # optional operands only at the end
    assert len(oc.CATEGORIES) * 26 + (26 - len(oc.CATEGORIES)) >= len(oc.OPS)


def test_brownout_set_small_and_request_status_only():
    codes = [o.brownout for o in oc.OPS if o.brownout]
    assert len(codes) == len(set(codes)) and len(codes) <= 31     # 5 bits, code 0 is NOP
    assert all(1 <= c <= 31 for c in codes)
    for o in oc.OPS:
        if o.brownout:
            assert o.cls != ACT and o.required == 0
    assert all(o.cls != ACT for o in oc.BROWNOUT.values())
    assert {n for _, n, _, _ in oc.brownout_table()} == set(oc.BROWNOUT_NAME)


def test_required_categories_present():
    labels = " ".join(o.label for o in oc.OPS)
    for word in ("ACK", "NAK", "resend", "repeat", "preset", "channel", "quiet", "battery?", "position?",
                 "temperature?", "RSSI", "uptime?", "node list?", "relay on", "relay off", "mode", "interval",
                 "reboot", "sensor", "alarm", "door", "motion", "SOS", "all OK", "check-in", "moving",
                 "anchor piece", "disclos", "epoch", "time-sync nonce", "time-sync reply"):
        assert word in labels, word


# ---------------------------------------------------------------- base-85 and normal tier
def test_b85_round_trip_and_alphabet():
    assert len(oc.B85_ALPHABET) == 85 and len(set(oc.B85_ALPHABET)) == 85
    for sep in (oc.INSTR_SEP, oc.OPERAND_SEP, oc.AUTH_MARK, oc.END_MARK, ":"):
        assert sep not in oc.B85_ALPHABET
    for n in range(0, 50):
        d = os.urandom(n)
        assert oc.unb85(oc.b85(d)) == d and len(oc.b85(d)) == oc.b85_len(n)
    assert oc.b85_len(33) == oc.AUTH_B85


def test_round_trip_every_opcode():
    rng = random.Random(1)
    for o in oc.OPS:
        for k in range(o.required, len(o.operands) + 1):
            args = []
            for p in o.operands[:k]:
                if p.kind == "i":
                    args.append(rng.choice([p.lo, p.hi, rng.randint(p.lo, p.hi)]))
                else:
                    args.append(os.urandom(rng.randint(p.lo, p.hi)))
            x = oc.Instr(o.name, tuple(args))
            if o.cls == ACT:
                text = oc.frame(oc.encode_body([x]))
            else:
                text = oc.encode([x])
            assert oc.decode(text).instrs == (x,)


def test_batch_in_one_message():
    instrs = [("Qb",), ("Rb", 3700, 81), ("Rp", 4071234, -7400567, 12), ("Pa", b"abcd", 17), ("A", 99), ("S",),
              ("Rn", os.urandom(20)), ("Em", 270, 5)]
    text = oc.encode(instrs)
    assert len(text) <= oc.MAX_TEXT
    assert [(x.op, *x.args) for x in oc.decode(text).instrs] == instrs


@pytest.mark.parametrize("head", [
    "0:Qz",                          # unknown opcode
    "0:Qb Qq",                       # unknown opcode in a batch
    "0:Rb",                          # missing operand
    "0:Rb1,2,3",                     # too many operands
    "0:Rb99999",                     # out of range
    "0:Rb007",                       # non-canonical int
    "0:Pa!!!,1",                     # bad base-85 length
    "0:Qb  Qt",                      # empty instruction
    "0:qb",                          # lowercase start
    "0:",                            # empty
    "0:Qb/abc",                      # bad auth length
    "0:Qb.Qt",                       # stray end mark
    "1:Qb",                          # unknown version
])
def test_rejects_malformed(head):
    with pytest.raises(OpcodeError):
        oc.decode(head + "." + oc.crc16(head))      # valid checksum: the grammar or the table must reject it


@pytest.mark.parametrize("text", ["0:Qb.0000", "0:Qb", "Qb", "0:Qb." + oc.crc16("0:Qb").lower(), "0:Qb\n.0000"])
def test_rejects_bad_end(text):
    with pytest.raises(OpcodeError):
        oc.decode(text)


def test_checksum_catches_single_char_changes():
    text = oc.encode([("Rt", 215), ("Qb",)])
    for i in range(len(text)):
        for c in "0aZ ~.":
            t = text[:i] + c + text[i + 1:]
            if t != text:
                with pytest.raises(OpcodeError):
                    oc.decode(t)
    with pytest.raises(OpcodeError):
        oc.decode(text[:-1])                       # truncation


def test_too_long_rejected():
    with pytest.raises(OpcodeError):
        oc.encode([("Qb",)] * 70)


def test_encode_refuses_untagged_action():
    with pytest.raises(OpcodeError):
        oc.encode([("Cn", 1)])


# ---------------------------------------------------------------- TESLA tags on acting opcodes
@pytest.fixture
def pair(keypair):
    snd = Sender(0xA1, 1, 0.0, 10.0, 6, 200, keypair=keypair)
    bound = TimeBound(cap=None)
    bound.trusted_sync(0.0, 0.0, 0.5)
    rcv = Receiver({snd.id: snd.pk}, bound)
    rcv.on_anchor_blob(snd.id, snd.anchor_blob, 0.0)
    calls = []
    orx = oc.OpcodeReceiver(rcv, {"Cn": lambda r: calls.append(("on", r)), "Qb": lambda: calls.append("qb"),
                                  "Cb": lambda: calls.append("reboot")})
    return snd, orx, calls


def deliver_key(snd, orx, t):
    orx.on_key(snd.disclosable(t), t)


def test_tagged_command_executes_after_disclosure(pair):
    snd, orx, calls = pair
    text, pkt = oc.attach(snd, 25.0, [("Cn", 3), ("Qb",)])
    assert len(text) <= oc.MAX_TEXT
    assert orx.on_text(text, pkt.frm, pkt.to, pkt.pid, 25.1) == "pending"
    assert calls == ["qb"]                               # the request runs at once, the command waits
    deliver_key(snd, orx, 2 * 10.0 + 6 * 10.0 + 1)      # K_2 disclosed from interval 2 + d
    assert calls == ["qb", ("on", 3)]
    assert orx.executed() == [("Cn", (3,))]


def test_untagged_action_rejected(pair):
    snd, orx, calls = pair
    text = oc.frame(oc.encode_body([("Cn", 3), ("Cb",)]))
    assert orx.on_text(text, snd.id, 0xFFFFFFFF, 7, 25.0) == "untagged"
    deliver_key(snd, orx, 200.0)
    assert calls == [] and orx.executed() == []


def test_forged_tag_rejected(pair):
    snd, orx, calls = pair
    sel = tesla.pack_selector(1, 2, snd.prefix)
    text = oc.frame(oc.encode_body([("Cn", 3)]), sel + os.urandom(24))
    assert orx.on_text(text, snd.id, 0xFFFFFFFF, 7, 25.0) == "pending"
    deliver_key(snd, orx, 81.0)
    assert calls == [] and any(ev == "bad_mac" for ev, _, _ in orx.log)


def test_tampered_command_rejected(pair):
    snd, orx, calls = pair
    text, pkt = oc.attach(snd, 25.0, [("Cn", 3)])
    head = text.rsplit(".", 1)[0].replace("Cn3", "Cf3")          # flip relay on -> off, fix up the checksum
    forged = head + "." + oc.crc16(head)
    orx.on_text(forged, pkt.frm, pkt.to, pkt.pid, 25.1)
    deliver_key(snd, orx, 81.0)
    assert calls == [] and orx.executed() == []
    # tag bound to the header too: a genuine text under another packet id fails
    text2, pkt2 = oc.attach(snd, 26.0, [("Cn", 4)])
    orx.on_text(text2, pkt2.frm, pkt2.to, pkt2.pid + 1, 26.1)
    deliver_key(snd, orx, 82.0)
    assert calls == []


def test_replayed_command_rejected(pair):
    snd, orx, calls = pair
    text, pkt = oc.attach(snd, 25.0, [("Cn", 3)])
    orx.on_text(text, pkt.frm, pkt.to, pkt.pid, 25.1)
    assert orx.on_text(text, pkt.frm, pkt.to, pkt.pid, 25.5) == "duplicate"     # inside the window
    deliver_key(snd, orx, 81.0)
    assert calls == [("on", 3)]
    assert orx.on_text(text, pkt.frm, pkt.to, pkt.pid, 300.0) == "unsafe"       # after disclosure
    assert calls == [("on", 3)]


def test_no_handler_no_effect_and_no_eval(pair):
    snd, orx, calls = pair
    text, pkt = oc.attach(snd, 25.0, [("Lq", 60)])                       # valid, tagged, no handler
    orx.on_text(text, pkt.frm, pkt.to, pkt.pid, 25.1)
    deliver_key(snd, orx, 81.0)
    assert orx.executed() == [("Lq", (60,))] and calls == []
    assert orx.on_text("0:__import__('os')." + oc.crc16("0:__import__('os')"), 1, 2, 3, 30.0) == "rejected"


# ---------------------------------------------------------------- Golay and the brownout tier
def test_golay_distance_8():
    weights = {bin(oc.golay_encode(d)).count("1") for d in range(4096)}
    assert weights == {0, 8, 12, 16, 24}


def test_golay_corrects_up_to_3_and_detects_4():
    rng = random.Random(7)
    for _ in range(300):
        d = rng.randrange(4096)
        c = oc.golay_encode(d)
        assert oc.golay_decode(c) == (d, 0)
        for w in (1, 2, 3):
            e = sum(1 << b for b in rng.sample(range(24), w))
            assert oc.golay_decode(c ^ e) == (d, w)
        e = sum(1 << b for b in rng.sample(range(24), 4))
        assert oc.golay_decode(c ^ e) is None


def test_golay_every_pattern_up_to_3_on_one_word():
    c = oc.golay_encode(0xA5C)
    for w in range(4):
        for bits in itertools.combinations(range(24), w):
            assert oc.golay_decode(c ^ sum(1 << b for b in bits))[0] == 0xA5C


def test_brownout_round_trip_and_mapping():
    names = list(oc.BROWNOUT_NAME)
    for a in names:
        for b in (None, "S", "Qb"):
            for seq in range(4):
                w = oc.brownout_word(a, b, seq)
                assert len(w) == 3
                got = oc.brownout_read(w)
                assert got == (seq, [a] if b is None else [a, b], 0)
    for a in names:                                     # same name in both tiers
        assert oc.TABLE[a].brownout == oc.BROWNOUT_NAME[a]
    with pytest.raises(OpcodeError):
        oc.brownout_word("Cn")                          # an action has no brownout code
    with pytest.raises(OpcodeError):
        oc.brownout_word("Rb")                          # needs operands: not in the set


def test_brownout_word_survives_3_bit_errors():
    w = int.from_bytes(oc.brownout_word("S", "Pq", 1), "big")
    for bits in ((0,), (3, 17), (1, 12, 23)):
        bad = (w ^ sum(1 << b for b in bits)).to_bytes(3, "big")
        assert oc.brownout_read(bad) == (1, ["S", "Pq"], len(bits))


def test_brownout_experiment_shape():
    from sim import experiments as ex
    r = ex.brownout_delivery(0.3, 3, "bernoulli", trials=20_000, seed=1)
    assert abs(r["brownout"] - (1 - 0.3 ** 3)) < 0.01
    assert r["brownout"] == pytest.approx(r["ascii"], abs=0.01)      # stock firmware: same packets, same odds
    assert r["brownout_airtime"] < r["ascii_airtime"]
    b = ex.brownout_ber(1e-2, 3, trials=20_000, seed=2)
    assert b["brownout"] > b["ascii"]


def test_spec_tables_match_code():
    path = os.path.join(os.path.dirname(__file__), "..", "..", "research", "OPCODES-V0.md")
    spec = open(path).read()
    for o in oc.OPS:
        assert f"| `{o.name}` | {o.label} | {o.cls} |" in spec, o.name
        if o.brownout:
            assert f"| {o.brownout} | {o.brownout:05b} | `{o.name}` | {o.label} | {o.cls} |" in spec, o.name
