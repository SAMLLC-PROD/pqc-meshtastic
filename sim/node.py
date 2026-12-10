"""Sender and receiver state machines (S1 §2-3, S4 §5-6)."""
import hmac
import math
import os
from dataclasses import dataclass, field

from . import anchor as anc
from . import mldsa, tesla
from .clock import TimeBound, safe
from .params import K_PIECES


class Sender:
    """One signing node (the hub of D5). Its clock is the reference time of the simulation."""

    def __init__(self, node_id, epoch, T0, T_int, d, N, keypair=None, seed=None):
        self.id, self.epoch, self.T0, self.T_int, self.d, self.N = node_id, epoch, T0, T_int, d, N
        self.pk, self.sk = keypair or mldsa.keygen()
        self.chain = tesla.make_chain(node_id, epoch, N, seed)
        self.body = anc.AnchorBody(epoch, node_id, mldsa.fingerprint(self.pk), self.chain[0], T0, T_int, d, N)
        self.anchor_blob = anc.sign_anchor(self.body, self.sk)
        self.prefix = self.body.prefix()
        self._pid = int.from_bytes(os.urandom(4), "big")

    def interval(self, t):
        return math.floor((t - self.T0) / self.T_int)

    def send(self, t, payload, to=0xFFFFFFFF):
        i = self.interval(t)
        if not 1 <= i <= self.N:
            raise ValueError(f"interval {i} outside the chain 1..{self.N}")
        self._pid = (self._pid + 1) & 0xFFFFFFFF
        sel = tesla.pack_selector(self.epoch, i, self.prefix)
        return tesla.Packet(self.id, to, self._pid, sel, tesla.tag(self.chain[i], self.id, to, self._pid, sel, payload),
                            payload)

    def disclosable(self, t):
        """Newest key the sender may publish at time t: K_{i-d} for the current interval i (S1 §2.3)."""
        j = min(self.interval(t) - self.d, self.N)
        return tesla.KeyPacket(self.id, self.epoch, j, self.chain[j]) if j >= 1 else None

    def pieces(self, n, k=K_PIECES):
        return anc.to_pieces(self.anchor_blob, self.prefix, n, k)


@dataclass
class Pending:
    pkt: tesla.Packet
    upper: float          # receiver's upper bound on the sender clock at arrival (S1 §3.5)
    local: float


@dataclass
class SenderState:
    pk: bytes
    anchors: dict = field(default_factory=dict)       # prefix -> AnchorBody (verified)
    newest_epoch: int = -1
    keys: dict = field(default_factory=dict)          # prefix -> (m, K_m) newest trusted key
    unverified_keys: list = field(default_factory=list)
    pending: list = field(default_factory=list)
    seen: dict = field(default_factory=dict)          # (pid, tag) -> local arrival time
    assemblers: dict = field(default_factory=dict)


class Receiver:
    """Verifier. `trusted` maps sender id -> pre-placed ML-DSA-87 public key (provisioning, D1)."""

    def __init__(self, trusted, bound: TimeBound, max_pending=50, on_result=None):
        self.s = {sid: SenderState(pk) for sid, pk in trusted.items()}
        self.bound = bound
        self.max_pending = max_pending
        self.results = []                    # (status, pkt, local time, extra)
        self.on_result = on_result
        self.anchor_events = []

    def _emit(self, status, pkt, local, extra=None):
        self.results.append((status, pkt, local, extra))
        if self.on_result:
            self.on_result(status, pkt, local, extra)
        return status

    # ------------------------------------------------------------ anchors
    def on_piece(self, sender, piece: anc.Piece, local):
        st = self.s.get(sender)
        if st is None:
            return "unknown_sender"
        if piece.anchor_id in st.anchors:
            return "have_anchor"
        a = st.assemblers.setdefault(piece.anchor_id, anc.Assembler(piece.anchor_id, st.pk))
        a.add(piece)
        body = a.try_decode()
        if body is None:
            return "need_more" if len(a.pieces) < a.k else "decode_failed"
        return self.on_anchor_body(sender, body, local)

    def on_anchor_blob(self, sender, blob, local):
        """Anchor delivered whole (pairing over USB, or second path)."""
        st = self.s.get(sender)
        body = anc.verify_anchor(blob, st.pk) if st else None
        if body is None:
            self.anchor_events.append(("anchor_bad_signature", sender, local))
            return "bad_signature"
        return self.on_anchor_body(sender, body, local)

    def on_anchor_body(self, sender, body, local):
        st = self.s[sender]
        if body.sender != sender:
            return "wrong_sender"
        if body.epoch < st.newest_epoch:
            self.anchor_events.append(("anchor_stale", sender, body.epoch, local))
            return "stale_epoch"                    # S1 §3.3: a replayed old anchor names a past epoch
        p = body.prefix()
        if p in st.anchors:
            return "have_anchor"
        st.anchors[p] = body
        st.newest_epoch = max(st.newest_epoch, body.epoch)
        st.keys[p] = (0, body.k0)
        self.anchor_events.append(("anchor_ok", sender, body.epoch, local))
        keys, st.unverified_keys = st.unverified_keys, []
        for kp in keys:
            self.on_key(kp, local)
        self._process(st, p, local)
        return "anchor_ok"

    # ------------------------------------------------------------ data packets
    def on_packet(self, pkt: tesla.Packet, local):
        st = self.s.get(pkt.frm)
        if st is None:
            return self._emit("unknown_sender", pkt, local)
        ver, _, e16, i, prefix = tesla.unpack_selector(pkt.selector)
        if ver != 1 or i < 1:
            return self._emit("bad_selector", pkt, local)
        if not self.bound.usable(local):
            return self._emit("no_time_bound", pkt, local)      # S2 §5: stop and ask for re-sync
        self._prune(st, local)
        up = self.bound.upper(local)
        body = st.anchors.get(prefix)
        if body is not None:
            if (body.epoch & 0xFFFF) != e16:
                return self._emit("bad_selector", pkt, local)
            if not safe(up, i, body.T0, body.T_int, body.d):
                return self._emit("unsafe", pkt, local, up - (body.T0 + (i + body.d) * body.T_int))
        key = (pkt.pid, pkt.tag)       # (from, id, tag): a forger reusing a genuine id cannot shadow the original
        if key in st.seen:
            return self._emit("duplicate", pkt, local)
        st.seen[key] = local
        pd = Pending(pkt, up, local)
        st.pending.append(pd)
        if len(st.pending) > self.max_pending:
            self._emit("evicted", st.pending.pop(0).pkt, local)
        if body is not None:
            self._process(st, prefix, local)
        return "pending" if any(x is pd for x in st.pending) else self.results[-1][0]

    def _prune(self, st, local):
        horizon = max((b.d + 1) * b.T_int for b in st.anchors.values()) if st.anchors else 600.0
        for k in [k for k, v in st.seen.items() if local - v > horizon]:
            del st.seen[k]

    # ------------------------------------------------------------ keys
    def on_key(self, kp: tesla.KeyPacket, local):
        st = self.s.get(kp.sender)
        if st is None:
            return "unknown_sender"
        match = [(p, b) for p, b in st.anchors.items() if b.epoch == kp.epoch]
        if not match:
            st.unverified_keys.append(kp)
            return "held"
        p, body = match[0]
        m, km = st.keys[p]
        if kp.j <= m:
            return "old"
        if kp.j > body.N:
            return "bad_index"
        if not hmac.compare_digest(tesla.walk(kp.key, kp.j, m, kp.sender, kp.epoch), km):
            return "bad_chain"
        st.keys[p] = (kp.j, kp.key)
        self._process(st, p, local)
        return "ok"

    def _process(self, st, prefix, local):
        body = st.anchors.get(prefix)
        if body is None or prefix not in st.keys:
            return
        j, kj = st.keys[prefix]
        keep = []
        for pd in st.pending:
            pkt = pd.pkt
            if pkt.prefix != prefix:
                keep.append(pd)
                continue
            i = pkt.interval
            if not safe(pd.upper, i, body.T0, body.T_int, body.d):
                self._emit("unsafe", pkt, local, pd.upper - (body.T0 + (i + body.d) * body.T_int))
                continue
            if i > j:
                keep.append(pd)
                continue
            if i > body.N:
                self._emit("bad_selector", pkt, local)
                continue
            ki = tesla.walk(kj, j, i, pkt.frm, body.epoch)
            good = hmac.compare_digest(tesla.tag(ki, pkt.frm, pkt.to, pkt.pid, pkt.selector, pkt.payload), pkt.tag)
            self._emit("verified" if good else "bad_mac", pkt, local, local - pd.local)
        st.pending = keep

    # ------------------------------------------------------------ summary
    def status_of(self, pkt):
        """Last status reported for this packet object (a replay is a different object)."""
        for status, p, local, extra in reversed(self.results):
            if p is pkt:
                return status
        return "pending"
