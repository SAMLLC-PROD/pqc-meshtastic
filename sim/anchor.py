"""Epoch anchor message (S1 §2.2), its ML-DSA-87 signature, and RS-coded pieces (S3 §3, §5).

Body, 109 B: version/suite 2, epoch 4, sender 4, key fingerprint 32, K_0 48, T0 ms 8, T_int ms 4, d 2, N 4, t 1.
Anchor = body || ML-DSA-87 signature = 4,736 B. It is split into k = 22 data pieces of 219 B (zero padded to
4,818 B) and RS-coded; a piece on air is 8 B header + 219 B = 227 B, exactly one Meshtastic fragment.
Piece header: anchor id 4 (= anchor hash prefix), piece index 2, k 1, flags 1.
"""
import hashlib
import struct
from dataclasses import dataclass

from . import mldsa, rs
from .params import ANCHOR_BODY, ANCHOR_TOTAL, K_PIECES, PIECE_DATA, PIECE_HDR, TAG, MLDSA87_SIG

BODY_FMT = ">HII32s48sQIHIB"
assert struct.calcsize(BODY_FMT) == ANCHOR_BODY


@dataclass(frozen=True)
class AnchorBody:
    epoch: int
    sender: int
    fingerprint: bytes
    k0: bytes
    T0: float          # seconds
    T_int: float       # seconds
    d: int
    N: int
    t: int = TAG
    suite: int = 0x0101

    def pack(self):
        return struct.pack(BODY_FMT, self.suite, self.epoch, self.sender, self.fingerprint, self.k0,
                           round(self.T0 * 1000), round(self.T_int * 1000), self.d, self.N, self.t)

    @classmethod
    def unpack(cls, b):
        suite, epoch, sender, fp, k0, t0, ti, d, N, t = struct.unpack(BODY_FMT, b)
        return cls(epoch, sender, fp, k0, t0 / 1000, ti / 1000, d, N, t, suite)

    def prefix(self):
        return hashlib.sha384(self.pack()).digest()[:4]


def sign_anchor(body: AnchorBody, sk):
    b = body.pack()
    return b + mldsa.sign(sk, b)


def verify_anchor(blob, pk):
    """Returns the AnchorBody if the signature verifies under pk and the fingerprint names pk, else None."""
    if len(blob) != ANCHOR_TOTAL:
        return None
    b, sig = blob[:ANCHOR_BODY], blob[ANCHOR_BODY:]
    if len(sig) != MLDSA87_SIG or not mldsa.verify(pk, b, sig):
        return None
    body = AnchorBody.unpack(b)
    if body.fingerprint != mldsa.fingerprint(pk):
        return None
    return body


@dataclass(frozen=True)
class Piece:
    anchor_id: bytes
    index: int
    k: int
    data: bytes
    flags: int = 0

    def to_bytes(self):
        return struct.pack(">4sHBB", self.anchor_id, self.index, self.k, self.flags) + self.data

    @classmethod
    def from_bytes(cls, b):
        aid, idx, k, flags = struct.unpack(">4sHBB", b[:PIECE_HDR])
        return cls(aid, idx, k, b[PIECE_HDR:], flags)


def to_pieces(blob, anchor_id, n, k=K_PIECES):
    padded = blob + b"\0" * (k * PIECE_DATA - len(blob))
    if len(padded) != k * PIECE_DATA:
        raise ValueError("anchor does not fit k pieces")
    data = [padded[i * PIECE_DATA:(i + 1) * PIECE_DATA] for i in range(k)]
    return [Piece(anchor_id, i, k, p) for i, p in enumerate(rs.encode(data, n))]


class Assembler:
    """Collects pieces for one anchor id from either path; decodes with error correction; checks ML-DSA-87.

    Every distinct version of a piece index is kept (up to MAX_VERSIONS), so a forger who gets its piece in first
    does not shadow the genuine one. Decode order: (1) first-seen versions with RS error correction; (2) contested
    indices left out as erasures (an erasure costs one redundant piece, an error two). The result is accepted only
    if ML-DSA-87 verifies, so a wrong decode is a denial, never a forgery.
    """
    MAX_VERSIONS = 4

    def __init__(self, anchor_id, pk, k=K_PIECES):
        self.anchor_id, self.pk, self.k = anchor_id, pk, k
        self.versions = {}       # index -> [data, ...] in arrival order
        self.result = None
        self.attempts = 0
        self.bad = set()

    @property
    def pieces(self):
        return {i: v[0] for i, v in self.versions.items()}

    def add(self, piece: Piece):
        if piece.anchor_id != self.anchor_id or piece.k != self.k or len(piece.data) != PIECE_DATA:
            return "ignored"
        v = self.versions.setdefault(piece.index, [])
        if piece.data in v:
            return "duplicate"
        if len(v) >= self.MAX_VERSIONS:
            return "dropped"
        v.append(piece.data)
        return "stored" if len(v) == 1 else "conflict"

    def _candidates(self):
        yield self.pieces
        contested = {i for i, v in self.versions.items() if len(v) > 1}
        if contested:
            yield {i: v[0] for i, v in self.versions.items() if i not in contested}

    def try_decode(self):
        """Returns the verified AnchorBody, or None. Never returns an anchor that fails ML-DSA-87."""
        if self.result is not None:
            return self.result
        for cand in self._candidates():
            if len(cand) < self.k:
                continue
            self.attempts += 1
            data, bad = rs.decode(cand, self.k)
            self.bad = bad
            if data is None:
                continue
            body = verify_anchor(b"".join(data)[:ANCHOR_TOTAL], self.pk)
            if body is not None and body.prefix() == self.anchor_id:
                self.result = body
                return body
        return None
