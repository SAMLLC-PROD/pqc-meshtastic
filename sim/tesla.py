"""TESLA hash chain, per-packet MAC and selector (S1 §2.1-2.3, S4 §2, D2, D3).

Chain (S1 §2.1): random 48 B seed K_N; K_{j-1} = F(K_j) = HMAC-SHA-384(K_j, "TESLA-F" || sender || epoch || j).
K_0 is the anchor, signed once per epoch. Interval i (1..N) covers [T0 + i*T_int, T0 + (i+1)*T_int) and uses
K'_i = HMAC-SHA-384(K_i, "TESLA-MAC"); K_i is disclosed from T0 + (i + d) * T_int on.
Tag = first 24 B of HMAC-SHA-384(K'_i, from || to || id || selector || payload).
Selector, 9 B: version/flags 1, epoch low 16 bits 2, interval 2, anchor hash prefix 4.
"""
import hashlib
import hmac
import math
import os
import struct
from dataclasses import dataclass

from .params import CHAIN_KEY, TAG, SELECTOR, VERSION


def F(key, sender, epoch, j):
    """K_{j-1} from K_j."""
    return hmac.new(key, b"TESLA-F" + struct.pack(">III", sender, epoch, j), hashlib.sha384).digest()


def mac_key(key):
    return hmac.new(key, b"TESLA-MAC", hashlib.sha384).digest()


def make_chain(sender, epoch, N, seed=None):
    seed = seed if seed is not None else os.urandom(CHAIN_KEY)
    keys = [None] * (N + 1)
    keys[N] = seed
    for j in range(N, 0, -1):
        keys[j - 1] = F(keys[j], sender, epoch, j)
    return keys


def walk(key_j, j, m, sender, epoch):
    """Apply F from index j down to index m (j >= m); returns K_m."""
    k = key_j
    for x in range(j, m, -1):
        k = F(k, sender, epoch, x)
    return k


def pack_selector(epoch, interval, prefix, flags=0):
    return struct.pack(">BHH4s", (VERSION << 6) | (flags & 0x3F), epoch & 0xFFFF, interval, prefix)


def unpack_selector(b):
    vf, e16, i, prefix = struct.unpack(">BHH4s", b)
    return vf >> 6, vf & 0x3F, e16, i, prefix


def tag(key_i, frm, to, pid, selector, payload):
    msg = struct.pack(">III", frm, to, pid) + selector + payload
    return hmac.new(mac_key(key_i), msg, hashlib.sha384).digest()[:TAG]


@dataclass(frozen=True)
class Packet:
    """A mesh data packet: Meshtastic header fields (from, to, id) plus the 33 B assembly fields inside
    Data.payload (S4 §2), followed by the application payload."""
    frm: int
    to: int
    pid: int
    selector: bytes
    tag: bytes
    payload: bytes

    @property
    def interval(self):
        return unpack_selector(self.selector)[3]

    @property
    def prefix(self):
        return unpack_selector(self.selector)[4]

    def app_bytes(self):
        return len(self.selector) + len(self.tag) + len(self.payload)


@dataclass(frozen=True)
class KeyPacket:
    """S1 Option B key packet: (sender, epoch, index j, K_j). 75 B on air."""
    sender: int
    epoch: int
    j: int
    key: bytes


def disclosure_delay(L, delta, T_int):
    """S2 §1: d = floor((L + delta) / T_int) + 2, the smallest d with (d - 1) * T_int > L + delta."""
    return math.floor((L + delta) / T_int) + 2


assert SELECTOR == len(pack_selector(0, 0, b"\0" * 4))
