"""ML-DSA-87 (FIPS 204) for the epoch anchor.

Real backend: `pqcrypto` >= 1.0 (Backbone Technologies, Rust bindings) if importable. Otherwise a STUB that has the
right sizes (pk 2,592 B, sig 4,627 B) and binds the signature to the message, but is NOT a signature scheme: anyone
holding the public key can "sign". The stub exists only so the simulator runs without the wheel. `BACKEND` says
which is in use; the report prints it.
"""
import hashlib
import hmac
import os

from .params import MLDSA87_PK, MLDSA87_SIG

CONTEXT = b"mesh-split-anchor-v0"

try:
    from pqcrypto.sign import ml_dsa_87 as _m
    BACKEND = "pqcrypto ml_dsa_87 (real ML-DSA-87)"
    REAL = True
except ImportError:  # pragma: no cover - exercised only without the wheel
    _m = None
    BACKEND = "STUB (sizes only, NOT secure)"
    REAL = False


def keygen():
    if REAL:
        pk, sk = _m.keygen()
        assert len(pk) == MLDSA87_PK
        return pk, sk
    seed = os.urandom(32)
    pk = (seed + hashlib.shake_256(seed).digest(MLDSA87_PK - 32))
    return pk, seed


def sign(sk, msg):
    if REAL:
        sig = _m.sign(sk, msg, context=CONTEXT)
        assert len(sig) == MLDSA87_SIG
        return sig
    tag = hmac.new(sk, CONTEXT + msg, hashlib.sha384).digest()
    return tag + hashlib.shake_256(tag).digest(MLDSA87_SIG - len(tag))


def verify(pk, msg, sig):
    if len(sig) != MLDSA87_SIG or len(pk) != MLDSA87_PK:
        return False
    if REAL:
        try:
            _m.verify(pk, msg, sig, context=CONTEXT)
            return True
        except Exception:
            return False
    return hmac.compare_digest(sign(pk[:32], msg), sig)


def fingerprint(pk):
    return hashlib.sha384(pk).digest()[:32]
