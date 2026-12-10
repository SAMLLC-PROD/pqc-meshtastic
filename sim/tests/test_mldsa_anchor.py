import os
import random

from sim import anchor as anc
from sim import mldsa, rs
from sim.clock import TimeBound
from sim.node import Receiver, Sender
from sim.params import ANCHOR_BODY, ANCHOR_TOTAL, FRAG_APP, K_PIECES


def test_backend_is_real_mldsa87(keypair):
    assert mldsa.REAL, mldsa.BACKEND
    pk, sk = keypair
    assert len(pk) == 2592
    sig = mldsa.sign(sk, b"msg")
    assert len(sig) == 4627
    assert mldsa.verify(pk, b"msg", sig)
    assert not mldsa.verify(pk, b"msh", sig)
    bad = bytearray(sig)
    bad[100] ^= 1
    assert not mldsa.verify(pk, b"msg", bytes(bad))


def test_anchor_layout(keypair):
    s = Sender(0xA1, 3, 0.0, 10.0, 6, 8640, keypair=keypair)
    assert len(s.body.pack()) == ANCHOR_BODY == 109
    assert len(s.anchor_blob) == ANCHOR_TOTAL == 4736
    assert anc.AnchorBody.unpack(s.body.pack()) == s.body
    assert anc.verify_anchor(s.anchor_blob, s.pk) == s.body
    other_pk, _ = mldsa.keygen()
    assert anc.verify_anchor(s.anchor_blob, other_pk) is None


def test_pieces_are_one_fragment_each(keypair):
    s = Sender(0xA1, 3, 0.0, 10.0, 6, 100, keypair=keypair)
    ps = s.pieces(33)
    assert len(ps) == 33 and all(len(p.to_bytes()) == FRAG_APP == 227 for p in ps)
    assert all(p.k == K_PIECES == 22 for p in ps)
    assert anc.Piece.from_bytes(ps[5].to_bytes()) == ps[5]


def test_any_22_of_n_rebuild_and_verify(keypair):
    s = Sender(0xA1, 3, 0.0, 10.0, 6, 100, keypair=keypair)
    n = 60
    ps = s.pieces(n)
    rng = random.Random(1)
    for _ in range(5):
        r = Receiver({s.id: s.pk}, TimeBound())
        for p in rng.sample(ps, 22):
            r.on_piece(s.id, p, 0.0)
        assert r.s[s.id].anchors[s.prefix] == s.body
    r = Receiver({s.id: s.pk}, TimeBound())
    for p in rng.sample(ps, 21):
        assert r.on_piece(s.id, p, 0.0) == "need_more"


def test_rs_mds_and_error_limit():
    rng = random.Random(2)
    k, n = 22, 40
    data = [os.urandom(50) for _ in range(k)]
    cw = rs.encode(data, n)
    assert cw[:k] == data
    for _ in range(10):
        idx = rng.sample(range(n), k)
        assert rs.decode_erasures({i: cw[i] for i in idx}, k) == data
    held = {i: cw[i] for i in rng.sample(range(n), 34)}       # m = 34 -> corrects 6 errors
    bad = rng.sample(sorted(held), 6)
    for b in bad:
        held[b] = os.urandom(50)
    out, found = rs.decode(held, k)
    assert out == data and found == set(bad)
    held[next(i for i in held if i not in bad)] = os.urandom(50)  # 7 errors: beyond the limit
    out, _ = rs.decode(held, k)
    assert out != data              # fails (None) or mis-corrects; the ML-DSA-87 check above catches the latter


def test_rs_max_length():
    data = [bytes([i]) * 4 for i in range(22)]
    cw = rs.encode(data, 255)
    assert rs.decode_erasures({i: cw[i] for i in range(233, 255)}, 22) == data
