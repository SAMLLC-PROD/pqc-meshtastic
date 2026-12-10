import os

from sim import tesla
from sim.node import Sender
from sim.params import ASSEMBLY, CHAIN_KEY, SELECTOR, TAG


def test_chain_walks_to_anchor():
    keys = tesla.make_chain(7, 3, 50)
    assert all(len(k) == CHAIN_KEY == 48 for k in keys)
    assert tesla.walk(keys[50], 50, 0, 7, 3) == keys[0]
    assert tesla.walk(keys[31], 31, 12, 7, 3) == keys[12]


def test_chain_is_domain_separated():
    seed = os.urandom(48)
    a = tesla.make_chain(1, 1, 5, seed)
    assert tesla.make_chain(2, 1, 5, seed)[0] != a[0]      # sender in F's input
    assert tesla.make_chain(1, 2, 5, seed)[0] != a[0]      # epoch in F's input
    assert tesla.mac_key(a[3]) != a[3]                     # K' separate from K


def test_sizes():
    sel = tesla.pack_selector(70000, 8640, b"abcd")
    assert len(sel) == SELECTOR == 9
    assert tesla.unpack_selector(sel) == (1, 0, 70000 & 0xFFFF, 8640, b"abcd")
    t = tesla.tag(b"k" * 48, 1, 2, 3, sel, b"payload")
    assert len(t) == TAG == 24
    assert ASSEMBLY == 33


def test_packet_tag_binds_header_and_payload(keypair):
    s = Sender(5, 1, 0.0, 10.0, 6, 100, keypair=keypair)
    p = s.send(25.0, b"hi")
    k = s.chain[p.interval]
    assert tesla.tag(k, p.frm, p.to, p.pid, p.selector, p.payload) == p.tag
    assert tesla.tag(k, p.frm, p.to, p.pid + 1, p.selector, p.payload) != p.tag
    assert tesla.tag(k, p.frm, 9, p.pid, p.selector, p.payload) != p.tag
    assert p.app_bytes() == 33 + 2


def test_disclosure_delay_matches_split_py():
    # S2 Table S2.2 / S2 §7: LONG_FAST 3 hops (L = 42.2 s) d = 6; SHORT_TURBO 3 hops (6.8 s) d = 2; T_int = 10 s
    assert tesla.disclosure_delay(42.24, 1.0, 10) == 6
    assert tesla.disclosure_delay(6.81, 1.0, 10) == 2
    assert tesla.disclosure_delay(6.81, 1.0, 2) == 5


def test_sender_discloses_only_after_d(keypair):
    s = Sender(5, 1, 0.0, 10.0, 6, 100, keypair=keypair)
    assert s.disclosable(65.0) is None                    # interval 6: K_0 only, nothing to publish
    kp = s.disclosable(75.0)                              # interval 7 -> K_1
    assert kp.j == 1 and kp.key == s.chain[1]
