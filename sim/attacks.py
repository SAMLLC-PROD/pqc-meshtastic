"""Attack scenarios (S1 §3, S2 §6, S3 §5, S4 §6). Each returns rows: (attack, expected, observed, holds)."""
import dataclasses
import os
import random

from . import anchor as anc
from . import mldsa, tesla
from .clock import LocalClock, NonceSyncClient, NonceSyncServer, TimeBound
from .node import Receiver, Sender
from .params import K_PIECES, PIECE_DATA, RHO

T_INT, D, N = 10.0, 6, 400
L = 42.24                               # LONG_FAST 3 hops, split.py Table S2.1
CAP = T_INT * (D - 1) - L


def _setup(keypair=None, delta0=1.0, drift=30e-6):
    snd = Sender(0xA1, 7, 0.0, T_INT, D, N, keypair=keypair)
    bound = TimeBound(RHO, CAP)
    clock = LocalClock(drift, 5000.0)
    bound.trusted_sync(clock.at(0.0), 0.0, delta0)      # sender clock in [0, delta0] at true time 0
    rcv = Receiver({snd.id: snd.pk}, bound)
    rcv.on_anchor_blob(snd.id, snd.anchor_blob, clock.at(0.0))
    return snd, rcv, bound, clock


def _forge_after_disclosure(snd, i, payload=b"pay 1000 to mallory"):
    """Attacker heard K_i (disclosed at T0 + (i + d) T_int) and MACs its own packet for interval i."""
    sel = tesla.pack_selector(snd.epoch, i, snd.prefix)
    pid = 0x0BAD0000 + i
    return tesla.Packet(snd.id, 0xFFFFFFFF, pid, sel, tesla.tag(snd.chain[i], snd.id, 0xFFFFFFFF, pid, sel, payload),
                        payload)


def _row(name, expected, observed):
    return {"attack": name, "expected": expected, "observed": observed, "holds": observed == expected}


# ------------------------------------------------------------------ forged pieces: denial only, never forgery
def forged_pieces(n=33, forged_counts=range(0, 13), trials=6, seed=10, keypair=None):
    """All n genuine pieces arrive, plus `e` forged pieces. Modes: 'inject' (random data under fresh indices),
    'race' (random data under genuine indices, arriving first so the genuine copy is the duplicate).
    Returns rows per (mode, e): recovered / denied / forged-accepted counts."""
    rng = random.Random(seed)
    snd = Sender(0xA1, 7, 0.0, T_INT, D, N, keypair=keypair)
    genuine = snd.pieces(n)
    rows = []
    for mode in ("inject", "race"):
        for e in forged_counts:
            res = {"recovered": 0, "denied": 0, "forged_accepted": 0}
            for _ in range(trials):
                rcv = Receiver({snd.id: snd.pk}, TimeBound())
                if mode == "inject":
                    idx = rng.sample(range(n, 255), e)
                    stream = genuine + [anc.Piece(snd.prefix, i, K_PIECES, os.urandom(PIECE_DATA)) for i in idx]
                else:
                    idx = rng.sample(range(n), e)
                    stream = [anc.Piece(snd.prefix, i, K_PIECES, os.urandom(PIECE_DATA)) for i in idx] + genuine
                if mode == "inject":
                    rng.shuffle(stream)
                for p in stream:
                    rcv.on_piece(snd.id, p, 0.0)
                st = rcv.s[snd.id]
                if snd.prefix in st.anchors:
                    ok = st.anchors[snd.prefix] == snd.body
                    res["recovered" if ok else "forged_accepted"] += 1
                else:
                    res["denied"] += 1
            m = n + e if mode == "inject" else n
            rows.append({"mode": mode, "forged": e, "received": m, "rs_limit": (m - K_PIECES) // 2, **res})
    return rows


def consistent_forged_anchor(keypair=None):
    """Attacker builds a whole valid RS codeword of its own anchor under the victim's anchor id: (a) victim's body
    with a different K_0 and the victim's old signature, (b) attacker-signed with its own ML-DSA-87 key."""
    snd = Sender(0xA1, 7, 0.0, T_INT, D, N, keypair=keypair)
    rows = []
    evil_body = dataclasses.replace(snd.body, k0=os.urandom(48))
    blob_a = evil_body.pack() + snd.anchor_blob[len(evil_body.pack()):]
    ek_pk, ek_sk = mldsa.keygen()
    blob_b = anc.sign_anchor(dataclasses.replace(snd.body, k0=os.urandom(48)), ek_sk)
    for name, blob in (("anchor with swapped K_0, victim's signature reused", blob_a),
                       ("anchor signed by the attacker's own ML-DSA-87 key", blob_b)):
        rcv = Receiver({snd.id: snd.pk}, TimeBound())
        for p in anc.to_pieces(blob, snd.prefix, 33):
            rcv.on_piece(snd.id, p, 0.0)
        got = "accepted" if rcv.s[snd.id].anchors else "rejected (ML-DSA-87 verify fails)"
        rows.append(_row("forged pieces: " + name, "rejected (ML-DSA-87 verify fails)", got))
    return rows


# ------------------------------------------------------------------ forged data / keys
def forged_packets(keypair=None):
    rows = []
    snd, rcv, bound, clock = _setup(keypair)
    t = 55.0
    good = snd.send(t, b"hello")
    rcv.on_packet(good, clock.at(t + 3))
    bad_tag = dataclasses.replace(snd.send(t, b"hello2"), tag=os.urandom(24))
    rcv.on_packet(bad_tag, clock.at(t + 3))
    altered = dataclasses.replace(snd.send(t, b"pay 10"), payload=b"pay 99")
    rcv.on_packet(altered, clock.at(t + 3))
    i = snd.interval(t)
    rcv.on_key(snd.disclosable(snd.T0 + (i + D) * T_INT), clock.at(snd.T0 + (i + D) * T_INT + 3))
    rows.append(_row("genuine packet (control)", "verified", rcv.status_of(good)))
    rows.append(_row("random 24 B tag", "bad_mac", rcv.status_of(bad_tag)))
    rows.append(_row("payload altered in flight", "bad_mac", rcv.status_of(altered)))
    # forged key packet
    st = rcv.on_key(tesla.KeyPacket(snd.id, snd.epoch, i + 5, os.urandom(48)), clock.at(200))
    rows.append(_row("forged key packet (random K_j)", "bad_chain", st))
    # forgery with the disclosed key, delivered after disclosure, honest time bound
    for late in (0.01, 1.0, 30.0):
        tdisc = snd.T0 + (i + D) * T_INT
        f = _forge_after_disclosure(snd, i)
        f = dataclasses.replace(f, pid=f.pid + int(late * 100))
        status = rcv.on_packet(f, clock.at(tdisc + late))
        rows.append(_row(f"forgery with disclosed K_i, arrives {late:g} s after disclosure", "unsafe", status))
    return rows


# ------------------------------------------------------------------ replay
def replays(keypair=None):
    rows = []
    snd, rcv, bound, clock = _setup(keypair)
    t = 75.0
    pkt = snd.send(t, b"status ok")
    i = snd.interval(t)
    rcv.on_packet(pkt, clock.at(t + 2))
    copy = dataclasses.replace(pkt)
    rows.append(_row("replay inside the safe window", "duplicate", rcv.on_packet(copy, clock.at(t + 9))))
    tdisc = snd.T0 + (i + D) * T_INT
    rcv.on_key(snd.disclosable(tdisc), clock.at(tdisc + 2))
    late = dataclasses.replace(pkt)
    rows.append(_row("replay after the key was disclosed", "unsafe", rcv.on_packet(late, clock.at(tdisc + 5))))
    much_later = dataclasses.replace(pkt)
    rows.append(_row("replay 1 h later (seen-set pruned)", "unsafe",
                     rcv.on_packet(much_later, clock.at(t + 3600))))
    # anchor replay: epoch 8 arrives, then the old epoch-7 anchor is replayed
    snd8 = Sender(0xA1, 8, 3600.0, T_INT, D, N, keypair=(snd.pk, snd.sk))
    rcv2 = Receiver({snd.id: snd.pk}, bound)
    rcv2.on_anchor_blob(snd.id, snd8.anchor_blob, clock.at(3500))
    rows.append(_row("old-epoch anchor replayed after a newer one", "stale_epoch",
                     rcv2.on_anchor_blob(snd.id, snd.anchor_blob, clock.at(3501))))
    # nonce-sync reply replay
    key = os.urandom(48)
    cli, srv = NonceSyncClient(key), NonceSyncServer(key)
    b2 = TimeBound(RHO, CAP)
    n1 = cli.request(clock.at(10))
    r1 = srv.reply(n1, 10.5)
    cli.accept(r1, clock.at(11), b2)
    cli.request(clock.at(500))
    ok = cli.accept(r1, clock.at(501), b2)
    rows.append(_row("old nonce-sync reply replayed to a new request", "rejected", "accepted" if ok else "rejected"))
    return rows


# ------------------------------------------------------------------ clock pushed back
class NaiveBound(TimeBound):
    """What stock firmware would do (RTCQualityFromNet): take mesh time as truth. For contrast only."""

    def from_net(self, local_now, claimed):
        self.lo0 = self.hi0 = claimed
        self.local0, self.synced = local_now, True
        return "applied"


def clock_attacks(keypair=None):
    rows = []
    push = 60.0                       # attacker pulls the receiver back one minute

    def attempt(bound_cls, action):
        snd = Sender(0xA1, 7, 0.0, T_INT, D, N, keypair=keypair)
        clock = LocalClock(20e-6, 9000.0)
        bound = bound_cls(RHO, CAP)
        bound.trusted_sync(clock.at(0.0), 0.0, 0.5)
        rcv = Receiver({snd.id: snd.pk}, bound)
        rcv.on_anchor_blob(snd.id, snd.anchor_blob, clock.at(0.0))
        i = 20
        tdisc = snd.T0 + (i + D) * T_INT
        t_att = tdisc + 5.0
        action(bound, clock, t_att)
        f = _forge_after_disclosure(snd, i)
        status = rcv.on_packet(f, clock.at(t_att))
        rcv.on_key(snd.disclosable(t_att + 10), clock.at(t_att + 12))
        return rcv.status_of(f), bound

    def from_net(b, c, t):
        return b.from_net(c.at(t), t - push)

    def gnss_jump(b, c, t):
        return b.gnss(c.at(t), t - push)

    def gnss_drag(b, c, t):
        # slow drag: many readings each just inside the window, ending as far back as the window allows
        for k in range(50):
            tk = t - 50 + k
            b.gnss(c.at(tk), max(b.lower(c.at(tk)), tk - push * k / 50))

    st, b = attempt(TimeBound, from_net)
    rows.append(_row("mesh FromNet time 60 s behind, then forgery", "unsafe", st))
    st, b = attempt(NaiveBound, from_net)
    rows.append(_row("same, receiver that trusts FromNet (stock behaviour, contrast)", "verified", st))
    st, b = attempt(TimeBound, gnss_jump)
    rows.append(_row("GNSS spoof jumps 60 s back, then forgery", "unsafe", st))
    st, b = attempt(TimeBound, gnss_drag)
    rows.append(_row("GNSS spoof drags back slowly inside the window, then forgery", "unsafe", st))

    # forged / delayed nonce-sync replies
    key = os.urandom(48)
    clock = LocalClock(-40e-6, 100.0)
    b = TimeBound(RHO, CAP)
    cli = NonceSyncClient(key)
    nonce = cli.request(clock.at(1000.0))
    forged = NonceSyncServer(os.urandom(48)).reply(nonce, 1000.0 - push)
    rows.append(_row("forged nonce-sync reply (wrong session key)", "rejected",
                     "accepted" if cli.accept(forged, clock.at(1001.0), b) else "rejected"))
    # delay attack: attacker holds the genuine reply 30 s. The RTT rule keeps upper >= true sender time.
    srv = NonceSyncServer(key)
    nonce = cli.request(clock.at(1000.0))
    rep = srv.reply(nonce, 1000.4)
    cli.accept(rep, clock.at(1030.4), b)
    true_now = 1030.4
    rows.append(_row("nonce-sync reply delayed 30 s by an attacker: upper bound still >= true time", "holds",
                     "holds" if b.upper(clock.at(true_now)) >= true_now else "pulled back"))
    naive_upper = 1000.4 + 1.0                  # "stamp + airtime" rule, no RTT: pulled back ~29 s
    rows.append(_row("same delay against a stamp + airtime rule (contrast)", "pulled back",
                     "holds" if naive_upper >= true_now else "pulled back"))

    # holdover: no sync for a long time -> delta passes the cap -> stop verifying
    snd, rcv, bound, clock = _setup(keypair, delta0=0.5)
    t_late = (CAP - 0.5) / RHO * 1.01 + 100
    snd_late = Sender(0xA1, 7, 0.0, T_INT, D, int(t_late / T_INT) + 100, keypair=(snd.pk, snd.sk))
    pkt = snd_late.send(t_late, b"x")
    rows.append(_row(f"holdover {t_late/3600:.0f} h without sync (delta > cap {CAP:.1f} s)", "no_time_bound",
                     rcv.on_packet(pkt, clock.at(t_late))))
    return rows


def all_rows(keypair=None):
    return forged_packets(keypair) + replays(keypair) + clock_attacks(keypair) + consistent_forged_anchor(keypair)
