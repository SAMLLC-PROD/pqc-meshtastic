"""Experiments behind SIM-V0-REPORT.md. Each function is deterministic for a given seed."""
import heapq
import math
import os
import random

import numpy as np

from . import channel as ch
from . import tesla
from .clock import LocalClock, NonceSyncClient, NonceSyncServer, TimeBound
from .node import Receiver, Sender
from .params import DELTA_DESIGN, EPOCH, K_PIECES, KEY_PACKET, RHO


def make_pair(T_int, d, N, cap, drift=0.0, offset=1234.5, epoch=1, keypair=None, seed=None):
    snd = Sender(0xA1, epoch, 0.0, T_int, d, N, keypair=keypair, seed=seed)
    bound = TimeBound(RHO, cap)
    rcv = Receiver({snd.id: snd.pk}, bound, max_pending=10_000)
    return snd, rcv, bound, LocalClock(drift, offset)


def nonce_sync(path, clock, bound, t, session_key=b"k" * 48):
    """Run one authenticated nonce round trip over `path` starting at true time t (retries until it gets through).
    Returns the true time the sync completed."""
    cli, srv = NonceSyncClient(session_key), NonceSyncServer(session_key)
    while True:
        nonce = cli.request(clock.at(t))
        t_req = path.transmit(16 + 24 + 16, t)
        if t_req is not None:
            rep = srv.reply(nonce, t_req)                 # sender clock = reference time
            t_rep = path.transmit(16 + 48 + 16, t_req)
            if t_rep is not None and cli.accept(rep, clock.at(t_rep), bound):
                return t_rep
            t = t_rep if t_rep is not None else t_req + 30
        else:
            t += 30


def verification_delay(preset="LONG_FAST", hops=3, T_int=10.0, d=None, loss=0.0, kind="bernoulli", packets=300,
                       duration=4 * 3600, key_repeats=3, payload=50, router=False, seed=1, keypair=None,
                       delta_design=DELTA_DESIGN, resync=None):
    """Data packets at random times; Option B key packets at the start of interval i + d (+ repeats) after each
    interval with traffic. d is sized with `delta_design`; the receiver re-runs the 1-hop nonce sync every `resync`
    seconds if given. Returns a dict of statistics."""
    rng = random.Random(seed)
    path = ch.Path(preset, hops, ch.loss_factory(kind, loss, rng), rng, router)
    L = path.worst_latency()
    d = d or tesla.disclosure_delay(L, delta_design, T_int)
    cap = T_int * (d - 1) - L
    N = math.ceil((duration + 4 * 3600) / T_int)
    drift = rng.uniform(-0.8, 0.8) * RHO
    snd, rcv, bound, clock = make_pair(T_int, d, N, cap, drift=drift, keypair=keypair)
    # trusted sync over a one-hop link (the hub is a neighbour) so delta0 is small; S2 §6
    sync_path = ch.Path(preset, 1, ch.loss_factory("bernoulli", 0.0, rng), rng)
    t0 = nonce_sync(sync_path, clock, bound, 0.0)
    rcv.on_anchor_blob(snd.id, snd.anchor_blob, clock.at(t0))
    delta0 = bound.delta(clock.at(t0))

    start = t0 + T_int
    sends = sorted(rng.uniform(start, start + duration) for _ in range(packets))
    events = []      # (send time, kind, obj)
    key_times = set()
    for t in sends:
        events.append((t, "data", snd.send(t, os.urandom(payload))))
        i = snd.interval(t)
        for r in range(key_repeats):
            key_times.add(snd.T0 + (i + d + r) * T_int)
    for t in key_times:
        events.append((t, "key", snd.disclosable(t)))
    events.sort(key=lambda e: e[0])
    arrivals, sent_at = [], {}
    for n, (t, kind_, obj) in enumerate(events):
        size = ch.data_frame(payload) if kind_ == "data" else KEY_PACKET
        ta = path.transmit(size, t)
        if kind_ == "data":
            sent_at[id(obj)] = t
        if ta is not None:
            heapq.heappush(arrivals, (ta, n, kind_, obj))
    now = [0.0]
    done = {}
    rcv.on_result = lambda status, pkt, local, extra: done.setdefault(id(pkt), (status, now[0]))
    next_sync = t0 + resync if resync else float("inf")
    while arrivals:
        ta, _, kind_, obj = heapq.heappop(arrivals)
        while next_sync <= ta:
            nonce_sync(sync_path, clock, bound, next_sync)   # completes slightly later: a conservative upper bound
            next_sync += resync
        now[0] = ta
        if kind_ == "data":
            rcv.on_packet(obj, clock.at(ta))
        else:
            rcv.on_key(obj, clock.at(ta))
    delays = [done[k][1] - sent_at[k] for k in sent_at if k in done and done[k][0] == "verified"]
    statuses = {}
    for k in sent_at:
        s = done.get(k, ("lost_or_pending",))[0]
        statuses[s] = statuses.get(s, 0) + 1
    arr = np.array(delays) if delays else np.array([float("nan")])
    return {
        "preset": preset, "hops": hops, "T_int": T_int, "d": d, "L": L, "cap": cap, "delta0": delta0,
        "loss": loss, "kind": kind, "sent": packets, "statuses": statuses,
        "median": float(np.median(arr)), "p95": float(np.percentile(arr, 95)), "max": float(arr.max()),
        "bound": d * T_int + L, "airtime": path.airtime, "verified": len(delays),
        "delta_design": delta_design, "resync": resync,
    }


def anchor_delivery(n, hops, loss, kind, trials=100_000, seed=2, k=K_PIECES, burst=5):
    c = ch.delivered_counts(n, hops, loss, kind, trials, seed, burst)
    return float((c >= k).mean())


def analytic_delivery(n, hops, loss, k=K_PIECES):
    p = (1 - loss) ** hops
    return sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k, n + 1))


def n_for_target(hops, loss, kind, target, trials=50_000, seed=3, k=K_PIECES, burst=5, n_max=255):
    """Smallest n with P(>= k of n arrive) >= target. The first n pieces of a longer back-to-back stream have the
    same law as an n-piece stream, so one n_max-piece simulation serves every n."""
    got = np.cumsum(ch.delivered_matrix(n_max, hops, loss, kind, trials, seed, burst), axis=1)
    for n in range(k, n_max + 1):
        if (got[:, n - 1] >= k).mean() >= target:
            return n
    return None


def anchor_end_to_end(n, hops, loss, kind, trials, seed=4, keypair=None):
    """Real pieces through the channel, real RS decode, real ML-DSA-87 verify. Returns (decoded, count>=k) pairs."""
    rng = random.Random(seed)
    snd = Sender(0xA1, 1, 0.0, 10.0, 6, 100, keypair=keypair)
    pieces = snd.pieces(n)
    out = []
    for _ in range(trials):
        rcv = Receiver({snd.id: snd.pk}, TimeBound())
        path = ch.Path("SHORT_TURBO", hops, ch.loss_factory(kind, loss, rng), rng)
        got, t = 0, 0.0
        for p in pieces:
            ta = path.transmit(ch.PIECE_FRAME, t)
            t += ch.airtime(ch.PIECE_FRAME, "SHORT_TURBO")
            if ta is not None:
                got += 1
                rcv.on_piece(snd.id, p, ta)
        ok = any(e[0] == "anchor_ok" for e in rcv.anchor_events)
        out.append((ok, got >= K_PIECES))
    return out


def airtime_budget(preset, hops, n, loss=0.0, msgs_per_day=200, payload=50, bursts_per_day=100, key_repeats=3):
    """Expected airtime per sender per 24 h epoch, split into the anchor, the 33 B per-packet fields and key packets.
    Each relay retransmits what it received: expected transmissions per frame = sum_h (1 - loss)^(h - 1)."""
    tx = sum((1 - loss) ** h for h in range(hops))
    anchor = n * ch.airtime(ch.PIECE_FRAME, preset) * tx
    per_pkt = (ch.airtime(ch.data_frame(payload), preset) - ch.airtime(ch.data_frame(payload, 0), preset)) * msgs_per_day * tx
    keys = bursts_per_day * key_repeats * ch.airtime(KEY_PACKET, preset) * tx
    base = ch.airtime(ch.data_frame(payload, 0), preset) * msgs_per_day * tx
    return {"anchor": anchor, "per_packet": per_pkt, "keys": keys, "traffic_base": base,
            "auth_total": anchor + per_pkt + keys, "share": (anchor + per_pkt + keys) / EPOCH,
            "anchor_share": anchor / EPOCH}


def sync_delta(preset, hops, trials=2000, seed=5):
    """delta0 after one authenticated nonce sync over `hops` links: the round-trip time (S2 §6). Returns an array."""
    rng = random.Random(seed)
    out = []
    for _ in range(trials):
        path = ch.Path(preset, hops, ch.loss_factory("bernoulli", 0.0, rng), rng)
        clock = LocalClock(rng.uniform(-0.8, 0.8) * RHO, 0.0)
        b = TimeBound(RHO)
        t = nonce_sync(path, clock, b, 0.0)
        out.append(b.delta(clock.at(t)))
    return np.array(out)


# ---------------------------------------------------------------- OPCODES-V0: brownout tier vs normal-tier ASCII
BROWNOUT_INTENT = ("Qb", "Pt")          # "battery?" + "I need a time sync": one Golay word, or one short text


def _intent_text():
    from . import opcodes as oc
    return oc.encode([(n,) for n in BROWNOUT_INTENT])


def brownout_delivery(loss, reps, kind, trials=100_000, seed=11, burst=5, gap=1, preset="LONG_FAST",
                      carriers=range(0, 151)):
    """Stock firmware (a packet arrives whole or not at all), one hop. The intent is sent `reps` times, one copy
    every `gap` packet slots: as a 3 B Golay word riding in packets that are sent anyway (its marginal airtime averaged
    over carrier payloads `carriers` B after the 33 B assembly fields, since ToA moves in whole symbols), or as its
    own normal-tier text message. Both see the same
    packet losses, so they deliver alike; the difference is airtime. Returns delivery probabilities and airtime per
    intent (s)."""
    from . import opcodes as oc
    ok = ch.delivered_matrix(reps * gap, 1, loss, kind, trials, seed, burst)[:, ::gap]
    p = float(ok.any(axis=1).mean())
    extra = np.mean([ch.airtime(ch.data_frame(c) + 3, preset) - ch.airtime(ch.data_frame(c), preset)
                     for c in carriers])
    text = _intent_text()
    return {
        "loss": loss, "reps": reps, "kind": kind, "gap": gap, "brownout": p, "ascii": p,
        "analytic_independent": 1 - loss ** reps,
        "brownout_airtime": reps * float(extra),
        "brownout_alone_airtime": reps * ch.airtime(ch.MESH_HEADER + ch.PROTO_OVH + 3, preset),
        "ascii_airtime": reps * ch.airtime(oc.text_frame_bytes(text), preset),
        "ascii_chars": len(text),
    }


def brownout_ber(ber, reps, trials=100_000, seed=12):
    """Custom firmware that keeps CRC-failed frames (the brownout regime: sync held, payload bits damaged), iid bit
    errors at `ber`. Brownout: the first copy that Golay-decodes to an assigned word is taken (it may be a
    miscorrection at >= 5 errors). ASCII: a copy counts only if all its bits are right (its CRC-16 drops the rest).
    Returns P(correct intent) for each and the brownout wrong-delivery rate."""
    from . import opcodes as oc
    rng = np.random.default_rng(seed)
    word = int.from_bytes(oc.brownout_word(*BROWNOUT_INTENT), "big")
    want = (0, list(BROWNOUT_INTENT))
    flips = rng.random((trials, reps, 24)) < ber
    masks = (flips * (1 << np.arange(24))).sum(axis=2)
    good = wrong = 0
    for row in masks:
        for m in row:
            r = oc.brownout_read((word ^ int(m)).to_bytes(3, "big"))
            if r is not None:
                good += r[:2] == want
                wrong += r[:2] != want
                break
    nbits = 8 * len(_intent_text())
    ascii_ok = (rng.binomial(nbits, ber, (trials, reps)) == 0).any(axis=1).mean()
    return {"ber": ber, "reps": reps, "brownout": good / trials, "brownout_wrong": wrong / trials,
            "ascii": float(ascii_ok), "ascii_bits": nbits}
