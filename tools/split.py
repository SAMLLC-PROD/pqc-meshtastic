#!/usr/bin/env python3
"""Split-path PQ authentication calculator (packs/split S2, S3, S4).

Stdlib only, no network, no arguments. Run from the repo root:  python3 -I tools/split.py
Prints markdown tables. Reuses the Semtech ToA formula and preset list from tools/airtime.py.

Inputs, verified in packs/split/S7-verify-v0.md (firmware @3a08426):
  FRAG_APP = 227 B application bytes per fragment (private portnum >= 256 costs one more protobuf byte than V0's 228).
  Rebroadcast delay (RadioInterface.cpp getTxDelayMsecWeighted, RadioInterface.h CWmin=3, CWmax=8):
    client:  2*CWmax*slot + random(0, 2^CWsize)*slot,  CWsize in [3, 8] by SNR
    router:  random(0, 2*CWsize)*slot
  slot = floor(max(2.25, 4 + 0.5) * Tsym_ms + 0.2 + 0.4 + 7)   (computeSlotTimeMsec; SX126x CAD = 4 symbols)
"""
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from airtime import PRESETS, toa, LORA_MAX, HEADER  # noqa: E402

FRAG_APP = 227
PROTO_OVH = 8          # portnum >= 256 (3) + payload tag/len (3) + bitfield (2)
FRAG_HDR = 4           # message id 2, index 1, total 1 (V0 design)
SIG = 4627             # ML-DSA-87 signature, FIPS 204 Table 2
CWMIN, CWMAX = 3, 8
SHOW = ["SHORT_TURBO", "MEDIUM_TURBO", "MEDIUM_FAST", "LONG_TURBO", "LONG_FAST", "LONG_MODERATE"]


def preset(name):
    for p in PRESETS:
        if p[0] == name:
            return p
    raise KeyError(name)


def slot_ms(sf, bw):
    tsym_ms = 2 ** sf / bw * 1e3
    return math.floor(max(2.25, 4 + 0.5) * tsym_ms + 0.2 + 0.4 + 7)


def hop_worst_s(sf, bw, cr, pl=LORA_MAX, router=False):
    """Worst-case time for one hop of managed flooding: rebroadcast wait + airtime (idle channel, empty queue)."""
    s = slot_ms(sf, bw)
    wait = (2 * CWMAX - 1) * s if router else (2 * CWMAX + 2 ** CWMAX - 1) * s
    return wait / 1e3 + toa(pl, sf, bw, cr)


# ---------------------------------------------------------------- S2: TESLA timing
def table_hops():
    print("### Table S2.1: worst-case one-hop latency on managed flooding (idle channel, empty TX queue)\n")
    print("Client role wait = (2·CWmax + 2^CWmax − 1)·slot; router role = (2·CWmax − 1)·slot. Plus one 255 B airtime.\n")
    print("| Preset | slot ms | client wait s | router wait s | ToA 255 B s | 1 hop worst s (client) | 3 hops s | 7 hops s |")
    print("|---|---|---|---|---|---|---|---|")
    for name in SHOW:
        _, sf, bw, cr = preset(name)
        s = slot_ms(sf, bw)
        h = hop_worst_s(sf, bw, cr)
        print(f"| {name} | {s} | {(2*CWMAX + 2**CWMAX - 1)*s/1e3:.2f} | {(2*CWMAX - 1)*s/1e3:.2f} | "
              f"{toa(LORA_MAX, sf, bw, cr):.2f} | {h:.2f} | {3*h:.1f} | {7*h:.1f} |")


def disclosure_delay(L, delta, tint):
    """Smallest d (intervals) such that a packet sent at the END of interval i, arriving after L seconds,
    is still accepted by a receiver whose clock may run up to delta behind or ahead of the sender:
    TESLA safety: (i+1)*tint + L + delta < (i+d)*tint  ->  d > (L + delta)/tint + 1."""
    return math.floor((L + delta) / tint) + 2


def table_tesla():
    print("\n### Table S2.2: TESLA disclosure delay d and time-to-verify, 3-hop worst case\n")
    print("d = floor((L + δ)/T_int) + 2, the smallest d with (d − 1)·T_int > L + δ. L = 3-hop worst latency (Table S2.1), "
          "δ = clock error bound. Worst time to verify a packet = d·T_int + L after it was sent (the disclosed key also "
          "has to travel).\n")
    print("| Preset | L 3 hops s | T_int s | δ = 0.1 s: d / verify ≤ s | δ = 1 s: d / verify ≤ s | δ = 10 s: d / verify ≤ s |")
    print("|---|---|---|---|---|---|")
    for name in ["SHORT_TURBO", "MEDIUM_FAST", "LONG_FAST"]:
        _, sf, bw, cr = preset(name)
        L = 3 * hop_worst_s(sf, bw, cr)
        for tint in (2, 10, 30, 60):
            cells = []
            for delta in (0.1, 1, 10):
                d = disclosure_delay(L, delta, tint)
                cells.append(f"{d} / {d*tint + L:.0f}")
            print(f"| {name} | {L:.1f} | {tint} | " + " | ".join(cells) + " |")


def table_holdover():
    print("\n### Table S2.3: holdover without GPS: time until the clock error reaches a bound\n")
    print("Linear drift only (constant frequency error); temperature and ageing ignored.\n")
    print("| Frequency error | to 0.1 s | to 1 s | to 10 s |")
    print("|---|---|---|---|")
    for ppm in (50, 20, 10, 1, 0.1):
        cells = []
        for bound in (0.1, 1, 10):
            t = bound / (ppm * 1e-6)
            cells.append(f"{t/3600:.1f} h" if t < 3 * 86400 else f"{t/86400:.0f} d")
        print(f"| {ppm:g} ppm | " + " | ".join(cells) + " |")


def table_chain():
    print("\n### Table S2.4: hash-chain length for one epoch\n")
    print("| T_int s | 1 h | 24 h | 7 d | 30 d |")
    print("|---|---|---|---|---|")
    for tint in (2, 10, 30, 60):
        print(f"| {tint} | " + " | ".join(str(math.ceil(s / tint)) for s in (3600, 86400, 7 * 86400, 30 * 86400)) + " |")


# ---------------------------------------------------------------- S3: erasure codes
def binom_tail(n, k, p):
    """P(Binomial(n, p) >= k)."""
    return sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k, n + 1))


def rlnc_ok(m, k, q=256):
    """P(a random m x k matrix over GF(q), m >= k, has rank k)."""
    if m < k:
        return 0.0
    r = 1.0
    for i in range(k):
        r *= 1 - q ** (i - m)
    return r


def raptorq_fail(h):
    """Commonly quoted RaptorQ behaviour (not in RFC 6330's text; see S3): fail <= 1e-2 at h = 0, 1e-4 at 1, 1e-6 at 2."""
    return 10.0 ** (-2 * (h + 1)) if h >= 0 else 1.0


def n_needed(k, p, target, ok):
    """Smallest n with sum_m P(m received of n) * ok(m) >= target."""
    for n in range(k, 40 * k):
        tot = 0.0
        for m in range(k, n + 1):
            tot += math.comb(n, m) * p ** m * (1 - p) ** (n - m) * ok(m)
        if tot >= target:
            return n
    return None


def n_uncoded_repeat(k, p, target):
    """Each piece sent r times (round-robin repetition): need every piece at least once."""
    for r in range(1, 50):
        if (1 - (1 - p) ** r) ** k >= target:
            return r * k
    return None


PIECE_HDR = 8   # anchor id 4, piece index (ESI) 2, k 1, flags 1
PIECE_TAG = 8   # optional per-piece tag against pollution (S3 section 5)


def table_pieces():
    print("\n### Table S3.1: pieces for one 4,627 B ML-DSA-87 signature\n")
    print(f"Piece = {PIECE_HDR} B header + data (+ {PIECE_TAG} B optional tag). k = ceil(4627 / data).\n")
    print("| Piece data B | k | bytes per piece (no tag / tag) | fits one Meshtastic fragment (227 B)? | fits one bare LoRa frame (255 B)? |")
    print("|---|---|---|---|---|")
    for data in (227 - PIECE_HDR - PIECE_TAG, 200, 128, 64):
        k = math.ceil(SIG / data)
        print(f"| {data} | {k} | {data+PIECE_HDR} / {data+PIECE_HDR+PIECE_TAG} | "
              f"{'yes' if data+PIECE_HDR+PIECE_TAG <= FRAG_APP else 'no'} | {'yes' if data+PIECE_HDR+PIECE_TAG <= LORA_MAX else 'no'} |")


def table_n():
    print("\n### Table S3.2: pieces to send so the signature arrives with a target probability (one-way, no feedback)\n")
    print("Independent piece loss, success p per piece. MDS = Reed-Solomon over GF(2^8) (any k of n). "
          "RLNC = random linear combinations over GF(2^8) (exact rank probability). RaptorQ = quoted failure model. "
          "Repeat = each uncoded piece sent r times. Overhead = n/k.\n")
    print("| k | p | target | MDS n (n/k) | RLNC n | RaptorQ n | Repeat n | no coding, P(all k arrive) |")
    print("|---|---|---|---|---|---|---|---|")
    for k in (22, 24, 37):
        for p in (0.7, 0.8, 0.9):
            for target in (0.99, 0.9999):
                mds = n_needed(k, p, target, lambda m: 1.0)
                rl = n_needed(k, p, target, lambda m, k=k: rlnc_ok(m, k))
                rq = n_needed(k, p, target, lambda m, k=k: 1 - raptorq_fail(m - k))
                rep = n_uncoded_repeat(k, p, target)
                print(f"| {k} | {p} | {target} | {mds} ({mds/k:.2f}) | {rl} | {rq} | {rep} | {p**k:.2e} |")


def table_rlnc():
    print("\n### Table S3.3: RLNC over GF(2^8): P(decode fails) with k + h pieces received\n")
    print("| k | h = 0 | h = 1 | h = 2 | h = 3 |")
    print("|---|---|---|---|---|")
    for k in (22, 24, 37):
        print(f"| {k} | " + " | ".join(f"{1 - rlnc_ok(k + h, k):.1e}" for h in range(4)) + " |")


def table_stream_airtime():
    print("\n### Table S3.4: airtime of one coded signature stream (k = 22 pieces of 211 B data, 8 B header, 8 B tag)\n")
    print("Bare LoRa frame per piece (no Meshtastic header) on a ham-path LoRa link with the same SX1262; "
          "and as Meshtastic fragments on the mesh (16 B header + 8 B protobuf).\n")
    n9 = n_needed(22, 0.9, 0.9999, lambda m: 1.0)
    n7 = n_needed(22, 0.7, 0.9999, lambda m: 1.0)
    print(f"| Preset | n = {n9} (MDS, p = 0.9, 99.99%) bare s | n = {n7} (MDS, p = 0.7, 99.99%) bare s | "
          f"n = {n9} as mesh fragments s |")
    print("|---|---|---|---|")
    piece = 211 + PIECE_HDR + PIECE_TAG
    for name in SHOW:
        _, sf, bw, cr = preset(name)
        t = toa(piece, sf, bw, cr)
        tm = toa(piece + HEADER + PROTO_OVH, sf, bw, cr)
        print(f"| {name} | {n9*t:.1f} | {n7*t:.1f} | {n9*tm:.1f} |")


# ---------------------------------------------------------------- S4: assembly micro channel
FIELDS_MIN = [("version + flags (path state, key-in-packet, piece-in-packet)", 1),
              ("epoch id (low 16 bits; anchor names the full id)", 2),
              ("interval index i within the epoch", 2),
              ("anchor hash prefix (joins to the ham stream's signed anchor)", 4),
              ("MAC: HMAC-SHA-384(K_i', packet) truncated to 24 B (S1: HMAC-SHA-384-192)", 24)]
KEY_DISCLOSED = 48   # K_{i-d}, full SHA-384 chain value (S1 section 5)
KEY_PACKET = 75      # S1 Option B key packet: 16 header + 8 protobuf + 3 index + 48 key


def table_fields():
    print("\n### Table S4.1: assembly fields per mesh packet\n")
    print("| Field | Bytes |")
    print("|---|---|")
    tot = 0
    for f, b in FIELDS_MIN:
        print(f"| {f} | {b} |")
        tot += b
    print(f"| **Core total (keys come by the ham path)** | **{tot}** |")
    print(f"| + disclosed key K_(i−d) in every packet (not recommended; S1 Option A) | +{KEY_DISCLOSED} |")
    print(f"| **Key-in-packet total** | **{tot + KEY_DISCLOSED}** |")
    print(f"| Instead (S1 Option B, ham path down): one separate key packet per burst, frame bytes | {KEY_PACKET} |")
    return tot


def table_cost(core):
    print("\n### Table S4.2: cost per packet against the 227 B fragment and in airtime\n")
    print("Base message = 50 B of application data (a short text). Frame = 16 B header + 8 B protobuf + data + assembly.\n")
    print("| Variant | assembly B | share of 227 B | LONG_FAST ToA base → with s (Δ) | SHORT_TURBO ToA ms base → with (Δ) |")
    print("|---|---|---|---|---|")
    base = 50 + HEADER + PROTO_OVH
    lf, st = preset("LONG_FAST"), preset("SHORT_TURBO")
    variants = [("core (MAC 24 B)", core), ("core with MAC 16 B", core - 8),
                ("core, in-packet rep-3 on the 5 B selector (custom FW only)", core + 10),
                ("core, Golay(24,12) on the 5 B selector: 4 codewords = 12 B (custom FW only)", core + 7),
                ("key in every packet (core + 48 B key)", core + KEY_DISCLOSED)]
    for name, a in variants:
        t0, t1 = toa(base, *lf[1:]), toa(base + a, *lf[1:])
        s0, s1 = toa(base, *st[1:]) * 1e3, toa(base + a, *st[1:]) * 1e3
        print(f"| {name} | {a} | {a/FRAG_APP:.0%} | {t0:.2f} → {t1:.2f} (+{(t1/t0-1):.0%}) | {s0:.1f} → {s1:.1f} (+{(s1/s0-1):.0%}) |")
    kp_lf, kp_st = toa(KEY_PACKET, *lf[1:]), toa(KEY_PACKET, *st[1:]) * 1e3
    print(f"| separate key packet ({KEY_PACKET} B frame), once per burst | — | — | {kp_lf:.2f} s per burst | {kp_st:.1f} ms per burst |")


def table_amortise():
    print("\n### Table S4.3: anchor signature per epoch, carried in-band on the mesh (no ham path): channel share\n")
    print("21 fragments per signature (+ anchor message ~150 B: 1 more fragment); share = airtime / epoch length, one hop, "
          "no loss. With erasure coding at p = 0.9 multiply by 1.5 (Table S3.2); each flooding relay adds the same again.\n")
    print("| Preset | one anchor s | 10 min epoch | 1 h epoch | 24 h epoch |")
    print("|---|---|---|---|---|")
    for name in SHOW:
        _, sf, bw, cr = preset(name)
        t = 22 * toa(LORA_MAX, sf, bw, cr)
        print(f"| {name} | {t:.1f} | {t/600:.2%} | {t/3600:.2%} | {t/86400:.3%} |")


def main():
    print("# tools/split.py output\n")
    table_hops()
    table_tesla()
    table_holdover()
    table_chain()
    table_pieces()
    table_n()
    table_rlnc()
    table_stream_airtime()
    core = table_fields()
    table_cost(core)
    table_amortise()


if __name__ == "__main__":
    main()
