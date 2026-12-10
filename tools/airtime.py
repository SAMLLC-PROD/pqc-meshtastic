#!/usr/bin/env python3
"""LoRa airtime for CNSA 2.0 handshakes over Meshtastic presets (pack 03).

Semtech time-on-air formula (SX1261/2 datasheet section 6.1.4; AN1200.13):
  Tsym      = 2^SF / BW
  Tpreamble = (Npreamble + 4.25) * Tsym
  Npayload  = 8 + max(ceil((8*PL - 4*SF + 28 + 16*CRC - 20*IH) / (4*(SF - 2*DE))) * (CR + 4), 0)
  ToA       = Tpreamble + Npayload * Tsym
with explicit header (IH=0), CRC on, DE (low data rate optimise) on when Tsym >= 16 ms,
CR = 1..4 for 4/5..4/8, Npreamble = 16 (Meshtastic). No arguments, no network, stdlib only.
Prints markdown tables to stdout.
"""
import math

PRESETS = [  # name, SF, BW Hz, CR index (1=4/5 .. 4=4/8)
    ("SHORT_TURBO", 7, 500e3, 1),
    ("SHORT_FAST", 7, 250e3, 1),
    ("SHORT_SLOW", 8, 250e3, 1),
    ("MEDIUM_TURBO", 9, 500e3, 1),
    ("MEDIUM_FAST", 9, 250e3, 1),
    ("MEDIUM_SLOW", 10, 250e3, 1),
    ("LONG_TURBO", 11, 500e3, 4),
    ("LONG_FAST", 11, 250e3, 1),
    ("LONG_MODERATE", 11, 125e3, 4),
    ("LONG_SLOW", 12, 125e3, 4),
]
PREAMBLE = 16
LORA_MAX = 255        # SX126x max payload, bytes
HEADER = 16           # Meshtastic unencrypted packet header
MAX_DATA = 239        # max encoded Data on an AES-CTR channel = 255 - 16 (pack 01 section 2.2)
FRAG_OVERHEAD = 11    # protobuf portnum 2 + payload tag/len 3 + bitfield 2 (pack 01) + our fragment header 4 (msg id 2, index 1, total 1)
FRAG_APP = MAX_DATA - FRAG_OVERHEAD  # 228 application bytes per fragment (216 if sent as PKI DM / AES-CCM: -12)


def toa(pl, sf, bw, cr, preamble=PREAMBLE, crc=1, ih=0):
    tsym = (2 ** sf) / bw
    de = 1 if tsym >= 0.016 else 0
    n = 8 + max(math.ceil((8 * pl - 4 * sf + 28 + 16 * crc - 20 * ih) / (4 * (sf - 2 * de))) * (cr + 4), 0)
    return (preamble + 4.25) * tsym + n * tsym


def full_packet_toa(sf, bw, cr):
    return toa(LORA_MAX, sf, bw, cr)


# Message sets (bytes on air before fragmentation). Sizes: FIPS 203/204, SEC 1 (see pack 02).
P384_PUB = 97          # uncompressed SEC1 point (49 compressed)
MLKEM_EK = 1568
MLKEM_CT = 1568
MLDSA_PK = 2592
MLDSA_SIG = 4627
MAC = 48               # HMAC-SHA-384 key-confirmation tag
NONCE_ID = 16          # session id / nonce / node ids, assumed

SCENARIOS = [
    ("A. Hybrid KEM, unauthenticated (ephemeral ek + ct)",
     [P384_PUB + MLKEM_EK + NONCE_ID, P384_PUB + MLKEM_CT + MAC]),
    ("B. A + ML-DSA-87 sigs both ways, keys pre-placed (no pk on air)",
     [P384_PUB + MLKEM_EK + NONCE_ID + MLDSA_SIG, P384_PUB + MLKEM_CT + MLDSA_SIG + MAC]),
    ("C. B + ML-DSA-87 public keys sent on air",
     [P384_PUB + MLKEM_EK + NONCE_ID + MLDSA_SIG + MLDSA_PK, P384_PUB + MLKEM_CT + MLDSA_SIG + MLDSA_PK + MAC]),
    ("D. Static keys pre-placed (QR), mutual KEM-auth (1 ct each way, ephemeral P-384 only)",
     [P384_PUB + MLKEM_CT + NONCE_ID, P384_PUB + MLKEM_CT + MAC, MAC]),
    ("D2. D + ephemeral ML-KEM-1024 key for PQ forward secrecy (Noise-KK-like)",
     [P384_PUB + MLKEM_CT + MLKEM_EK + NONCE_ID, P384_PUB + 2 * MLKEM_CT + MAC, MAC]),
    ("E. Static keys pre-placed, one-way KEM to responder (1 ct)",
     [P384_PUB + MLKEM_CT + NONCE_ID, MAC]),
    ("F. One ML-DSA-87 signature alone (e.g. signed broadcast)",
     [MLDSA_SIG]),
]


def frags(nbytes):
    return math.ceil(nbytes / FRAG_APP)


def last_len(nbytes):
    r = nbytes - (frags(nbytes) - 1) * FRAG_APP
    return HEADER + r + FRAG_OVERHEAD


def msg_toa(nbytes, sf, bw, cr):
    n = frags(nbytes)
    return (n - 1) * toa(LORA_MAX, sf, bw, cr) + toa(last_len(nbytes), sf, bw, cr)


def main():
    print("### Table 3.1: per-packet airtime (16-symbol preamble, explicit header, CRC on)\n")
    print("| Preset | SF | BW kHz | CR | Tsym ms | LDRO | ToA 255 B ms | ToA 50 B ms | raw bit rate b/s | app goodput b/s (228 B/full pkt) |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for name, sf, bw, cr in PRESETS:
        tsym = 2 ** sf / bw
        de = "on" if tsym >= 0.016 else "off"
        t255 = toa(LORA_MAX, sf, bw, cr)
        t50 = toa(50, sf, bw, cr)
        rb = sf * bw / 2 ** sf * 4 / (4 + cr)
        gp = FRAG_APP * 8 / t255
        print(f"| {name} | {sf} | {bw/1e3:g} | 4/{4+cr} | {tsym*1e3:.3f} | {de} | {t255*1e3:.1f} | {t50*1e3:.1f} | {rb:.0f} | {gp:.0f} |")

    print("\n### Table 3.2: message sizes and fragment counts (228 application bytes per fragment)\n")
    print("| Scenario | Messages (bytes) | Total bytes | Fragments (per message) | Total fragments |")
    print("|---|---|---|---|---|")
    for name, msgs in SCENARIOS:
        fr = [frags(m) for m in msgs]
        print(f"| {name} | {' + '.join(map(str, msgs))} | {sum(msgs)} | {' + '.join(map(str, fr))} | {sum(fr)} |")

    print("\n### Table 3.3: airtime of one exchange, single hop, no loss (seconds)\n")
    hdr = "| Scenario | " + " | ".join(p[0] for p in PRESETS) + " |"
    print(hdr)
    print("|---" * (len(PRESETS) + 1) + "|")
    for name, msgs in SCENARIOS:
        cells = []
        for _, sf, bw, cr in PRESETS:
            cells.append(f"{sum(msg_toa(m, sf, bw, cr) for m in msgs):.1f}")
        print(f"| {name.split('.')[0]} | " + " | ".join(cells) + " |")

    print("\n### Table 3.4: scenario A and B at 3 hops, flooded (each hop retransmits every fragment once), with loss\n")
    print("Expected airtime with per-fragment hop-by-hop ARQ = hops * sum(ToA_frag) / p_frag, p_frag = packet success per hop.\n")
    print("| Preset | A 3 hops p=1 s | A 3 hops p=0.8 s | A 3 hops p=0.5 s | B 3 hops p=1 s | B 3 hops p=0.8 s | B 3 hops p=0.5 s |")
    print("|---|---|---|---|---|---|---|")
    a = SCENARIOS[0][1]
    b = SCENARIOS[1][1]
    for name, sf, bw, cr in PRESETS:
        ta = sum(msg_toa(m, sf, bw, cr) for m in a)
        tb = sum(msg_toa(m, sf, bw, cr) for m in b)
        row = [3 * ta / p for p in (1, 0.8, 0.5)] + [3 * tb / p for p in (1, 0.8, 0.5)]
        print(f"| {name} | " + " | ".join(f"{x:.1f}" for x in row) + " |")

    print("\n### Table 3.5: probability a whole message arrives with no retransmission (p_frag^n), single hop\n")
    print("| Fragments n | p=0.99 | p=0.95 | p=0.9 | p=0.8 | p=0.5 |")
    print("|---|---|---|---|---|---|")
    for n in sorted({frags(m) for _, ms in SCENARIOS for m in ms}):
        print(f"| {n} | " + " | ".join(f"{p**n:.3f}" for p in (0.99, 0.95, 0.9, 0.8, 0.5)) + " |")
    print("\nEnd-to-end over h hops with no per-hop ARQ: replace n by n*h.")

    print("\n### Table 3.6: largest frame that fits a 400 ms FHSS dwell (47 CFR 15.247(a)(1)(i)), if Meshtastic had to hop\n")
    print("| Preset | max LoRa bytes in 400 ms | fragments for scenario A at that size |")
    print("|---|---|---|")
    for name, sf, bw, cr in PRESETS:
        best = 0
        for pl in range(1, LORA_MAX + 1):
            if toa(pl, sf, bw, cr) <= 0.400:
                best = pl
        if best <= HEADER + FRAG_OVERHEAD:
            print(f"| {name} | {best} | none: header alone exceeds the dwell |")
            continue
        chunk = best - HEADER - FRAG_OVERHEAD
        n = sum(math.ceil(m / chunk) for m in SCENARIOS[0][1])
        print(f"| {name} | {best} | {n} |")

    print("\n### Table 3.7: EU 868 duty-cycle wait for scenario A (contrast only)\n")
    print("Minimum wall-clock = airtime / duty cycle. 10% applies at 869.4-869.65 MHz; 1% in most other g-bands.\n")
    print("| Preset | A airtime s | wall clock at 10% s | wall clock at 1% s |")
    print("|---|---|---|---|")
    for name, sf, bw, cr in PRESETS:
        ta = sum(msg_toa(m, sf, bw, cr) for m in a)
        print(f"| {name} | {ta:.1f} | {ta/0.10:.0f} | {ta/0.01:.0f} |")


if __name__ == "__main__":
    main()
