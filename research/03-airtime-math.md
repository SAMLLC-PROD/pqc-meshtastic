# Pack 03: Airtime for one CNSA 2.0 key establishment and one signature

Target suite (owner's ruling, fixed): P-384 + ML-KEM-1024 hybrid key establishment, ML-DSA-87 signatures, AES-256,
SHA-384. All sources accessed 2026-12-05. "(inference)" marks our arithmetic or reasoning. Every number in the
tables comes from `tools/airtime.py` in this repo (stdlib Python, no network; run `python3 -I tools/airtime.py`).

## 1. Inputs and formulas

**LoRa time on air** (Semtech SX1261/2 datasheet §6.1.4, the same formula as AN1200.13
([SX1261/2 datasheet, SparkFun mirror](https://cdn.sparkfun.com/assets/6/b/5/1/4/SX1262_datasheet.pdf), accessed 2026-12-05)):

- Tsym = 2^SF / BW
- Tpreamble = (Npreamble + 4.25) · Tsym
- Npayload = 8 + max( ceil( (8·PL − 4·SF + 28 + 16·CRC − 20·IH) / (4·(SF − 2·DE)) ) · (CR + 4), 0 )
- ToA = Tpreamble + Npayload · Tsym

**Meshtastic PHY parameters** (pack 01 §2.1, §4):

- Preamble 16 symbols, explicit header (IH = 0), CRC on
  ([RadioLibInterface.h L141](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioLibInterface.h#L141),
  [SX126xInterface.cpp L254](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/SX126xInterface.cpp#L254), accessed 2026-12-05).
- Low data rate optimisation (DE) on when Tsym ≥ 16 ms: LONG_MODERATE and LONG_SLOW (pack 01 §4.2).
- Preset SF/BW/CR from [RadioInterface.cpp](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L45) (accessed 2026-12-05), tabulated in pack 01 §4.1. MEDIUM_TURBO is 2.8 alpha only.

**Byte budget per fragment** (pack 01 §2.2):

- LoRa frame max 255 B; Meshtastic header 16 B; max encoded `Data` 239 B on an AES-CTR channel
  ([RadioInterface.h L21](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L21), accessed 2026-12-05).
- Protobuf overhead 7 B (portnum, payload tag/length, bitfield; pack 01 §2.2, inference from wire rules).
- Our fragment header 4 B: message id 2, index 1, total 1 (inference; a design choice, not a Meshtastic field).
- **Application bytes per fragment: 239 − 7 − 4 = 228** (inference). If fragments ride PKI DMs or the 2.8 AES-CCM
  channel mode, subtract 12 more: 216 (pack 01 §2.2). Meshtastic has no fragmentation today; oversize packets are
  refused ([Router.cpp perhapsEncode L1304](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Router.cpp#L1304), accessed 2026-12-05).

**Object sizes** (pack 02 §1): ML-KEM-1024 ek 1568, ct 1568
([FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) Table 3); ML-DSA-87 pk 2592, sig 4627
([FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) Table 2); P-384 point 97 uncompressed; hybrid
share 1665 B each way ([RFC 10024 / draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/));
all accessed 2026-12-05. Key-confirmation tag: HMAC-SHA-384, 48 B. Session id/nonce field: 16 B (both inference).

**Scenarios** (message contents are inference; pack 05 discusses them as design options):

- **A** Hybrid KEM, unauthenticated: I→R P-384 ephemeral + ML-KEM-1024 ek; R→I P-384 ephemeral + ML-KEM ct + MAC.
- **B** A plus one ML-DSA-87 signature each way; both sides already hold each other's ML-DSA public key.
- **C** B plus both ML-DSA-87 public keys on air (first contact, nothing pre-placed).
- **D** Static ML-KEM-1024 keys pre-placed (QR at pairing): each side encapsulates to the other's static key (one ct
  each way, implicit mutual authentication), ephemeral P-384 only, then a MAC each way.
- **D2** D plus an ephemeral ML-KEM-1024 key from the initiator, so the session also has PQ forward secrecy (one extra
  ek and one extra ct). Shape follows KEMTLS-PDK / PQ Noise KK (pack 04 §3).
- **E** Static key pre-placed, one-way: initiator encapsulates to the responder only; responder replies with a MAC.
- **F** One ML-DSA-87 signature, alone (for example a signed broadcast or a signed key announcement).

## 2. Results

### Table 3.1: per-packet airtime (16-symbol preamble, explicit header, CRC on)

| Preset | SF | BW kHz | CR | Tsym ms | LDRO | ToA 255 B ms | ToA 50 B ms | raw bit rate b/s | app goodput b/s (228 B/full pkt) |
|---|---|---|---|---|---|---|---|---|---|
| SHORT_TURBO | 7 | 500 | 4/5 | 0.256 | off | 102.0 | 26.4 | 21875 | 17891 |
| SHORT_FAST | 7 | 250 | 4/5 | 0.512 | off | 203.9 | 52.9 | 10938 | 8945 |
| SHORT_SLOW | 8 | 250 | 4/5 | 1.024 | off | 361.7 | 95.5 | 6250 | 5042 |
| MEDIUM_TURBO | 9 | 500 | 4/5 | 1.024 | off | 320.8 | 90.4 | 7031 | 5686 |
| MEDIUM_FAST | 9 | 250 | 4/5 | 2.048 | off | 641.5 | 180.7 | 3516 | 2843 |
| MEDIUM_SLOW | 10 | 250 | 4/5 | 4.096 | off | 1180.7 | 341.0 | 1953 | 1545 |
| LONG_TURBO | 11 | 500 | 4/8 | 4.096 | off | 1655.8 | 443.4 | 1343 | 1102 |
| LONG_FAST | 11 | 250 | 4/5 | 8.192 | off | 2156.5 | 641.0 | 1074 | 846 |
| LONG_MODERATE | 11 | 125 | 4/8 | 16.384 | on | 7934.0 | 2035.7 | 336 | 230 |
| LONG_SLOW | 12 | 125 | 4/8 | 32.768 | on | 14295.0 | 3547.1 | 183 | 128 |

### Table 3.2: message sizes and fragment counts (228 application bytes per fragment)

| Scenario | Messages (bytes) | Total bytes | Fragments (per message) | Total fragments |
|---|---|---|---|---|
| A. Hybrid KEM, unauthenticated (ephemeral ek + ct) | 1681 + 1713 | 3394 | 8 + 8 | 16 |
| B. A + ML-DSA-87 sigs both ways, keys pre-placed (no pk on air) | 6308 + 6340 | 12648 | 28 + 28 | 56 |
| C. B + ML-DSA-87 public keys sent on air | 8900 + 8932 | 17832 | 40 + 40 | 80 |
| D. Static keys pre-placed (QR), mutual KEM-auth (1 ct each way, ephemeral P-384 only) | 1681 + 1713 + 48 | 3442 | 8 + 8 + 1 | 17 |
| D2. D + ephemeral ML-KEM-1024 key for PQ forward secrecy (Noise-KK-like) | 3249 + 3281 + 48 | 6578 | 15 + 15 + 1 | 31 |
| E. Static keys pre-placed, one-way KEM to responder (1 ct) | 1681 + 48 | 1729 | 8 + 1 | 9 |
| F. One ML-DSA-87 signature alone (e.g. signed broadcast) | 4627 | 4627 | 21 | 21 |

### Table 3.3: airtime of one exchange, single hop, no loss (seconds)

| Scenario | SHORT_TURBO | SHORT_FAST | SHORT_SLOW | MEDIUM_TURBO | MEDIUM_FAST | MEDIUM_SLOW | LONG_TURBO | LONG_FAST | LONG_MODERATE | LONG_SLOW |
|---|---|---|---|---|---|---|---|---|---|---|
| A | 1.5 | 3.1 | 5.5 | 4.9 | 9.7 | 17.8 | 25.0 | 32.6 | 119.5 | 215.6 |
| B | 5.7 | 11.3 | 20.1 | 17.8 | 35.7 | 65.6 | 92.0 | 119.9 | 440.8 | 794.5 |
| C | 8.0 | 16.0 | 28.4 | 25.2 | 50.4 | 92.8 | 130.0 | 169.5 | 622.8 | 1122.4 |
| D | 1.6 | 3.1 | 5.6 | 5.0 | 9.9 | 18.3 | 25.6 | 33.4 | 122.2 | 220.5 |
| D2 | 3.0 | 6.0 | 10.6 | 9.4 | 18.8 | 34.6 | 48.4 | 63.2 | 231.7 | 417.7 |
| E | 0.8 | 1.6 | 2.8 | 2.5 | 5.0 | 9.3 | 13.0 | 17.0 | 62.0 | 111.9 |
| F | 2.1 | 4.2 | 7.4 | 6.6 | 13.1 | 24.1 | 33.8 | 44.1 | 161.9 | 291.8 |

### Table 3.4: scenario A and B at 3 hops, flooded (each hop retransmits every fragment once), with loss

Expected airtime with per-fragment hop-by-hop ARQ = hops * sum(ToA_frag) / p_frag, p_frag = packet success per hop.

| Preset | A 3 hops p=1 s | A 3 hops p=0.8 s | A 3 hops p=0.5 s | B 3 hops p=1 s | B 3 hops p=0.8 s | B 3 hops p=0.5 s |
|---|---|---|---|---|---|---|
| SHORT_TURBO | 4.6 | 5.8 | 9.2 | 17.0 | 21.2 | 34.0 |
| SHORT_FAST | 9.2 | 11.5 | 18.5 | 34.0 | 42.5 | 68.0 |
| SHORT_SLOW | 16.4 | 20.5 | 32.8 | 60.3 | 75.4 | 120.6 |
| MEDIUM_TURBO | 14.6 | 18.2 | 29.1 | 53.5 | 66.9 | 107.0 |
| MEDIUM_FAST | 29.1 | 36.4 | 58.2 | 107.0 | 133.7 | 214.0 |
| MEDIUM_SLOW | 53.5 | 66.8 | 107.0 | 196.8 | 246.0 | 393.6 |
| LONG_TURBO | 75.0 | 93.7 | 149.9 | 276.0 | 345.0 | 552.0 |
| LONG_FAST | 97.9 | 122.3 | 195.7 | 359.6 | 449.5 | 719.2 |
| LONG_MODERATE | 358.4 | 448.0 | 716.8 | 1322.3 | 1652.9 | 2644.6 |
| LONG_SLOW | 646.8 | 808.6 | 1293.7 | 2383.5 | 2979.3 | 4767.0 |

### Table 3.5: probability a whole message arrives with no retransmission (p_frag^n), single hop

| Fragments n | p=0.99 | p=0.95 | p=0.9 | p=0.8 | p=0.5 |
|---|---|---|---|---|---|
| 1 | 0.990 | 0.950 | 0.900 | 0.800 | 0.500 |
| 8 | 0.923 | 0.663 | 0.430 | 0.168 | 0.004 |
| 15 | 0.860 | 0.463 | 0.206 | 0.035 | 0.000 |
| 21 | 0.810 | 0.341 | 0.109 | 0.009 | 0.000 |
| 28 | 0.755 | 0.238 | 0.052 | 0.002 | 0.000 |
| 40 | 0.669 | 0.129 | 0.015 | 0.000 | 0.000 |

End-to-end over h hops with no per-hop ARQ: replace n by n*h.

### Table 3.6: largest frame that fits a 400 ms FHSS dwell (47 CFR 15.247(a)(1)(i)), if Meshtastic had to hop

| Preset | max LoRa bytes in 400 ms | fragments for scenario A at that size |
|---|---|---|
| SHORT_TURBO | 255 | 16 |
| SHORT_FAST | 255 | 16 |
| SHORT_SLOW | 255 | 16 |
| MEDIUM_TURBO | 255 | 16 |
| MEDIUM_FAST | 147 | 30 |
| MEDIUM_SLOW | 64 | 93 |
| LONG_TURBO | 44 | 200 |
| LONG_FAST | 22 | none: header alone exceeds the dwell |
| LONG_MODERATE | 0 | none: header alone exceeds the dwell |
| LONG_SLOW | 0 | none: header alone exceeds the dwell |

### Table 3.7: EU 868 duty-cycle wait for scenario A (contrast only)

Minimum wall-clock = airtime / duty cycle. 10% applies at 869.4-869.65 MHz; 1% in most other g-bands.

| Preset | A airtime s | wall clock at 10% s | wall clock at 1% s |
|---|---|---|---|
| SHORT_TURBO | 1.5 | 15 | 154 |
| SHORT_FAST | 3.1 | 31 | 308 |
| SHORT_SLOW | 5.5 | 55 | 546 |
| MEDIUM_TURBO | 4.9 | 49 | 485 |
| MEDIUM_FAST | 9.7 | 97 | 970 |
| MEDIUM_SLOW | 17.8 | 178 | 1783 |
| LONG_TURBO | 25.0 | 250 | 2499 |
| LONG_FAST | 32.6 | 326 | 3262 |
| LONG_MODERATE | 119.5 | 1195 | 11947 |
| LONG_SLOW | 215.6 | 2156 | 21561 |

Cross-check: our LONG_FAST full-frame figure (2156.5 ms) matches pack 01's independent 2157 ms, and LONG_TURBO
1655.8 ms matches pack 01 §4.2 (inference: same formula, separate arithmetic).

## 3. Reading the tables

**Per preset, one hop, no loss (Table 3.3).**

- On LONG_FAST (the US default) an unauthenticated hybrid exchange (A) is 16 fragments and about 33 s of airtime.
  Adding ML-DSA-87 both ways (B) makes it 56 fragments and about 120 s. Sending the ML-DSA public keys too (C) makes
  it 80 fragments and about 170 s (inference, Table 3.3).
- One ML-DSA-87 signature alone (F) is 21 fragments, 44 s on LONG_FAST. It costs more airtime than the whole
  hybrid KEM exchange (A). This is the core size problem (inference).
- Pre-placed static keys (D) cost the same as A on air, but D is mutually authenticated and A is not. D2 adds PQ
  forward secrecy for 15 more fragments (about 63 s on LONG_FAST) (inference).
- On SHORT_TURBO the same exchanges take 1.5 s (A) to 8 s (C). On LONG_SLOW they take 3.6 min (A) to 19 min (C)
  (inference, Table 3.3).

**Hops (Table 3.4).** On managed flooding every relay retransmits every fragment once, so airtime on the channel
scales with the number of transmitters, not only the path. In a line of 3 hops it is 3× the single-hop figure
(inference). With a per-fragment packet success p per hop and hop-by-hop retries, the expected airtime is
hops · ΣToA / p (inference, geometric retries). On LONG_FAST at 3 hops and p = 0.8, A costs about 122 s and B about
450 s of channel time. In a mesh where several routers rebroadcast, the multiplier is the number of rebroadcasting
nodes, which managed flooding tries to cut by cancelling a rebroadcast it hears first
([Mesh algorithm docs](https://meshtastic.org/docs/overview/mesh-algo/), accessed 2026-12-05).

**Loss without retry (Table 3.5).** A message of n fragments arrives whole with probability p^n. At p = 0.9 an
8-fragment hybrid share arrives whole 43% of the time, and a 21-fragment signature 11% of the time. Across h hops
with no per-hop recovery the exponent becomes n·h. So a fragmented PQ handshake needs per-fragment recovery
(selective repeat or erasure coding), not whole-message retry (inference). Pack 04 §6 lists designs that do this:
RFC 9011 ACK-on-Error bitmaps and LoRa Alliance TS004 parity fragments.

**Retry latency.** Stock Meshtastic's retransmission timeout for a full frame on LONG_FAST on an idle channel is about
11.3 s (pack 01 §3, from
[getRetransmissionMsec](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L856),
accessed 2026-12-05). If each lost fragment waited one stock timeout, 16 fragments at p = 0.8 would add about
16 · 0.25 · 11.3 ≈ 45 s of waiting to the 33 s of airtime (inference: expected 0.25 retries per fragment at p = 0.8).
A design that NACKs missing fragments in one bitmap after the burst avoids most of that wait (inference).

**Channel share.** Meshtastic gates periodic traffic at 25% ("polite") and 40% channel utilisation over 60 s
(pack 01 §5.3; [airtime.cpp L334-L366](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/airtime.cpp#L334), accessed 2026-12-05).
A 33 s burst (A on LONG_FAST) fills 55% of a 60 s window by itself, so other nodes' periodic traffic would be held
back while it runs (inference). Pacing a handshake to ≤ 25% of the channel stretches A on LONG_FAST to about
33 / 0.25 ≈ 130 s wall clock, and B to about 8 min (inference).

**US rules (Table 3.6).** 47 CFR 15.247 has no duty-cycle limit, but a non-hopping digital system must have a 6 dB
bandwidth of at least 500 kHz; a hopping system may dwell at most 0.4 s per 20 s (< 250 kHz) or per 10 s (≥ 250 kHz)
([47 CFR 15.247, eCFR](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-A/part-15/subpart-C/subject-group-ECFR2f2e5828339709e/section-15.247), accessed 2026-12-05).
Meshtastic US runs one fixed channel at 100% duty
([RadioInterface.cpp L123](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L123), accessed 2026-12-05),
and whether fixed 250 kHz operation complies is publicly disputed (pack 01 §5.1;
[Hackaday 2026-09-17](https://hackaday.com/2026/09/17/fcc-ism-rules-may-shatter-lora-mesh-communities/), accessed 2026-12-05).
Two consequences for this work (inference):
- The 500 kHz presets (SHORT_TURBO, MEDIUM_TURBO, LONG_TURBO) are the only ones that can fit the digital-modulation
  rule. They are also the fastest at each SF. LONG_TURBO moves hybrid exchange A in 25 s, against 33 s on LONG_FAST.
- If the project ever had to hop instead, Table 3.6 shows that a 400 ms dwell allows full 255-byte frames only up to
  MEDIUM_TURBO. On LONG_FAST a 400 ms dwell holds only a 22-byte frame, too small for the 16-byte header plus fragment overhead. Fragmentation would then be forced
  by the dwell, not just by the 255-byte limit.

**EU 868 (Table 3.7), contrast only.** At 10% duty (869.4–869.65 MHz, the Meshtastic EU_868 band) exchange A on
LONG_FAST needs at least 326 s of wall clock; at 1% it needs about 54 min
([EN 300 220-2 V3.2.1 Annex B](https://www.etsi.org/deliver/etsi_en/300200_300299/30022002/03.02.01_60/en_30022002v030201p.pdf),
[RadioInterface.cpp L154](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L154), both accessed 2026-12-05).

**Radio energy against crypto energy.** The SX1262 draws 118 mA at +22 dBm
([SX1261/2 datasheet](https://cdn.sparkfun.com/assets/6/b/5/1/4/SX1262_datasheet.pdf), accessed 2026-12-05). At
3.3 V that is about 0.39 W, so the 33 s of A on LONG_FAST (half sent by each side, about 16 s each) costs each side
roughly 6 J of transmit energy (inference). The whole ML-KEM-1024 + ML-DSA-87 TLS handshake on an ESP32 costs about
23 mJ of compute (pack 02 §6, from [Gillot et al., arXiv 2610.27766](https://arxiv.org/html/2610.27766), accessed
2026-12-05). The radio dominates by more than two orders of magnitude, so design effort belongs on bytes on air, not
on CPU (inference).

**Compute time (pack 02).** One side of the hybrid on nRF52840 is about 17 ms per ML-KEM-1024 operation plus about
0.4 s per P-384 operation in software; ML-DSA-87 sign about 0.5 s (low-stack build) and verify about 0.16 s at 64 MHz
(pack 02 §3–4, from [pqm4](https://github.com/mupq/pqm4) and the sources cited there). These are small next to tens of
seconds of airtime (inference).

## 4. What this means for design (inference)

1. Every ML-DSA-87 signature on air costs more than the whole hybrid KEM exchange. Designs that keep signatures off
   the air (pre-placed keys, KEM-based authentication) cut airtime by 3–5× (A or D against B or C).
2. Fragment recovery must be per fragment. Whole-message retry fails at realistic loss (p^n).
3. Use the fastest preset that closes the link for the handshake. A 500 kHz preset also sidesteps the 15.247
   bandwidth dispute.
4. Do handshakes rarely: once per pairing or per long session, then a symmetric ratchet (pack 05).

## Weak evidence

- The 7-byte protobuf overhead and the 4-byte fragment header are our assumptions; a real design may differ by a few
  bytes per fragment, which moves fragment counts by at most one per message here.
- Table 3.4 assumes a straight line where each hop transmits each fragment exactly once more per retry. Real managed
  flooding may cancel or duplicate rebroadcasts, and Meshtastic does not do per-hop ARQ for broadcasts.
- p (fragment success) is a free parameter here, not measured. Pack 06 proposes measuring it.
- Collisions and hidden terminals are ignored. Long bursts on a shared channel will raise loss for everyone.
- The SX1262 current is the datasheet typical; board-level PA/LNA and regulator losses are not included. The 23 mJ
  compute figure is a TLS handshake on ESP32, not our protocol.
- Whether Meshtastic's fixed-channel US operation complies with 15.247 is unresolved (pack 01 §5.1). Table 3.6 is a
  "what if we had to hop" calculation, not a legal reading.
