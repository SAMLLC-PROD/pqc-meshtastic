# SUMMARY: split-path post-quantum authentication (V0)

Packet: `packets/SPLIT-PATH-PQ-AUTH-V0.md`. Owner's suite (Ron's ruling 2026-12-04): P-384 + ML-KEM-1024 hybrid,
ML-DSA-87, AES-256, SHA-384. All URLs accessed 2026-12-05. Detail, sources and caveats are in packs S1–S7; each ends
with "Weak evidence". Numbers come from `tools/split.py` (new) and `tools/airtime.py` (V0). S7 was done first.
Order of work: S7 first, then S2–S4 written in the main session, and S1, S5 and S6 written by three research agents
(same model), then reconciled here. S2/S4 were edited after S1 arrived so the three agree on T_int = 10 s, a 24 B
MAC and 48 B chain keys.

## Ten facts

1. **V0's Meshtastic facts hold, with two corrections.** Frame 255 B, 16 B cleartext header, 239 B data, presets,
   AES-CTR without MAC, PKI AES-256-CCM 8 B tag, FIPS 203/204 sizes, RFC 10024 hybrid share 1,665 B: all CONFIRMED
   in primary sources. CORRECTED: a private portnum (≥ 256) costs one more protobuf byte, so a fragment holds **227 B,
   not 228** (the signature is still 21 fragments, 44 s on LONG_FAST); and "CNSA 2.0: P-384 + ML-KEM-1024" is the
   owner's hybrid, since CNSA 2.0 itself lists only ML-KEM-1024. (S7; [FW Router.cpp perhapsEncode](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Router.cpp#L1381),
   [PB portnums.proto L296](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/portnums.proto#L296),
   [FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf))
2. **TESLA with one ML-DSA-87 signature per epoch fits.** Each packet carries a 24 B truncated HMAC-SHA-384 plus a
   9 B selector (33 B, 15% of a fragment) instead of a 21-fragment signature. One anchor per sender per 24 h epoch is
   4,736 B, 45 s of LONG_FAST airtime, 0.05% of the channel. Disclosed keys go in a separate 75 B key packet per burst,
   or on the second path. (S1 §2, §5; S4 Tables S4.1–S4.2; [RFC 4082](https://www.rfc-editor.org/rfc/rfc4082))
3. **The mesh's latency sets the verification delay, not the clock.** The firmware's rebroadcast formula gives a
   worst-case 3-hop latency of 42 s on LONG_FAST and 7 s on SHORT_TURBO on an idle channel. With T_int = 10 s,
   d = 6 on LONG_FAST: packets verify within about 100 s; on SHORT_TURBO within about 30 s. A 1 s clock bound is
   enough. GPS precision buys nothing. (S2 Tables S2.1–S2.2; [FW getTxDelayMsecWeighted](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L924))
4. **Time is the attack surface: a clock pushed back means forgeries are accepted.** Stock Meshtastic takes time
   from unauthenticated mesh packets (`RTCQualityFromNet`), and GPS time spoofing is demonstrated. The verifier must
   treat time as a bound that only grows (δ0 + crystal drift since the last trusted sync). Trusted sync comes from a
   KEM-authenticated nonce round trip over the mesh, then GNSS that is never allowed to step back.
   (S2 §5–§6; [FW RTC.h](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/gps/RTC.h#L19);
   [Shepard et al. 2012](https://ideas.repec.org/a/eee/ijocip/v5y2012i3p146-153.html))
5. **The pattern has prior art, but not with ML-DSA and not on LoRa.** Neish, Walter and Enge (2019) signed a TESLA
   root with Rainbow, which was broken in 2022. EMULSION (arXiv 2606.30542, 2026) anchors an HMAC chain with MAYO "once
   per epoch" for 5G broadcasts. Galileo OSNMA is TESLA with an ECDSA root. (S1 §1;
   [Neish et al.](https://web.stanford.edu/group/scpnt/gpslab/pubs/papers/Neish_IONITM_2018_QuantumAuthentication.pdf),
   [arXiv 2606.30542](https://arxiv.org/abs/2606.30542))
6. **No NSA text addresses truncated MACs or hash-chain / delayed-disclosure authentication.** The one NSA-authored
   example is HMAC-SHA-384-192 (24 B) in RFC 9206. NIST SP 800-107r1 sets a 32-bit floor. The CNSA 2.0 FAQ tells NSS
   owners to consult NSA about cryptography CNSA does not specify. (S1 §4)
7. **Erasure-code the signature: Reed-Solomon, k = 22 pieces of 227 B.** At 90/80/70% piece success, 33/40/49 pieces
   deliver it with 99.99% probability; without coding it arrives whole 9.9% of the time at 90%. RaptorQ and RLNC need
   the same number of pieces at this k. The often quoted RaptorQ 99%/99.99%/99.9999% figures are not in RFC 6330's
   text. One piece fits both a Meshtastic fragment and a bare LoRa frame, so both paths share one index space.
   (S3 Tables S3.1–S3.4; [RFC 5510](https://www.rfc-editor.org/rfc/rfc5510.txt), [RFC 6330](https://www.rfc-editor.org/rfc/rfc6330.txt))
8. **Forged pieces cause denial, never forgery, and the fix is post-quantum.** That denial is SAIDA's known weakness.
   Countered by RS error decoding plus truncated hashes of the next epoch's pieces inside each signed anchor (about 4
   extra pieces per epoch). Homomorphic hashing is discrete-log based, so it is out.
   (S3 §5; [SAIDA](https://typeset.io/pdf/efficient-multicast-packet-authentication-using-signature-rqb8doptth.pdf))
9. **On stock firmware the "heavily protected micro channel" is ordinary, overt fields; in-packet FEC protects
   nothing.** The LoRa CRC drops damaged frames whole, so protection comes from redundancy across packets, across
   time and across paths. Carrying it in error patterns is ruled out (internal simulation work, not published).
   (S4 §3–§4; (internal note, not published))
10. **The ham path is optional and legally weak for a product; a license-free path matches it.** 97.113(a)(4) does not
    mention signatures, and no FCC text speaks to them. But a one-way, continuous stream to unlicensed receivers for a
    commercial product, carrying traffic another service could carry, is not clearly authorized (97.113(a)(2), (a)(5),
    (b)). Technically, a Part 15 SHORT_TURBO broadcaster at 1 W + 6 dBi (about 154 dB) matches default LONG_FAST
    (153 dB) and is 15.247-compliant. A 33 cm ham station adds 8–25 dB but shares 902–928 MHz with the mesh and
    desenses it. (S5 §1–§5, §7; S6 §3–§5;
    [47 CFR 97.113](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.113))

## Ham verdict (facts, not legal advice)

**Signatures in the clear: not prohibited by the text; the FCC has said nothing either way. This design as specified
(one-way, continuous, to unlicensed receivers, authenticating encrypted Part 15 traffic, inside a commercial product)
is not clearly authorized.** The weak points are the one-way and broadcasting rules (97.113(b), 97.203), pecuniary
interest (97.113(a)(2)–(3)), and "could reasonably be furnished through other radio services" (97.113(a)(5)), which
the design's own Part 15 fallback strengthens. The closest fit to the text is a personal, non-commercial, experimental
33 cm beacon with a CW ID and a published format. Receive-only needs no licence. Transmitting needs a licensed control
operator; Technician covers all of 33 cm. Meshtastic already signs plaintext packets in licensed mode
([PR #10969, merged 2026-07-27](https://github.com/meshtastic/firmware/pull/10969)). (S5)

## Recommended design

**Adopt the split *structure* (signature material on a separate path, small MACs in the mesh), but make the second
path license-free. Keep the ham path only as an optional personal experiment.** In detail (inference, from S1–S6):

1. **Data:** Meshtastic as today, the owner's suite for confidentiality (V0 pack 05 top option: pre-placed keys, KEM
   auth, AES-256 ratchet for DMs).
2. **Broadcast/channel authentication:** TESLA. T_int = 10 s, d = 6 on LONG_FAST (2 on SHORT_TURBO), HMAC-SHA-384
   truncated to 24 B, SHA-384 chain keys 48 B, 24 h epochs, the next anchor sent at least 1 h early.
3. **Anchor delivery, in order of preference:** (a) pre-placed at pairing over USB: 30 days of anchors are 1,440 B
   and need no signature on a trusted cable; (b) a second Part 15 slot at SHORT_TURBO, about 18 MHz from the mesh
   slot, carrying a carousel of RS-coded pieces and key beacons; (c) in-band on the mesh: about 70 s of LONG_FAST
   per epoch with coding, 0.08% of a day. The ham path slots in at (b) only for a licensee's own experiment.
4. **Per mesh packet:** 33 B of overt assembly fields (version/flags 1, epoch 2, interval 2, anchor-hash prefix 4,
   MAC 24) inside the encrypted payload of a private portnum. No in-packet FEC on stock firmware.
5. **Receiver:** buffer packets until their key is disclosed. Rebuild the anchor signature from any 22 good pieces off
   either path, verify ML-DSA-87, walk the hash chain, verify the MACs (S4 §5). Every failure mode either falls back
   to the other path or fails closed (S4 §6).

Why not the ham path as specified: it is legally unclear for a product (S5). It brings no rate advantage over a
500 kHz Part 15 LoRa slot (1.9 s vs 2.1 s per signature, S6 §3). On 33 cm it desenses the mesh it serves (S6 §2.3).
And in a peer mesh, each originator's anchor must reach the ham transmitter first anyway (S6 §5.4).

## Open questions for Ron

1. **CNSA ruling:** is TESLA acceptable? That means symmetric MACs with delayed disclosure, ML-DSA-87 only on epoch
   anchors, and broadcast packets verified about 100 s after sending. No NSA text covers it either way (fact 6). Pair
   it with V0's open question on KEM-based authentication.
2. **MAC length:** 24 B (the only length in NSA-authored text) or 16 B (saves 8 B per packet)?
3. **Product or experiment for the ham path?** Is a licensee available, and is the ham path a personal experiment
   only? If it is product infrastructure, S5's weak points apply.
4. **Topology:** who signs anchors, every node or a hub? A hub fits a broadcast path; a peer mesh needs anchors from
   every originator (S6 §5.4).
5. **Preset:** the 100 s verification delay and the 15.247 500 kHz issue (V0 fact 7, S5 Q11) both favour a 500 kHz
   preset (SHORT_TURBO / MEDIUM_TURBO / LONG_TURBO). Is moving the mesh acceptable?
6. **Time source:** accept a KEM-authenticated nonce sync plus a GNSS add-on (no PPS needed), or require GNSS on
   every node?

## What to prototype first (no firmware, no licence, no transmitting until approved)

Phase 1 runs TESLA plus RS-coded anchors **in-band** on stock firmware. All logic runs on a host (a Pi or laptop,
Meshtastic Python API over USB) using `PRIVATE_APP` payloads, so no firmware is written. Three nodes in a line
measure what the paper numbers cannot: L (hop latency, fact 3), piece success p (fact 7), and the delay from send to
verification.

1. A = sender (XIAO ESP32S3); B = relay (XIAO nRF52840, the constrained target); C = receiver/verifier (XIAO ESP32S3).
   On the bench with attenuators as in V0 pack 06.
2. Measure L per hop on LONG_FAST and SHORT_TURBO; set d from S2's formula with the measured L.
3. Send RS-coded anchors in-band; measure p and the pieces needed against Table S3.2.
4. Phase 2 (needs one more board and approval to transmit on a second Part 15 slot): add a fourth XIAO ESP32S3 kit as
   the second-slot receiver beside C, and an RTL-SDR as an instrument to measure the in-box desense of S6 §2.3.

### Three-board buy list (same as V0, so nothing new if already bought)

| Qty | Board | Role | Price seen | Link |
|---|---|---|---|---|
| 2 | Seeed XIAO ESP32S3 + Wio-SX1262 kit | sender A, receiver C | $10.90 each (V0, 2026-12-05) | [seeedstudio.com](https://www.seeedstudio.com/Wio-SX1262-with-XIAO-ESP32S3-p-5982.html) |
| 1 | Seeed XIAO nRF52840 + Wio-SX1262 kit | relay B; checks the verifier fits the nRF52840 | $13.49 (V0) | [seeedstudio.com](https://www.seeedstudio.com/XIAO-nRF52840-Wio-SX1262-Kit-for-Meshtastic-p-6400.html) |

About $35 before shipping, plus V0's attenuators and pigtails. Phase-2 additions: one more XIAO ESP32S3 kit ($10.90),
an RTL-SDR V4L ($37.95, S6 [R11]), and optionally a Seeed L76K GNSS module for XIAO for the time-source tests (price
not checked; no PPS line in the XIAO S3 firmware variant, which S2 shows is not needed).

## Weak evidence (summary)

- Every airtime, latency and loss figure is computed, not measured. L is a floor from the firmware formula on an idle
  channel (S2). Piece losses are modelled as independent (S3).
- S5 is a reading of rule text, not a ruling. No FCC statement on signatures exists to confirm or refute it.
- NSA's CNSA 2.0 PDFs block scripted fetches; S1 read Wayback copies, and S7 read the IETF profiles.
- Chain-compute figures on the nRF52840 are extrapolated from published Cortex-M4 SHA-512 numbers (S1).
- The commitment chain (S3 option C), the shared piece index space, the nonce time sync and the receiver state
  machine are our designs, not published schemes.
- internal simulation work results are AWGN simulations. They are used here only for the direction of the argument.
- Prices are single-day observations (V0, S6).
