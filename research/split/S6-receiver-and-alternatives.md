# S6: Receiver chain, ham-band modes, and the no-ham alternatives

Question: if Meshtastic carries the encrypted data and a second path carries the ML-DSA-87 signatures (or one
signature per epoch over a hash-chain anchor, TESLA-style), what receives the second path, how fast is it, and what
is the best design that needs no amateur licence at all?

Conventions. Sources are listed in §0 with their URLs, all accessed 2026-12-05; inline tags like [R8] point there.
"(inference)" marks my own arithmetic or reasoning. Airtimes come from `tools/airtime.py` `toa()` (Semtech SX126x
formula, 16-symbol preamble, explicit header, CRC on), run on 2026-12-05. Byte figures use S7's corrected values:
227 application bytes per Meshtastic fragment, one ML-DSA-87 signature = 4,627 B = 21 fragments (S7 §1.6, §4.1).

## 0. Sources (all accessed 2026-12-05)

| Tag | Source |
|---|---|
| R1 | 47 CFR 97.307, eCFR version 2026-12-01: https://www.ecfr.gov/api/versioner/v1/full/2026-12-01/title-47.xml?part=97&section=97.307 (accessed 2026-12-05) |
| R2 | 47 CFR 97.305, eCFR version 2026-12-01: https://www.ecfr.gov/api/versioner/v1/full/2026-12-01/title-47.xml?part=97&section=97.305 (accessed 2026-12-05) |
| R3 | 47 CFR 15.247: https://www.ecfr.gov/current/title-47/chapter-I/subchapter-A/part-15/subpart-C/subject-group-ECFR2f2e5828339709e/section-15.247 (accessed 2026-12-05; content as verified in S7 §5) |
| R4 | Meshtastic radio settings: https://meshtastic.org/docs/overview/radio-settings/ (accessed 2026-12-05) |
| R5 | Meshtastic LoRa config: https://meshtastic.org/docs/configuration/radio/lora/ (accessed 2026-12-05) |
| R6 | Firmware RadioInterface.cpp at the S7 pin: https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp (accessed 2026-12-05) |
| R7 | Firmware MeshRadio.h at the S7 pin: https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/MeshRadio.h (accessed 2026-12-05) |
| R8 | Semtech SX1261/2 datasheet Rev 1.2: https://cdn.sparkfun.com/assets/6/b/5/1/4/SX1262_datasheet.pdf (accessed 2026-12-05) |
| R9 | gr-lora_sdr (EPFL): https://github.com/tapparelj/gr-lora_sdr (accessed 2026-12-05) |
| R10 | RTL-SDR Blog V4 release: https://www.rtl-sdr.com/rtl-sdr-blog-v4-dongle-initial-release/ (accessed 2026-12-05) |
| R11 | RTL-SDR Blog store page: https://www.rtl-sdr.com/buy-rtl-sdr-dvb-t-dongles/ (accessed 2026-12-05) |
| R12 | Airspy R2: https://airspy.com/airspy-r2/ (accessed 2026-12-05) |
| R13 | HackRF One: https://greatscottgadgets.com/hackrf/one/ (accessed 2026-12-05) |
| R14 | Adafruit HackRF One: https://www.adafruit.com/product/3583 (accessed 2026-12-05) |
| R15 | Adafruit Raspberry Pi 5 4 GB: https://www.adafruit.com/product/5812 (accessed 2026-12-05) |
| R16 | Adafruit Raspberry Pi Zero 2 W: https://www.adafruit.com/product/5291 (accessed 2026-12-05) |
| R17 | Dire Wolf README: https://github.com/wb2osz/direwolf (accessed 2026-12-05) |
| R18 | Dire Wolf User Guide: https://github.com/wb2osz/direwolf/blob/master/doc/User-Guide.pdf (accessed 2026-12-05) |
| R19 | NinoTNC N9600A: https://tarpn.net/t/nino-tnc/n9600a/n9600a_info.html (accessed 2026-12-05) |
| R20 | Mobilinkd TNC4 (Shopify product JSON): https://store.mobilinkd.com/products/mobilinkd-tnc4 (accessed 2026-12-05) |
| R21 | M17 specification source: https://github.com/M17-Project/M17_spec/blob/main/M17_spec.tex (accessed 2026-12-05) |
| R22 | NPR70 introduction v3.6 (F4HDK): https://cdn.hackaday.io/files/1640927020512128/NPR70_introduction_EN_v3.6.pdf (accessed 2026-12-05) |
| R23 | ARDC grant, IP400: https://www.ardc.net/apply/grants/2025-grants/grant-ip400-network-project/ (accessed 2026-12-05) |
| R24 | IP400 supernode press release (TWIAR, 2026-01-25): https://twiar.net/2026/01/25/via-amateur-radio-daily-ip400-project-chooses-modulation-method-for-supernode/ (accessed 2026-12-05) |
| R25 | AREDN frequency bands: https://arednmesh.readthedocs.io/en/latest/arednNetworkDesign/frequency_bands.html (accessed 2026-12-05) |
| R26 | ARDC grant, Oregon HamWAN: https://www.ardc.net/?p=1084 (accessed 2026-12-05) |
| R27 | DARC LoRa APRS paper: https://www.darc.de/fileadmin/filemounts/distrikte/b/ortsverbaende/40/PDF/Fach-Mediathek/EDQH_LoRa_APRS_Final.pdf (accessed 2026-12-05) |
| R28 | RadioLib SX128x API: https://jgromes.github.io/RadioLib/class_s_x128x.html (accessed 2026-12-05) |
| R29 | Semtech SX1280 product page: https://www.semtech.com/products/wireless-rf/lora-connect/sx1280 (accessed 2026-12-05) |
| R30 | Nordic nRF52840: https://www.nordicsemi.com/Products/nRF52840 (accessed 2026-12-05) |
| R31 | Ebyte E22-900M33S on Tindie: https://www.tindie.com/products/ebyteiot/e22-900m33s-sx1262-lora-spread-wireless-module/ (accessed 2026-12-05) |
| R32 | Hata model: https://en.wikipedia.org/wiki/Hata_model (accessed 2026-12-05) |
| R33 | Seeed Wio-SX1262 + XIAO ESP32S3 kit: https://www.seeedstudio.com/Wio-SX1262-with-XIAO-ESP32S3-p-5982.html (accessed 2026-12-05, via packs/SUMMARY.md) |
| R34 | Meshtastic Python library: https://meshtastic.org/docs/development/python/library/ (accessed 2026-12-05, via packs/_research-hw-and-test.md) |

## 1. What the receiver has to do

- Receive the ham (or second) stream: one signed anchor per epoch (4,627 B signature plus a small record), plus
  the small disclosed hash-chain keys if those also ride this path (S1 covers the scheme).
- Receive the Meshtastic stream with a normal node.
- Join them: match the epoch and chain index in each mesh packet's micro channel (S4) to the anchor and keys, verify,
  and pass on authenticated data.

Signed anchor record assumed here: 4,627 B signature + 64 B record (epoch, 48 B SHA-384 anchor, sender id, chain
parameters) = 4,691 B (inference; S1/S4 fix the real fields). Framing per radio frame: an 8 B header (epoch 2, record
id 2, index 1, total 1, spare 2) (inference). The tables below send the 4,627 B signature only, so the numbers line up
with packs 03 and S7; the 64 B record adds at most one frame.

## 2. Receiver chain options

### 2.1 Parts and prices

| Part | Key facts | Price seen 2026-12-05 | Source |
|---|---|---|---|
| RTL-SDR Blog V4 | Triplexer; UHF input 250 MHz–1.766 GHz; FM/AM/DAB notches; filtering costs about 2–3 dB sensitivity on some bands | $29.95 dongle / $39.95 with antennas at release; the V4 is now end-of-life | [R10], [R11] |
| RTL-SDR Blog V4L (successor listing) | — | $37.95 dongle, $47.95 with dipole kit | [R11] |
| Airspy R2 | 24–1700 MHz, 12-bit ADC, 10 MSPS IQ, 3.5 dB NF (42–1002 MHz) | not listed by vendor | [R12] |
| HackRF One | 1 MHz–6 GHz, 20 MSPS, 8-bit, half-duplex TX/RX | $339.95, "no longer stocked" at Adafruit | [R13], [R14] |
| Raspberry Pi 5 4 GB | host for SDR demod and the join | $130.00, out of stock | [R15] |
| Raspberry Pi Zero 2 W | host for a radio-module receiver | $19.05, out of stock | [R16] |
| Second SX1262 node (XIAO ESP32S3 + Wio-SX1262) | SX1262 synthesiser 150–960 MHz | $10.90 | [R33], [R8] |
| Ebyte E22-900M33S | SX1262 module with PA/LNA, 850–930 MHz, 33 dBm (2 W) | $13.76 | [R31] |
| Mobilinkd TNC4 | KISS TNC, 1200/9600, AFSK/GFSK/4FSK, M17 data | $149.95 | [R20] |
| NinoTNC N9600A | USB KISS TNC: 300/1200 AFSK, 2400 APSK, 4800 GFSK, 9600 GFSK (G3RUH), IL2P | kit about $38 + shipping; assembled was $70 (sold out) | [R19] |
| Dire Wolf | software TNC: 300/1200 AFSK, 2400/4800 PSK, 9600 G3RUH; FX.25, IL2P; runs on Raspberry Pi | free | [R17] |
| gr-lora_sdr | GNU Radio 3.10 LoRa TX/RX; SF5–12, CR 4/5–4/8, explicit/implicit header, CRC, LDRO; tested against SX1276 and SX1262; GPL-3.0 | free | [R9] |

### 2.2 The four chains

| Chain | What it is | Needs | Good for | Weak points |
|---|---|---|---|---|
| (a) SDR + Pi + software demod | RTL-SDR/Airspy/HackRF into GNU Radio (gr-lora_sdr for LoRa) or Dire Wolf (AFSK/G3RUH) on a Pi 5 | antenna for the ham band, Pi 5 class host (inference: real-time LoRa demod at 500 kHz is CPU-heavy), optional band filter | lab work: sees the whole band, logs I/Q, measures desense, decodes LoRa and FSK with one front end | 8-bit SDRs with a wideband front end are easier to overload than a dedicated chip near a transmitter (inference); higher power draw; gr-lora_sdr publishes no sensitivity figure [R9] |
| (b) Second LoRa radio | another SX1262 tuned to the second frequency; SX1262 covers 150–960 MHz [R8], so one chip type serves 33 cm, 70 cm and the 902–928 Part 15 slots | the module's RF match must suit the band (a 915 MHz-matched module is not a 70 cm module, inference); antenna; a host (its own MCU, or SPI to a Pi) | cheapest, lowest power, same demod sensitivity as the mesh radio | receive-only custom code (RadioLib-class) is needed: stock Meshtastic listens on one frequency and preset only (inference) |
| (c) Ham radio + TNC | FM transceiver + Mobilinkd/NinoTNC or Dire Wolf, 1200 AFSK or 9600 G3RUH | a radio with a 9600 data port for 9600 bd; NinoTNC notes some radios needed about −85 dBm at 9600 [R19]; 2 m or 70 cm antenna | uses gear hams already own; mature software | slow (§3), needs a 9600-capable radio, larger and heavier than a LoRa module |
| (d) Mesh node + receiver in one box | Meshtastic node on USB serial to a Pi (Python API [R34]) plus chain (a), (b) or (c); the Pi runs the join | Pi + node + second receiver; for 33 cm, isolation between the two (below) | one place to join and verify; Pi has spare CPU for ML-DSA-87 verify | the node's own 915 MHz transmissions land next to the second receiver (below) |

### 2.3 Same band, same box: 33 cm and the 915 MHz mesh

The 33 cm amateur band (902–928 MHz [R2]) is the same 26 MHz the US Meshtastic region uses (902–928 MHz [R6]).
Meshtastic's default US slot is slot 20 at 906.875 MHz [R4].

SX1262 receiver limits [R8, Table 3-8]: LoRa blocking immunity 88 dB at ±1 MHz, 90 dB at ±2 MHz, 99 dB at ±10 MHz
(SF12, 125 kHz, CW blocker, referred to sensitivity +3 dB); LoRa adjacent-channel rejection 60–72 dB at 1.5×BW.
With a −133 dBm sensitivity in that table, a blocker 10 MHz away starts to hurt at about −31 dBm (inference).

Free-space loss at 915 MHz is 31.7 dB at 1 m, 51.7 dB at 10 m, 71.7 dB at 100 m, 91.7 dB at 1 km (inference).

| Case | Interferer level at victim | Margin to −31 dBm | Result (inference) |
|---|---|---|---|
| Receiver's own mesh node, +22 dBm, 0.3–1 m from the second receiver | about −10 to +1 dBm | 20–30 dB over | second receiver is blind while its own node transmits, even 10+ MHz away |
| Ham broadcaster 55 dBm EIRP, mesh node 100 m away | about −17 dBm | 14 dB over | mesh nodes near the ham site are desensed during every signature burst |
| Same broadcaster, node 1 km away | about −37 dBm | 6 dB under | marginal; closer offsets (1–2 MHz) still fail |

Consequences (all inference):
- Put the second channel as far as possible from the mesh slot inside 902–928 (for example mesh at 906.875 MHz,
  second channel near 925 MHz, about 18 MHz apart). Even then, a co-located transmitter still blocks a receiver.
- In the box, schedule: the receiver's node holds its mesh transmissions during the expected signature burst
  (GPS time, S2), or accepts losing those frames and relies on erasure coding (S3).
- A normal 902–928 bandpass filter does nothing here because both signals are in the passband. Only narrow cavity
  filters help, and they are large and costly. I found no sourced product price for one.
- On 70 cm the two paths are 470 MHz apart. A 915 MHz SAW or bandpass on the mesh node and a 70 cm filter on the ham
  receiver then give large isolation cheaply. This is the strongest technical reason to put a ham path on 70 cm, not
  33 cm, at the cost of the 70 cm bandwidth limits in §3.

## 3. Candidate ham modes and time per signature

Part 97 data limits, briefly (S5 covers the law). Per 97.305(c), 2 m (144–148 MHz) uses 97.307(f)(5): 19.6 kilobaud
and 20 kHz. 70 cm and 1.25 m (222–225) use (f)(6): 56 kilobaud and 100 kHz. 33 cm uses (f)(7) and (f)(8), which set
no symbol rate or bandwidth number in the text [R1], [R2]. The eCFR history for 97.307 lists amendments at
88 FR 85128 (2023-12-07) and 91 FR 1431 (2026-01-14) [R1]. The 2026 amendment is the WRC-15 / 60 m rulemaking and added (f)(14) for 60 m (S5 §2 table); the eCFR text of 97.307(f)(5) and (f)(6) as of 2026-12-01 still reads 19.6 kilobauds / 20 kHz and 56 kilobauds / 100 kHz (checked during the SUMMARY pass via the eCFR versioner API, accessed 2026-12-05).

Meshtastic already has licensed-only ham regions: ITU2_2M (144–148 MHz, 15.6 kHz TINY presets) and ITU2_70CM
(420–450 MHz, 62.5 kHz NARROW presets on 100 kHz spacing) [R6], [R7]. In licensed mode encryption is off and the
call sign must be sent [R5]. There is no separate 33 cm ham region; `override_frequency` is documented "for advanced
users and licensed HAM operators" [R5].

Framing assumptions for the "time per signature" column (inference): LoRa raw frames carry 247 B of signature plus
8 B header = 255 B, so 19 frames; AX.25 UI frames carry 248 B plus our 8 B header in a 256 B info field (Dire Wolf
default PACLEN 256 [R18]) plus 18 B address/control/PID/FCS, 2 flags, 1.6% bit stuffing, Dire Wolf default TXDELAY
300 ms and TXTAIL 100 ms [R18], all 19 frames in one key-up; M17 packet mode as specified [R21]. No retries, no FEC
beyond what the mode itself carries.

| Mode | Band(s) | Rate | Bandwidth | Hardware | Sensitivity / budget (sourced) | Time for one 4,627 B signature |
|---|---|---|---|---|---|---|
| LoRa SF7/500 kHz 4/5 (= SHORT_TURBO) | 33 cm | 21.9 kb/s raw [R4] | 500 kHz | SX1262 | 140 dB at 22 dBm, 0 dBi [R4] | **1.9 s** (19 frames) |
| LoRa SF9/500 4/5 (= MEDIUM_TURBO) | 33 cm | 7.0 kb/s raw (inference) | 500 kHz | SX1262 | about 5 dB better than SF7 from the SNR floors −7.5 vs −12.5 dB (_research-hw-and-test.md; inference) | 6.0 s |
| LoRa SF11/250 4/5 (= LONG_FAST) | 33 cm | 1.07 kb/s [R4] | 250 kHz | SX1262 | 153 dB [R4] | 40.5 s |
| LoRa SF7/62.5 4/6 (Meshtastic NARROW_FAST, ham 70 cm profile) | 70 cm | 2.3 kb/s raw (inference) | 62.5 kHz (fits 100 kHz) | SX1262, 433 MHz match | not found | 18.1 s |
| LoRa SF7/15.6 4/5 (TINY_FAST, ham 2 m profile) | 2 m | 0.68 kb/s raw (inference) | 15.6 kHz (fits 20 kHz) | SX1262 | not found | 61.2 s |
| LoRa APRS SF12/125 4/5 | 433.775 MHz (EU) | DARC states 183 b/s [R27] | 125 kHz | SX1276/SX1262 T-Beam | — | 174 s (formula; DARC's 183 b/s matches CR 4/8, which would be about 270 s; inference) |
| 1200 bd AFSK AX.25 | 2 m, 70 cm | 1.2 kb/s [R17] | FM voice channel | radio + TNC / Dire Wolf | NinoTNC: radio-dependent [R19] | 35.3 s |
| 9600 bd G3RUH AX.25 (or IL2P) | 2 m, 70 cm, 33 cm | 9.6 kb/s [R17], [R19] | FM channel, 9600 port | 9600-ready radio + TNC | some radios needed about −85 dBm [R19] | **4.8 s** (4.2 s with 2,048 B frames, Dire Wolf max PACLEN [R18]) |
| M17 packet mode | 2 m, 70 cm | 4FSK 4,800 sym/s = 9,600 b/s; "base throughput of 5 kbps, net over 4.5 kbps" [R21] | 9 kHz, 12.5 kHz spacing [R21] | Mobilinkd TNC4 [R20], M17 radios | not found | 8.2 s (6 packets of ≤ 823 B; each = 40 ms preamble + LSF + up to 33 frames + EoT, 40 ms each [R21]) |
| NPR (F4HDK) mode 20 | 70 cm (420–450 MHz) | 4GFSK 50 kS/s, 100 kb/s raw, 68 kb/s usable [R22] | 100 kHz [R22] | NPR70 modem (Si4463 + STM32), 500 mW, kit "70$ to 80$" [R22] | not found | 0.54 s of payload time, plus TDMA cycles of 80–200 ms [R22] |
| NPR mode 24 | 70 cm | 1 Mb/s raw, 470 kb/s usable [R22] | 1,000 kHz [R22] | same | — | 0.08 s, but 500 kS/s and 1 MHz exceed (f)(6) on US 70 cm (inference) |
| IP400 | 70 cm (FSK), OFDM | target ≥ 100 kb/s (search results only); OFDM mode in development, ARDC grant $60,000 [R23], [R24] | not stated | Raspberry Pi HAT [R24] | — | about 0.4 s at 100 kb/s (inference); not available as a product |
| AREDN 33 cm | 902–928 MHz | rate not stated | legacy: four 5 MHz channels; HaLow: 1–8 MHz channels [R25] | legacy 802.11 gear "no longer manufactured"; HaLow devices [R25] | — | sub-second (inference), but a 5 MHz channel takes a fifth of the mesh band |
| HamWAN | 5.8 GHz | > 100 Mb/s backbone, about 10 Mb/s to clients [R26] | Wi-Fi-class | MikroTik | line of sight, towers up to 50 miles [R26] | negligible; needs towers and line of sight |

Notes (inference unless tagged):
- NPR is a master/client IP network with managed TDMA, where the master allocates time [R22]. It is not a one-way
  broadcast, so it fits a hub design, not a broadcaster that sends to unknown receivers.
- Of the NPR modes, only mode 20 (50 kS/s, 100 kHz) fits 56 kilobaud and 100 kHz on US 70 cm.
- M17 already sends signatures in the clear on ham bands. Signed streams carry an ECDSA P-256 signature, 64 B,
  in 4 unencrypted frames after an Authentication Frame [R21]. This is precedent for the "signature in the clear"
  idea; the size jump to 4,627 B is ours to carry.
- FreeDV data was not researched: it is an HF mode family, and nothing here needs HF (see Weak evidence).
- At 33 cm the best ham choice is the same SX1262 LoRa the mesh uses, at 500 kHz. Nothing else on that band is both
  available and fast, except AREDN-class Wi-Fi, which would occupy the mesh's spectrum.

## 4. Link budget: Part 15 LoRa vs a ham station

Baseline is Meshtastic's own budget: 22 dBm, 0 dBi (SHORT_TURBO 140 dB, LONG_FAST 153 dB, LONG_MODERATE 156 dB
[R4]). Part 15 digital modulation allows 1 W conducted (S7 §5.1, [R3]). Above 6 dBi of antenna gain the power must be
cut, so the Part 15 ceiling is about 36 dBm EIRP (15.247(b)(4) as cited in packs/_research-hw-and-test.md;
S7 did not re-read (b)(4)). Range factors: free space is 10^(ΔdB/20); for terrain I use the Hata distance slope
(44.9 − 6.55·log10 hB) dB per decade [R32], which is 35.2 dB/decade at hB = 30 m (inference; Hata is valid for
150–1500 MHz, 1–10 km, base 30–200 m [R32]). Receiver and receive antenna are unchanged, because the path is one-way.

| Transmitter | EIRP dBm | Extra dB over baseline | Range × free space | Range × Hata slope |
|---|---|---|---|---|
| Meshtastic default, 22 dBm, 0 dBi | 22 | 0 | 1 | 1 |
| Part 15 maximum, 30 dBm + 6 dBi | 36 | 14 | 5.0 | 2.5 |
| Ham, 10 W + 6 dBi omni, 2 dB coax loss | 44 | 22 | 12.6 | 4.2 |
| Ham, 50 W + 10 dBi, 2 dB coax loss | 55 | 33 | 45 | 8.7 |
| Ham, 100 W + 13 dBi, 2 dB coax loss | 61 | 39 | 89 | 12.8 |

(All rows inference: arithmetic on the sourced limits; coax loss and antenna gains are assumptions.)

Reading:
- Against a Part 15 station already at its legal ceiling, the ham path adds only 8–25 dB, which is 1.7–5× range on the
  Hata slope. Against a default 22 dBm node it adds 22–39 dB (inference).
- One useful match (inference): SHORT_TURBO at the Part 15 ceiling has a budget of about 140 + 14 = 154 dB. That is
  the same as LONG_FAST at the default 22 dBm (153 dB). So a license-free broadcaster at 1 W + 6 dBi on a 500 kHz preset
  should reach about as far as the mesh's own default links, and it sends a signature in 2.1 s instead of 44 s.
- A 2 W module exists for 850–930 MHz ($13.76, [R31]). On a 33 cm ham frequency it gives +11 dB over 22 dBm with no
  separate PA. I did not source a specific 10–50 W 33 cm amplifier.

## 5. Alternatives with no ham path

### 5.1 Second license-free channel

- **Second slot in 902–928 MHz, 500 kHz preset.** SHORT_TURBO (SF7, 500 kHz) meets the 15.247 ≥ 500 kHz digital
  modulation rule (S7 §5.1). One signature takes 2.1 s; MEDIUM_TURBO takes 6.6 s with about 5 dB more budget
  (pack 03 Table 3.3; inference for the dB). A node has one radio, which listens on one slot and one preset, so each
  receiver needs a second SX1262 (chain (b), about $11), or the mesh itself moves to that preset (inference).
- **Second LoRa radio on a different frequency.** This is the same as the above, with custom framing (§3 row 1: 1.9 s).
- **2.4 GHz LoRa (SX1280).** Meshtastic supports a LORA_24 region (2400–2483.5 MHz, 100% duty, 10 dBm cap) [R6].
  On it, SHORT_TURBO maps to SF7 at 1625 kHz and LONG_FAST to SF11 at 812.5 kHz [R7]. SX1280: LoRa bandwidths 203–1625
  kHz, SF5–12; FLRC at 260–1300 kb/s; output −18 to +13 dBm [R28]; sensitivity "down to −132 dBm" and +12.5 dBm max
  [R29]. One signature takes about 0.64 s at SF7/1625 kHz (SX126x formula, approximate for SX128x; inference), or
  about 28 ms of raw FLRC bits at 1.3 Mb/s (inference). Range is the cost: 10 dBm vs 22 dBm, 8.5 dB more free-space
  loss at 2.44 GHz than at 915 MHz, and a wider bandwidth. That is roughly 25–30 dB less budget than SHORT_TURBO at
  915 MHz (inference). It suits nodes within tens to a few hundred metres.
- **BLE / Wi-Fi.** The nRF52840 supports BLE at 2 Mb/s, 1 Mb/s and Long Range [R30]; the ESP32-S3 has BLE and Wi-Fi.
  This is fine for co-located or same-room nodes and for pairing. It is not a field path (inference).

### 5.2 Pre-placed at pairing

- Public keys: an ML-DSA-87 public key is 2,592 B (S7 §4.1). Loading it over USB or BLE at pairing removes all public
  keys from the air (pack 05's top option already does this).
- Pre-signed anchors: the sender generates N hash chains ahead of time and signs each anchor.
  - 30 daily anchors, each with its own signature: 30 × 4,627 = 138,810 B (140,730 B with 64 B records; inference).
    That exceeds the nRF52840's 47–91 KB flash headroom (SUMMARY fact 9). It fits easily on an ESP32-S3 (inference).
  - The same 30 anchors under one signature: 30 × 48 = 1,440 B of anchors + 4,627 B = 6,067 B (inference).
  - Over a trusted physical pairing (USB cable), the anchors need no signature at all: the pairing channel already
    authenticates them, so storing 1,440 B is enough (inference). Signatures matter only when anchors are delivered
    later through untrusted relays.
- QR is a poor carrier for this volume. Even 6 KB is several dense codes (inference; QR capacity not sourced here).

### 5.3 In-band on the same Meshtastic channel

One signed anchor per epoch rides the mesh as 21 fragments. Share of channel time, single hop, and with each fragment
flooded over 3 hops (a pessimistic multiplier; inference):

| Preset | Airtime per signature | 10 min epoch | 1 h epoch | 24 h epoch | 10 min, 3 hops | 1 h, 3 hops |
|---|---|---|---|---|---|---|
| SHORT_TURBO | 2.1 s | 0.35% | 0.06% | 0.002% | 1.0% | 0.17% |
| MEDIUM_FAST | 13.2 s | 2.2% | 0.37% | 0.015% | 6.6% | 1.1% |
| LONG_FAST | 44.2 s | 7.4% | 1.2% | 0.05% | 22.1% | 3.7% |
| LONG_MODERATE | 162.6 s | 27.1% | 4.5% | 0.19% | 81.3% | 13.6% |

(Airtimes from `toa()` with 21 fragments of 227 B; 44.2 s differs from S7's 44.1 s only in last-fragment rounding.)
On LONG_FAST a 10-minute epoch over 3 hops approaches Meshtastic's 25% "polite" utilisation gate (S7 §2.9), so the
signature alone could throttle other traffic. An hourly epoch costs about 1–4% (inference). Table 3.5 of pack 03
applies too: 21 fragments at 90% fragment success arrive whole only 10.9% of the time without per-fragment repair,
so S3's erasure coding is needed in-band as much as on any second path.

### 5.4 Comparison

Latency is "time until a newly joined receiver can authenticate its first packet", beyond the TESLA disclosure delay
that every option shares (S1, S2). The second-path options assume the current epoch's anchor is repeated every 60 s
(inference: a design choice, affordable only where airtime is cheap).

| Option | Licence | Extra hardware per receiver | Airtime cost on the mesh | Latency to first authenticated packet | Failure mode |
|---|---|---|---|---|---|
| Ham 33 cm LoRa SF7/500 (§3) | yes, to transmit (S5) | second SX1262 (about $11) + host; same 915 antenna | none on the mesh channel; desense near the broadcaster (§2.3) | ≤ 60 s repeat + 1.9 s | broadcaster down or desensing the mesh; licence/ID/cleartext rules; same-band self-blocking in the box |
| Ham 70 cm 9600 G3RUH or M17 (§3) | yes | FM radio + TNC ($38–150) or a 433-matched SX1262, 70 cm antenna | none; out of band, filterable | ≤ 60 s + 4.8–8.2 s | 9600-capable radio needed; bulkier; 62.5 kHz LoRa limit |
| Second Part 15 slot, SHORT_TURBO, 1 W + 6 dBi broadcaster | no | second SX1262 (about $11) | none on the mesh slot; 2.1 s per repeat on its own slot (3.5% of that slot at a 60 s repeat) | ≤ 60 s + 2.1 s | same-band desense as the ham case; reach about equal to default LONG_FAST (§4) |
| 2.4 GHz LORA_24 / FLRC | no | SX1280 radio | none | ≤ 60 s + 0.6 s | short range only |
| BLE / Wi-Fi | no | none (on-chip) | none | seconds | metres to tens of metres |
| Pre-placed keys + anchors at pairing | no | none | none | immediate | must re-pair to add senders or after the anchor set runs out; theft of a sender exposes its stored future chain seeds; revocation needs an on-air path |
| In-band anchor on LONG_FAST | no | none | 7.4% / 1.2% / 0.05% at 10 min / 1 h / 24 h, 3× when flooded over 3 hops | up to one epoch + 44 s | fragment loss (10.9% whole at 90% per fragment); a late joiner waits up to a full epoch |
| In-band anchor on SHORT_TURBO mesh | no | none | 0.35% / 0.06% / 0.002% | up to one epoch + 2.1 s | short range per hop |

Design point (inference): a ham path suits a hub where one licensed station broadcasts anchors for many senders.
In a peer mesh where every node originates traffic, each originator's anchor must reach the ham transmitter first,
over the mesh or the internet. The ham path then helps only with the last hop.

## 6. Conclusion

Receiver chain to prototype first (inference):
1. **Chain (b): a second SX1262 node beside a normal Meshtastic node**, both on USB to a Pi (chain (d)). Hardware:
   one extra XIAO ESP32S3 + Wio-SX1262 kit at $10.90 [R33], plus a Pi. Run it first **license-free** on a second
   902–928 MHz slot at SHORT_TURBO, about 18 MHz from the mesh slot. The same hardware and code later receive a 33 cm
   ham broadcast unchanged, and the bench measures the in-box self-blocking of §2.3, which decides between 33 cm and
   70 cm.
2. **Chain (a) as the instrument, not the receiver**: an RTL-SDR V4L ($37.95, [R11]) with gr-lora_sdr [R9] on the
   Pi to watch both slots, log I/Q around the mesh node's own transmissions, and confirm what the SX1262 reports.
3. Do not start with chain (c): 1200 bd AFSK (35 s per signature) is slower than the mesh's own SHORT_TURBO.
   9600 G3RUH (4.8 s) and M17 (8.2 s) are no faster than a license-free SX1262 at 500 kHz (1.9–2.1 s).

Baseline the ham path must beat (inference): **pre-placed public keys plus pre-placed anchors at pairing**, with an
**in-band SHORT_TURBO (or hourly LONG_FAST) anchor broadcast** as the fallback for new senders. If a live per-epoch
path is wanted, the bar is a **second Part 15 slot at SHORT_TURBO from a 1 W + 6 dBi broadcaster**. It needs no
licence, costs no mesh airtime, sends a signature in 2.1 s, and reaches about as far as default LONG_FAST (154 vs
153 dB). A 33 cm ham path adds 8–25 dB of EIRP over that, but it shares the band and the desense problem, and it
brings licence, ID and cleartext duties. A 70 cm ham path avoids the desense but drops to 62.5 kHz LoRa or 9600 bd
FSK (5–18 s per signature). The ham path earns its place only if field tests show the Part 15 broadcaster's range
falls short.

## Weak evidence

- No over-the-air test was run. Every airtime is computed, and the desense figures use the datasheet's CW-blocker
  numbers at SF12/125 kHz, not a measured LoRa interferer at SF7/500 kHz.
- SX1280 figures: the per-SF sensitivity table and the SX128x time-on-air formula were not read in the Semtech
  datasheet (the Mouser copy returned a script, not a PDF). The 0.64 s uses the SX126x formula. The SF7/1625 kHz
  sensitivity (about −108 dBm) appeared only in search snippets and is not used in any number above.
- IP400: the 100 kb/s target and the "600 kb/s to 2.5 Mb/s" roadmap come from search-result summaries. The fetched
  primary pages [R23], [R24] give no rate. The press release gives the OFDM band as both 2.39 and 2.9 GHz.
- AREDN 33 cm data rates and HamWAN client rates come from AREDN docs and an ARDC grant page, not measurements.
- LoRa APRS: DARC [R27] gives CR 4/5 and 183 b/s together, which do not agree (183 b/s matches CR 4/8).
- Prices are single-day observations. Two Pi listings and the HackRF were out of stock; the V4 RTL-SDR is
  end-of-life; the Airspy price was not listed; the NinoTNC price is from the TARPN page and may be dated; the
  Mobilinkd price came from the store's Shopify JSON because the HTML page returned HTTP 429.
- The 15.247(b)(4) 6 dBi rule was not re-read in this pack. The S7 check covered (a)(2), (b)(3) and (e) only.
- The 2026-01-14 amendment to 97.307 (91 FR 1431) was resolved in the SUMMARY pass: it concerns 60 m; (f)(5)/(f)(6) are unchanged in the 2026-12-01 eCFR text.
- FreeDV data modes and a sourced 10–50 W 33 cm amplifier were not researched.
- The Hata slope is used outside its stated validity for short links and low antennas. The range factors are rough.
- QR capacity is not sourced; §5.2's QR remark is qualitative.
