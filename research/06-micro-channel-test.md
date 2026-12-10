# Pack 06: Packet-layer micro channel, test plan on stock firmware

Goal B of the packet: a cooperative micro channel at the packet layer. A few priority control bits ride with extra
redundancy in every packet, and we measure how they survive as the link degrades. Terminology: "micro channel" (a very-low-rate channel inside a larger link,
defined by small-bit resilience), not "hidden" or "covert". Stock Meshtastic firmware only; no firmware is written in
this packet. 915 MHz US, license-free settings, our own nodes. All sources accessed 2026-12-05. "(inference)" marks
our reasoning.

## 0. Why this matters

- The idea survives only as a "brownout tier": a few priority control bits that keep working while the main link is
  degraded but the receiver still holds sync. The open question is how often real degraded links keep sync, and how
  wide that "sync held, payload lost" band is. There is no real-link data for it.
- Earlier simulation work (unpublished) pointed the same way: survival is decided by what the decoder corrects and by
  burst structure, and detection thresholds must be calibrated on live traffic, not on a link budget.
- A LoRa mesh is a cheap real link we own end to end, with a sync stage (preamble + PHY header) that is separate from
  payload decoding. It can give real measurements of "sync held, payload lost" (inference).

## 1. The hard constraint: stock firmware drops corrupted packets

- Meshtastic turns the LoRa payload CRC on (`setCRC(RADIOLIB_SX126X_LORA_CRC_ON)`). On a read error it logs
  "Ignore received packet due to error=%d ... rxSNR=%g rxRSSI=%i" and counts it in `rxBad`; only good packets go up
  ([SX126xInterface.cpp](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/SX126xInterface.cpp#L254),
  [RadioLibInterface.cpp](https://github.com/meshtastic/firmware/blob/master/src/mesh/RadioLibInterface.cpp), accessed 2026-12-05).
- Consequence: on stock firmware a packet's payload bits arrive all intact or not at all. **Bit survival inside one
  packet cannot be observed; only packet survival can.** Redundancy must be spread across packets (inference).
- But the error path is logged with SNR and RSSI, and the `LocalStats` telemetry counts `num_packets_rx_bad`
  ([telemetry.proto](https://github.com/meshtastic/protobufs/blob/master/meshtastic/telemetry.proto), accessed 2026-12-05).
  A packet whose preamble and PHY header were received but whose payload failed CRC is therefore visible as an event.
  That is the "locked but degraded" state the earlier simulation work line asks about (inference).
- The LoRa explicit PHY header is always sent at coding rate 4/8 with its own checksum and in reduced-rate (SF−2)
  symbols, so it is more robust than a CR 4/5 payload
  ([TTN LoRa PHY format](https://www.thethingsnetwork.org/docs/lorawan/lora-phy-format/),
  [revspace DecodingLora](https://revspace.nl/DecodingLora), accessed 2026-12-05; see Weak evidence). A header can
  therefore survive at SNRs where the payload fails (inference).

Fields that **cannot** carry bits: `MeshPacket.priority` is "internal - not sent over the air"; `Data.bitfield` bits
0–2 are reserved ([mesh.proto](https://github.com/meshtastic/protobufs/blob/master/meshtastic/mesh.proto), accessed
2026-12-05). The 16-byte header is rewritten by relays (hop_limit, relay_node, next_hop) (pack 01 §2.1).

## 2. What bits

One 8-bit control word, sent by A (the "commander") (design, inference):

| Bits | Meaning | Brownout use (VERDICT §1 list) |
|---|---|---|
| 2 | mode command: hold / step to a slower preset / step to a faster preset / switch path | path or mode switch |
| 1 | "I hear you" ack of the last word from the far end | acknowledgement |
| 2 | link health class of A's receive side (SNR quartile) | link health |
| 3 | word sequence number (mod 8) | lets the receiver tell a new word from a repeat |

The word changes on a schedule (every 10th packet) so survival of a *new* word can be timed. The rest of each packet
is a filler payload with a 32-bit packet sequence number and the TX timestamp, so payload-level loss is measured on
the same packets (inference).

## 3. What redundancy (all on stock firmware)

Carried on `PRIVATE_APP` (portnum 256), `Data.payload` up to 233 bytes
([portnums.proto](https://github.com/meshtastic/protobufs/blob/master/meshtastic/portnums.proto), accessed 2026-12-05).

| Scheme | How | Survives if | Ideal survival with per-packet success p |
|---|---|---|---|
| R0 baseline | word once, in the packet where it changes | that packet decodes | p |
| R1 repetition k=3 | word repeated in 3 consecutive packets | any of 3 decodes | 1 − (1−p)^3 |
| R2 staggered history | every packet carries the last 4 words (4 bytes) | any later packet within 4 word-changes decodes | 1 − (1−p)^m, m = packets until the window closes (inference) |
| R3 erasure code | 4 words + 2 parity words (Reed-Solomon over GF(2^8), 6 bytes) spread over 6 packets | any 4 of 6 decode | Σ_{i≥4} C(6,i) p^i (1−p)^(6−i) |
| R4 timing slot | 2 bits in the send time: packet sent in one of 4 sub-slots of a fixed grid | packet is *detected* (decoded **or** logged as CRC error) | p_detect ≥ p (inference) |
| R5 short frame | word sent alone in a 1-byte-payload packet between filler packets | the short packet decodes | p_short; shorter frames spend less time exposed to interference (inference) |

R4 is the brownout-tier analogue: its bits live in *whether and when* sync happens, not in payload decoding. Slot width
must exceed the firmware's random TX jitter (own-transmission delay = rand(0, 2^CW)·slot, CW 3..8, slot ≈ 44.5 ms on
LONG_FAST; pack 01 §3,
[RadioInterface.cpp](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L887), accessed 2026-12-05).
On an idle channel CW is 3, so jitter is up to 8 slots ≈ 0.36 s; a 1 s sub-slot is safe on LONG_FAST (inference). R4
is measured on the receive log timestamps, so its resolution is the serial log's clock (inference).

Retransmissions mask loss: set `wantAck=False` for all test packets
([mesh-algo docs](https://meshtastic.org/docs/overview/mesh-algo/), accessed 2026-12-05).

## 4. What we measure

Per transmitted packet (A's log): packet seq, TX time, word seq, scheme, preset, TX power.
Per received or failed packet (B and C logs):

| Quantity | Source on stock firmware |
|---|---|
| decoded: seq, word, rx_time | Python API `meshtastic.receive` subscription; `sendData` to send ([mesh_interface.py](https://github.com/meshtastic/python/blob/master/meshtastic/mesh_interface.py), accessed 2026-12-05) |
| rx_snr, rx_rssi (last hop only) | `MeshPacket` fields ([mesh.proto](https://github.com/meshtastic/protobufs/blob/master/meshtastic/mesh.proto)) |
| hops travelled | hop_start − hop_limit (reliable from 2.5.0) (same) |
| which relay | relay_node (last byte of node number) (same) |
| CRC-error / header-error events with SNR, RSSI | serial debug log "Ignore received packet due to error=%d" (`--seriallog`) |
| per-hop SNR both ways | traceroute, 0.25 dB steps, ≤ 1 per 30 s ([traceroute docs](https://meshtastic.org/docs/configuration/module/traceroute/), accessed 2026-12-05) |
| bad-packet counter | `LocalStats.num_packets_rx_bad` |

Derived, per 1 dB SNR bin, per preset, per hop count (inference):
1. Packet decode rate p(SNR).
2. Detect rate p_detect(SNR) = (decoded + logged CRC/header errors) / sent.
3. **Brownout window**: the SNR span where p_detect ≥ 0.9 while p ≤ 0.1. Its width in dB is the headline number.
4. Word survival for R0–R5, against the ideal independent-loss formulas in §3.
5. Loss burst lengths (runs of consecutive lost packets). If R1/R3 fall short of the independent formula, losses are
   bursty; earlier simulation work found the same lesson for Viterbi bursts .
6. Time to deliver a new word (latency) per scheme.
7. Two hops: word survival at C against the product of per-hop survival.

Sample size: at p near 0.5, ±0.05 at 95% confidence needs about 400 packets per bin (inference, normal approximation
1.96²·0.25/0.05²). On LONG_FAST a 60-byte packet takes about 0.7 s on air (pack 03 Table 3.1); sending every 5 s
keeps channel use near 14% (inference) and 400 packets take about 33 min per step.

## 5. Set-up: three nodes

Boards: the three in SUMMARY's buy list (two ESP32-S3, one nRF52840, all on the same Wio-SX1262 radio module), each on
USB to one laptop running the Python logger
([Seeed XIAO ESP32S3 + Wio-SX1262](https://www.seeedstudio.com/Wio-SX1262-with-XIAO-ESP32S3-p-5982.html),
[Seeed XIAO nRF52840 + Wio-SX1262](https://www.seeedstudio.com/XIAO-nRF52840-Wio-SX1262-Kit-for-Meshtastic-p-6400.html),
accessed 2026-12-05).

Roles: A = commander (ESP32-S3), B = relay (nRF52840), C = far end (ESP32-S3).

Stock-firmware controls ([config.proto](https://github.com/meshtastic/protobufs/blob/master/meshtastic/config.proto), accessed 2026-12-05):
- Same private channel with a 32-byte PSK on all three (license-free; not amateur mode).
- `modem_preset` set per run; `hop_limit` 0 for single-link runs, 1 for two-hop runs.
- `tx_power` set low (a few dBm) to reduce the attenuation needed and leakage through PCBs (inference).
- `ignore_incoming`: A ignores C and C ignores A, forcing the A–B–C line on a bench (inference about the use; the
  field is documented).
- C uses role `CLIENT_MUTE` so it never relays.
- Pin one firmware release on all three and record it (protobuf fields vary by release; see Weak evidence).

Stages:
1. **S1, single link, conducted bench.** A to B through SMA attenuators (U.FL-to-SMA pigtails), steps of 2 dB from a
   clean link to beyond the decode limit. SX1262 decode limits are about −7.5 dB SNR at SF7 to −20 dB at SF12,
   −17.5 dB at SF11 ([SX1261/2 datasheet](https://cdn.sparkfun.com/assets/6/b/5/1/4/SX1262_datasheet.pdf), accessed
   2026-12-05). Presets: LONG_FAST (US default), LONG_TURBO (500 kHz), SHORT_TURBO. One published Meshtastic
   attenuator study found decoding to about −18 dB SNR at SF12 and an abrupt cliff within 2–4 dB of the limit, single
   link only ([arXiv 2605.17063](https://arxiv.org/abs/2605.17063), accessed 2026-12-05); S1 should reproduce that
   cliff first, as a calibration check.
2. **S2, two hops.** A–B clean, B–C attenuated, then the reverse. Checks whether relay loss is independent per hop.
3. **S3, field.** A fixed, B on a mast, C walked or driven out to the edge of coverage over a few hours. Gives the
   share of real degraded-link time spent in the brownout window, which a bench cannot give.

Calibration rule (from earlier simulation work): report SNR as measured by the receiver on live traffic, not from a link budget; a frozen
threshold 0.1–0.25 dB off made earlier simulation work's detectors blind or always on .

## 6. What each result would tell us

| Outcome | What it means for the line (inference) |
|---|---|
| Brownout window ≥ 2 dB wide (header/sync detected, payload lost) | Real hardware has a "locked but degraded" band. R4-style sync-borne bits have room to work. First measured data point for CLIFF-NOTES item 14. |
| Window ≈ 0 dB (detection and decoding fail together) | The micro channel dies with the trunk, as the earlier review expected. On LoRa, payload-layer redundancy (R1–R3) is all there is. |
| R1/R3 survival near the independent formula | Per-packet losses are near independent at that SNR; cheap repetition buys the brownout tier. |
| R1/R3 well below the formula, long loss bursts | Losses are bursty; redundancy must be spread in time wider than the burst length, as earlier simulation work found for burst-aware baselines. |
| Two-hop survival ≈ product of hops | Relays add no hidden correlation; per-hop budgets compose. |
| Field run: share of degraded time inside the window | Direct estimate of "how often a degraded link keeps sync" on one real link. |

Limits on transfer: LoRa is chirp spread spectrum with a packet CRC gate. Results answer "does a real link have a sync-held, payload-lost band, and how wide" for LoRa, not for other coded links (inference).

## 7. Beyond stock firmware (later, not in this packet)

- Bit-level survival needs the payload CRC off or a raw-read build, so corrupted payloads reach the logger; then
  in-packet redundancy (bit repetition, UEP) can be measured.
- PHY-level extra bits (CloakLoRa chirp amplitude; preamble or superposition schemes) need an SDR or custom TX and are
  out of scope for stock SX1262 nodes
  ([CloakLoRa, ICNP 2020](https://www4.comp.polyu.edu.hk/~csyqzheng/papers/CloakLoRa-ICNP20.pdf),
  [arXiv 2604.06033](https://arxiv.org/abs/2604.06033), accessed 2026-12-05).
- Header-length signalling (bits in the PHY header's length field) would ride the robust 4/8 header, but stock
  firmware does not log the length of failed packets (inference).

## Weak evidence

- The 4/8 + reduced-rate header behaviour comes from community decoding work and TTN docs, not a Semtech primary
  document; the exact SNR advantage of the header over the payload is not published in what we read.
- Whether the stock log separates header errors from CRC errors depends on the RadioLib error code printed; we read
  the log format, not a captured log. Confirm in S1's first hour.
- Packets lost before header detection leave no log entry, so p_detect is a lower bound on true detection.
- Serial log timestamps limit R4 timing resolution; the clock source was not checked.
- Protobuf fields were read on the master branch; they may be newer than the release we flash.
- Only one published Meshtastic attenuator study (single link, preprint); no peer-reviewed multi-hop PDR study found
  (pack `_research-hw-and-test.md`).
- Sample sizes and stage durations are planning estimates.
