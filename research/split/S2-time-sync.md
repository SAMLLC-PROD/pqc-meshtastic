# S2: Time sync for TESLA-style authentication on Meshtastic

Question: how good must the clocks be for delayed-key-disclosure authentication (S1) at Meshtastic airtimes, can the
candidate boards get that time from GPS, how long do they hold it without GPS, and how is time attacked and defended?
All sources accessed 2026-12-05. "(inference)" marks our reasoning. Numbers in tables come from `tools/split.py`
(`python3 -I tools/split.py`), which reuses the Semtech ToA formula of `tools/airtime.py`. Firmware links are pinned to
`meshtastic/firmware@3a08426` (**FW**), the same pin as S7.

## 1. What TESLA needs from a clock

TESLA splits time into intervals of length T_int. Packets sent in interval i carry a MAC under key K_i; K_i is disclosed
d intervals later. A receiver may accept a packet only if, when it arrived, the sender could not yet have disclosed K_i.
The receiver therefore needs an **upper bound on the sender's clock**, not an exact clock
([RFC 4082 §3.3, "loose time synchronization"](https://www.rfc-editor.org/rfc/rfc4082#section-3.3); S1 covers the scheme).

If the receiver's bound on the sender's time is off by at most δ, and a packet can take up to L seconds from the
sender's transmit to the receiver, the safe choice is (inference, from the RFC 4082 condition):

    (d − 1) · T_int > L + δ            so   d = floor((L + δ) / T_int) + 2

The two direction errors are not symmetric (inference):
- Receiver clock **ahead**: it rejects good packets as "too late". Loss of availability only.
- Receiver clock **behind**: it accepts packets after their key is public. Anyone who heard the key can then forge.
  **This is the dangerous direction**, and it is what a time attacker aims for.

So the time requirement is not "accurate to N ms". It is "never believe you are earlier than you are by more than δ",
and δ is a design parameter traded against verification delay.

## 2. L: how long a Meshtastic packet takes

Managed flooding waits before each rebroadcast. At the pin, a client waits `2·CWmax·slot + random(0, 2^CWsize)·slot`
and a router `random(0, 2·CWsize)·slot`, with CWmin = 3, CWmax = 8, and CWsize chosen from the received SNR
([FW RadioInterface.cpp getTxDelayMsecWeighted L924-L940](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L924),
[FW RadioInterface.h L119-L120](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L119)).
The slot is `max(2.25, CAD symbols + 0.5)·Tsym + 7.6 ms`, and SX126x runs a 4-symbol CAD
([FW RadioInterface.cpp computeSlotTimeMsec L1595](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L1595),
[FW SX126xInterface.h L105](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/SX126xInterface.h#L105)).
The default hop limit is 3, the maximum 7 ([FW MeshTypes.h L38-L41](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/MeshTypes.h#L38)).

### Table S2.1: worst-case one-hop latency on managed flooding (idle channel, empty TX queue)

| Preset | slot ms | client wait s | router wait s | ToA 255 B s | 1 hop worst s (client) | 3 hops s | 7 hops s |
|---|---|---|---|---|---|---|---|
| SHORT_TURBO | 8 | 2.17 | 0.12 | 0.10 | 2.27 | 6.8 | 15.9 |
| MEDIUM_TURBO | 12 | 3.25 | 0.18 | 0.32 | 3.57 | 10.7 | 25.0 |
| MEDIUM_FAST | 16 | 4.34 | 0.24 | 0.64 | 4.98 | 14.9 | 34.8 |
| LONG_TURBO | 26 | 7.05 | 0.39 | 1.66 | 8.70 | 26.1 | 60.9 |
| LONG_FAST | 44 | 11.92 | 0.66 | 2.16 | 14.08 | 42.2 | 98.6 |
| LONG_MODERATE | 81 | 21.95 | 1.22 | 7.93 | 29.88 | 89.7 | 209.2 |

These are floors on the worst case (inference). A busy channel adds CAD back-off and a TX queue of up to 16 packets
([FW RadioInterface.h `MAX_TX_QUEUE 16`](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L19));
16 queued full frames on LONG_FAST is another 35 s per hop. L must be measured on the real mesh (pack 06 bench), not
taken from this table. A receiver that sees a packet later than L simply cannot verify it; that is a loss, not a
forgery, as long as the rule in §1 holds.

## 3. Disclosure delay and verification delay

### Table S2.2: TESLA disclosure delay d and time-to-verify, 3-hop worst case

d = floor((L + δ)/T_int) + 2. Worst time from send to verify = d·T_int + L (the disclosed key also has to travel).

| Preset | L 3 hops s | T_int s | δ = 0.1 s: d / verify ≤ s | δ = 1 s: d / verify ≤ s | δ = 10 s: d / verify ≤ s |
|---|---|---|---|---|---|
| SHORT_TURBO | 6.8 | 2 | 5 / 17 | 5 / 17 | 10 / 27 |
| SHORT_TURBO | 6.8 | 10 | 2 / 27 | 2 / 27 | 3 / 37 |
| SHORT_TURBO | 6.8 | 30 | 2 / 67 | 2 / 67 | 2 / 67 |
| MEDIUM_FAST | 14.9 | 10 | 3 / 45 | 3 / 45 | 4 / 55 |
| MEDIUM_FAST | 14.9 | 30 | 2 / 75 | 2 / 75 | 2 / 75 |
| LONG_FAST | 42.2 | 2 | 23 / 88 | 23 / 88 | 28 / 98 |
| LONG_FAST | 42.2 | 10 | 6 / 102 | 6 / 102 | 7 / 112 |
| LONG_FAST | 42.2 | 30 | 3 / 132 | 3 / 132 | 3 / 132 |
| LONG_FAST | 42.2 | 60 | 2 / 162 | 2 / 162 | 2 / 162 |

Full table (T_int = 2, 10, 30, 60 s for each preset) is in the tool output.

What the table says (inference):
- **The mesh latency L, not the clock, sets the delay.** At δ = 1 s the clock error moves d by at most one interval in
  every row. Even δ = 10 s costs only one or two intervals. GPS-grade time (sub-µs) buys nothing over a 1 s bound.
- On LONG_FAST a 3-hop packet is verified 1.5–3 minutes after it was sent, whatever T_int is. On SHORT_TURBO it can be
  under 30 s. Meshtastic text is human-paced, so a 1–2 minute "verified" tick is usable; an unverified message can be
  shown at once, marked pending (inference).
- Shorter intervals help little on slow presets: L dominates and d just grows (LONG_FAST: 88 s at T_int = 2 s,
  102 s at 10 s, 132 s at 30 s). **T_int = 10 s** (d = 6 on LONG_FAST, d = 2 on SHORT_TURBO) is the setting S1 §5
  recommends and is consistent with this table (inference). A 24 h epoch then needs a chain of 8,640 keys
  (Table S2.4 below). S1 quotes "about 70 s" for LONG_FAST, i.e. (d+1)·T_int; the 102 s here adds the disclosed key's
  own 3-hop travel.

### Table S2.4: hash-chain length for one epoch

| T_int s | 1 h | 24 h | 7 d | 30 d |
|---|---|---|---|---|
| 2 | 1800 | 43200 | 302400 | 1296000 |
| 10 | 360 | 8640 | 60480 | 259200 |
| 30 | 120 | 2880 | 20160 | 86400 |
| 60 | 60 | 1440 | 10080 | 43200 |

## 4. GPS on the candidate boards

| Board (V0 buy list) | GNSS | PPS wired to MCU? | Source |
|---|---|---|---|
| Seeed XIAO ESP32S3 + Wio-SX1262 kit | none in the kit; add-on "L76K GNSS Module for Seeed Studio XIAO" (Quectel L76K: GPS, BeiDou, GLONASS, QZSS) | Firmware variant defines `GPS_RX_PIN 44`, `GPS_TX_PIN 43`, **no `PIN_GPS_PPS`** | [FW variants/esp32s3/seeed_xiao_s3/variant.h L49-L55](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/variants/esp32s3/seeed_xiao_s3/variant.h#L49); [Seeed L76K wiki](https://wiki.seeedstudio.com/get_start_l76k_gnss/); [Seeed product page](https://www.seeedstudio.com/L76K-GNSS-Module-for-Seeed-Studio-XIAO-p-5864.html) |
| Seeed XIAO nRF52840 + Wio-SX1262 kit | none in the kit; same L76K add-on is listed as XIAO nRF52840-compatible | not checked in the variant file (Weak evidence) | [Seeed L76K wiki](https://wiki.seeedstudio.com/get_start_l76k_gnss/) |
| LilyGO T-Beam Supreme (alternative set) | L76K or u-blox MAX-M10S, buyer's choice | **yes**: `PIN_GPS_PPS 6` | [FW variants/esp32s3/tbeam-s3-core/variant.h L74-L77](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/variants/esp32s3/tbeam-s3-core/variant.h#L74); [LilyGO wiki](https://wiki.lilygo.cc/get_started/en/LoRa_GPS/T-Beam-SUPREME/T-Beam-SUPREME.html) |
| RAK4631 WisBlock starter kit (alternative set) | optional RAK12500 (u-blox ZOE-M8Q) in the tracker variants | **yes**: `PIN_GPS_PPS (17)`, "IO1 is hooked to PPS" | [FW variants/nrf52840/rak4631/variant.h L242-L248](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/variants/nrf52840/rak4631/variant.h#L242); [RAK12500 datasheet](https://docs.rakwireless.com/product-categories/wisblock/rak12500/datasheet/); [RAK starter kit](https://store.rakwireless.com/products/wisblock-meshtastic-starter-kit) |

What the firmware does with GPS time:
- NMEA time sets the RTC at quality `RTCQualityGPS` (the highest), and GPS time is re-applied every time it arrives
  ([FW RTC.h L19-L34](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/gps/RTC.h#L19),
  [FW RTC.cpp perhapsSetRTC L359](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/gps/RTC.cpp#L359)).
- A PPS discipline exists at the pin (`PpsDiscipline`, compiled under `GPS_PPS_DISCIPLINE`). It pins the clock to PPS
  edges while there is a fix, tolerates NMEA lag up to `MAX_CLOCK_ERROR_US = 400000`, and measures the oscillator's
  rate between bursts ([FW src/gps/PpsDiscipline.h](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/gps/PpsDiscipline.h),
  [FW GPS.cpp L147-L153](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/gps/GPS.cpp#L147)).
  Which builds set `GPS_PPS_DISCIPLINE` I did not trace.
- PPS accuracy of the GNSS modules: the Quectel L76 family specifies 1PPS to about 100 ns
  ([Quectel L76 GNSS Specification V1.6](https://enpanel.quectel.com/wp-content/uploads/2021/03/Quectel_L76_GNSS_Specification_V1.6.pdf));
  I found no L76K-specific figure (Weak evidence).

For TESLA none of this precision matters: NMEA-only time (no PPS) is good to well under the 0.4 s the firmware itself
assumes, and Table S2.2 shows δ = 1 s is enough (inference). **So the XIAO kits are fine without PPS; a GNSS module
is still needed for an independent time source, or a trusted sync (§6) replaces it.**

## 5. Holdover without GPS

### Table S2.3: time until the clock error reaches a bound (linear drift only)

| Frequency error | to 0.1 s | to 1 s | to 10 s |
|---|---|---|---|
| 50 ppm | 0.6 h | 5.6 h | 55.6 h |
| 20 ppm | 1.4 h | 13.9 h | 6 d |
| 10 ppm | 2.8 h | 27.8 h | 12 d |
| 1 ppm | 27.8 h | 12 d | 116 d |
| 0.1 ppm | 12 d | 116 d | 1157 d |

- The nRF52840's internal 32.768 kHz RC oscillator is ±500 ppm; Nordic says the crystal oscillator (LFXO) must be used
  for better accuracy ([nRF52840 PS, CLOCK](https://docs.nordicsemi.com/r/bundle/ps_nrf52840/page/clock.html)). At
  500 ppm the clock drifts 1 s in 33 minutes (inference). Whether the XIAO nRF52840 build uses the LFXO is not checked.
- With a crystal at 20–50 ppm, a δ = 1 s budget holds 6–14 hours; δ = 10 s holds 2–6 days (Table S2.3).
- If the PPS discipline has measured the rate, the residual error is far below the crystal tolerance (inference; the
  firmware accepts rate estimates up to `MAX_RATE_PPB = 500000`, i.e. it does not promise a tight residual). Temperature
  swings move a crystal by tens of ppm, so a field unit should budget on the tolerance, not the measured rate
  (inference).
- Policy that follows (inference): δ(t) = δ0 + ρ·(t − t_last_trusted_sync), with ρ the oscillator's tolerance. The
  receiver uses the growing δ(t) in the §1 test, so holdover degrades into longer verification delay, never into
  accepting late packets. When δ(t) exceeds a cap (e.g. T_int·(d−1) − L), the receiver stops verifying and asks for a
  re-sync.

## 6. Attacks on time and defences

| Attack | What it does to TESLA | Defence |
|---|---|---|
| **GPS spoofing that pulls the clock back** | Receiver believes it is earlier than it is; accepts packets after their key was disclosed; attacker forges. Demonstrated against GPS-timed power-grid PMUs ([Shepard, Humphreys & Fansler 2012, IJCIP 5(3)](https://ideas.repec.org/a/eee/ijocip/v5y2012i3p146-153.html); [GPS World summary](https://www.gpsworld.com/wirelessinfrastructuregoing-against-time-13278/)). | Never let any time source move the clock backward by more than the drift budget since the last trusted sync; cap the slew to ρ (inference). Cross-check GNSS against the free-running crystal; refuse a GNSS jump. |
| **GPS jamming** | No GNSS time; holdover only. | §5: δ grows; verification slows; fall back to §6 last row. |
| **Mesh time injection** | Stock Meshtastic accepts time from the mesh at `RTCQualityFromNet` when it has nothing better; mesh time comes from unauthenticated packets ([FW RTC.h L28](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/gps/RTC.h#L28), [FW RTC.cpp L522](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/gps/RTC.cpp#L522)). A node without GPS can be given any time. | The TESLA verifier must keep its own clock state and **ignore `FromNet` time** (inference). |
| **Delay attack (hold packets, replay later)** | A packet delayed past its window fails the §1 test: dropped, not forged. | Nothing extra; this is TESLA's design. |
| **Spoofed time-sync replies** | If time comes from a sync exchange, a forged reply sets δ wrong. | Authenticate the sync reply with something not tied to TESLA (below). |

**Authenticated time without GNSS (inference).** TESLA's original answer to "upper bound on the sender's clock" is a
one-time nonce round trip with the sender, the reply signed (RFC 4082 §3.3.1). Here the mesh is two-way:
- A receiver sends a random nonce N over the mesh. The sender replies with its current time and N, authenticated by
  the pairwise KEM session of V0's top option (pack 05 §9) or by ML-DSA-87 (21 fragments: too costly per receiver).
- The receiver's upper bound on the sender's time is reply time + (its local elapsed time since sending N), so
  δ ≈ the round-trip time. On LONG_FAST at 3 hops the worst case is 2 × 42 s, which by Table S2.2 adds about 3
  intervals at T_int = 30 s (about 9 at T_int = 10 s). On one hop it is a few seconds.
- Once per boot (or when δ(t) hits the cap) is enough, so the cost is small.

**Galileo OSNMA.** Galileo's Open Service Navigation Message Authentication became operational on 24 July 2025
([u-blox](https://www.u-blox.com/en/technologies/osnma-galileo-spoofing)). It authenticates navigation data and helps
detect spoofing, but does not prevent it or jamming, and needs a trusted starting time within about five minutes
([EUSPA](https://www.euspa.europa.eu/newsroom-events/news/galileo-open-service-navigation-message-authentication-adds-another-layer)).
u-blox lists M9, F9, X20 and F10-timing receivers as OSNMA-capable (same u-blox page). The candidate boards' GNSS
(L76K, MAX-M10S, ZOE-M8Q) are not on that list as far as I found. OSNMA is itself a TESLA scheme with an ECDSA-signed
root, so it is not post-quantum (S1 covers it). It would raise the bar against spoofing but is not needed for a 1 s δ
(inference).

## 7. Recommendation (inference)

1. Treat time as a **bound**, not a reading: δ(t) = δ0 + ρ·elapsed, ρ = crystal tolerance (50 ppm until measured).
2. Sources in order: authenticated nonce sync over the mesh (once per boot), then GNSS with a no-backward-step rule,
   then holdover. Never mesh `FromNet` time.
3. Start with T_int = 10 s: d = 6 on LONG_FAST (verification within about 100 s at 3 hops) and d = 2 on SHORT_TURBO
   (within about 30 s). Measure L on the bench (pack 06) before fixing d.
4. A GNSS module is useful but not required. No board needs PPS for this.

## Weak evidence

- L in Table S2.1 is a floor from the firmware's own delay formula on an idle channel. Queueing, CAD back-off,
  retransmissions and next-hop routing were not modelled; real L could be much larger on a busy LONG_FAST mesh.
- I did not trace which builds compile `GPS_PPS_DISCIPLINE`, nor whether the XIAO nRF52840 build clocks the RTC from
  its crystal or its ±500 ppm RC oscillator.
- No L76K PPS accuracy was found; 100 ns is the L76 family figure.
- The holdover table ignores temperature and ageing.
- The PMU spoofing evidence is from the journal abstract and the authors' magazine article; I did not read the full paper.
- The nonce-sync design is ours; RFC 4082 describes the principle, not this mesh variant.
