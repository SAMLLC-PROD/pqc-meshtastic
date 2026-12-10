# PQC Meshtastic + Brownout-Band Bench Kit — Pinned (2026-12-06)

Status: **PINNED / READY TO ORDER** (Ron 2026-12-06). Paper research is complete (`packs/01-06`, `packs/split/S1-S7`, `DECISIONS.md` D1–D7); remaining unknowns require real RF bench measurements.

## Buy List (~$35 boards before shipping/tax)
- **2× Seeed XIAO ESP32-S3 + Wio-SX1262 kit** ($10.90 each) — endpoints A & C (PQC RAM/flash headroom + ESP32-only Range Test CSV & MQTT logging).
- **1× Seeed XIAO nRF52840 + Wio-SX1262 kit** ($13.49) — relay B (tightest Meshtastic target: 256 KB RAM, 1 MB flash).
- *(Alternative sturdier set ~$138: 2× LilyGO T-Beam Supreme + 1× RAK4631 Starter Kit for built-in SMA + GPS.)*
- **Bench RF accessories:** 3× U.FL-to-SMA pigtails, 3× 915 MHz antennas, inline SMA attenuators (~120–150 dB total loss, less with lowered `tx_power`), 50 Ω terminators.

## 4 Bench Measurements to Run Once Boards Arrive
1. **First real OTA PQ LoRa numbers:** Measure ML-KEM-1024 + P-384 hybrid exchange and RS(`k=22`) erasure-coded ML-DSA-87 / TESLA epoch anchor + 24 B HMAC-SHA-384 packets on 500 kHz presets (`SHORT_TURBO` / `LONG_TURBO`, Part 15 license-free).
2. **Brownout-band width (answers an open micro-channel question):** Step SMA attenuation and log stock Meshtastic "detected (sync held) but CRC failed (payload lost)" events with SNR/RSSI to measure how wide the real sync-held, payload-lost band is.
3. **nRF52840 flash fit:** Settle the unresolved 47 vs. 91 KB flash-headroom question on real silicon.
4. **T1 demo (`TEST-BACKLOG.md`):** Offline-signed testnet transaction (classical, then ML-DSA-87 erasure-coded) relayed A → B → C on Part 15.
