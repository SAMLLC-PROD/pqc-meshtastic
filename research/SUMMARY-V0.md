# SUMMARY: post-quantum Meshtastic and a packet-layer micro channel (V0)

Target (owner's ruling 2026-12-04): P-384 + ML-KEM-1024 hybrid, ML-DSA-87, AES-256, SHA-384. 915 MHz US,
license-free settings. All URLs accessed 2026-12-05. Detail and caveats are in packs 01–06; each pack ends with
"Weak evidence". `packs/_research-hw-and-test.md` is the working note behind the buy list and pack 06. Airtime numbers
come from `tools/airtime.py`.

## Ten facts

1. **A Meshtastic frame is at most 255 bytes: a 16-byte cleartext header and at most 239 bytes of encoded data. There
   is no fragmentation; oversize packets are refused.** About 228 application bytes per fragment remain after
   protobuf and a 4-byte fragment header (our arithmetic).
   ([RadioInterface.h L21](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L21),
   [Router.cpp perhapsEncode](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Router.cpp#L1304); packs 01, 03)
2. **Today's crypto is classical and partly unauthenticated.** Channels use AES-CTR with a PSK and no MAC. DMs (since
   2.5) use static X25519 and AES-256-CCM with an 8-byte tag, with no forward secrecy and trust on first use. Packet
   signing (XEdDSA, 64 bytes) exists only in 2.8 alpha.
   ([Encryption technical reference](https://meshtastic.org/docs/development/reference/encryption-technical/),
   [PR #10478](https://github.com/meshtastic/firmware/pull/10478); pack 01)
3. **Meshtastic's own advisories include two silent downgrades** to channel crypto (CVE-2025-53627, CVE-2025-55292),
   plus duplicate/low-entropy keys (CVE-2025-52464) and a public-key overwrite (CVE-2025-55293). No third-party audit
   was found.
   ([GHSA-377p-prwp-4hwf](https://github.com/meshtastic/firmware/security/advisories/GHSA-377p-prwp-4hwf),
   [GHSA-45vg-3f35-7ch2](https://github.com/meshtastic/firmware/security/advisories/GHSA-45vg-3f35-7ch2),
   [GHSA-gq7v-jr8c-mfr7](https://github.com/meshtastic/firmware/security/advisories/GHSA-gq7v-jr8c-mfr7),
   [GHSA-95pq-gj5v-4fg2](https://github.com/meshtastic/firmware/security/advisories/GHSA-95pq-gj5v-4fg2); packs 01, 05)
4. **Nobody has shipped PQC on Meshtastic.** The Kyber issue became discussion #7031 with no maintainer reply; a Kyber
   PR (#7854) closed unmerged; MeshCore's PQ issue drew "Not going to happen IMO". No measured over-the-air LoRa PQ
   handshake was found anywhere.
   ([discussion #7031](https://github.com/meshtastic/firmware/discussions/7031),
   [MeshCore #4021](https://github.com/meshcore-dev/MeshCore/issues/4021); pack 04)
5. **An ML-DSA-87 signature (4,627 B, 21 fragments, 44 s on LONG_FAST) costs more airtime than a whole
   unauthenticated P-384 + ML-KEM-1024 exchange (1,665 B each way, 16 fragments, 33 s).**
   ([FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf),
   [RFC 10024 / draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/); packs 02, 03)
6. **One authenticated handshake on one hop takes 33 s (pre-placed keys, KEM auth) to 170 s (signatures and public
   keys on air) on LONG_FAST, and 1.6–8 s on SHORT_TURBO.** Without per-fragment recovery a 28-fragment message at 90%
   fragment success arrives whole 5% of the time.
   ([SX1261/2 datasheet ToA formula](https://cdn.sparkfun.com/assets/6/b/5/1/4/SX1262_datasheet.pdf); pack 03 Tables 3.3, 3.5)
7. **47 CFR 15.247 has no duty-cycle limit but requires hopping or ≥ 500 kHz 6 dB bandwidth.** Meshtastic US runs one
   fixed channel at 100% duty, and fixed 250 kHz (LONG_FAST) is publicly disputed. Only the 500 kHz presets
   (SHORT/MEDIUM/LONG_TURBO) can meet the bandwidth rule.
   ([47 CFR 15.247](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-A/part-15/subpart-C/subject-group-ECFR2f2e5828339709e/section-15.247),
   [Hackaday 2026-09-17](https://hackaday.com/2026/09/17/fcc-ism-rules-may-shatter-lora-mesh-communities/); packs 01, 03)
8. **NSA does not require hybrid, but its draft IPsec profile allows P-384 followed by ML-KEM-1024; its draft TLS 1.3
   profile accepts only pure ML-KEM-1024.** The IETF LAKE pqsuites draft already defines an EDHOC suite with
   ML-KEM-1024, ML-DSA-87, A256GCM and SHA-384.
   ([draft-guthrie-cnsa2-ipsec-profile-02](https://datatracker.ietf.org/doc/html/draft-guthrie-cnsa2-ipsec-profile-02),
   [draft-becker-cnsa2-tls-profile-06](https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-06.html),
   [draft-ietf-lake-pqsuites-02](https://datatracker.ietf.org/doc/draft-ietf-lake-pqsuites/); packs 02, 04)
9. **Compute is cheap and the radio is not; the nRF52840 is limited by flash, not speed.** On Cortex-M4, ML-KEM-1024
   is about 1 M cycles per operation (about 16 ms at 64 MHz) and ML-DSA-87 low-stack signing is 33 M cycles (about
   0.5 s). The nRF52840 has about 47–91 KB of flash headroom against about 51–55 KB for the suite, and full PQ peer
   keys (4,257 B each) do not fit its 28 KB node store.
   ([pqm4 benchmarks](https://github.com/mupq/pqm4),
   [firmware PR #11866](https://github.com/meshtastic/firmware/pull/11866),
   [#11873](https://github.com/meshtastic/firmware/pull/11873); pack 02)
10. **Stock firmware drops any packet that fails the LoRa CRC, so payload bits arrive all-or-nothing; but it logs the
    failure with SNR and RSSI.** The micro channel can therefore be tested on stock firmware only as redundancy across
    packets, plus "detected but not decoded" events, which measure a sync-held, payload-lost band directly.
    ([SX126xInterface.cpp](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/SX126xInterface.cpp#L254),
    [RadioLibInterface.cpp](https://github.com/meshtastic/firmware/blob/master/src/mesh/RadioLibInterface.cpp); pack 06)

## Top design option (pack 05 §9)

Pre-placed public keys at pairing (USB/BLE, with a QR fingerprint) + a KEM-authenticated P-384 + ML-KEM-1024 hybrid
with an ephemeral ML-KEM-1024 key (Noise-KK / KEMTLS-PDK shape) + HKDF-SHA-384 → AES-256 symmetric ratchet +
ACK-on-Error fragments. ML-DSA-87 signs each node's key bundle at provisioning, off air. Cost: 31 fragments, about
63 s on LONG_FAST or 3 s on SHORT_TURBO, once per pairing or rekey. CNSA only, no classical fallback once paired.
**Open decision for Ron:** is KEM-based authentication (no NSA profile uses it) acceptable under the CNSA 2.0 ruling,
or must every handshake carry ML-DSA-87 on air (fallback option, about 4× the airtime)?

## Buy list: three boards

All three use the same Wio-SX1262 radio module, so SNR/RSSI differences come from the path, not the front end. Two
ESP32-S3 nodes give PQC headroom and ESP32-only logging features; the nRF52840 is the constrained target any CNSA port
must fit (packs 02, 06, `_research-hw-and-test.md`).

| Qty | Board | Why | Price seen 2026-12-05 | Link |
|---|---|---|---|---|
| 2 | Seeed XIAO ESP32S3 + Wio-SX1262 kit | ESP32-S3 at 240 MHz, 512 KB SRAM, 8 MB PSRAM (inferred from the S3R8 part); endpoints A and C; Range Test CSV and MQTT JSON logging are ESP32-only | $10.90 each | [seeedstudio.com](https://www.seeedstudio.com/Wio-SX1262-with-XIAO-ESP32S3-p-5982.html) |
| 1 | Seeed XIAO nRF52840 + Wio-SX1262 kit | nRF52840, 64 MHz, 256 KB RAM, 1 MB flash: the tightest Meshtastic target; relay B | $13.49 | [seeedstudio.com](https://www.seeedstudio.com/XIAO-nRF52840-Wio-SX1262-Kit-for-Meshtastic-p-6400.html) |

Boards total about $35 before shipping and tax.

Bench accessories for pack 06: one U.FL-to-SMA pigtail and one matching 915 MHz antenna per board; SMA inline
attenuators, e.g. L-com LCAT1000-30 (30 dB, 2 W) at $57.99
([l-com.com](https://www.l-com.com/coaxial-2w-30db-rf-fixed-attenuator-sma-male-to-sma-female-passivated-stainless-steel-body-up-to-6-ghz)),
or stackable Mini-Circuits VAT-6W2+/-20W2+/-30W2+ ([DigiKey](https://www.digikey.com/en/products/detail/mini-circuits/VAT-6W2/20526689));
50 Ω terminators. Plan for roughly 120–150 dB total loss at full power, less with `tx_power` turned down.

Alternative, sturdier set (about $138): 2× LilyGO T-Beam Supreme at $53.97
([Rokland](https://store.rokland.com/products/lilygo-t-beam-supreme-esp32-s3-lora-development-board-sx1262-915mhz-gps-l76k-or-u-blox))
+ 1× RAK WisBlock Meshtastic Starter Kit (RAK4631, nRF52840, TCXO) at $29.99
([RAK store](https://store.rakwireless.com/products/wisblock-meshtastic-starter-kit)). SMA connectors and GPS ease the
bench and field stages; the cost is two different radio layouts.

Check before buying: the Wio-SX1262's TX power and whether it has a TCXO were not confirmed, and the XIAO ESP32S3
PSRAM size is inferred from the part number (`_research-hw-and-test.md`, Weak evidence).

## Weak evidence (summary)

- No over-the-air PQ handshake on LoRa has been measured; all airtime figures are computed (packs 03, 04).
- The NSA CNSA 2.0 FAQ returned HTTP 403; its wording comes from snippets and secondary pages (pack 02).
- The nRF52840 flash headroom (47 vs 91 KB) is unresolved (pack 02).
- The 15.247 status of fixed 250 kHz LoRa is a reading of the rule; there is no FCC ruling (pack 01).
- The LoRa header's 4/8 robustness comes from community decoding sources, not a Semtech document (pack 06).
- Prices are single-day observations; some came from secondary stores because vendor pages blocked requests.
