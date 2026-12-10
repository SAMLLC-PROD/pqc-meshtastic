# Pack 02: PQC sizes and cost on Meshtastic-class MCUs

Target suite (owner's ruling, fixed): P-384 ECDH + ML-KEM-1024 hybrid key establishment, ML-DSA-87 signatures,
AES-256, SHA-384. ML-KEM-768, ML-DSA-65 and X25519 appear below only as measured reference points. They are
**not the target**.

All sources were accessed 2026-12-05. "(inference)" marks our own arithmetic or reasoning.

## 1. Sizes (bytes)

| Item | Size | Source |
|---|---|---|
| ML-KEM-1024 encapsulation key (ek) | 1568 | FIPS 203 Table 3 |
| ML-KEM-1024 decapsulation key (dk) | 3168 | FIPS 203 Table 3 |
| ML-KEM-1024 ciphertext | 1568 | FIPS 203 Table 3 |
| ML-KEM-1024 shared secret | 32 | FIPS 203 Table 3 |
| ML-DSA-87 public key | 2592 | FIPS 204 Table 2 |
| ML-DSA-87 private key | 4896 | FIPS 204 Table 2 |
| ML-DSA-87 signature | 4627 | FIPS 204 Table 2 |
| P-384 public key, uncompressed | 97 | RFC 10024 §4.1 |
| P-384 public key, compressed | 49 | (inference: 1 + 48) |
| ECDSA P-384 signature, raw r‖s | 96 | (inference: 2 × 48) |
| Hybrid P-384 + ML-KEM-1024 key share, each direction | 1665 | RFC 10024 §4.1-4.2 |
| *Reference, not target:* ML-KEM-768 ek / dk / ct | 1184 / 2400 / 1088 | FIPS 203 Table 3 |
| *Reference, not target:* ML-DSA-65 pk / sk / sig | 1952 / 4032 / 3309 | FIPS 204 Table 2 |
| *Note only:* SLH-DSA-SHA2-256s pk / sig | 64 / 29 792 | FIPS 205 Table 2 |
| *Note only:* SLH-DSA-SHA2-256f pk / sig | 64 / 49 856 | FIPS 205 Table 2 |
| *Note only:* LMS SHA-256/192, W8, H20 sig | 1140 | (inference from SP 800-208 p=26 and RFC 8554 formula) |
| *Note only:* LMS SHA-256/256, W8, H20 sig | 1772 | (inference from SP 800-208 p=34 and RFC 8554 formula) |

Sources: ML-KEM sizes from [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) Table 3 (accessed
2026-12-05). ML-DSA sizes from [FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) Table 2 (accessed
2026-12-05). SLH-DSA sizes from [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) Table 2
(accessed 2026-12-05). The hybrid share text reads "1665 bytes (97 bytes for the secp384r1 part and 1568 for
ML-KEM)" in [RFC 10024, ex draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
(accessed 2026-12-05). That RFC assigns SecP384r1MLKEM1024 codepoint 4589 (0x11ED) (same source).

LMS working: [SP 800-208](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf) (accessed
2026-12-05) lists LMOTS_SHA256_N24_W8 with p = 26, LMOTS_SHA256_N32_W8 with p = 34, and LMS_SHA256_M24 heights 5 to 25.
The [RFC 8554](https://www.rfc-editor.org/rfc/rfc8554) (accessed 2026-12-05) layout is
4 + (4 + n + n·p) + 4 + n·h. For n=24, p=26, h=20 that gives 4 + 652 + 4 + 480 = 1140 (inference).

Private key storage can be small. FIPS 203 says the seed (d, z) "can be stored for later expansion" in place of the
3168-byte dk ([FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) §3.3, accessed 2026-12-05).
FIPS 204 says "one can store only the 32-byte seed ξ" instead of the 4896-byte sk
([FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) §4, accessed 2026-12-05). So the node's own
secrets fit in 64 + 32 bytes. The cost is that each use must re-run key expansion (inference).

ML-KEM and ML-DSA hash with SHAKE128/SHAKE256 (SHA-3 family), not SHA-2
([FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) §4.1;
[FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) §3.7; both accessed 2026-12-05). This matters
below: MCU SHA-2 accelerators do not help the lattice schemes (inference).

## 2. CNSA 2.0 requirements that bind us

The NSA FAQ PDF returned HTTP 403 to our fetcher. Quotes below come from search snippets of that PDF and from
secondary pages that quote it. See "Weak evidence".

| Function | CNSA 2.0 | Source |
|---|---|---|
| Symmetric | AES with 256-bit keys, all classification levels | [NSA CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |
| Hash | SHA-384 or SHA-512, all levels | same |
| KEM | ML-KEM-1024, all levels | same; [postquantum.com summary of FAQ v2.1](https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/) |
| Signature | ML-DSA-87, all levels | same |
| Firmware signing | LMS or XMSS; "SHA-256/192 recommended" for LMS; "Only single-tree LMS and XMSS" | same two |

All rows accessed 2026-12-05. The FAQ in the search results is labelled "December 2024 Ver. 2.1".

**Timelines** (from the [postquantum.com summary](https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/),
accessed 2026-12-05):

- Software/firmware signing: "support and prefer CNSA 2.0 by 2025, exclusively use by 2030."
- Traditional networking equipment: "support and prefer by 2026, exclusively use by 2030."
- Operating systems: "support and prefer by 2027, exclusively use by 2033."
- Custom applications and legacy equipment: "update or replace by 2033."

A Meshtastic-based radio is closest to "custom application" or "networking equipment" (inference). Either way the
"prefer" date has passed or is now.

**Hybrid with P-384.**

- The FAQ, as quoted by Entrust, says NSA "has confidence in CNSA 2.0 algorithms and will not require NSS developers
  to use hybrid certified products for security purposes"
  ([Entrust](https://www.entrust.com/blog/2024/05/nsa-announces-update-to-commercial-national-security-algorithm-suite-2-0-and-quantum-computing-faq),
  accessed 2026-12-05; page returned 403 to direct fetch, text via search snippet). Hybrid is not required. It is not
  forbidden by that sentence.
- NSA's own IPsec profile allows exactly our pattern. IKE_SA_INIT "can use ... 384-bit random ECP group". Then "The
  additional key exchange performed in IKE_INTERMEDIATE MUST be ML-KEM-1024"
  ([draft-guthrie-cnsa2-ipsec-profile-02](https://datatracker.ietf.org/doc/html/draft-guthrie-cnsa2-ipsec-profile-02),
  NSA authors, 2026-02-19, accessed 2026-12-05).
- NSA's own TLS 1.3 profile does **not** allow the hybrid group. "Any algorithm other than ML-KEM-1024 offered by the
  client MUST NOT be accepted by a CNSA TLS server", with ML-KEM-1024 at codepoint 0x0202
  ([draft-becker-cnsa2-tls-profile-06](https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-06.html),
  2026-10-30, accessed 2026-12-05). It also requires SHA-384 in HKDF and AES-256-GCM (same source).

Reading (inference): P-384 + ML-KEM-1024 is acceptable where NSA itself specifies it (IPsec). The quantum-safe part
is the ML-KEM-1024 share. A custom LoRa protocol has no NSA profile, so the owner's hybrid ruling is a design choice
NSA tolerates, not one it demands. The KDF must combine both secrets with SHA-384, so the session is no weaker than
ML-KEM-1024 alone.

## 3. Cortex-M4 cost (pqm4)

Source: [pqm4 benchmarks.md](https://github.com/mupq/pqm4/blob/master/benchmarks.md) (accessed 2026-12-05). The
[pqm4 README](https://github.com/mupq/pqm4) (accessed 2026-12-05) says the default board is the Nucleo-L4R5ZI and "All
cycle counts were obtained at 24MHz to avoid wait cycles". Code size counts only scheme code and excludes "common code
like hashing" (same source). Times are cycles ÷ clock (inference). Real 64 MHz parts with flash wait states will be
somewhat slower (inference).

### ML-KEM-1024 (target)

| Impl | KeyGen cycles | Encaps | Decaps | Stack KG/Enc/Dec (B) | Code (B) | ms @64 MHz (KG/Enc/Dec) | ms @168 MHz |
|---|---|---|---|---|---|---|---|
| clean | 1,536,343 | 1,708,071 | 2,020,327 | 15,128 / 18,776 / 20,352 | 6,160 | 24.0 / 26.7 / 31.6 | 9.1 / 10.2 / 12.0 |
| m4fspeed | 1,018,976 | 1,031,565 | 1,094,008 | 6,436 / 7,500 / 7,484 | 16,916 | 15.9 / 16.1 / 17.1 | 6.1 / 6.1 / 6.5 |
| m4fstack | 1,020,202 | 1,037,953 | 1,100,982 | 3,332 / 3,372 / 3,356 | 14,016 | 15.9 / 16.2 / 17.2 | 6.1 / 6.2 / 6.6 |

Reference only, not target: ML-KEM-768 m4fspeed is 642,096 / 658,754 / 707,827 cycles (10.0 / 10.3 / 11.1 ms at
64 MHz) (same source).

### ML-DSA-87 (target)

| Impl | KeyGen cycles | Sign (avg) | Verify | Stack KG/Sign/Verify (B) | Code (B) | ms @64 MHz (KG/Sign/Vfy) | ms @168 MHz |
|---|---|---|---|---|---|---|---|
| clean | 5,341,863 | 15,579,513 | 5,610,203 | 97,696 / 122,740 / 92,948 | 8,036 | 83.5 / 243.4 / 87.7 | 31.8 / 92.7 / 33.4 |
| m4f | 4,275,859 | 7,947,380 | 4,193,104 | 97,688 / 107,892 / 12,060 | 19,500 | 66.8 / 124.2 / 65.5 | 25.5 / 47.3 / 25.0 |
| m4fstack | 5,820,537 | 33,357,899 | 9,911,514 | 4,408 / 8,144 / 2,720 | 24,516 | 90.9 / 521.2 / 154.9 | 34.6 / 198.6 / 59.0 |

Reference only, not target: ML-DSA-65 m4f is 2,516,006 / 6,193,171 / 2,415,944 cycles (same source).

Signing time is an average. ML-DSA signing uses rejection sampling, so single signatures vary widely. On RP2040 the
coefficient of variation was "66.0 to 73.5%"
([Chhetri et al., arXiv 2603.19340](https://arxiv.org/abs/2603.19340), accessed 2026-12-05).

Cross-check: wolfSSL on an STM32F439 (Cortex-M4, 168 MHz) gives ML-KEM-1024 10.7 / 10.8 / 13.1 ms and ML-DSA-87
58.2 / 125.5 / 62.7 ms, noting ML-DSA "was not using assembly optimizations"
([wolfSSL, 2025](https://www.wolfssl.com/updated-post-quantum-benchmarks-for-ml-kem-and-ml-dsa-on-stm32/), accessed
2026-12-05).

### Low-stack ML-DSA

- The m4fstack row above is the practical choice for 256 KB parts. It signs in 8,144 B of stack, at about 4x the
  cycles of m4f (pqm4, above).
- Bos, Renes and Sprenkels (NXP), "Dilithium for Memory Constrained Devices", AFRICACRYPT 2022: "less than 7 KiB" for
  keygen and signing and "less than 3 KiB of memory for signature verification" for the recommended parameter set,
  against "50 – 100 KiB" for earlier pqm4 code ([ePrint 2022/323](https://eprint.iacr.org/2022/323), accessed
  2026-12-05). The abstract does not name the Dilithium5 figure.
- Greconici, Kannwischer and Sprenkels, "Compact Dilithium Implementations on Cortex-M3 and Cortex-M4", TCHES 2021.
  Their smallest Dilithium3 "uses less than 12kB", and they state "there is no optimal way to achieve the best speed
  and lowest stack consumption at the same time" ([ePrint 2020/1278](https://eprint.iacr.org/2020/1278), accessed
  2026-12-05).

## 4. ESP32 family and P-384 numbers

### Lattice schemes on ESP32-class chips

| Chip, clock | Library | Result | Source |
|---|---|---|---|
| ESP32-PICO-V3-02 (LX6), 240 MHz | community ML-KEM | ML-KEM-1024 KG 9.51, Enc 11.00, Dec 13.24 ms; heap 15.3 / 18.9 / 20.4 KB; ~11 KB flash per parameter set | [fips203-mlkem-esp32](https://github.com/samettonyali29/fips203-mlkem-esp32) |
| ESP32 DevKitC (LX6), 240 MHz | wolfSSL | Full TLS 1.3 handshake, ML-KEM-1024 + ML-DSA-87: 192.8 ms median. ML-KEM-1024 + ECDSA P-256: 131.5 ms | [Gillot et al., arXiv 2610.27766](https://arxiv.org/html/2610.27766) |
| RP2350 (M33), 150 MHz | wolfSSL | Same handshake, ML-KEM-1024 + ML-DSA-87: 162.8 ms | same |
| RP2040 (M0+), 125 MHz | wolfSSL | ML-KEM-1024 + ML-DSA-87 handshake: out of memory | same |
| RP2040 (M0+), 125 MHz | PQClean ref C | ML-KEM-1024 25.18 / 28.10 / 32.45 ms. ML-DSA-87 KG 114.3, sign mean 355.2 (p99 1124.5), verify 120.2 ms | [Chhetri et al., arXiv 2603.19340v6](https://arxiv.org/html/2603.19340v6) |
| ESP32-C6 (RISC-V), 160 MHz | liboqs 0.14.0 | ML-KEM-1024 262.6 / 264.3 / 309.8 ms. ML-DSA-87 1232.9 / 1735.7 / 1184.8 ms. Image grew 156,204 B to 409,060 B with ML-DSA enabled | [Karcz et al., PLOS ONE 2026](https://pmc.ncbi.nlm.nih.gov/articles/PMC13485069/) |

All accessed 2026-12-05. We found no published primitive-level ML-DSA-87 timing for ESP32 or ESP32-S3. The ESP32-C6
liboqs numbers are about 40x the cycle counts of pqm4 clean (inference: 262.6 ms × 160 MHz ≈ 42 M cycles vs 1.5 M).
Treat them as a poor build, not a chip limit (inference).

### ESP32 hardware accelerators

- ESP32-S3 lists SHA (FIPS 180-4, including SHA-384), AES, RSA, HMAC and RSA digital-signature accelerators. It lists no
  ECC accelerator and no SHA-3 ([ESP32-S3 datasheet](https://documentation.espressif.com/esp32-s3_datasheet_en.pdf),
  accessed 2026-12-05).
- The RSA block does "Large-number modular multiplication, up to 4096 bits" (same source). Libraries use it to speed
  up P-384 bignum math (see Oryx "Hardware" column below).
- The esp-hal ECC peripheral supports only "P-192 and P-256" and exists on ESP32-C2/C6
  ([esp-hal ecc.rs](https://docs.rs/esp-hal/1.0.0/src/esp_hal/ecc.rs.html), accessed 2026-12-05, via search snippet).
- ESP-IDF mbedTLS exposes `CONFIG_MBEDTLS_HARDWARE_SHA/AES/MPI/ECC` but names no ML-KEM or ML-DSA support
  ([ESP-IDF v6.1.1 mbedTLS](https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/protocols/mbedtls.html),
  accessed 2026-12-05).

### P-384 ECDH (one operation; a full exchange is keygen + shared secret)

| Chip, clock | Library | KeyGen | Shared secret | Source |
|---|---|---|---|---|
| ESP32 (LX6) 240 MHz | CycloneCRYPTO 2.5.0, SW / HW | 191 / 121 ms | 190 / 121 ms | [Oryx ESP32](http://www.oryx-embedded.com/benchmark/espressif/crypto-esp32.html) |
| ESP32-S3 (LX7) 240 MHz | same, SW / HW | 166 / 127 ms | 166 / 127 ms | [Oryx ESP32-S3](http://www.oryx-embedded.com/benchmark/espressif/crypto-esp32-s3.html) |
| STM32L4A6 (M4) 80 MHz | same, SW | 355.9 ms | 355.5 ms | [Oryx STM32L4](http://www.oryx-embedded.com/benchmark/st/crypto-stm32l4.html) |
| STM32WL55 (M4) 48 MHz | same, SW / HW | 547.2 / 314.8 ms | 546.3 / 314 ms | [Oryx STM32WL](http://www.oryx-embedded.com/benchmark/st/crypto-stm32wl.html) |
| Kinetis K66 (M4) 168 MHz | SEGGER emCrypt | n/a | 477.45 ms per side | [SEGGER](https://www.segger.com/products/security-iot/emcrypt/technology/benchmarks/ecdh-key-agreement/) |

All accessed 2026-12-05. ECDSA P-384 on ESP32-S3 is 191 ms sign / 177 ms verify in software, 134 / 122 ms with
hardware ([Oryx ESP32-S3](http://www.oryx-embedded.com/benchmark/espressif/crypto-esp32-s3.html), accessed 2026-12-05).
For scale, wolfSSL's ESP-IDF sample log shows P-256 ECDHE agree at 304 ms at 240 MHz
([wolfSSL ESP-IDF benchmark example](https://components.espressif.com/components/wolfssl/wolfssl/versions/5.8.2~1/examples/wolfssl_benchmark?language=en),
accessed 2026-12-05). So library choice moves EC cost by about 2x (inference).

**nRF52840.** We found no published P-384 timing. Scaling the STM32L4 software number by clock gives
355.5 ms × 80/64 ≈ 444 ms per operation. The STM32WL gives ≈ 410 ms (inference). One hybrid side (P-384 keygen +
shared secret) is then about 0.8-0.9 s in software (inference).
The CryptoCell-310 runtime library lists secp384r1 among its ECDH/ECDSA curves
([nrf_cc3xx_mbedcrypto docs, NCS 2.3.0](https://developer.nordicsemi.com/nRF_Connect_SDK/doc-legacy/2.3.0/nrfxlib/crypto/doc/nrf_cc310_mbedcrypto.html),
accessed 2026-12-05, via search snippet). One DevZone user saw an ECDH (curve not stated) take 1500 ms with mbedTLS
and 18 ms with CC310 ([DevZone 77987](https://devzone.nordicsemi.com/f/nordic-q-a/77987/mbedtls-ecdh-is-too-slow-about-1500ms),
accessed 2026-12-05, via search snippet). Meshtastic already links cc310. A merged PR overrides
`CRYS_ECPKI_GetEcDomain` "to return only secp256r1", saving "~7.4 KB" of curve tables
([meshtastic/firmware #11873](https://github.com/meshtastic/firmware/pull/11873), accessed 2026-12-05). Adding P-384
back costs part of that 7.4 KB (inference).

## 5. What fits on Meshtastic boards

| Board | MCU | RAM | Flash | Source |
|---|---|---|---|---|
| Heltec WiFi LoRa 32 V3 | ESP32-S3FN8, LX7 | 512 KB SRAM, no PSRAM | 8 MB | [Heltec](https://heltec.org/project/wifi-lora-32-v3/) |
| LilyGO T-Beam v1.x | ESP32 (LX6) | 520 KB SRAM + 8 MB PSRAM | 4 MB | [manuals.plus T-Beam V1.2](https://manuals.plus/asin/B0CZ6VD25C) (sources conflict) |
| B&Q Station G2 (discontinued) | ESP32-S3 | + 8 MB PSRAM | 16 MB | [Meshtastic docs](https://meshtastic.org/docs/hardware/devices/b-and-q-consulting/station-series/?station-series=g2) |
| RAK4631 | nRF52840, M4F 64 MHz | 256 KB | 1 MB | [RAK](https://docs.rakwireless.com/product-categories/wisblock/rak4631/datasheet/), [Nordic](https://www.nordicsemi.com/Products/nRF52840) |
| Seeed T1000-E | nRF52840 | 256 KB | 1 MB | [RIOT board doc](https://doc.riot-os.org/boards/seeedstudio-sensecap-t1000e) |
| Seeed XIAO nRF52840 | nRF52840 | 256 KB | 1 MB | (inference from chip; board page not checked) |
| RAK11310 | RP2040, 2x M0+ 133 MHz | 264 KB (vendor says 246) | not stated | [CNX](https://www.cnx-software.com/2021/10/11/rak-introduces-raspberry-pi-rp2040-based-lorawan-core-more-wisblock-modules/) |

All accessed 2026-12-05. ESP32 SRAM of 520 KB is general knowledge, not from a fetched page (see Weak evidence).

### nRF52840 flash, with arithmetic

- In Sep 2026 the rak4631 image was 748,088 B, over its 746,000 B CI budget, and the budget was raised to 752,000 B.
  The PR says the real limit is "the `0xEA000` warm-region guard", against which the image "ends at `0xDCA38`"
  ([meshtastic/firmware #11866](https://github.com/meshtastic/firmware/pull/11866), accessed 2026-12-05).
- 0xDCA38 − 748,088 = 0x26000. So the app starts at 0x26000, after the SoftDevice (inference).
  Usable app space = 0xEA000 − 0x26000 = 802,816 B (inference).
- Headroom then = 0xEA000 − 0xDCA38 = 54,728 B. The PR itself says "47 KB" (inference vs source; we use 47 KB to be
  safe).
- PR #11873 (merged 2026-09-17) reported a local build of "flash 711,700 B, RAM 96,628 B", which would leave
  802,816 − 711,700 = 91,116 B (inference). This was a local estimate "to be confirmed by the CI size report"
  ([#11873](https://github.com/meshtastic/firmware/pull/11873), accessed 2026-12-05).
- Above 0xEA000 sit a 12 KB warm-node ring and a 28 KB LittleFS
  ([firmware copilot-instructions.md](https://github.com/meshtastic/firmware/blob/develop/.github/copilot-instructions.md),
  accessed 2026-12-05).

Code we would add (pqm4 scheme code only, plus our estimates, all inference):

| Piece | Low-stack choice | Small choice |
|---|---|---|
| ML-KEM-1024 | 14,016 (m4fstack) | 6,160 (clean) |
| ML-DSA-87 | 24,516 (m4fstack) | 8,036 (clean, but 93-123 KB stack) |
| Keccak/SHAKE (not counted by pqm4) | ~3-5 KB (inference) | same |
| P-384 tables in cc310 | ≤7.4 KB (inference from #11873) | same |
| SHA-384 + HKDF | ~2-4 KB (inference) | same |
| **Total** | **~51-55 KB** | not usable (stack) |

Result (inference): with the low-stack code, the suite fits only if the post-#11873 headroom (~91 KB) is real. It
does not fit in 47 KB without cutting something else. A verify-only ML-DSA build drops signing code and uses 2,720 B
of stack. That is a fallback for nRF52 nodes that only check signatures (inference). The ESP32-C6 study shows a
general library (liboqs) costing about 161 KB of image for ML-DSA alone
([Karcz et al.](https://pmc.ncbi.nlm.nih.gov/articles/PMC13485069/), accessed 2026-12-05). That rules out liboqs on
nRF52 (inference).

### nRF52840 RAM, with arithmetic

- Static RAM was 98,892 B ([#11866](https://github.com/meshtastic/firmware/pull/11866)) and 96,628 B after #11873
  ([#11873](https://github.com/meshtastic/firmware/pull/11873)); both accessed 2026-12-05.
- 256 KB = 262,144 B. Minus ~97 KB static leaves ~165 KB for heap, task stacks and SoftDevice runtime (inference;
  SoftDevice share not measured).
- Peak need with m4fstack (inference): ML-DSA-87 sign stack 8,144 + sk expanded 4,896 + signature 4,627 + message
  buffer ≈ 18 KB. One hybrid side: ML-KEM ek 1,568 + ct 1,568 + dk 3,168 + stack 3,372 ≈ 10 KB.
- Result: fits, but needs a dedicated crypto task with ~12-16 KB stack, not the default loop stack (inference).
  The m4f/clean ML-DSA builds (93-123 KB stack) do not fit with Meshtastic running (inference).

### ESP32 / ESP32-S3

- 8-16 MB flash and 512 KB SRAM leave large margins for any library above, including faster builds (inference).
  Gillot et al. ran a full ML-KEM-1024 + ML-DSA-87 TLS handshake on a stock ESP32 without OOM
  ([arXiv 2610.27766](https://arxiv.org/html/2610.27766), accessed 2026-12-05).
- No ESP32-optimised lattice code was found. Expect cycle counts near pqm4 "clean" or worse. P-384 costs 121-191 ms
  per operation (sources above).

### RP2040 (RAK11310)

- Primitives fit in 264 KB SRAM (Chhetri et al. ran ML-DSA-87; see §4). wolfSSL TLS with ML-KEM-1024 + ML-DSA-87 ran
  out of memory on the Pico W ([Gillot et al.](https://arxiv.org/html/2610.27766), accessed 2026-12-05). Treat RP2040
  as marginal (inference).

### Peer key storage vs node DB

- Today each node stores a 32-byte Curve25519 public key. The warm tier keeps "a 40 B {num, last_heard, public_key}
  record" per node. nRF52840 and generic ESP32 hold 120 hot nodes "to fit the 28 KB LittleFS". ESP32-S3 holds 100-250
  ([copilot-instructions.md](https://github.com/meshtastic/firmware/blob/develop/.github/copilot-instructions.md),
  accessed 2026-12-05). Meshtastic 2.8 records shrank "from 196 bytes to 112"
  ([NodakMesh, 2026-10-23](https://nodakmesh.org/blog/meshtastic-2-8-whats-new), accessed 2026-12-05).
- Per peer under our suite: 1,568 (ML-KEM ek) + 2,592 (ML-DSA pk) + 97 (P-384) = 4,257 B (inference from §1).
- 28 KB LittleFS ÷ 4,257 B ≈ 6.7 peers, with nothing else stored (inference).
- 120 hot nodes × 4,257 B = 510,840 B (inference). That is more than half the nRF52840's flash. It is about 133x
  today's 32 B per node.
- Result (inference): nRF52 nodes cannot store full PQ keys for the node DB. Options for pack 05: store a 48-byte
  SHA-384 fingerprint per peer and fetch full keys on demand; keep full keys only for a few favourites; use ephemeral
  ML-KEM keys per session so only the ML-DSA key needs a long-term home. ESP32-S3 boards with 8-16 MB flash can hold
  full keys for hundreds of peers (inference).

### Airtime hint for pack 03/05

A full hybrid exchange moves 1,665 B each way plus a 4,627 B signature (§1). At an assumed ~200 B of usable payload
per LoRa packet, that is 9 + 9 + 24 = 42 packets per authenticated handshake (inference; the real payload size is in
pack 01).

## 6. Energy

- Gillot et al. give handshake efficiency on ESP32: 43.7 iterations per joule for ML-KEM-1024 + ML-DSA-87, and 51.1
  for ML-KEM-1024 + ECDSA P-256 ([arXiv 2610.27766](https://arxiv.org/html/2610.27766), accessed 2026-12-05). That is
  about 22.9 mJ and 19.6 mJ per handshake (inference: 1 / rate).
- Karcz et al. state "energy consumption was not directly measured"
  ([PLOS ONE](https://pmc.ncbi.nlm.nih.gov/articles/PMC13485069/), accessed 2026-12-05).
- We found no µJ-per-operation figures for ML-KEM-1024 or ML-DSA-87 on nRF52840.

## Weak evidence

- **NSA primary documents not fetched.** Both NSA PDFs (CNSA 2.0 FAQ and algorithms CSA) returned HTTP 403. Algorithm
  table, LMS "SHA-256/192 recommended", and hybrid wording come from search snippets, Entrust and postquantum.com. The
  hybrid sentence is from the May 2024 FAQ as quoted by Entrust; v2.1 wording is unconfirmed.
- **Hybrid status is profile-specific.** NSA's IPsec draft allows ECP-384 + ML-KEM-1024. NSA's TLS draft forbids
  anything but pure ML-KEM-1024. Both are Internet-Drafts, not final.
- **No nRF52840 measurements** for ML-KEM-1024, ML-DSA-87 or P-384. All nRF52840 times are pqm4 cycles or STM32 numbers
  scaled by clock. pqm4 measured at 24 MHz with no wait states; 64 MHz will be slower by an unmeasured margin.
- **CC310 P-384 speed unknown.** Support is from Nordic docs via search snippet. The 18 ms CC310 ECDH figure has no
  stated curve.
- **No ESP32-S3 lattice benchmarks.** The ESP32 ML-KEM-1024 numbers come from one community repo. ESP32 ML-DSA-87 is
  only visible inside a TLS handshake time.
- **ESP32-C6 liboqs numbers look 40x slow** against pqm4 clean. They may reflect build settings.
- **Meshtastic headroom figures conflict.** The PR says 47 KB; our subtraction gives 54,728 B. The 711,700 B
  post-#11873 figure is a local build and was not CI-confirmed on the page. The 0x26000 app start is inferred.
- **Code-size totals** for Keccak, SHA-384/HKDF and P-384 tables are our estimates.
- **Board specs.** T-Beam flash/PSRAM split conflicts between sources. RAK11310 flash size was not found. XIAO
  nRF52840 and ESP32 (LX6) 520 KB SRAM were not checked on a fetched page.
- **Rejection-sampling variance**: ML-DSA sign times are means. p99 on RP2040 was 3.2x the mean.
- **2026-dated papers** (Gillot, Karcz, Chhetri) are recent and not independently replicated.
