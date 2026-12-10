# S7: Re-check of the V0 facts this packet uses

Done first, before packs S1–S6, as the packet asks. Each fact below is one that packs S1–S6 build on. I re-read it in
a primary source (firmware source at the pinned commit, the protobuf definitions, FIPS 203/204, the Semtech datasheet,
eCFR, IETF datatracker), not in V0's own text. All sources accessed 2026-12-05.

Pins, same as V0 so the line numbers can be compared: firmware `meshtastic/firmware` @ `3a08426db042ed1f31faa9ae92540f1f3c3af59d`
(**FW**), protobufs `meshtastic/protobufs` @ `1a7bec10a13b7a1d86fd888eda5f211f9cc77bde` (**PB**). I fetched the files
raw from `raw.githubusercontent.com` at those commits and grepped them; both commits resolve.

Verdicts: **CONFIRMED** = the source says what V0 says. **CORRECTED** = V0 was wrong or incomplete in a way that changes
a number or a wording that this packet uses; the correction is given.

## 1. Frame and byte budget

| # | V0 fact (SUMMARY / pack) | Verdict | Primary source and what it says |
|---|---|---|---|
| 1.1 | LoRa frame max 255 B | CONFIRMED | `#define MAX_LORA_PAYLOAD_LEN 255` ([FW RadioInterface.h L21](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L21)) |
| 1.2 | Cleartext Meshtastic header 16 B | CONFIRMED | `#define MESHTASTIC_HEADER_LENGTH 16`; `PacketHeader` = to(4) from(4) id(4) flags(1) channel(1) next_hop(1) relay_node(1) ([FW RadioInterface.h L22, L35-L56](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L22)) |
| 1.3 | At most 239 B of encoded `Data` on an AES-CTR channel | CONFIRMED | `if (numbytes + MESHTASTIC_HEADER_LENGTH > MAX_LORA_PAYLOAD_LEN) return TOO_LARGE` in `perhapsEncode` ([FW Router.cpp ~L1381](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Router.cpp#L1381)); `MAX_RADIO_PAYLOAD_LEN = 255 - 16` ([FW RadioInterface.h L74](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L74)) |
| 1.4 | PKI DM and AES-CCM channel each cost 12 B more (227 B) | CONFIRMED | `MESHTASTIC_PKC_OVERHEAD 12`, `MESHTASTIC_AEAD_OVERHEAD 12`, both checked in `perhapsEncode` before encrypting ([FW RadioInterface.h L23-L24](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L23), Router.cpp ~L1410, ~L1441) |
| 1.5 | No over-the-air fragmentation; oversize packets refused | CONFIRMED, with a note | `TOO_LARGE` is returned at four places in Router.cpp (L703, L719, L1382, L1414/L1443). A `ChunkedPayload` message (payload_id, chunk_count, chunk_index, payload_chunk ≤ 228 B) and `resend_chunks` exist in [PB mesh.proto L3931](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/mesh.proto#L3931) and [mesh.options L151](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/mesh.options#L151); `Router.cpp` does not reference it. The note: the schema already has a chunk message with a 228 B chunk, which is the same 228 V0 computed. Our fragment header could reuse its field names. |
| 1.6 | ~228 application bytes per fragment (239 − 7 protobuf − 4 fragment header) | **CORRECTED (small)** | `Data.portnum` is field 1 (varint), `payload` field 2, `bitfield` field 9 ([PB mesh.proto L1289-L1294](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/mesh.proto#L1289)). The 7 B holds only for portnum < 128. A private application must use portnum ≥ 256 (`PRIVATE_APP = 256`, [PB portnums.proto L296](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/portnums.proto#L296)); a 2-byte varint makes the overhead 8 B and the payload **227 B**. A separate cap applies too: `Data.payload max_size:233` ([PB mesh.options L24](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/mesh.options#L24)), which 227 + 4 = 231 respects. **This packet uses 227 B.** It changes no V0 fragment count used here: ⌈4627/227⌉ = ⌈4627/228⌉ = 21. |

## 2. PHY parameters and airtime

| # | V0 fact | Verdict | Source |
|---|---|---|---|
| 2.1 | Preamble 16 symbols, CRC on, explicit header | CONFIRMED | `uint16_t preambleLength = 16` ([FW RadioInterface.h L112](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L112)); `lora.setCRC(RADIOLIB_SX126X_LORA_CRC_ON)` ([FW SX126xInterface.cpp L254](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/SX126xInterface.cpp#L254)) |
| 2.2 | LDRO on when Tsym ≥ 16 ms | CONFIRMED | "We use auto LDRO, meaning it is enabled if the symbol time is >= 16msec" ([FW RadioLibInterface.h L130](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioLibInterface.h#L130)); datasheet: "above 16.38 ms" (SX1261/2 §6.1.1). Only LONG_MODERATE and LONG_SLOW are affected; both thresholds give the same result for the ten presets. |
| 2.3 | Preset SF/BW/CR (SHORT_TURBO 7/500/4/5 … LONG_FAST 11/250/4/5 … LONG_TURBO 11/500/4/8, LONG_MODERATE 11/125/4/8, LONG_SLOW 12/125/4/8) | CONFIRMED (all ten) | `modemPresetToParams` lives in [FW MeshRadio.h L215-L299](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/MeshRadio.h#L215), not in RadioInterface.cpp as V0's link says (link CORRECTED, values unchanged). The data rates on the [Meshtastic radio-settings page](https://meshtastic.org/docs/overview/radio-settings/) (21.88 … 1.07 … 0.34 kbps) match `tools/airtime.py` Table 3.1 to the printed digit. |
| 2.4 | US: 902–928 MHz, one fixed channel, 100% duty, default LONG_FAST, all ten presets allowed | CONFIRMED | `RDEF(US, 902.0f, 928.0f, 100, 30, false, false, PROFILE_STD, PRESET(LONG_FAST), 0)` and `PRESETS_STD` lists all ten ([FW RadioInterface.cpp L44-L47, L123](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L123)). The 30 is a 30 dBm power cap. |
| 2.5 | Semtech ToA formula as coded in `tools/airtime.py` | CONFIRMED | SX1261/2 datasheet Rev 1.2 §6.1.4: N_bit_CRC = 16, N_symbol_header = 20 explicit, CR 1..4 for 4/5..4/8; for SF7–12, ceil((8·PL + 16·CRC − 4·SF + 8 + 20·H) / (4·(SF − 2·LDRO)))·(CR+4) + Npreamble + 4.25 + 8 ([datasheet](https://cdn.sparkfun.com/assets/6/b/5/1/4/SX1262_datasheet.pdf); the equations are images, I read the variable list and recoded from it). 8 + 20 = 28, so it is the same expression V0 coded. An independent re-implementation gives 2156.5 ms (LONG_FAST, 255 B), 102.0 ms (SHORT_TURBO), 14295.0 ms (LONG_SLOW), identical to Table 3.1. |
| 2.6 | One ML-DSA-87 signature = 21 fragments, 44 s on LONG_FAST | CONFIRMED | Recomputed with 227 B fragments: 21 fragments, 44.1 s. |
| 2.7 | Full 255 B frame: 2.16 s LONG_FAST, 0.10 s SHORT_TURBO | CONFIRMED | As 2.5. |
| 2.8 | SX1262 draws 118 mA at +22 dBm | CONFIRMED | Datasheet Table 3-6 "Power Consumption in Transmit Mode": +22 dBm, 118 mA; also Table 4-4 (same PDF). |
| 2.9 | Channel-utilisation gates 25% (polite) and 40% | CONFIRMED | `max_channel_util_percent = 40; polite_channel_util_percent = 25` ([FW airtime.h L250-L251](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/airtime.h#L250)) |
| 2.10 | Stock firmware drops a frame that fails the LoRa CRC and logs it with SNR/RSSI | CONFIRMED | `if (state != RADIOLIB_ERR_NONE) { LOG_ERROR("Ignore rx packet, error=%d (maybe id=… rxSNR=%g rxRSSI=%i …)"); rxBad++; …}` ([FW RadioLibInterface.cpp ~L975](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioLibInterface.cpp#L975)). V0 linked `master` for this file; the pinned link is given here. |

## 3. Crypto today

| # | V0 fact | Verdict | Source |
|---|---|---|---|
| 3.1 | Channel crypto is AES-CTR (128 or 256 by PSK length), no MAC | CONFIRMED | `CTR<AES128>` / `CTR<AES256>` in `encryptAESCtr` ([FW CryptoEngine.cpp L654-L668](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/CryptoEngine.cpp#L654)); the file's own comment: "channel crypto is AES-CTR with no MAC" (L114). |
| 3.2 | PKI DMs: AES-256-CCM with an 8-byte tag, no AAD | CONFIRMED | `aes_ccm_ae(shared_key, 32, nonce, 8, bytes, numBytes, nullptr, 0, bytesOut, auth)` ([FW CryptoEngine.cpp L315](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/CryptoEngine.cpp#L315)) |
| 3.3 | XEdDSA packet signing (64 B) in 2.8 | CONFIRMED | `CryptoEngine::xeddsa_sign` (L182); `Data.xeddsa_signature max_size:64` ([PB mesh.options L26](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/mesh.options#L26)). Release-line attribution (2.8 alpha only) is V0's tag grep; not repeated here. |
| 3.4 | Nothing post-quantum in the firmware | CONFIRMED (absence) | No ML-KEM, Kyber, ML-DSA or Dilithium identifier in CryptoEngine.cpp at the pin (grep). |

## 4. Object sizes and the CNSA 2.0 suite

| # | V0 fact | Verdict | Source |
|---|---|---|---|
| 4.1 | ML-DSA-87: pk 2592 B, sig 4627 B (sk 4896 B) | CONFIRMED | [FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) Table 2 |
| 4.2 | ML-KEM-1024: ek 1568 B, ct 1568 B, shared secret 32 B | CONFIRMED | [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) Table 3 |
| 4.3 | Hybrid P-384 + ML-KEM-1024 share 1665 B each way; the draft is RFC 10024 | CONFIRMED | Datatracker shows `draft-ietf-tls-ecdhe-mlkem` state "RFC Published" and links rfc10024 ([datatracker](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)). 1665 = 97 (SEC1 uncompressed P-384) + 1568. |
| 4.4 | CNSA 2.0 = ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512 (+ LMS/XMSS) | CONFIRMED | "ML-DSA-87 and ML-KEM-1024 together with SHA-384, SHA-512, AES-256, LMS, …" ([draft-becker-cnsa2-tls-profile-06 §3](https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-06.txt)); the NSA advisory PDF itself again returned an HTML block page to `curl`, so this rests on the IETF profile (same Weak evidence as V0). |
| 4.5 | The packet's phrase "CNSA 2.0: P-384 + ML-KEM-1024" | **CORRECTED (wording)** | P-384 is a CNSA **1.0** algorithm; CNSA 2.0 lists ML-KEM-1024 alone, and the draft TLS profile says "Any algorithm other than ML-KEM-1024 offered by the client MUST NOT be selected" (same draft, §5). V0 fact 8 already said this. The hybrid is Ron's ruling (2026-12-04), stricter than CNSA 2.0; packs here call it "the owner's suite", not "CNSA 2.0". |

## 5. US Part 15 rule (used by S6's no-ham alternative)

| # | V0 fact | Verdict | Source |
|---|---|---|---|
| 5.1 | 15.247: digital modulation needs ≥ 500 kHz 6 dB bandwidth; no duty-cycle limit; 1 W conducted; 8 dBm/3 kHz PSD | CONFIRMED | §15.247(a)(2), (b)(3), (e) ([eCFR API, version 2026-12-01](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-A/part-15/subpart-C/subject-group-ECFR2f2e5828339709e/section-15.247)). No duty-cycle limit appears in the section text for digital modulation. |

## 6. What changes downstream

- Fragment payload is **227 B** in every split pack (`tools/split.py` constant `FRAG_APP = 227`). No V0 table moves by
  more than one fragment; the signature stays at 21.
- Wording: "owner's suite (P-384 + ML-KEM-1024 hybrid, ML-DSA-87, AES-256, SHA-384)", not "CNSA 2.0", where P-384 is
  included.
- Not re-checked because nothing in this packet uses them: V0's prices, the CVE list, the pqm4 cycle counts, the
  nRF52840 flash headroom, the retransmission timer, the Hackaday article, the arXiv energy figure.

## Weak evidence

- The datasheet's ToA equations are images; I matched the variable definitions and the two derived numbers, not the
  typeset equation.
- The NSA CNSA 2.0 advisory could not be fetched directly (HTML block page); the algorithm list comes from the IETF
  draft TLS profile written by NSA authors.
- Line numbers marked "~" were found by grep in the raw file at the pin; they may be off by one or two in GitHub's view.
