# Pack 01: Meshtastic as it is today (December 2026)

Scope: Meshtastic crypto, packet format, routing, modem presets and airtime, US/EU airtime rules, firmware layout, and
known security issues. Region of interest: US 902-928 MHz, license-free (not ham) mode.

Source pinning. Firmware source quotes come from the `develop` branch at commit `3a08426d` (5 Dec 2026), abbreviated
**FW@3a08426**. Protobuf quotes come from `meshtastic/protobufs` master at commit `1a7bec10`, abbreviated **PB@1a7bec1**.
Where a feature exists only in the 2.8 alpha line, the text says so. All links accessed 2026-12-05.

## 0. Versions

| Line | Latest tag | Date | Status |
|---|---|---|---|
| 2.8.x | v2.8.3.65961e2 | 2026-11-30 | Alpha (pre-release) |
| 2.7.x | v2.7.26.54e0d8d | 2026-06-24 | Beta; GitHub "latest" release |
| develop | version.properties says 2.8.4 | 2026-12-05 | unreleased |

Sources: ([firmware releases API](https://api.github.com/repos/meshtastic/firmware/releases), accessed 2026-12-05),
([v2.8.3 release](https://github.com/meshtastic/firmware/releases/tag/v2.8.3.65961e2), accessed 2026-12-05),
([v2.7.26 release](https://github.com/meshtastic/firmware/releases/tag/v2.7.26.54e0d8d), accessed 2026-12-05),
([version.properties](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/version.properties), accessed 2026-12-05).

Feature milestones: 2.5.0 (tag 2024-09-11) added PKI DMs; 2.6.0 (2025-03-11) added next-hop routing; 2.7.0
(2025-06-27) added the KeyVerification module; 2.8.0 (tags 2026-08-30 and 2026-09-01, both alpha) added XEdDSA signing
and node number = CRC32(public key); 2.8.1 (2026-10-01) added AES-CCM channels and ack proofs. I checked the crypto
items by grepping `CryptoEngine.cpp` at each tag: no `xeddsa` before 2.8.0, no `encryptPacketCCM` before 2.8.1
([CryptoEngine.cpp @v2.7.26](https://github.com/meshtastic/firmware/blob/v2.7.26.54e0d8d/src/mesh/CryptoEngine.cpp),
[@v2.8.0](https://github.com/meshtastic/firmware/blob/v2.8.0.47db0e3/src/mesh/CryptoEngine.cpp),
[@v2.8.1](https://github.com/meshtastic/firmware/blob/v2.8.1.8e6a88d/src/mesh/CryptoEngine.cpp),
[releases API](https://api.github.com/repos/meshtastic/firmware/releases), accessed 2026-12-05).

**A fielded US mesh today is mostly 2.7.x (stable) with some 2.8 alpha nodes (inference).** Anything marked "2.8"
below cannot be assumed on relays.

## 1. Current crypto

### 1.1 Channel (PSK) encryption

- Cipher: AES-CTR. A 16-byte PSK gives AES-128, a 32-byte PSK gives AES-256. A zero-length PSK means no encryption
  ([Encryption technical reference](https://meshtastic.org/docs/development/reference/encryption-technical/), accessed 2026-12-05).
- Short keys are zero-padded to 16 or 32 bytes ([Channels.cpp L274-L298](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Channels.cpp#L274), accessed 2026-12-05).
- Default key. A 1-byte PSK is an index. `0x01` (Base64 `AQ==`) expands to the published 16-byte key
  `d4 f1 bb 3a 20 29 07 59 f0 bc ff ab cf 4e 69 01`. Index n (2..255) adds n-1 to the last byte. So the default is
  AES-128 with a public key ([Channels.h L170](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Channels.h#L170),
  [Channels.cpp L274](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Channels.cpp#L274),
  [Encryption overview](https://meshtastic.org/docs/overview/encryption/), accessed 2026-12-05).
- Nonce (16 bytes): bytes 0-7 = packet id as uint64 (upper 4 bytes zero, since the on-air id is 32 bits), bytes 8-11 =
  sender node number, bytes 12-15 = block counter (`setCounterSize(4)`)
  ([CryptoEngine.cpp initNonce L685](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/CryptoEngine.cpp#L685),
  [encryptAESCtr L655](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/CryptoEngine.cpp#L655), accessed 2026-12-05).
- Packet id: low 10 bits are a counter, top 22 bits random per packet; the counter starts at a random value at boot
  ([Router.cpp generatePacketId L382](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Router.cpp#L382), accessed 2026-12-05).
  Nonce reuse needs the same (sender, id) pair, which is a birthday problem on the id space (inference).
- No MAC. "AES-CTR adds no bytes and has no integrity check" ([Encryption technical reference](https://meshtastic.org/docs/development/reference/encryption-technical/), accessed 2026-12-05).
  Anyone with the PSK can forge or bit-flip channel packets.
- Channel hash (1 byte in the header) = XOR of name bytes XOR XOR of key bytes. It is a hint, not a security field
  ([Channels.cpp hashFor L44](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Channels.cpp#L44), accessed 2026-12-05).

**AES-CCM channels (2.8.1+, experimental, off by default).** `ChannelSettings.use_aead = 8`. Adds a 12-byte tag.
Nonce as above. AAD = from(4) | to(4). All nodes on the channel must enable it; CTR packets are then rejected
([channel.proto L92-L102](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/channel.proto#L92),
[CryptoEngine.cpp encryptPacketCCM L588](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/CryptoEngine.cpp#L588),
[PR #9749, merged 2026-09-14](https://github.com/meshtastic/firmware/pull/9749), accessed 2026-12-05).
This is still a group key: any member can forge as any other member (inference).

### 1.2 PKI direct messages (since 2.5)

- Key pair: X25519 (Curve25519), 32-byte public and private keys. Generated in `CryptoEngine::generateKeyPair`; RNG is
  seeded from hardware entropy, device id and `random()` ([CryptoEngine.cpp L34](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/CryptoEngine.cpp#L34), accessed 2026-12-05).
  Keys are generated once a LoRa region is set ([Encryption technical reference](https://meshtastic.org/docs/development/reference/encryption-technical/), accessed 2026-12-05).
- Shared key = SHA-256(X25519(own private, peer public)). Cached per peer: 10 entries, 8 on nRF52, 2 on STM32WL
  ([CryptoEngine.cpp setCryptoSharedSecret L405](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/CryptoEngine.cpp#L405),
  [CryptoEngine.h L39-L44](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/CryptoEngine.h#L39), accessed 2026-12-05).
- Cipher: AES-256-CCM, 8-byte tag, no AAD. A 4-byte random "extra nonce" is placed after the tag. Overhead =
  `MESHTASTIC_PKC_OVERHEAD` = 12 bytes ([CryptoEngine.cpp encryptCurve25519 L295](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/CryptoEngine.cpp#L295),
  [RadioInterface.h L23](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L23), accessed 2026-12-05).
  The same 8 + 4 layout is in 2.5.0 ([CryptoEngine.cpp @v2.5.0](https://github.com/meshtastic/firmware/blob/v2.5.0.9ac0e26/src/mesh/CryptoEngine.cpp), accessed 2026-12-05).
- CCM nonce: `initNonce` writes the extra nonce at byte offset 4, over the zero upper half of the packet id. The CCM
  code uses L = 2, so the nonce is the first 13 bytes: id(4) | extraNonce(4) | from(4) | 0
  ([CryptoEngine.cpp L685](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/CryptoEngine.cpp#L685),
  [aes-ccm.cpp L145](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/aes-ccm.cpp#L145), accessed 2026-12-05).
  The docs describe the nonce differently; the code is what I read (inference from code).
- Static-static DH. No ephemeral key, no forward secrecy ([Encryption overview, Limitations](https://meshtastic.org/docs/overview/encryption/), accessed 2026-12-05).
- When PKI is used: locally originated, unicast, node has a private key, not licensed mode, and portnum not
  TRACEROUTE, NODEINFO, ROUTING or POSITION ([Router.cpp wouldEncryptWithPKC L1245](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Router.cpp#L1245), accessed 2026-12-05).
  No known peer key: the send fails with `PKI_SEND_FAIL_PUBLIC_KEY`, no fallback to channel crypto (same file, `perhapsEncode` L1304).
- Key distribution: the public key travels in `User.public_key` (field 8) inside NodeInfo broadcasts, which are
  channel-encrypted and (before 2.8) unsigned ([mesh.proto L1096](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/mesh.proto#L1096), accessed 2026-12-05).
  Trust model is TOFU; a known node advertising a different key is dropped
  ([Encryption technical reference](https://meshtastic.org/docs/development/reference/encryption-technical/), accessed 2026-12-05).
- Storage: own keys in `Config.SecurityConfig.private_key` / `public_key` (persisted config); peer keys in NodeDB
  ([config.proto SecurityConfig](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/config.proto#L1650), accessed 2026-12-05).
  Any local client (BLE, USB, Wi-Fi) can read the private key ([Encryption technical reference](https://meshtastic.org/docs/development/reference/encryption-technical/), accessed 2026-12-05).
- Node identity (2.8.0+): node number = CRC-32 of the 32-byte public key; before that it came from the MAC address
  ([NodeDB.cpp L674](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/NodeDB.cpp#L674),
  [Mesh algorithm docs](https://meshtastic.org/docs/overview/mesh-algo/), accessed 2026-12-05).
- Low-entropy key blocklist: `LOW_ENTROPY_HASHES`, 24 entries of SHA-256 hashes of known-bad public keys
  ([NodeDB.h L34](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/NodeDB.h#L34), accessed 2026-12-05).

### 1.3 Admin messages

- Remote admin = PKI DM from a sender whose key is in `SecurityConfig.admin_key` (up to 3 keys)
  ([config.proto L1725](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/config.proto#L1725), accessed 2026-12-05).
- State-changing requests need an 8-byte session passkey, valid 300 s, reissued after 150 s
  ([AdminModule.cpp checkPassKey](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/modules/AdminModule.cpp#L2009), accessed 2026-12-05).
- The legacy "admin" PSK channel works only if `admin_channel_enabled` is set (same config.proto, field 8).

### 1.4 Signing

- **2.7.x and earlier: no signatures on anything.** DMs are authenticated only by the pairwise CCM tag.
- **2.8.0+: XEdDSA.** Ed25519 signatures derived from the X25519 key, so no second key pair. 64-byte signature in
  `Data.xeddsa_signature` (field 10), 66 bytes encoded, inside the encrypted Data
  ([mesh.proto Data](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/mesh.proto#L1285),
  [CryptoEngine.cpp buildSigningBuffer L145](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/CryptoEngine.cpp#L145),
  [PR #10478 "Packet Signing via XEdDSA", merged 2026-06-13](https://github.com/meshtastic/firmware/pull/10478), accessed 2026-12-05).
- Signed bytes: version(1) | from | id | to | portnum | request_id | reply_id | emoji | bitfield | flags | payload. Not
  covered: channel hash, hop fields, next_hop, relay_node (same buildSigningBuffer).
- What is signed: broadcasts, plus NodeInfo and Position even when unicast. Not DMs (PKI), not traceroute. If the
  signature does not fit in 255 bytes, the packet goes out **unsigned**
  ([Router.cpp signedDataFits L1233, perhapsEncode L1304](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Router.cpp#L1233), accessed 2026-12-05).
- Policy `packet_signature_policy` (field 9, since 2.8.0): COMPATIBLE (default, no signing), BALANCED, STRICT. Pre-2.8
  relays strip signatures ([config.proto L1660](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/config.proto#L1660), accessed 2026-12-05).
- STM32WL builds exclude XEdDSA (`-DMESHTASTIC_EXCLUDE_XEDDSA=1`) for flash size
  ([variants/stm32/stm32.ini L34](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/variants/stm32/stm32.ini#L34), accessed 2026-12-05).
- Ack proof (2.8.1+): `Routing.ack_proof` = first 8 bytes of HMAC-SHA256(shared_key, "ack" | from | to | request_id |
  routing). Advisory only ([mesh.proto L1258-L1277](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/mesh.proto#L1258), accessed 2026-12-05).

### 1.5 Key verification

- `KeyVerification` message: `uint64 nonce`, `bytes hash1`, `bytes hash2`. A three-message handshake that ends in a
  number users compare out of band ([mesh.proto L1354](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/mesh.proto#L1354), accessed 2026-12-05).
  Module present from v2.7.0 ([KeyVerificationModule.cpp @v2.7.0](https://github.com/meshtastic/firmware/blob/v2.7.0.705515a/src/modules/KeyVerificationModule.cpp), accessed 2026-12-05).
- The docs tell users to verify a recipient key through another channel before sensitive DMs
  ([Encryption overview](https://meshtastic.org/docs/overview/encryption/), accessed 2026-12-05).

### 1.6 Quantum status

The project's own docs say AES-256 is treated as quantum-resistant, but X25519 and the signatures are not
([Encryption overview, Limitations](https://meshtastic.org/docs/overview/encryption/), accessed 2026-12-05).
Note the default channel key is AES-128.

## 2. Packet format

### 2.1 On-air layout

| Offset | Size | Field |
|---|---|---|
| 0x00 | 4 | dest NodeNum (LE; 0xFFFFFFFF = broadcast) |
| 0x04 | 4 | sender NodeNum |
| 0x08 | 4 | packet id |
| 0x0C | 1 | flags: bits 0-2 hop_limit, bit 3 want_ack, bit 4 via_mqtt, bits 5-7 hop_start |
| 0x0D | 1 | channel hash (0 for PKI) |
| 0x0E | 1 | next_hop (last byte of NodeNum) |
| 0x0F | 1 | relay_node (last byte of NodeNum) |
| 0x10 | <= 239 | encrypted protobuf `Data` |

Sources: ([RadioInterface.h L21-L74](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L21),
[Mesh algorithm docs](https://meshtastic.org/docs/overview/mesh-algo/), accessed 2026-12-05). The header is never
encrypted and is not authenticated. next_hop/relay_node bytes existed as "for future use" in 2.5.0
([RadioInterface.h @v2.5.0](https://github.com/meshtastic/firmware/blob/v2.5.0.9ac0e26/src/mesh/RadioInterface.h), accessed 2026-12-05).

LoRa PHY: sync word 0x2B; preamble 16 symbols below 1 GHz (12 at 2.4 GHz); explicit header; CRC on
([RadioLibInterface.h L141](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioLibInterface.h#L141),
[RadioInterface.h L112](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L112),
[SX126xInterface.cpp L254](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/SX126xInterface.cpp#L254), accessed 2026-12-05).

### 2.2 Byte budget

| Quantity | Bytes | Source |
|---|---|---|
| Max LoRa frame (`MAX_LORA_PAYLOAD_LEN`) | 255 | [RadioInterface.h L21](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L21); SX1262 PayloadLength is 8 bits ([SX1261/2 datasheet Rev 1.2, §6](https://cdn.sparkfun.com/assets/6/b/5/1/4/SX1262_datasheet.pdf)) |
| Meshtastic header | 16 | `MESHTASTIC_HEADER_LENGTH` |
| Max encoded `Data`, AES-CTR channel | 239 | `MAX_RADIO_PAYLOAD_LEN` = 255 - 16 |
| Max encoded `Data`, PKI DM | 227 | 239 - 12 (`MESHTASTIC_PKC_OVERHEAD`) |
| Max encoded `Data`, AES-CCM channel (2.8.1+) | 227 | 239 - 12 (`MESHTASTIC_AEAD_OVERHEAD`) |
| `Data.payload` cap (nanopb) = `Constants.DATA_PAYLOAD_LEN` | 233 | [mesh.options L24](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/mesh.options#L24), [mesh.proto L2126](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/mesh.proto#L2126) |
| XEdDSA signature, encoded | 66 | [Encryption technical reference](https://meshtastic.org/docs/development/reference/encryption-technical/) |

All accessed 2026-12-05. The size checks are in `perhapsEncode` ([Router.cpp L1304](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Router.cpp#L1304), accessed 2026-12-05):
`numbytes + 16 > 255` gives TOO_LARGE, and PKI/AEAD add 12 to that test. Oversize packets are refused, not fragmented.

Protobuf overhead for one app payload of N bytes (inference, from protobuf wire rules and the Data fields
`portnum=1`, `payload=2`, `bitfield=9`, which the firmware always sets on packets it originates):
portnum 2 bytes + payload tag/length 2 bytes (N < 128) or 3 bytes (N >= 128) + bitfield 2 bytes = **6 or 7 bytes**.

So the usable app bytes per frame are about (inference):

| Mode | Max app payload N |
|---|---|
| Channel AES-CTR, unsigned | 232 |
| PKI DM | 220 |
| AES-CCM channel | 220 |
| Channel broadcast, XEdDSA signed (2.8) | 166 |

There is a `ChunkedPayload` message (payload_chunk max 228) in mesh.proto, but I found no general fragmentation layer
in the router ([mesh.proto L3931](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/mesh.proto#L3931),
[mesh.options L151](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/mesh.options#L151), accessed 2026-12-05).

## 3. Routing

- Managed flooding. A node decrements hop_limit and rebroadcasts. Before rebroadcasting it waits; if it hears another
  node rebroadcast first, it cancels its own. ROUTER and ROUTER_LATE rebroadcast anyway
  ([Mesh algorithm docs](https://meshtastic.org/docs/overview/mesh-algo/),
  [FloodingRouter.cpp](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/FloodingRouter.cpp), accessed 2026-12-05).
- Contention window: CWmin = 3, CWmax = 8. Rebroadcast CW size = map(SNR, -20 dB..+10 dB, 3..8): low SNR (far)
  nodes go first ([RadioInterface.cpp L887-L942](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L887), accessed 2026-12-05).
  - Router-like: delay = rand(0, 2·CW) · slot.
  - Others: delay = 2·CWmax·slot + rand(0, 2^CW) · slot.
  - Own transmissions: delay = rand(0, 2^CW) · slot, CW = map(channel util 0..100 %, 3..8).
- Slot time (sub-GHz) = max(2.25, CAD symbols + 0.5) · Tsym + 7.6 ms; SX126x CAD = 4 symbols
  ([RadioInterface.cpp computeSlotTimeMsec](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L1595),
  [SX126xInterface.h L105](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/SX126xInterface.h#L105), accessed 2026-12-05).
  LONG_FAST: 4.5 × 8.192 + 7.6 ≈ 44.5 ms (inference, arithmetic).
- Hop limit: default 3 (`HOP_RELIABLE`), max 7 (`HOP_MAX`, 3 header bits)
  ([MeshTypes.h L38-L41](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/MeshTypes.h#L38), accessed 2026-12-05).
- Next-hop routing for DMs (2.6+): flood first; the relay that carried the reply becomes next_hop; only that relay
  forwards; the last retry falls back to flooding ([Mesh algorithm docs](https://meshtastic.org/docs/overview/mesh-algo/), accessed 2026-12-05).
- Retransmission counts (total attempts, including the first)
  ([NextHopRouter.h L111-L115](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/NextHopRouter.h#L111), accessed 2026-12-05):
  - reliable broadcast: 3 (`NUM_RELIABLE_RETX`); hearing a rebroadcast is the implicit ack;
  - originating unicast with want_ack: 5 (`NUM_RELIABLE_UNICAST_ATTEMPTS`);
  - per-hop next-hop delivery: 3 (`NUM_INTERMEDIATE_RETX`).
- Retransmission timeout = 2·airtime + (2^CW + 2·CWmax + 2^5) · slot + 4500 ms
  ([RadioInterface.cpp getRetransmissionMsec L856](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L856), accessed 2026-12-05).
  LONG_FAST, 255-byte frame, idle channel: 2·2157 + 56·44.5 + 4500 ≈ 11.3 s (inference, arithmetic).
- TX queue depth: 16 packets, priority ordered; acks/text/admin get higher priority
  ([RadioInterface.h L19](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L19),
  [MeshPacketQueue.cpp](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/MeshPacketQueue.cpp), accessed 2026-12-05).
- Roles: CLIENT, CLIENT_MUTE, ROUTER, ROUTER_CLIENT (deprecated 2.3.15), REPEATER (deprecated 2.7.11), TRACKER,
  SENSOR, TAK, CLIENT_HIDDEN, LOST_AND_FOUND, TAK_TRACKER, ROUTER_LATE, CLIENT_BASE. Rebroadcast modes: ALL,
  ALL_SKIP_DECODING, LOCAL_ONLY, KNOWN_ONLY, NONE, CORE_PORTNUMS_ONLY
  ([config.proto](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/config.proto), accessed 2026-12-05).
- Rate limits / intervals: NodeInfo every 3 h by default, min 1 h; position and telemetry 1 h (12 h on routers);
  intervals stretch above 40 online nodes ([Default.h](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Default.h),
  [Mesh algorithm docs](https://meshtastic.org/docs/overview/mesh-algo/), accessed 2026-12-05). Airtime gates are in §5.3.

## 4. Modem presets and airtime

### 4.1 Preset table

Parameters from `modemPresetToParams` ([MeshRadio.h L216](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/MeshRadio.h#L216);
2.7.26 version: [MeshRadio.h @v2.7.26](https://github.com/meshtastic/firmware/blob/v2.7.26.54e0d8d/src/mesh/MeshRadio.h), accessed 2026-12-05).
Published rates and link budgets from ([Radio settings docs](https://meshtastic.org/docs/overview/radio-settings/), accessed 2026-12-05).
"Rb" = SF·BW/2^SF·4/(4+CR) (Semtech raw bit rate, my arithmetic). LDRO per firmware rule "on if 2^SF/BW >= 16 ms"
([RadioLibInterface.h L130](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioLibInterface.h#L130), accessed 2026-12-05).

| Preset | SF | BW kHz | CR | Tsym ms | LDRO | Rb bps (calc) | Docs rate | Link budget (docs) | In US list |
|---|---|---|---|---|---|---|---|---|---|
| SHORT_TURBO | 7 | 500 | 4/5 | 0.256 | off | 21 875 | 21.88 kbps | 140 dB | yes |
| SHORT_FAST | 7 | 250 | 4/5 | 0.512 | off | 10 938 | 10.94 kbps | 143 dB | yes |
| SHORT_SLOW | 8 | 250 | 4/5 | 1.024 | off | 6 250 | 6.25 kbps | 145.5 dB | yes |
| MEDIUM_TURBO (2.8 only) | 9 | 500 | 4/5 | 1.024 | off | 7 031 | 7.03 kbps | 145 dB | yes |
| MEDIUM_FAST | 9 | 250 | 4/5 | 2.048 | off | 3 516 | 3.52 kbps | 148 dB | yes |
| MEDIUM_SLOW | 10 | 250 | 4/5 | 4.096 | off | 1 953 | 1.95 kbps | 150.5 dB | yes |
| LONG_TURBO | 11 | 500 | 4/8 | 4.096 | off | 1 343 | 1.34 kbps | 150 dB | yes |
| LONG_FAST (default) | 11 | 250 | 4/5 | 8.192 | off | 1 074 | 1.07 kbps | 153 dB | yes |
| LONG_MODERATE | 11 | 125 | 4/8 | 16.384 | on | 336 | 0.34 kbps | 156 dB | yes |
| LONG_SLOW (deprecated 2.7) | 12 | 125 | 4/8 | 32.768 | on | 183 | not listed | not listed | yes |
| VERY_LONG_SLOW (deprecated 2.6.5, removed) | 12 | 62.5 | 4/8 | 65.536 | on | 92 | not listed | not listed | no |

- US preset list (`PRESETS_STD`): LONG_FAST, LONG_SLOW, MEDIUM_SLOW, MEDIUM_FAST, SHORT_SLOW, SHORT_FAST,
  LONG_MODERATE, SHORT_TURBO, LONG_TURBO, MEDIUM_TURBO ([RadioInterface.cpp L45-L47](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L45), accessed 2026-12-05).
- Deprecations: ([config.proto ModemPreset](https://github.com/meshtastic/protobufs/blob/1a7bec10a13b7a1d86fd888eda5f211f9cc77bde/meshtastic/config.proto), accessed 2026-12-05).
  VERY_LONG_SLOW parameters from ([RadioInterface.cpp @v2.5.0 L462](https://github.com/meshtastic/firmware/blob/v2.5.0.9ac0e26/src/mesh/RadioInterface.cpp#L462), accessed 2026-12-05).
- 2.8 adds non-US presets LITE_FAST/SLOW (125 kHz), NARROW_FAST/SLOW (62.5 kHz), TINY_FAST/SLOW (15.6 kHz, ham)
  ([MeshRadio.h L216](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/MeshRadio.h#L216), accessed 2026-12-05).
- Docs link budgets assume 22 dBm TX and 0 dBi antennas ([Radio settings docs](https://meshtastic.org/docs/overview/radio-settings/), accessed 2026-12-05).
- US default: the region table says LONG_FAST. In 2.8, picking US for the first time on the device screen starts on
  LONG_TURBO; CLI/app leaves LONG_FAST ([MenuHandler.cpp presetForRegionSelection](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/graphics/draw/MenuHandler.cpp#L261),
  [Finding your local mesh, 2026-10-12](https://meshtastic.org/blog/finding-your-local-mesh/), accessed 2026-12-05).
  LONG_FAST has 104 US frequency slots; default slot 20 = 906.875 MHz ([Radio settings docs](https://meshtastic.org/docs/overview/radio-settings/), accessed 2026-12-05).

### 4.2 Airtime formula

The firmware's own estimator (Semtech AN1200.13 form) ([RadioInterface.cpp computeTimeOnAirMsec L837](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L837), accessed 2026-12-05):

```
Tsym      = 2^SF / BW
DE        = 1 if Tsym >= 16 ms else 0          (LDRO)
H         = 0 (explicit header, always used)
CRC       = on (16 bits)
n_payload = 8 + max( ceil( (8·PL − 4·SF + 28 + 16 − 20·H) / (4·(SF − 2·DE)) ) · (CR+4), 0 )
T_pre     = (N_pre + 4.25) · Tsym,   N_pre = 16
ToA       = T_pre + n_payload · Tsym
PL        = full LoRa payload in bytes = 16 (header) + encrypted Data bytes
```

At run time the firmware asks RadioLib `getTimeOnAir()`; the formula above is the fallback
([RadioLibInterface.h computePacketTime L569](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioLibInterface.h#L569), accessed 2026-12-05).
The SX1261/2 datasheet §6.1.4 defines the same terms: N_bit_CRC = 16, N_symbol_header = 20 explicit, CR = 1..4 for
4/5..4/8, LDRO recommended at Tsym >= 16.38 ms ([SX1261/2 datasheet Rev 1.2, §6.1.1.4 and §6.1.4](https://cdn.sparkfun.com/assets/6/b/5/1/4/SX1262_datasheet.pdf), accessed 2026-12-05).
SF5/SF6 use a different form, but no Meshtastic preset uses them.

Computed time on air in ms (my calculation with the formula above, N_pre = 16; PL is the full frame):

| Preset | PL=32 | PL=64 | PL=128 | PL=200 | PL=255 |
|---|---|---|---|---|---|
| SHORT_TURBO | 20.0 | 31.6 | 55.9 | 81.5 | 102.0 |
| SHORT_FAST | 40.1 | 63.1 | 111.7 | 162.9 | 203.9 |
| SHORT_SLOW | 75.0 | 116.0 | 197.9 | 290.0 | 361.7 |
| MEDIUM_TURBO | 69.9 | 105.7 | 177.4 | 259.3 | 320.8 |
| MEDIUM_FAST | 139.8 | 211.5 | 354.8 | 518.7 | 641.5 |
| MEDIUM_SLOW | 259.1 | 382.0 | 648.2 | 955.4 | 1180.7 |
| LONG_TURBO | 312.3 | 508.9 | 902.1 | 1328.1 | 1655.8 |
| LONG_FAST | 477.2 | 722.9 | 1214.5 | 1746.9 | 2156.5 |
| LONG_MODERATE | 1511.4 | 2428.9 | 4263.9 | 6361.1 | 7934.0 |
| LONG_SLOW | 2760.7 | 4333.6 | 7741.4 | 11411.5 | 14295.0 |

Preamble alone (20.25 symbols): LONG_FAST 165.9 ms, MEDIUM_FAST 41.5 ms, SHORT_FAST 10.4 ms. The firmware comment
"preambleTimeMsec = 165 ... default for LongFast" matches ([RadioInterface.h L116](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L116), accessed 2026-12-05).

### 4.3 SX1262 sensitivity and demodulator SNR

From the SX1261/2 datasheet Rev 1.2 (June 2019), Table 6-1 and §3.6 RX boosted gain
([SX1261/2 datasheet](https://cdn.sparkfun.com/assets/6/b/5/1/4/SX1262_datasheet.pdf), accessed 2026-12-05; mirror of Semtech DS.SX1261-2.W.APP):

| SF | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 |
|---|---|---|---|---|---|---|---|---|
| Typical demod SNR (dB) | -2.5 | -5 | -7.5 | -10 | -12.5 | -15 | -17.5 | -20 |

| Sensitivity (typ) | SF7 | SF12 |
|---|---|---|
| BW 125 kHz | -124 dBm | -137 dBm |
| BW 250 kHz | -121 dBm | -134 dBm |
| BW 500 kHz | -117 dBm | -129 dBm |

Other SFs: sensitivity ≈ -174 + 10·log10(BW) + NF + SNR_min, with NF ≈ 6 dB (inference; the datasheet only tabulates
SF7 and SF12). SX1262 max TX power +22 dBm (same datasheet, p. 1).

## 5. Duty cycle and airtime rules

### 5.1 US, 47 CFR 15.247 (902-928 MHz)

Current eCFR text ([47 CFR 15.247, eCFR](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-A/part-15/subpart-C/subject-group-ECFR2f2e5828339709e/section-15.247), accessed 2026-12-05):

- (a)(1)(i) FHSS, 20 dB BW < 250 kHz: >= 50 hop channels, <= 0.4 s occupancy per 20 s. 20 dB BW >= 250 kHz: >= 25
  channels, <= 0.4 s per 10 s. Max 20 dB BW 500 kHz.
- (a)(2) Digital modulation: "The minimum 6 dB bandwidth shall be at least 500 kHz."
- (b)(2) FHSS power: 1 W with >= 50 channels; 0.25 W with 25-49 channels. (b)(3) Digital modulation: 1 W.
  (b)(4) Reduce power dB-for-dB above 6 dBi antenna gain.
- (e) Digital modulation PSD: <= 8 dBm in any 3 kHz.
- (f) Hybrid systems: hopping part <= 0.4 s occupancy per (N channels × 0.4 s); digital part PSD <= 8 dBm/3 kHz.
- No duty-cycle limit as such in 15.247.

Where Meshtastic sits:

- Meshtastic US config: 902-928 MHz, duty cycle 100 %, power limit 30 dBm, single fixed channel, no hopping
  ([RadioInterface.cpp L123](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L123), accessed 2026-12-05).
- A fixed 125 or 250 kHz LoRa channel is neither a hopping system nor >= 500 kHz digital modulation, on a plain reading
  of (a). Only the 500 kHz presets (SHORT_TURBO, MEDIUM_TURBO, LONG_TURBO) can meet (a)(2), and only if the measured
  6 dB bandwidth is >= 500 kHz (inference).
- This is a live public dispute. A MeshCore issue (#945) argued that default US settings of MeshCore (62.5 kHz) and
  Meshtastic (250 kHz) conflict with 15.247; Hackaday reported it on 2026-09-17 and found no FCC statement
  ([Hackaday](https://hackaday.com/2026/09/17/fcc-ism-rules-may-shatter-lora-mesh-communities/),
  [MeshCore issue #945](https://github.com/meshcore-dev/MeshCore/issues/945), accessed 2026-12-05).
  The 2.8 device-screen default of LONG_TURBO (§4.1) came after this; the code comment gives no reason (inference that it is related).
- LoRaWAN US915 meets 15.247 by hopping over 64 × 125 kHz channels with a 400 ms dwell, or as hybrid
  (weak evidence, see last section).
- Fallback 15.249: 902-928 MHz, 50 mV/m at 3 m for the fundamental, no bandwidth rule
  ([47 CFR 15.249, eCFR](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-A/part-15/subpart-C/subject-group-ECFR2f2e5828339709e/section-15.249), accessed 2026-12-05).
  50 mV/m at 3 m is about -1.2 dBm EIRP (inference, standard far-field conversion), far below Meshtastic's 30 dBm limit.

### 5.2 EU 868 for contrast

- ETSI EN 300 220-2 V3.2.1 Annex B: 868.0-868.6 MHz 25 mW ERP, <= 1 % duty or polite access; 868.7-869.2 MHz
  25 mW, <= 0.1 %; 869.4-869.65 MHz 500 mW ERP, <= 10 % duty or polite access; 865-868 MHz 25 mW <= 1 %
  ([EN 300 220-2 V3.2.1](https://www.etsi.org/deliver/etsi_en/300200_300299/30022002/03.02.01_60/en_30022002v030201p.pdf), accessed 2026-12-05).
- Duty cycle observation period Tobs = 1 hour unless stated
  ([EN 300 220-1 V3.1.1 §5.4](https://www.etsi.org/deliver/etsi_en/300200_300299/30022001/03.01.01_60/en_30022001v030101p.pdf), accessed 2026-12-05).
- CEPT basis: ERC/DEC/(01)04 Annex 1, same limits (869.4-869.65 MHz 500 mW, below 10 %)
  ([ERC/DEC/(01)04](https://docdb.cept.org/download/2369), accessed 2026-12-05). ERC Rec 70-03 Annex 1 carries the
  current version (weak evidence: not opened, see last section).
- Meshtastic EU_868: 869.4-869.65 MHz, duty 10 %, 27 dBm; EU_866 2.5 % (10 % for routers)
  ([RadioInterface.cpp L154-L155, getEffectiveDutyCycle L806](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.cpp#L154), accessed 2026-12-05).
  10 % of an hour = 360 s TX; at LONG_FAST a full 255-byte frame is 2.157 s, so about 167 full frames per hour (inference, arithmetic).

### 5.3 Firmware airtime limiting

([airtime.h L250-L252](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/airtime.h#L250),
[airtime.cpp L334-L366](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/airtime.cpp#L334),
[Router.cpp L570](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Router.cpp#L570), accessed 2026-12-05)

| Gate | Value | Applies to |
|---|---|---|
| Channel utilization (last 60 s, all RX+TX) | < 40 % | NodeInfo and some periodic packets |
| "Polite" channel utilization | < 25 % | telemetry, position, range test, S&F |
| TX airtime per hour | < 50 % of region duty cycle | periodic modules; only if region duty < 100 % |
| Hard duty-cycle stop | hourly TX % >= region duty | all sends; only if duty < 100 % and no override |

For US (duty 100 %) the hourly TX gates never trigger. Only the channel-utilization gates apply, and they gate periodic
module traffic, not user messages or relays (inference from the call sites in modules/*.cpp). `override_duty_cycle`
disables the duty checks.

## 6. Firmware structure

| Concern | Where |
|---|---|
| Crypto API, AES-CTR, AES-CCM, X25519, XEdDSA, SHA-256, ack proof | `src/mesh/CryptoEngine.{h,cpp}`, `src/mesh/aes-ccm.cpp` (hostap-derived CCM) |
| ESP32 AES-CTR via mbedTLS (hardware AES) | `src/platform/esp32/ESP32CryptoEngine.cpp` |
| nRF52 AES-128-CTR and X25519 on CryptoCell CC310 | `src/platform/nrf52/NRF52CryptoEngine.cpp` |
| Channel keys, hashes | `src/mesh/Channels.cpp` |
| Encode/encrypt, decode/decrypt, signing policy, duty stop | `src/mesh/Router.cpp` (`perhapsEncode`, `perhapsDecode`) |
| Flooding, dupe cancel | `src/mesh/FloodingRouter.cpp` |
| Next-hop routing, retransmissions | `src/mesh/NextHopRouter.{h,cpp}` |
| want_ack, acks/naks | `src/mesh/ReliableRouter.cpp` |
| Header, airtime, CW/slot, regions | `src/mesh/RadioInterface.{h,cpp}`, `src/mesh/MeshRadio.h` |
| RadioLib glue, CAD/LBT, TX queue | `src/mesh/RadioLibInterface.{h,cpp}`, `src/mesh/MeshPacketQueue.cpp` |
| Chip drivers | `SX126xInterface`, `SX128xInterface`, `LR11x0Interface`, `LR20x0Interface`, `RF95Interface` |
| Phone API / app glue | `src/mesh/MeshService.cpp` |
| Channel utilization accounting | `src/airtime.{h,cpp}` |
| Peer keys, low-entropy list, node numbers | `src/mesh/NodeDB.{h,cpp}` |

Source: file tree at ([FW@3a08426 src/mesh](https://github.com/meshtastic/firmware/tree/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh), accessed 2026-12-05).

Libraries:

- Crypto: `meshtastic/Crypto` (fork of the rweather Arduino Crypto library), pinned at commit 9ceb213 for ESP32,
  nRF52 and STM32 ([esp32-common.ini L73](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/variants/esp32/esp32-common.ini#L73),
  [nrf52.ini L76](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/variants/nrf52840/nrf52.ini#L76),
  [stm32.ini L64](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/variants/stm32/stm32.ini#L64), accessed 2026-12-05).
  Curve25519, AES128/256, CTR, SHA256, RNG, Ed25519 come from it (`#include <Curve25519.h>` etc. in CryptoEngine.cpp).
  The advisory GHSA-gq7v-jr8c-mfr7 names it "rweather/crypto".
- nRF52: Adafruit_nRFCrypto (Kongduino fork) for CC310 ([nrf52840.ini L17](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/variants/nrf52840/nrf52840.ini#L17), accessed 2026-12-05).
- Radio: RadioLib (jgromes) pinned at 5878f99; protobuf: nanopb 0.4.93
  ([platformio.ini L92, L141](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/platformio.ini#L92), accessed 2026-12-05).

Build-time switches relevant to adding crypto: `MESHTASTIC_EXCLUDE_PKI`, `MESHTASTIC_EXCLUDE_PKI_KEYGEN`,
`MESHTASTIC_EXCLUDE_XEDDSA` (CryptoEngine.cpp, stm32.ini above).

MCU targets. Release artifacts exist for esp32, esp32c3, esp32c6, esp32s3, nrf52840, rp2040, rp2350, stm32
([v2.8.3 release assets](https://github.com/meshtastic/firmware/releases/tag/v2.8.3.65961e2), accessed 2026-12-05).

| MCU | Core | On-chip SRAM | Flash | Source |
|---|---|---|---|---|
| ESP32 | Xtensa LX6 dual | 520 KB (+16 KB RTC) | external (module) | [ESP32 datasheet](https://www.espressif.com/sites/default/files/documentation/esp32_datasheet_en.pdf) |
| ESP32-S3 | Xtensa LX7 dual | 512 KB (+16 KB RTC); optional in-package PSRAM | external / in-package | [ESP32-S3 datasheet](https://www.espressif.com/sites/default/files/documentation/esp32-s3_datasheet_en.pdf) |
| nRF52840 | Cortex-M4F 64 MHz | 256 KB | 1 MB | [Nordic nRF52840](https://www.nordicsemi.com/Products/nRF52840) |
| RP2040 | dual Cortex-M0+ | 264 KB | external QSPI | [RP2040 datasheet](https://datasheets.raspberrypi.com/rp2040/rp2040-datasheet.pdf) |
| RP2350 | dual Cortex-M33 / RISC-V | 520 KB | external QSPI | [RP2350 datasheet](https://datasheets.raspberrypi.com/rp2350/rp2350-datasheet.pdf) |
| STM32WLE5 | Cortex-M4 | up to 64 KB | up to 256 KB | [STM32WLE5 datasheet](https://www.st.com/resource/en/datasheet/stm32wle5cc.pdf) |

All accessed 2026-12-05. STM32WL already drops XEdDSA, MQTT, Wi-Fi, BLE and screen to fit (stm32.ini above). It is the
tightest target by far.

## 7. Security issues and audits

GitHub security advisories on meshtastic/firmware ([advisories API](https://api.github.com/repos/meshtastic/firmware/security-advisories), accessed 2026-12-05):

| GHSA / CVE | Sev. | Published | Issue | Fixed |
|---|---|---|---|---|
| [GHSA-gq7v-jr8c-mfr7](https://github.com/meshtastic/firmware/security/advisories/GHSA-gq7v-jr8c-mfr7) / CVE-2025-52464 | critical | 2025-06-18 | Vendor flashing cloned key pairs; rweather RNG not seeded well on some platforms, so low-entropy keys. DMs and remote admin exposed. | 2.6.11 (warn, keygen delayed until region set), 2.6.12 (wipe known-bad keys) |
| [GHSA-95pq-gj5v-4fg2](https://github.com/meshtastic/firmware/security/advisories/GHSA-95pq-gj5v-4fg2) / CVE-2025-55293 | critical | 2025-08-16 | NodeInfo with empty key, then new key, overwrites a stored public key (TOFU bypass) | 2.6.3 |
| [GHSA-377p-prwp-4hwf](https://github.com/meshtastic/firmware/security/advisories/GHSA-377p-prwp-4hwf) / CVE-2025-53627 | medium | 2025-12-29 | PSK holder forges DMs that clients showed as PKI encrypted (silent CTR fallback) | 2.7.15 |
| [GHSA-45vg-3f35-7ch2](https://github.com/meshtastic/firmware/security/advisories/GHSA-45vg-3f35-7ch2) / CVE-2025-55292 | high | 2026-01-27 | Forged NodeInfo sets victim's licensed (ham) flag, downgrading DMs to channel crypto | no patched version listed |
| [GHSA-33hw-xhfh-944r](https://github.com/meshtastic/firmware/security/advisories/GHSA-33hw-xhfh-944r) / CVE-2025-24797 | critical | 2025-04-11 | Malformed packet, controlled buffer overflow | see advisory |
| [GHSA-c967-qc39-3hf5](https://github.com/meshtastic/firmware/security/advisories/GHSA-c967-qc39-3hf5) / CVE-2025-21608 | medium | 2025-02-15 | Forged non-PKI packets over MQTT show as DMs | see advisory |
| [GHSA-vqcq-wjwx-7252](https://github.com/meshtastic/firmware/security/advisories/GHSA-vqcq-wjwx-7252) / CVE-2024-47078 | high | 2024-09-25 | Auth bypass via MQTT | see advisory |
| [GHSA-xfmq-5j3j-vgv8](https://github.com/meshtastic/firmware/security/advisories/GHSA-xfmq-5j3j-vgv8) / CVE-2024-51500 | medium | 2024-11-04 | Packets "from" broadcast address, DDoS amplification | see advisory |
| [GHSA-7ph5-2mjv-69h8](https://github.com/meshtastic/firmware/security/advisories/GHSA-7ph5-2mjv-69h8) / CVE-2026-42566 | high | 2026-07-09 | Malformed User.long_name breaks client decode | see advisory |

Also listed: CVE-2024-45038 (MQTT crash), CVE-2024-47079 (remote hardware module channel check), CVE-2024-47065
(traceroute not rate-limited), CVE-2025-24798 (routing reply crash), CVE-2025-54797 (Linux TLS key world-readable),
CVE-2025-53637 and CVE-2026-44359 (CI/GitHub Actions) (same API).

Other evidence:

- DEF CON 33 (Aug 2025): a researcher replayed modified NodeInfo at scale on the event mesh using the known PSK. With
  over 2,000 nodes, NodeDB (~100 entries) evicted peers and TOFU re-accepted spoofed info. The project said this showed
  "the need for signed messaging in PSK Channels" and asked for help with a space-constrained signing scheme
  ([That one time at DEF CON, 2025-08-12](https://meshtastic.org/blog/that-one-time-at-defcon/), accessed 2026-12-05).
  XEdDSA in 2.8 is the result (inference from timing and PR history).
- MQTT: the public broker filters only default-key traffic, passes only imprecise positions, and removed the
  subscribe-all topic (2024-08-21) ([Recent public MQTT broker changes](https://meshtastic.org/blog/recent-public-mqtt-broker-changes/), accessed 2026-12-05).
  Default-channel traffic bridged to a public broker is readable by anyone, since the key is public
  ([Encryption overview](https://meshtastic.org/docs/overview/encryption/), accessed 2026-12-05). Topic names
  (`msh/REGION/2/e/CHANNEL/!nodeid`) leak region, channel name and gateway id (weak evidence, third-party).
- Talks: "Meshtastic Attacktastic" (HOPE 16, 2025; Hackfest 2025) and "Meshtastic is dead, long live meshtastic"
  (BalCCon 2026) ([Hackfest CFP](https://cfp.hackfest.ca/hf2025/talk/RUNCYK/),
  [BalCCon CFP](https://cfp.balccon.org/balccon2k26-2026/talk/WR9CLL/), accessed 2026-12-05). I did not read their content.
- Academic: an arXiv search for "meshtastic" returned 4 papers, none a security analysis
  ([arXiv query](https://export.arxiv.org/api/query?search_query=all:meshtastic), accessed 2026-12-05).
  I found no formal third-party crypto audit.

Structural weaknesses relevant to a PQC design (inference from the sources above):

1. Headers (from, to, id, hop fields) are unauthenticated everywhere; even signatures and CCM AAD skip hop fields.
2. Channel crypto is a shared group key; CTR has no integrity unless 2.8.1 AES-CCM is on.
3. Identity is TOFU with no binding beyond CRC32(pubkey) in 2.8; CRC32 is not collision resistant.
4. PKI is static-static X25519: no forward secrecy, and harvest-now-decrypt-later applies to every DM.
5. A 64-byte signature already costs 66 of 239 bytes; larger PQ objects cannot fit in one frame without a
   fragmentation layer, which does not exist today.

## Weak evidence

- LoRaWAN US915 compliance route (FHSS over 64 × 125 kHz, 400 ms dwell, or hybrid): from general knowledge; I did not
  open the Semtech AN1200.62 or "LoRa and FCC Part 15.247" notes. Treat as unverified.
- Whether a fixed 250 kHz Meshtastic channel is legal under 15.247: no FCC ruling found. Only Hackaday and the MeshCore
  issue discuss it. My reading of (a)(2) is an inference, not legal advice. It is unknown whether any certified
  Meshtastic product was tested as hybrid or under another rule.
- 15.249 EIRP equivalent (~-1.2 dBm) is my conversion, not from the rule.
- ERC Rec 70-03: I cited ERC/DEC/(01)04 (2001) and EN 300 220-2 (2018) instead; the current 70-03 Annex 1 may add
  LBT+AFA alternatives or new sub-bands.
- SX1262 datasheet came from a SparkFun mirror of Semtech DS.SX1261-2.W.APP Rev 1.2 (June 2019), not Semtech's site.
  The ToA equations are images in the PDF; I reproduced the firmware's implementation, which uses the same terms.
- Sensitivity at SF8-SF11 is not tabulated by Semtech; the noise-figure estimate is inference.
- The CCM nonce byte layout (§1.2) is my reading of `initNonce` and `aes-ccm.cpp`; the docs describe it differently.
- Protobuf overhead (6-7 bytes) and the usable-payload table are my arithmetic, assuming portnum < 128, a 1-byte
  bitfield varint, and no other Data fields set. Replies (request_id/reply_id, fixed32, +5 bytes each) cost more.
- Develop (2.8.4) is ahead of every release. 2.8 features (XEdDSA, AES-CCM channels, ack proof, CRC32 node numbers,
  MEDIUM_TURBO, US LONG_TURBO screen default) are alpha only and may change before a stable 2.8.
- Release dates for 2.8.0 come from GitHub tag dates; two 2.8.0 builds were revoked.
- Docs pages (meshtastic.org) are unversioned and already describe 2.8 alpha behaviour.
- MQTT topic-leak claim is from third-party guides, not primary docs.
- Meshtastic US "+30 dBm ERP" in the docs vs 15.247's 1 W conducted + 6 dBi antenna: the docs wording is loose; check
  before using as a power figure.
- MCU memory for ESP32/ESP32-S3 is chip SRAM; usable heap in Meshtastic builds is much lower and was not measured here.
