# Pack 04: Prior art for CNSA 2.0 crypto on Meshtastic LoRa

Target (fixed): P-384 + ML-KEM-1024 hybrid key establishment, ML-DSA-87 signatures, AES-256, SHA-384. 915 MHz US license-free. LoRa frame max 255 bytes. All sources accessed 2026-12-05. "(inference)" marks my own reasoning.

## 0. Size anchors used below

- ML-DSA-87: public key 2592 bytes, signature 4627 bytes ([NIST FIPS 204, Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf), accessed 2026-12-05).
- ML-KEM-1024: encapsulation key 1568 bytes, ciphertext 1568 bytes ([draft-ietf-hpke-pq-05](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/), accessed 2026-12-05).
- P-384 + ML-KEM-1024 hybrid: 1665 bytes each way (97 + 1568) ([RFC 10024, SecP384r1MLKEM1024](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/), accessed 2026-12-05).
- Meshtastic frame: 255 bytes, of which 16 bytes are the packet header ([Meshtastic encryption technical reference](https://meshtastic.org/docs/development/reference/encryption-technical/), accessed 2026-12-05). That leaves 239 bytes before protobuf and crypto overhead (inference).
- So one hybrid public key or ciphertext needs at least 7 full frames; at a realistic ~200 usable bytes per fragment it needs about 9 (inference). One ML-DSA-87 signature needs at least 20 frames (inference).

## 1. PQC on LoRa, LoRaWAN and other low-power links

### LoRa / LoRaWAN

- Figlarz and Hessel, "Enhancement in LoRaWAN's security with post-quantum key encapsulation method", IEEE WF-IoT 2024, pp. 804-809. I could only confirm the citation from a reference list ([Saldanha et al., SBSeg 2025](https://sol.sbc.org.br/index.php/sbseg/article/view/36631), accessed 2026-12-05). The IEEE abstract page blocked fetching ([IEEE Xplore 10811133](https://ieeexplore.ieee.org/abstract/document/10811133/), accessed 2026-12-05).
- Figlarz's PUCRS doctoral thesis (2025) implements ML-KEM-1024 in LoRaWAN. It benchmarks time and memory per KEM step with a simulated gateway, network server and application server ([Figlarz thesis, PUCRS](https://tede2.pucrs.br/tede2/handle/tede/11682), accessed 2026-12-05). It is simulation, not over-the-air (per search snippet; full text not read).
- Saldanha et al. (SBSeg) propose replacing LoRaWAN static root keys with a PQ authenticated key exchange using CSIDH and PQ signatures ([SBSeg paper](https://sol.sbc.org.br/index.php/sbseg/article/view/36631), accessed 2026-12-05).
- An MDPI Future Internet 2026 paper reports ML-KEM handshakes need up to 62 packets in low-payload LoRa settings. The worst case is ML-KEM-1024. Fragmentation lowers handshake success probability ([Evaluating PQC in IoT Networks: Communication, Fragmentation, and Reliability](https://doi.org/10.3390/fi18060316), accessed 2026-12-05). I saw only the search snippet; the publisher returned 403.
- A SciTePress 2025 paper benchmarks Dilithium and Falcon on a LoRa ESP32 board. Its communication tests ran over Wi-Fi, not LoRa ([PQ Digital Signature Algorithms on IoT: LoRa ESP32](https://www.scitepress.org/PublishedPapers/2025/135084), accessed 2026-12-05).
- A LoRa Alliance-adjacent LPWAN 2025 talk lists PQC and crypto agility as open areas for LoRaWAN ([IMT Atlantique LPWAN25 slides](https://hub.imt-atlantique.fr/lpwan25/presentations/3/session2/2.pdf), accessed 2026-12-05).
- I found no peer-reviewed paper that measures a PQ handshake over a real LoRa radio, with airtime and loss. This is a gap (see Weak evidence).

### 802.15.4 / Thread / Matter / BLE

- Commey, arXiv 2610.13026 (Oct 2026), models PQ Matter CASE over Thread. Thread frames carry 127 bytes. A drop-in ML-KEM-768/ML-DSA-44 CASE grows from 1.6 kB to 22.8 kB. No all-PQ FIPS 203/204/205 configuration fits Matter's 1178-byte message limit. Fragmented handshakes trigger spurious retransmissions; up to 33% fail with sleepy devices. Cached certificate chains plus a pre-distributed ML-KEM device key cut it to 6.1 kB ([arXiv 2610.13026](https://arxiv.org/abs/2610.13026), accessed 2026-12-05). Simulation only.
- Liu, Ramachandra, Jurdak, arXiv 2602.18708 (2026), measure PQ key establishment energy over BLE on real hardware. "Communication often dominates PQKE energy, exceeding cryptographic cost" ([arXiv 2602.18708](https://arxiv.org/abs/2602.18708), accessed 2026-12-05).
- draft-rfcxml-pqc-key-fragmentation-00 (Comcast, Sept 2026, individual, Informational) covers PQ keys over 6LoWPAN and SCHC. It recommends: verify the whole reassembled object before use, bind each fragment to session and step, encrypt at an inner layer before fragmenting, bound buffers and timeouts, and prefer SCHC ACK-on-Error ([draft-rfcxml-pqc-key-fragmentation](https://datatracker.ietf.org/doc/draft-rfcxml-pqc-key-fragmentation/), accessed 2026-12-05).

### Satellite and NTN

- Burkhardt et al. ran a Kyber-512 key exchange with the SpooQy-1 nanosatellite over a 436.2 MHz UHF link, across several passes ([arXiv 2206.00978](https://arxiv.org/abs/2206.00978), accessed 2026-12-05).
- Eichen et al., arXiv 2607.23007 (July 2026), argue for shared secret keys plus a key distribution center, a PSK PQ handshake and ephemeral ML-KEM in place of PQ certificates on bandwidth-limited links ([arXiv 2607.23007](https://arxiv.org/abs/2607.23007), accessed 2026-12-05). No numbers on the abstract page.
- ESA's E2EQSS extends CCSDS SDLS with hybrid ML-KEM and ML-DSA ([ESA Security4Space 2025](https://security4space.esa.int/2025/papers/15/), accessed 2026-12-05).

## 2. Constrained-network PQC at the IETF (status as of late 2026)

| Document | Version / status | What it gives us |
|---|---|---|
| RFC 9528 EDHOC | RFC, Mar 2024 | Static-DH EDHOC is 101 bytes total with key IDs; signature auth is 216 bytes ([RFC 9528](https://www.rfc-editor.org/rfc/rfc9528.html), accessed 2026-12-05). |
| draft-ietf-lake-pqsuites | -02, 2 Nov 2026, WG doc, Standards Track, updates RFC 9528 | Suite TBD3 = A256GCM, SHA-384, ML-KEM-1024, ML-DSA-87, "algorithms from the CNSA 2.0 suite". ML-KEM replaces the DH step ([datatracker](https://datatracker.ietf.org/doc/draft-ietf-lake-pqsuites/), accessed 2026-12-05). Replaces draft-spm-lake-pqsuites ([datatracker](https://datatracker.ietf.org/doc/draft-spm-lake-pqsuites/), accessed 2026-12-05). |
| draft-ietf-lake-authkem-edhoc | -01, 28 Sep 2026, WG doc | Signature-free EDHOC: both sides authenticate with KEMs. Notes fragmentation may be needed and points to CoAP block-wise. LAKE milestone: quantum-resistant methods to IESG Dec 2026 ([datatracker](https://datatracker.ietf.org/doc/draft-ietf-lake-authkem-edhoc/), accessed 2026-12-05). |
| draft-pocero-lake-authkemsig-edhoc | -01, Jul 2026, individual | Mixed: constrained peer uses KEM auth and only verifies signatures; the other peer signs ([draft](https://datatracker.ietf.org/doc/html/draft-pocero-lake-authkemsig-edhoc-01), accessed 2026-12-05). |
| RFC 9964 (was draft-ietf-cose-dilithium-11) | RFC, May 2026 | COSE alg ML-DSA-87 = -50; key type AKP (7) ([datatracker](https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/), accessed 2026-12-05). |
| draft-ietf-cose-hpke-pq-pqt | -00/-01, Jul 2026, WG doc | ML-KEM and hybrid KEMs for COSE HPKE; IDs still TBD; suite list in -01 unclear ([datatracker](https://datatracker.ietf.org/doc/draft-ietf-cose-hpke-pq-pqt/), accessed 2026-12-05). |
| draft-ietf-hpke-pq | -05, 6 Jul 2026, WG doc | KEM ID 0x0051 MLKEM1024-P384: enc 1665, pk 1665, secret 32 ([datatracker](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/), accessed 2026-12-05). |
| RFC 10024 (was draft-ietf-tls-ecdhe-mlkem-05) | RFC, Aug 2026, Proposed Standard | SecP384r1MLKEM1024 = 0x11ED; 1665-byte key shares; 80-byte concatenated secret ([datatracker](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/), accessed 2026-12-05). |
| draft-ietf-lamps-pq-composite-kem | -24, 4 Dec 2026, RFC Ed Queue | id-MLKEM1024-ECDH-P384-SHA3-256; combiner SHA3-256 over mlkemSS, tradSS, tradCT, tradPK, label ([datatracker](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/), accessed 2026-12-05). Note SHA3-256 is not SHA-384 (inference: matters if the suite must be SHA-2 only). |
| draft-irtf-cfrg-hybrid-kems | -12, 6 Jul 2026, IRTF, Informational | Generic combiner frameworks only; no named P-384 + ML-KEM-1024 instance ([datatracker](https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/), accessed 2026-12-05). |
| draft-connolly-cfrg-xwing-kem | -11, 23 Sep 2026, Independent stream | X25519 + ML-KEM-768 only. Not our target; useful only as a combiner reference ([datatracker](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), accessed 2026-12-05). |
| draft-ietf-cose-cbor-encoded-cert (C509) | -21, RFC Ed Queue | C509 saves ~55% on a classic IoT cert but only ~5% on an ML-DSA-65 chain (11862 to 11320 bytes), because PQ keys and signatures do not compress ([datatracker](https://datatracker.ietf.org/doc/draft-ietf-cose-cbor-encoded-cert/), accessed 2026-12-05). |
| RFC 8724 SCHC | RFC, 2020 | Generic header compression and fragmentation with No-ACK, ACK-Always, ACK-on-Error modes ([RFC 8724](https://www.rfc-editor.org/rfc/rfc8724.html), accessed 2026-12-05). |
| RFC 9011 SCHC over LoRaWAN | RFC, Apr 2021 | Uplink ACK-on-Error, 10-byte tiles, 63 tiles x 4 windows = 2520-byte max; 16-bit header; 12 h default timers ([RFC 9011](https://www.rfc-editor.org/rfc/rfc9011.html), accessed 2026-12-05). |

Takeaways (inference):
- The LAKE pqsuites TBD3 suite is the only IETF constrained-network suite I found that matches our CNSA 2.0 target exactly. It is KEM-only (no P-384 hybrid in EDHOC).
- A 1665-byte hybrid object fits inside one RFC 9011 uplink SCHC datagram (2520 bytes). SCHC ACK-on-Error is a ready model for a Meshtastic fragment layer. Its 12-hour timers are LoRaWAN-specific and would need retuning.
- OSCORE (RFC 8613) and ACE are transport for already-derived keys. They add no PQ size beyond the key exchange itself (inference; not separately researched).

## 3. KEM-based authentication to avoid signatures

- KEMTLS (Schwabe, Stebila, Wiggers, CCS 2020) authenticates the server with a KEM instead of a signature. A size-optimised KEMTLS needs "less than half the bandwidth" of size-optimised PQ TLS 1.3, and cuts server CPU by almost 90% ([ePrint 2020/534](https://eprint.iacr.org/2020/534), accessed 2026-12-05).
- KEMTLS-PDK (Schwabe, Stebila, Wiggers, ESORICS 2021) assumes the client already holds the server's KEM public key. It is more bandwidth-efficient than KEMTLS and saves a round trip for client auth ([ePrint 2021/779](https://eprint.iacr.org/2021/779), accessed 2026-12-05). This maps to a mesh where node KEM keys are learned once and cached (inference).
- draft-celi-wiggers-tls-authkem-08 (30 Oct 2026, individual, Informational). Its table shows cert chains dominate handshake size; AuthKEM alone saves little when certificates still carry PQ signatures ([datatracker](https://datatracker.ietf.org/doc/draft-celi-wiggers-tls-authkem/), accessed 2026-12-05). Companion draft-wiggers-tls-authkem-psk-05 (May 2026) covers the cached-key variant (same source).
- PQNoise (Angel, Dowling, Hülsing, Schwabe, Weber, CCS 2022) gives a generic recipe to turn Noise patterns into KEM patterns, with proofs ([ePrint 2022/539](https://eprint.iacr.org/2022/539), accessed 2026-12-05). The abstract does not name KK or IK; applying it to KK (both static keys known in advance) is my inference. In a KEM-KK-style exchange each side sends one ephemeral key or ciphertext plus one ciphertext to the peer's static key: about 2 x 1568 bytes per direction with ML-KEM-1024 and no signatures (inference).
- PQ-WireGuard (Hülsing, Ning, Schwabe, Weber, Zimmermann, IEEE S&P 2021) replaces WireGuard DH with KEMs only, covering authentication too ([ePrint 2020/379](https://eprint.iacr.org/2020/379), accessed 2026-12-05). Rosenpass ships a related design that feeds a PQ key into WireGuard's PSK slot; its authors state all handshake packets fit an IPv6 UDP frame ([Rosenpass on NIST pqc-forum](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/bY2jwmvzfqk), accessed 2026-12-05). It uses Classic McEliece, whose public keys are very large ([ePrint 2025/1758](https://eprint.iacr.org/2025/1758), accessed 2026-12-05). Pre-distributing those keys is what makes it viable (inference).
- Signal PQXDH (rev 3, 2024) adds a signed Kyber prekey. Authentication stays classical: "Authentication in PQXDH is not quantum-secure" ([PQXDH spec](https://signal.org/docs/specifications/pqxdh/), accessed 2026-12-05).
- Signal SPQR / ML-KEM Braid (Oct 2025) is the closest prior art for a low-MTU link. It splits ML-KEM keys and ciphertexts into small chunks (32-byte chunks in the ML-KEM-768 worked example) with a Reed-Solomon erasure code over GF(2^16), so any N chunks reconstruct the object ([ML-KEM Braid spec](https://signal.org/docs/specifications/mlkembraid/), accessed 2026-12-05). The blog says this spreads bandwidth, tolerates loss without asking for specific chunks, and forces a blocking attacker into a visible denial of service ([Signal SPQR blog](https://signal.org/blog/spqr/), accessed 2026-12-05). The spec allows ML-KEM-1024 (same spec source).
- Apple iMessage PQ3 (Feb 2024) uses Kyber-1024 for the initial key and Kyber-768 for a rekey about every 50 messages or at least every 7 days. The PQ rekey adds more than 2 KB, so it is amortised ([Apple Security blog](https://security.apple.com/blog/imessage-pq3/), accessed 2026-12-05).
- KEM-based EDHOC: the KEMEDHOC* thesis (Aalto) reports more than 33% smaller messages and 15% faster handshakes than a direct signature adaptation ([Aalto thesis](https://aaltodoc.aalto.fi/items/beffa9d3-560c-4713-becb-41941ba4affa), accessed 2026-12-05). A Seoul National University study finds KEM-auth EDHOC message_1 and message_2 exceed 1500 bytes in the IKR case ([SNU MMLab PDF, Korean](https://mmlab.snu.ac.kr/wp-content/uploads/2026/04/MTU-제약-환경에서-Post-Quantum-EDHOC-성능-평가-및-분석.pdf), accessed 2026-12-05).

What each buys on bytes (inference, ML-KEM-1024 / ML-DSA-87 numbers):
- Replacing one ML-DSA-87 signature (4627 bytes) with one ML-KEM-1024 ciphertext (1568 bytes) saves about 3 kB per authenticated party.
- Pre-distributing static KEM keys (KEMTLS-PDK, Noise KK) removes the 1568-byte (or 2592-byte for ML-DSA) public key from every handshake.
- Amortising (PQ3, SPQR) does not cut bytes; it spreads them over normal traffic.

## 4. Pre-shared keys and PQ confidentiality

- WireGuard mixes an optional 32-byte PSK into the handshake "for, say, post-quantum resistance". Unused, it is all zeros ([WireGuard protocol page](https://www.wireguard.com/protocol/), accessed 2026-12-05).
- RFC 9973 (was draft-ietf-tls-8773bis-13, July 2026, Proposed Standard, obsoletes RFC 8773) mixes an external PSK with certificate auth. A strong PSK protects confidentiality against a CRQC because the attacker needs both the PSK and the key-agreement secret. It "does not offer improvement" for authentication ([datatracker](https://datatracker.ietf.org/doc/draft-ietf-tls-8773bis/), accessed 2026-12-05).
- RFC 9257 (Informational, July 2022): PSKs need at least 128 bits of entropy; combine with ephemeral key exchange for forward secrecy; sharing a PSK among more than two parties is NOT RECOMMENDED because any member can impersonate any other; PSK identities in clear allow linking ([RFC 9257](https://www.rfc-editor.org/rfc/rfc9257.html), accessed 2026-12-05).
- RFC 9258 (Standards Track, July 2022) derives per-protocol, per-KDF PSKs from one external PSK, bound to an ImportedIdentity ([RFC 9258](https://www.rfc-editor.org/rfc/rfc9258.html), accessed 2026-12-05).
- Why PSK gives PQ confidentiality: the session key is derived from a symmetric secret that a quantum attacker cannot recover from the wire; only Grover applies, so a 256-bit PSK keeps a large margin (inference, consistent with RFC 9973 and RFC 9257 above).
- Relevance: Meshtastic channels already use a PSK with AES-256-CTR when the key is 32 bytes ([Meshtastic encryption technical reference](https://meshtastic.org/docs/development/reference/encryption-technical/), accessed 2026-12-05). A shared channel PSK is a group PSK, so RFC 9257's impersonation warning applies (inference).

QR / out-of-band pairing in other systems:
- Signal safety numbers: compare a number or scan a QR in person; the newer QR carries only the safety number ([Signal support](https://support.signal.org/hc/en-us/articles/360007060632), [Signal blog](https://signal.org/blog/safety-number-updates/), accessed 2026-12-05).
- Matter onboarding QR ("MT:" string) carries a 27-bit setup passcode feeding PASE with SPAKE2+; the device stores a verifier, not the passcode ([Nordic Matter commissioning](https://nrfconnectdocs.nordicsemi.com/addons/ncs-matter/latest/matter/overview/commissioning.html), [Espressif esp-matter docs](https://documentation.espressif.com/esp-matter/en/latest/esp32c3/index.html), accessed 2026-12-05).
- Bluetooth LE Secure Connections OOB passes a 16-byte random and a 16-byte confirmation value (a commitment to the public key), often over NFC ([ST wiki, BLE OOB pairing](https://wiki.st.com/stm32mcu/wiki/Connectivity:STM32WB-WBA_BLE_security_-_out_of_band_pairing), [NFC Forum BTSSP 1.2](https://www.bluetooth.com/wp-content/uploads/2014/05/NFCForum-AD-BTSSP-1.2.pdf), accessed 2026-12-05).
- Pattern (inference): a QR can carry a 32-byte PSK or a 48-byte SHA-384 hash of a node's ML-KEM-1024 / ML-DSA-87 public key. A hash commitment lets the big key travel over the air once while authentication rests on the out-of-band channel.

## 5. Meshtastic and similar projects

Meshtastic:
- Issue #7028 "Zero-Trust Features" (13 Jun 2025) asked for Kyber, XMSS and McEliece. Locked and converted to discussion #7031 the same day ([issue #7028](https://github.com/meshtastic/firmware/issues/7028), accessed 2026-12-05).
- Discussion #7031: a 4 Dec 2026 reply asks for a staged PQ feasibility study for the 2.8 protocol transition. It favours FIPS 203 ML-KEM in a reviewed hybrid, computes ML-KEM-768 at 5+ frames per object against 239 usable bytes, and suggests out-of-band provisioning ([discussion #7031](https://github.com/meshtastic/firmware/discussions/7031), accessed 2026-12-05). No maintainer reply.
- PR #7854 "introducing Kyber as an optional encryption layer" (4 Sep 2025) was closed unmerged, within a minute of opening ([PR #7854](https://github.com/meshtastic/firmware/pull/7854), accessed 2026-12-05).
- PR #10478 "Packet Signing via XEdDSA" merged 13 Jun 2026. It signs sender, packet ID, port and payload; max signable payload rose from 120 to 169 bytes ([PR #10478](https://github.com/meshtastic/firmware/pull/10478), accessed 2026-12-05). The signature is 64 bytes, 66 encoded; broadcasts too large to fit go out unsigned ([Meshtastic limitations doc](https://meshtastic.org/docs/about/overview/encryption/limitations/), accessed 2026-12-05). 2.8.0 was revoked over a signing bug and replaced by 2.8.1 ([Meshtastic blog](https://meshtastic.org/blog/lets-talk-about-2-8/), accessed 2026-12-05).
- `gh search` of meshtastic/firmware issues and PRs for "ML-KEM" and "dilithium" returned nothing; "kyber" and "quantum" returned only #7028 and #7854 (run 2026-12-05). `gh search repos` for "meshtastic kyber", "meshtastic pqc", "meshtastic ml-kem" returned no forks or repos (run 2026-12-05).

MeshCore:
- Ed25519 identities, X25519 static-static ECDH, AES-128 ([MeshCore spec, identity](https://swaits.github.io/meshcore-spec/latest/15-identity.html), [eastmesh wiki](https://wiki.eastmesh.au/meshcore/encryption/), accessed 2026-12-05).
- Issue #4021 "Post Quantum Encryption" (4 Dec 2026) proposes X25519 + ML-KEM-512 with a fragmented exchange. A contributor replied that it needs ~10 packets against MAX_PACKET_PAYLOAD = 184, that ML-KEM-1024 needs at least 18, that MeshCore lacks forward secrecy today, and "Not going to happen IMO" ([MeshCore #4021](https://github.com/meshcore-dev/MeshCore/issues/4021), accessed 2026-12-05).

Reticulum:
- Uses X25519 and Ed25519, ephemeral ECDH for forward secrecy ([Reticulum README](https://github.com/markqvist/Reticulum), accessed 2026-12-05).
- Discussion #181 (2023): the maintainer rejected adding Kyber/Dilithium then as premature ([discussion #181](https://github.com/markqvist/Reticulum/discussions/181), accessed 2026-12-05).
- Discussion #816 (May 2025): RNS 0.9.5/0.9.6 move to AES-256 and "lay the groundwork" for PQ cipher suites "if and when that becomes relevant" ([discussion #816](https://github.com/markqvist/Reticulum/discussions/816), accessed 2026-12-05).

goTenna:
- Claims 384-bit ECDH (secp384r1) and AES-256 ([Forterra](https://thelastmile.forterra.com/?p=3297), [goTenna forum](https://meshcommunity.gotenna.com/t/message-encryption-protocol/3932), accessed 2026-12-05). CVE-2025-32890 reports a custom cipher without integrity checks ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-32890), accessed 2026-12-05). No PQ found.

Disaster Radio and LoRa APRS:
- No Disaster Radio crypto or PQ material found.
- LoRa APRS runs on amateur bands, where Part 97 §97.113(a)(4) bars messages encoded to obscure meaning ([eCFR Part 97](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97), accessed 2026-12-05). Not relevant to our license-free 915 MHz target, except that any "licensed mode" must stay unencrypted (inference; Meshtastic has an open PR on signed plaintext admin in licensed mode, [PR #12448](https://github.com/meshtastic/firmware/pull/12448), accessed 2026-12-05).

## 6. Fragmentation and large-message transport over LoRa

- LoRa Alliance TS004 Fragmented Data Block Transport v1.0.0 (10 Sep 2018): FragSessionSetupReq carries NbFrag (2 bytes) and FragSize (1 byte). It uses a Gallager-style parity-check FEC; "a 10% redundancy ... allows the receiver ... to loose roughly 10% of the incoming frames" ([TS004 v1.0.0 PDF](https://lora-alliance.org/wp-content/uploads/2020/11/fragmented_data_block_transport_v1.0.0.pdf), accessed 2026-12-05). The receiver needs M linearly independent fragments, with small statistical overhead (same source). A v2.0.0 exists ([LoRa Alliance resource page](https://resources.lora-alliance.org/document/lorawan-fragmented-data-block-transport-specification-v1-0-0), accessed 2026-12-05).
- RFC 9011 SCHC over LoRaWAN gives ACK-on-Error with bitmap ACKs (see section 2).
- Meshtastic firmware has no general over-the-air fragmentation. The firmware search for "fragmentation" found only unrelated issues; PR #10928 chunks the phone API link, not the radio ([PR #10928](https://github.com/meshtastic/firmware/pull/10928), accessed 2026-12-05). The 239-byte figure above is the hard per-frame ceiling (inference).
- Meshtastic_File_Transfer (landandair): 232-byte chunks, index-based NACK of missing packets, up to ~59 KB, 10-1000 bytes/s; author no longer maintains it ([repo](https://github.com/landandair/Meshtastic_File_Transfer), accessed 2026-12-05). A client feature request references it and is still open ([network-management-client #432](https://github.com/meshtastic/network-management-client/issues/432), accessed 2026-12-05).
- The Meshtastic ATAK plugin has file transfer that requires the SHORT_TURBO (500 kHz) preset ([ATAK-Plugin #104](https://github.com/meshtastic/ATAK-Plugin/issues/104), accessed 2026-12-05). SHORT_TURBO is legal at US 915 (same source).
- Signal SPQR's erasure-coded chunking (section 3) is the best-documented scheme for carrying ML-KEM objects over many small, lossy messages.

## Summary for design-options author (inference)

1. The CNSA 2.0 target already exists as an IETF constrained suite: LAKE pqsuites TBD3 (ML-KEM-1024, ML-DSA-87, A256GCM, SHA-384). It is KEM-only in EDHOC.
2. The P-384 + ML-KEM-1024 hybrid has fixed codepoints and sizes: TLS 0x11ED (RFC 10024), HPKE 0x0051 (draft-ietf-hpke-pq-05), LAMPS composite OID (SHA3-256 combiner).
3. Signatures are the size problem: 4627 bytes per ML-DSA-87 signature vs 1568 per ML-KEM-1024 ciphertext. KEMTLS-PDK, AuthKEM, PQNoise and authkem-edhoc all exist to avoid them.
4. Cached or QR-pinned static keys plus PSK mixing is the cheapest PQ confidentiality path.
5. Fragment with erasure coding (SPQR, TS004) or ACK-on-Error bitmaps (RFC 9011).

## Weak evidence

- No over-the-air LoRa PQ handshake measurement (airtime, loss, energy) was found. The MDPI "62 packets" figure is from a search snippet only; the publisher blocked fetching.
- Figlarz and Hessel 2024 (IEEE WF-IoT) results are unverified; only the citation and a thesis abstract snippet were seen.
- Commey (Matter) and Liu et al. (BLE) are single-group preprints; Matter results are simulation.
- The SNU EDHOC paper is in Korean and was read only via a search snippet. KEMEDHOC* is a thesis, not peer-reviewed.
- RFC numbers 9964, 9973 and 10024 and all draft versions/states come from datatracker pages as fetched on 2026-12-05 through a summarising fetch tool; I did not cross-check each at rfc-editor.org.
- draft-ietf-cose-hpke-pq-pqt-01's exact suite list (whether ML-KEM-1024 remains) was not confirmed.
- PQNoise mapping to KK/IK and all byte estimates for KEM-auth handshakes on Meshtastic are my inference, not measured.
- Rosenpass sizes were not verified from the whitepaper; only the "fits an IPv6 UDP frame" claim was seen.
- goTenna crypto claims come from marketing, a forum and a CVE, not a spec.
- The dev.to post "I Put ML-KEM-768 Post-Quantum Crypto in a Mesh Network" ([dev.to](https://dev.to/phantomojo/i-put-ml-kem-768-post-quantum-crypto-in-a-mesh-network-heres-what-broke-1495), accessed 2026-12-05) was not read and is not used above.
- Meshtastic GitHub searches cover meshtastic/* only; forks outside GitHub search, Discord and forum threads were not searched.
