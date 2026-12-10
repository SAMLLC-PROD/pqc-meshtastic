# Pack 05: Design options for CNSA 2.0 on Meshtastic

Target (owner's ruling 2026-12-04, fixed): P-384 + ML-KEM-1024 hybrid key establishment, ML-DSA-87 signatures,
AES-256, SHA-384. No option below proposes ML-KEM-768 or X25519-only as the target. This pack gives options only,
with pros, cons and costs taken from packs 01–04. It writes no firmware. All sources accessed 2026-12-05.
"(inference)" marks our reasoning. Airtime figures are from pack 03 Table 3.3 (LONG_FAST, one hop, no loss) unless
stated otherwise.

## 0. Facts every option must live with

- 228 application bytes per fragment on a plain channel, 216 inside a PKI DM (pack 03 §1). Meshtastic has no
  fragmentation; oversize packets are refused
  ([Router.cpp perhapsEncode](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/Router.cpp#L1304), accessed 2026-12-05).
- Object sizes: hybrid share 1665 B each way, ML-KEM-1024 ct 1568 B, ML-DSA-87 sig 4627 B, pk 2592 B
  ([FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf),
  [FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf),
  [RFC 10024 / draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/), accessed 2026-12-05; pack 02 §1).
- One ML-DSA-87 signature (21 fragments, 44 s) costs more airtime than a whole unauthenticated hybrid exchange
  (16 fragments, 33 s) (pack 03 Table 3.3).
- The radio, not the CPU, is the cost: about 6 J of TX per side for a hybrid exchange on LONG_FAST against about
  23 mJ of compute for a full PQ TLS handshake on ESP32 (pack 03 §3; [Gillot et al.](https://arxiv.org/html/2610.27766), accessed 2026-12-05).
- nRF52840 is the tight board: about 47–91 KB flash headroom against about 51–55 KB for the low-stack suite; full PQ
  peer keys (4,257 B each) cannot go in its 28 KB LittleFS node DB (pack 02 §5;
  [firmware PR #11866](https://github.com/meshtastic/firmware/pull/11866),
  [#11873](https://github.com/meshtastic/firmware/pull/11873), accessed 2026-12-05).
- NSA does not require hybrid but allows P-384 then ML-KEM-1024 in its IPsec profile
  ([draft-guthrie-cnsa2-ipsec-profile-02](https://datatracker.ietf.org/doc/html/draft-guthrie-cnsa2-ipsec-profile-02), accessed 2026-12-05; pack 02 §2).
  NSA's profiles authenticate with ML-DSA-87; none uses KEM-based authentication (inference from pack 02 §2 and
  pack 04 §2). This matters for options 3 and the recommendation.
- An IETF constrained suite already matches the CNSA 2.0 algorithms: EDHOC suite TBD3 (ML-KEM-1024, ML-DSA-87,
  A256GCM, SHA-384) in [draft-ietf-lake-pqsuites-02](https://datatracker.ietf.org/doc/draft-ietf-lake-pqsuites/)
  (accessed 2026-12-05; pack 04 §2). It is KEM-only, without the P-384 half.

## 1. Option 1: session-once hybrid KEM with fragmentation (signatures on air)

**What.** A fresh P-384 + ML-KEM-1024 exchange per session, authenticated by one ML-DSA-87 signature each way over
the transcript. Public keys either sent on air (pack 03 scenario C) or already held (scenario B). Fragments carried
on a private portnum with a fragment layer.

**Cost.** B: 56 fragments, 120 s on LONG_FAST, 18 s on SHORT_TURBO. C: 80 fragments, 170 s. At 3 hops and p = 0.8
per fragment, B is about 450 s of channel time (pack 03 Tables 3.3–3.4). Compute per side on nRF52840: ML-DSA-87
sign about 0.5 s with the low-stack build, verify about 0.16 s; P-384 about 0.4 s per op (pack 02 §3–4).

**Pros.**
- Closest to NSA's own profiles: ML-DSA-87 authentication, hybrid like the IPsec profile (inference).
- No provisioning step; works with strangers if a trust root exists.
- Forward secrecy from ephemeral keys on both halves.

**Cons.**
- Signatures dominate: 73% of B's bytes are the two signatures (9,254 of 12,648 B) (inference, pack 03 Table 3.2).
- 56–80 fragments: whole-message arrival is p^n; at p = 0.9 a 28-fragment message arrives whole 5% of the time
  without per-fragment recovery (pack 03 Table 3.5).
- A 2-minute burst on LONG_FAST pushes channel utilisation over Meshtastic's 25%/40% gates and holds back other
  nodes' periodic traffic (pack 03 §3; [airtime.cpp](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/airtime.cpp#L334), accessed 2026-12-05).
- Option C on air also needs a trust root for the ML-DSA keys (a CA key or pinned fingerprints), so it does not
  remove provisioning, it moves it (inference).

## 2. Option 2: out-of-band, pre-placed public keys (QR or USB at pairing)

**What.** Both ends are ours. At pairing, each node's long-term public keys (ML-KEM-1024 ek, ML-DSA-87 pk, P-384) are
placed on the peer by a channel the attacker cannot touch: USB serial from a laptop, BLE from the phone app, or a QR
code. On air, only ephemeral or encapsulated material moves (pack 03 scenarios D, D2, E).

**QR limit.** A version-40-L QR code holds at most 2,953 bytes in binary mode
([Thonky QR capacity table](https://www.thonky.com/qr-code-tutorial/character-capacities), accessed 2026-12-05). One
node's bundle is 1,568 + 2,592 + 97 = 4,257 B (pack 02 §5), so it does not fit one QR code. Two practical forms
(inference):
- QR carries a 48-byte SHA-384 fingerprint of the bundle (plus node id and a 32-byte pairing PSK); the full bundle
  then moves over USB, BLE or once over the air and is checked against the fingerprint.
- Or the bundle moves over USB/BLE only, and the QR code is a human check (like Signal safety numbers or the Matter
  onboarding QR; pack 04 §4).

**Cost.** On-air bytes drop to scenario D: 17 fragments, 33 s on LONG_FAST, the same as an unauthenticated exchange
(pack 03 Table 3.3). Storage per peer: 4,257 B full, or 48 B fingerprint (pack 02 §5).

**Pros.**
- Removes all public keys from the air and, with option 3, all signatures.
- Fits our case: we own both ends (packet frame).
- Fixes the trust-on-first-use weakness that Meshtastic's PKI has today. Its key-overwrite bug (CVE-2025-55293) was a
  TOFU bypass ([GHSA-95pq-gj5v-4fg2](https://github.com/meshtastic/firmware/security/advisories/GHSA-95pq-gj5v-4fg2), accessed 2026-12-05).
- A pairing PSK mixed into the key schedule adds PQ confidentiality even if both public-key halves fail
  ([RFC 9973 via draft-ietf-tls-8773bis](https://datatracker.ietf.org/doc/draft-ietf-tls-8773bis/), accessed 2026-12-05; pack 04 §4).

**Cons.**
- A human step per pair. Does not scale to strangers on a public mesh.
- nRF52 nodes can hold full bundles for only about 6 peers in the 28 KB LittleFS (pack 02 §5). They need fingerprints
  plus on-demand fetch, or a short favourites list.
- A pairwise PSK is fine; a group PSK lets any member impersonate any other
  ([RFC 9257](https://www.rfc-editor.org/rfc/rfc9257.html), accessed 2026-12-05).

## 3. Option 3: KEM-based authentication to keep ML-DSA off the air

**What.** Each side proves identity by decapsulating a ciphertext sent to its pre-placed static ML-KEM-1024 key,
instead of signing (KEMTLS-PDK, PQ Noise KK, draft-ietf-lake-authkem-edhoc) (pack 04 §3). With the P-384 hybrid on
the ephemeral side, this is pack 03 scenario D (implicit mutual auth) or D2 (adds an ephemeral ML-KEM key for PQ
forward secrecy).

**Sources.** [KEMTLS-PDK, ePrint 2021/779](https://eprint.iacr.org/2021/779);
[PQ Noise, ePrint 2022/539](https://eprint.iacr.org/2022/539);
[draft-ietf-lake-authkem-edhoc-01](https://datatracker.ietf.org/doc/draft-ietf-lake-authkem-edhoc/); all accessed 2026-12-05.

**Cost.** D: 3,442 B, 17 fragments, 33 s on LONG_FAST. D2: 6,578 B, 31 fragments, 63 s (pack 03 Table 3.3). Against
B (signatures on air, keys pre-placed) that is 3.6× and 1.9× less airtime. Compute: two or three ML-KEM-1024
operations per side (about 17 ms each on nRF52840) plus P-384 (pack 02 §3–4).

**Pros.**
- Lowest airtime of any mutually authenticated option.
- No ML-DSA sign on the radio node at handshake time, so the nRF52 build can be ML-DSA verify-only (2,720 B stack)
  or have no ML-DSA at all (pack 02 §5).
- Well-studied shape with proofs (KEMTLS-PDK, PQ Noise).

**Cons.**
- Not in any NSA CNSA 2.0 profile. CNSA 2.0 names ML-DSA-87 for signatures; implicit KEM authentication is a design
  that uses only CNSA algorithms, but no NSA document blesses it (inference; pack 02 §2). To keep ML-DSA-87 as the
  root of authority, the static KEM keys should be signed with ML-DSA-87 at provisioning (off air), and that
  signature checked once when the key is placed (inference).
- D without D2 has PQ forward secrecy only through the static keys: a later compromise of a static ML-KEM key
  exposes past sessions' ML-KEM half. D2 fixes this for 14 more fragments (inference).
- Authentication is implicit until the key-confirmation MAC arrives; the protocol must not act on data before the
  MAC checks (inference; same rule as KEMTLS).

## 4. Option 4: relay-node key caching

**What.** Relays (ROUTER role, mains-powered, ESP32-S3 with PSRAM) cache public key bundles and serve them on
request, and/or cache fragments so a lost fragment is repaired from the nearest relay rather than end to end.

**Cost.** Storage: 4,257 B per bundle; an ESP32-S3 with 8–16 MB flash holds hundreds (pack 02 §5). Airtime: a bundle
fetched from a 1-hop relay instead of a 3-hop origin costs 1/3 of the relay airtime (pack 03 §3, inference).
Fragment repair from a neighbour avoids the p^(n·h) collapse of end-to-end retry (pack 03 Table 3.5).

**Pros.**
- Makes option 2's fingerprint-only nRF52 storage workable: the nRF52 fetches the full bundle from a nearby relay and
  checks it against its stored 48-byte fingerprint (inference).
- Relays need no secrets: bundles are public and authenticated by fingerprint or ML-DSA-87 signature (inference).
- Meshtastic already has relays that store and forward (Store & Forward module, ESP32 + PSRAM only)
  ([S&F docs](https://meshtastic.org/docs/configuration/module/store-and-forward-module/), accessed 2026-12-05).

**Cons.**
- New firmware on relays, not only on endpoints; mixed meshes with stock relays will not cache.
- A cache is a target for flooding with junk bundles; requires rate limits and fingerprint checks before storing
  (inference).
- Fragment caching at relays costs RAM per in-flight message (about 1.7–6.6 kB per handshake message) (inference).

## 5. Option 5: symmetric ratchet after one PQ exchange

**What.** Run one hybrid exchange (any of options 1–3), derive a root key with HKDF-SHA-384 over both shared secrets,
then send traffic under AES-256 (GCM or CCM) with per-message keys from a symmetric hash ratchet. Repeat the PQ
exchange only on a schedule (days, or N messages), or spread it over normal traffic as Signal's SPQR does.

**Sources.** Signal's ML-KEM Braid / SPQR chunks ML-KEM objects with Reed-Solomon erasure coding so any N chunks
rebuild the object ([ML-KEM Braid spec](https://signal.org/docs/specifications/mlkembraid/), accessed 2026-12-05;
pack 04 §3). HKDF and SHA-384 per CNSA 2.0 (pack 02 §2).

**Cost.** Per message: no extra bytes beyond today's 12-byte AEAD overhead (8-byte tag + 4-byte nonce) used by PKI DMs,
or 16 bytes for a full GCM tag (pack 01 §2.2; inference). A 16-byte tag versus Meshtastic's 8-byte CCM tag costs 8
application bytes per frame (inference).

**Pros.**
- Moves the PQ airtime cost out of the per-message path: 33–63 s once, then normal message sizes (inference).
- Forward secrecy within a session (hash ratchet); post-compromise recovery at each new PQ exchange.
- Today's Meshtastic DMs have no forward secrecy at all (static X25519) (pack 01 §1.2).

**Cons.**
- Ratchet state per peer must survive reboots on nRF52 flash (wear, 28 KB LittleFS) (inference).
- Lost or reordered LoRa packets need a skipped-key window, which costs RAM and is a known source of bugs
  (inference).
- Broadcast channels are group traffic: a pairwise ratchet does not cover them. A group key would have to be wrapped
  to each member with ML-KEM-1024 (1,568 B per member) or set from a 32-byte QR-distributed PSK (inference).

## 6. Fragment layer (needed by every option)

Pick per-fragment recovery, not message retry (pack 03 §3):
- **ACK-on-Error bitmap** after a burst, as in SCHC over LoRaWAN
  ([RFC 9011](https://www.rfc-editor.org/rfc/rfc9011.html), accessed 2026-12-05). A 1,665-byte hybrid share fits one
  RFC 9011 datagram (2,520 B max) (pack 04 §2).
- **Erasure coding**, as in LoRa Alliance TS004, where about 10% redundancy survives about 10% frame loss
  ([TS004 v1.0.0](https://lora-alliance.org/wp-content/uploads/2020/11/fragmented_data_block_transport_v1.0.0.pdf), accessed 2026-12-05),
  or SPQR's Reed-Solomon chunks.
- Bind every fragment to session id and message index, verify only the whole reassembled object, bound buffers and
  timeouts ([draft-rfcxml-pqc-key-fragmentation-00](https://datatracker.ietf.org/doc/draft-rfcxml-pqc-key-fragmentation/), accessed 2026-12-05; pack 04 §1).

## 7. Downgrade rules (all options)

Meshtastic's own advisories show why these are needed. CVE-2025-53627: a PSK holder forged DMs that clients showed as
PKI-encrypted, through a silent fallback to channel crypto
([GHSA-377p-prwp-4hwf](https://github.com/meshtastic/firmware/security/advisories/GHSA-377p-prwp-4hwf), accessed 2026-12-05).
CVE-2025-55292: a forged NodeInfo set the licensed (ham) flag and downgraded DMs to channel crypto
([GHSA-45vg-3f35-7ch2](https://github.com/meshtastic/firmware/security/advisories/GHSA-45vg-3f35-7ch2), accessed 2026-12-05).
Rules (inference, design statements):

1. **CNSA only, no classical fallback once paired.** A peer marked CNSA-paired is never again accepted under X25519
   PKI, channel PSK alone, or plaintext. Failure to complete a CNSA handshake means no session, not a weaker one.
2. **Suite id in the transcript.** The suite identifier and both parties' key fingerprints are hashed (SHA-384) into
   the key schedule and the confirmation MAC, so a stripped or altered suite offer breaks the MAC.
3. **No suite negotiation on air.** There is one suite. A version byte in the fragment header is for rejecting, not
   negotiating.
4. **Pairing state is not settable over the air.** No NodeInfo, admin or flag field can clear the CNSA-paired mark or
   change a pinned key; only the local USB/BLE pairing path can (lesson of CVE-2025-55292 and CVE-2025-55293).
5. **The UI must show the real protection level** of each message; a non-CNSA message from a CNSA peer is dropped,
   not shown with a warning (lesson of CVE-2025-53627).
6. **Licensed (ham) mode and CNSA are exclusive.** Encryption is not allowed in amateur mode (packet frame); a node
   switched to ham mode drops all CNSA sessions rather than sending their traffic in clear.
7. **Rekey failure does not fall back.** If a scheduled PQ re-exchange fails, the old ratchet continues until a hard
   limit, then the session ends.

## 8. Comparison

| Option | On-air bytes per handshake | Fragments | LONG_FAST s | SHORT_TURBO s | Mutual auth | PQ forward secrecy | nRF52 fit | Provisioning |
|---|---|---|---|---|---|---|---|---|
| 1 (B) hybrid + ML-DSA-87 on air, keys held | 12,648 | 56 | 120 | 5.7 | yes, ML-DSA | yes | tight (sign + verify) | key placement |
| 1 (C) + public keys on air | 17,832 | 80 | 170 | 8.0 | yes, needs trust root | yes | tight | trust root |
| 2 + 3 (D) pre-placed keys, KEM auth | 3,442 | 17 | 33 | 1.6 | yes, implicit + MAC | static-key only | good (verify-only or none) | QR/USB pairing |
| 2 + 3 (D2) + ephemeral ML-KEM | 6,578 | 31 | 63 | 3.0 | yes, implicit + MAC | yes | good | QR/USB pairing |
| A (no auth) | 3,394 | 16 | 33 | 1.5 | no | yes | good | none |

Figures: pack 03 Tables 3.2–3.3; fit: pack 02 §5. Options 4 and 5 sit on top of any row.

## 9. Ranking (inference)

1. **Top: pre-placed keys (option 2) + KEM-authenticated hybrid with an ephemeral ML-KEM key (option 3, D2) + symmetric
   ratchet (option 5) + ACK-on-Error fragments.** ML-DSA-87 is kept for what it is good at here: signing each node's
   key bundle at provisioning, checked off air. 31 fragments, about 63 s on LONG_FAST or 3 s on SHORT_TURBO, once per
   pairing or rekey. Fits nRF52840 with a verify-only ML-DSA build. Weakness: no NSA profile uses KEM authentication,
   so this is CNSA algorithms in a non-NSA protocol.
2. **Fallback if KEM authentication is ruled out:** option 1 (B) with keys pre-placed, ML-DSA-87 signatures on air,
   on a 500 kHz preset, plus the ratchet. About 4× the airtime of D, but it mirrors NSA's profiles.
3. **Add option 4 (relay caching)** once there are more than a handful of nRF52 nodes, so they can keep fingerprints
   instead of full bundles.

Open decision for Ron: is KEM-based authentication (with ML-DSA-87 only at provisioning) acceptable under the CNSA 2.0
ruling, or must every handshake carry ML-DSA-87 signatures on air?

## Weak evidence

- No over-the-air LoRa PQ handshake has been measured by anyone we found (pack 04 Weak evidence); every airtime figure
  here is computed, not measured.
- The claim that NSA profiles never use KEM-based authentication rests on the two NSA drafts read in pack 02 (TLS 1.3
  and IPsec); the NSA FAQ itself could not be fetched (HTTP 403, pack 02 Weak evidence).
- The nRF52840 flash headroom (47 vs 91 KB) is unresolved (pack 02 §5); option fit on nRF52 depends on it.
- The ratchet, fragment-header and downgrade rules are design statements, not tested designs.
- QR capacity figure is from a tutorial table, not the ISO/IEC 18004 text.
- Relay caching costs are estimates; no Meshtastic relay caches keys today.
