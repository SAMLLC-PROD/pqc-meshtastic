# Decisions

## D1 (Ron, 2026-12-05): authentication stays ML-DSA-87, used rarely
- No KEM-only identity: CNSA 2.0 profiles authenticate with ML-DSA-87, and KEM-based authentication is not a listed method.
- ML-DSA-87 is used at provisioning (pairing) and once per epoch over a hash-chain anchor (TESLA-style); each packet
  carries only a short HMAC-SHA-384 tag under delayed key disclosure. Key establishment: P-384 + ML-KEM-1024 hybrid.
- Final parameters (epoch length, tag length, disclosure delay, time-sync bound) wait for the split-path research
  (packets/SPLIT-PATH-PQ-AUTH-V0.md).

## D2-D7 (Ron, 2026-12-05, "as recommended" on packs/split/SUMMARY.md open questions)
- D2: TESLA is accepted under the CNSA 2.0 ruling: per-packet symmetric MACs with delayed key disclosure, ML-DSA-87 on
  epoch anchors (and at provisioning, D1); packets verify after the disclosure delay (~100 s on LONG_FAST).
- D3: MAC tag 24 bytes (HMAC-SHA-384 truncated), the length in NSA-authored text; not 16.
- D4: the ham path is a personal experiment only, never product infrastructure; the product's second path is license-free.
- D5: anchors signed by one hub first; per-originator anchors later for a peer mesh.
- D6: move the mesh to a 500 kHz preset (SHORT_TURBO / MEDIUM_TURBO / LONG_TURBO): shorter verification delay, and it
  settles the 15.247 bandwidth question.
- D7: time source = KEM-authenticated nonce sync plus GNSS where present; GNSS not required on every node.
