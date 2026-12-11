# Post-quantum authentication for Meshtastic (LoRa) — research and design

An idea in progress: bring CNSA 2.0-grade post-quantum security to a Meshtastic LoRa mesh without drowning a
255-byte radio frame in 4.6 KB signatures.

**The core idea (split-path, TESLA-style):**
- Key establishment: hybrid P-384 + ML-KEM-1024; data AES-256; hashes SHA-384.
- Authentication: ML-DSA-87, but used *rarely*: at pairing, and once per epoch to sign a hash-chain anchor.
- Every packet carries only a 24-byte truncated HMAC-SHA-384 tag; the MAC key is disclosed later (TESLA, RFC 4082),
  so packets verify after a short delay (about 100 s on LONG_FAST, about 30 s on a 500 kHz preset).
- The one big signature per epoch is Reed-Solomon erasure-coded into 227-byte pieces (k = 22), so it survives loss
  and can arrive over the mesh, over a second license-free broadcast path, or both.
- Time is the attack surface (a clock pushed back accepts forgeries): time is a bound that only grows, synced by a
  KEM-authenticated nonce exchange, GNSS optional and never allowed to step back.
- Amateur radio as the second path was studied (FCC Part 97): fine as a personal experiment, not clearly authorized
  for a product, so the product path is Part 15 (license-free).

**Start here:** `research/split/SUMMARY.md` (the design and the ten key facts), then `DECISIONS.md` (D1–D7),
`BENCH-KIT.md` (the ~$35 bench kit and the four measurements that settle what paper can't), `TEST-BACKLOG.md`.
Two different "micro channels": the **assembly micro channel** (`research/split/S4`) is required: the small,
overt per-packet fields (24 B tag, 9 B selector, disclosed keys) that tie the mesh packets to the epoch anchor.
The **brownout tier** (`research/06-micro-channel-test.md`) is an optional add-on and a bench test: can a few control
bits keep working when the link is degraded but sync still holds? The auth design does not depend on it.

`research/01-06` is the first-pass study (Meshtastic today, PQC sizes and cost, airtime math, prior art, design
options); `research/split/S1-S7` is the split-path study. `tools/airtime.py` and `tools/split.py` reproduce the
numbers.

**Status:** paper research and a host simulator done; no firmware yet. Next: bench measurements on
2× XIAO ESP32-S3 + 1× XIAO nRF52840 with Wio-SX1262.

## Simulator (V0) and corrections to the paper

`sim/` is a host-side Python simulator of the whole design (TESLA chain, ML-DSA-87 epoch anchor, Reed-Solomon
pieces, time bound, lossy multi-hop channel, attacks). Results: `research/SIM-V0-REPORT.md`. Run:
`python3 -m venv .venv && .venv/bin/pip install -r sim/requirements.txt && .venv/bin/python -m pytest sim/tests`
(72 tests; real ML-DSA-87 via pqcrypto; without it a clearly labelled stub is used and one test fails on purpose).

It confirms the paper's main numbers (33 B per packet, ~70 s verify on LONG_FAST / ~17 s on SHORT_TURBO at 3 hops,
0.08% airtime per epoch, forged pieces cause denial only, clock push-back rejected) and corrects four points:
1. **Size d with a clock bound of about 5 s, not 1 s.** With 1 s, LONG_FAST at 2 hops verifies nothing (safe, but useless).
2. **Mesh-only time sync fails 3 hops from the hub** (round trip ~30 s > what d = 6 absorbs): nodes that far need a
   time source within 1 hop (neighbour or GNSS) or a larger d.
3. **Holdover bound is δ0 + 2ρ·elapsed**, not δ0 + ρ·elapsed; re-sync about hourly on fast presets.
4. **Bursty loss needs about twice the pieces** of independent loss (99.99% at p = 0.9: 70 vs 33 with mean burst 5).
The `research/` packs are unchanged; read them with these corrections.

## Opcode language (V0)

`research/OPCODES-V0.md` + `sim/opcodes.py`: a short, published ASCII opcode language for mesh messages (readable
`0:` version mark, CRC, TESLA tag on action opcodes) and a 5-bit "brownout" tier of 32 of the same opcodes, Golay(24,12)
coded, meant to fill the micro channel. Results in `research/SIM-V0-REPORT.md` §7. Finding: on stock firmware the
brownout tier is delivered as ASCII anyway, using ~23× less airtime when it rides in existing traffic; bursty loss needs
copies spread in time. The brownout set carries only requests and status, so a miscorrected word can cause a spurious
reply, never an action. The table is published so the meaning is open to any listener (see §5 on 47 CFR 97.113).

Notes: this public copy omits some internal working notes; references to `_research-hw-and-test.md` and
`packets/...` point to those and are not included. Claims are marked confirmed (with primary-source links) or
"inference"; every pack ends with its weak evidence. Ham-law material is facts, not legal advice.
Contact: open an issue.
