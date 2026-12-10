# S4: The assembly micro channel: per-packet fields that join the two paths

Question: what small set of fields must ride in every Meshtastic packet so a receiver can join it to the signature
material from the other path; how many bits; how protected; what it costs against the 227 B fragment; how the receiver
joins the paths; and what happens when one path is down. This is the internal simulation work tie-in the packet asks for.
All sources accessed 2026-12-05. "(inference)" marks our reasoning. Tables come from `tools/split.py`. Packs S1
(TESLA), S2 (time), S3 (pieces) give the inputs; S7 verified the Meshtastic facts used here.

## 1. The design this pack assumes (from S1–S3)

- One ML-DSA-87 signature per **epoch** signs an anchor message: sender id, epoch id, start time T0, interval T_int,
  disclosure delay d, chain length N, chain anchor K_0, MAC length, and (S3 option C) commitments to the next epoch's
  signature pieces.
- Each mesh packet in interval i carries a MAC under a key derived from K_i. K_i is disclosed d intervals later.
- The signature travels as k = 22 erasure-coded pieces of 227 B (S3), on the ham path, the mesh, or both.
- Disclosed keys are public once disclosed, so they can ride either path in the clear (inference; the ham legality of
  this is S5's question).

## 2. Fields per mesh packet

### Table S4.1

| Field | Bytes | Why this size (inference) |
|---|---|---|
| version + flags | 1 | 2 bits version; flags: ham path seen recently, key packet follows, piece-in-packet, reserved |
| epoch id (low 16 bits) | 2 | 65,536 epochs = 179 years at 24 h; the signed anchor carries the full id, so this is only a selector |
| interval index i | 2 | 8,640 intervals per 24 h at T_int = 10 s (S1 §5, S2 Table S2.4) fits in 14 bits. Explicit, so a packet near an interval boundary is never ambiguous. (S1 counts a 3 B index without a separate epoch field; same purpose.) |
| anchor hash prefix | 4 | The join key: first 32 bits of SHA-384(anchor message). Picks which ham-path anchor/signature this packet needs. A lookup hint only; security comes from the MAC and the signature. |
| MAC | 24 | HMAC-SHA-384 truncated to 192 bits (HMAC-SHA-384-192), S1 §5's recommendation; 16 B if bytes are tight |
| **Core total** | **33** | 25 with a 16 B MAC |
| + disclosed key K_(i−d) in every packet | +48 | full SHA-384 chain value (S1 §5); **not recommended** (S1 Option A) |
| Instead: one separate key packet per burst (S1 Option B) | 75 B frame | 16 header + 8 protobuf + 3 index + 48 key; 0.81 s on LONG_FAST, sent d intervals after the burst. Used when the ham path is down; otherwise keys ride the ham path's key beacon. |

The MAC input is: Meshtastic `from`, `to`, packet `id`, the four selector fields above, and the application payload
(inference). Including `from`/`id` binds the MAC to the cleartext header that relays do not change
([FW RadioInterface.h PacketHeader L35-L56](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioInterface.h#L35));
the hop fields, `next_hop` and `relay_node`, are rewritten by relays and must stay out (V0 pack 01 §1.4 shows XEdDSA
excludes them for the same reason).

Where the fields live: inside the encrypted `Data.payload` of a private portnum (≥ 256), as the first 33 bytes before
the application data (inference). Outsiders then see nothing new; and since channel AES-CTR has no MAC
([FW CryptoEngine.cpp L114](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/CryptoEngine.cpp#L114)),
the TESLA MAC is also the first real integrity check these packets get.

### Table S4.2: cost against the 227 B fragment and in airtime (50 B application message)

| Variant | assembly B | share of 227 B | LONG_FAST ToA s, base → with (Δ) | SHORT_TURBO ToA ms, base → with (Δ) |
|---|---|---|---|---|
| core (MAC 24 B) | 33 | 15% | 0.80 → 1.05 (+31%) | 35.4 → 48.2 (+36%) |
| core with MAC 16 B | 25 | 11% | 0.80 → 0.97 (+20%) | 35.4 → 44.4 (+25%) |
| core, in-packet rep-3 on the 5 B selector (custom FW only) | 43 | 19% | 0.80 → 1.13 (+41%) | 35.4 → 50.8 (+43%) |
| core, Golay(24,12) on the 5 B selector, 4 codewords = 12 B (custom FW only) | 40 | 18% | 0.80 → 1.09 (+36%) | 35.4 → 50.8 (+43%) |
| key in every packet (core + 48 B key) | 81 | 36% | 0.80 → 1.42 (+76%) | 35.4 → 64.8 (+83%) |
| separate key packet (75 B frame), once per burst | — | — | 0.80 s per burst | 35.4 ms per burst |

For full 227 B fragments the 33 B costs 15% of capacity and nothing in airtime (the frame is full either way); for
short texts it adds about a third to the airtime (inference). Compare: one ML-DSA-87 signature per packet would be
21 extra fragments, 44 s on LONG_FAST (S7 §2.6).

## 3. How it is protected, and the correction to the packet's framing

The packet describes the micro channel as "small, heavily protected" bits. On stock Meshtastic, in-packet protection
buys nothing:

- Stock firmware turns the LoRa payload CRC on and drops any frame that fails it, logging only SNR/RSSI (S7 §2.10:
  [FW RadioLibInterface.cpp ~L975](https://github.com/meshtastic/firmware/blob/3a08426db042ed1f31faa9ae92540f1f3c3af59d/src/mesh/RadioLibInterface.cpp#L975)).
  So the 33 bytes arrive all correct or not at all, together with the rest of the packet (V0 pack 06 §1 reached the
  same conclusion for the micro-channel test).
- Repetition or BCH/Golay inside the packet would therefore never correct anything on stock firmware. It only spends
  bytes (Table S4.2, rows 2–3).

The protection that does work (inference):
1. **Redundancy across packets.** Every packet carries the full selector, so losing packets loses no assembly state.
2. **Redundancy from time.** The epoch and interval are also predictable from the local clock bound (S2), so a receiver
   can check a selector for plausibility (|i − i_expected| ≤ a few intervals) before buffering.
3. **Redundancy across paths.** Keys and signature pieces can come by either path (S3 §6, §5 below).
4. **Integrity by the MAC**, checked after disclosure; the anchor hash prefix is checked against a verified anchor.

In-packet FEC on the selector is worth keeping as an option only for custom firmware that keeps CRC-failed frames
(the "brownout tier" of the micro-channel line, V0 pack 06 §0). There a Golay(24,12) on the 5-byte selector (3 bit
errors corrected per 24) costs 7 B (Table S4.2) (inference).

## 4. (Section removed from the public copy: it cited unpublished internal simulation work.)

The conclusion used below: the assembly channel is ordinary, overt, authenticated protocol fields; nothing is carried in error patterns.

## 5. How the receiver joins the paths

State kept by a receiver (inference; sizes for the nRF52840's 256 KB RAM, V0 pack 02):

| Store | Contents | Size |
|---|---|---|
| Anchors | verified anchor messages, keyed by hash prefix: K_0, T0, T_int, d, N, next-epoch piece commitments | ~1 KB each incl. commitments; keep 2 (current, next) |
| Piece buffer | received pieces per anchor id, until k decode | 22–49 × 227 B ≈ 5–11 KB |
| Chain state | newest verified key K_j per sender and epoch | 48 B |
| Pending packets | packets waiting for their key, keyed by (sender, epoch, i) | 50 × 255 B ≈ 13 KB; oldest-first eviction |
| Clock bound | δ(t) of S2 §5 | — |

Procedure:
1. **Mesh packet arrives.** Decrypt with the channel key; parse the selector. Safety test (S2 §1): if the receiver's
   bound says K_i may already be disclosed, mark "unverifiable" and stop. Else buffer it as pending.
2. **Signature material arrives** (pieces from either path). When k good pieces are held (S3 §5 binding), decode and
   verify ML-DSA-87 over the anchor message. On success, store the anchor; its hash prefix now resolves selectors.
3. **A disclosed key K_j arrives** (ham key beacon, or a mesh key packet in self-contained mode). Check
   H^(j − m)(K_j) = K_m for the newest trusted K_m (or K_0). Any later key also yields all earlier ones, so lost
   disclosures cost nothing as long as one later key arrives (TESLA property, RFC 4082 §3).
4. **Verify** every pending packet of interval ≤ j under the derived MAC keys. Deliver as "verified" or drop.
5. A packet that arrived before its anchor is fine: it waits in step 1 until steps 2–3 complete, within the buffer limit.

## 6. Failure modes

| Condition | Effect | Fallback (inference) |
|---|---|---|
| **Ham path down** (no licensee on air, jammed, out of range) | No anchors, pieces or key beacons from it | Sender switches to self-contained mode: a 75 B key packet per burst (S1 Option B), anchor pieces on the mesh (S3 Table S3.4: ~70 s of LONG_FAST per epoch, or carried at pairing, S6). Authentication continues; airtime rises. |
| **Mesh path down** | No data. Nothing to authenticate. | Ham stream keeps anchors current, so recovery is instant when the mesh returns. |
| Ham path degraded (p ≈ 0.7) | Signature needs ~49 pieces instead of 33 (S3) | Longer carousel; mesh repair pieces on request. |
| Anchor late (pieces not yet complete) | Packets wait in the pending buffer | Buffer bounded; oldest dropped; shown "unverified". The next epoch's anchor can be pre-sent (S3 option C). |
| Key disclosures lost | None until epoch end, if any later key arrives | Key packets on the mesh as well as key beacons on the ham path. |
| Receiver clock bound exceeded (no GNSS, long holdover) | Cannot run the safety test | Stop verifying; nonce re-sync over the mesh (S2 §6). |
| **Sender clock slow** | Sender MACs with a key it has already disclosed → its packets become forgeable | Sender must apply the same time discipline as receivers, and never MAC with K_i after disclosure has begun (inference). |
| Sender reboot | Chain position lost → key reuse risk | Persist chain position before each disclosure; on doubt, start a new epoch (new anchor). |
| Junk packets with valid selectors (insider with channel key) | Fill the pending buffer | Per-sender quotas; drop on MAC failure; only insiders can do this. |
| Forged pieces on the ham path | Signature decode fails (DoS) | S3 §5: RS error decoding + next-epoch commitments. |
| Replay of an old packet | Fails the time test (old interval) | — |
| Epoch rollover | Two anchors live for d intervals | Keep current and next anchor (table in §5). |

## 7. What rides on the ham path, per epoch

| Item | Size | Rate |
|---|---|---|
| Anchor message | ~150 B + next-epoch commitments (33 × 24 = 792 B) | once per epoch, repeated in the carousel |
| Signature pieces | 33–49 × 227 B (S3) | carousel through the epoch |
| Key disclosure beacon: (sender, epoch, j, K_j) | ~60 B (48 B key) | one per T_int (every 10 s) |
| Station identification | per 47 CFR 97.119 | S5 |

All of it is public: anchors and signatures are verifiable by anyone, disclosed keys are released on purpose, and none
of it reveals the mesh plaintext (inference). Whether that satisfies "not encoded to obscure meaning" is S5.

## Weak evidence

- MAC 24 B and key 48 B follow S1 §5; Table S4.2 shows the 16 B MAC alternative.
- Buffer sizes are estimates; no firmware was written.
- The internal simulation work results are simulations on AWGN links (their own stated scope); I quote them only for the direction of the
  argument, not for numbers on LoRa.
- The selector widths assume one sender per epoch chain; a mesh with many signing senders needs a sender field or
  uses Meshtastic `from` (already in the header) as the sender id, which is what the MAC input does here.
