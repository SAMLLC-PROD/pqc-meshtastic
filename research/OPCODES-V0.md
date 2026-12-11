# OPCODES-V0: an ASCII opcode language for the mesh, and its 5-bit brownout tier

Written 2026-12-10. Code: `sim/opcodes.py`. Tests: `sim/tests/test_opcodes.py`.
Experiment: `sim/experiments.py` (`brownout_delivery`, `brownout_ber`), results in `SIM-V0-REPORT.md` §7.
"(inference)" marks our reasoning; numbers marked "sim" come from the simulator, not from radios.

One vocabulary, two tiers:
- **Normal tier**: printable ASCII in one Meshtastic text message. Any stock app can type and read it.
- **Brownout tier**: a reserved subset of at most 32 opcodes with the same names, sent as 5-bit numbers inside a
  Golay(24,12) word, repeated across packets. It fills the micro channel of pack 06 and S4. Requests and status only.

## 1. Normal tier

### 1.1 Grammar

```
message  = "0:" instr *( " " instr ) [ "/" auth ] "." crc
instr    = opcode [ operand *( "," operand ) ]
opcode   = CORE                       ; one uppercase letter that is not a category letter
         | CAT LOWER                  ; category uppercase + action lowercase
operand  = int | b85                  ; which one is fixed by the table, never guessed from the text
int      = [ "-" ] DIGIT+             ; canonical: no leading zeros, no "-0"
b85      = 1*B85CHAR                  ; RFC 1924 alphabet, 4 bytes -> 5 chars, short last group m bytes -> m+1 chars
auth     = 42 B85CHAR                 ; selector (9 B) || TESLA tag (24 B) = 33 B
crc      = 4 HEXUPPER                 ; CRC-16/CCITT-FALSE over every character before the "."
```

- `0:` is the syntax version (version 0). Another digit is a later version; a V0 decoder rejects it.
- Length: at most **200 characters** (`MAX_TEXT`), under the 233 B `Data.payload` cap (pack 01 / S7) with margin.
- Characters: printable ASCII only (0x20–0x7E). Anything else rejects the message.
- **Structure characters are outside the base-85 alphabet**: space, `,`, `/`, `.`, `:`. So operands and the tag can be
  split without escaping, and the last `.` in a message is always the end mark.
- Opcode length is decided by the first character alone: a category letter (`L Q C R E P`) is always followed by one
  lowercase action letter; any other uppercase letter is a whole one-character opcode. No lookahead, no ambiguity.
- Opcode space: 6 categories × 26 actions = 156 two-character opcodes now. The full Uppercase + lowercase space is
  26 × 26 = 676; every letter given to a one-character core opcode takes 26 of those away, so with 20 letters left for
  cores and future categories the ceiling is (26 − cores) × 26 + cores. V0 uses 4 cores and 44 two-character opcodes.

### 1.2 Batching, end and checksum

- Several instructions go in one message, separated by single spaces: `0:Qb Rb3700,81 Rp4071234,-7400567 A.49BA`.
- **End rule**: a message ends at its last `.`, which is followed by exactly four uppercase hex digits. Nothing follows.
  A message that does not end that way, or with a wrong CRC, is dropped whole. This catches truncation (apps and
  gateways that clip long texts) and transcription errors (a human retyping, a serial or APRS gateway). It is not
  authentication: anyone can compute it.
- **All or nothing**: if any instruction is malformed or unknown, or any operand is out of range, the whole message is
  rejected. No partial execution.
- Overhead: `0:` + `.XXXX` = 7 characters per message; `/` + 42 characters more when tagged.

### 1.3 Why RFC 1924 base-85, not Z85

Both use 85 printable characters and 4 → 5 encoding (80% of the bits of a raw byte stream). The choice is about what
each leaves free:

| | RFC 1924 (chosen) | Z85 (ZeroMQ RFC 32) |
|---|---|---|
| Excluded printable characters | space `"` `'` `,` `.` `/` `:` `[` `\` `]` | space `"` `'` `,` `;` `\` `_` `` ` `` `\|` `~` |
| Free for our structure | space `,` `.` `/` `:` — the natural separators | space `,` `;` `_` `` ` `` `\|` `~` |
| Input length | any (`base64.b85encode`, stdlib; Mercurial, git binary patches) | multiple of 4 only; padding is the caller's problem |
| Quote / backslash safe | yes | yes |

RFC 1924 keeps `.`, `:` and `/` out of the operand alphabet, which lets the grammar read like an ordinary command
line (`0:… /tag .crc`) with no escaping, and it has a standard-library codec that handles any length. Z85 would force
us to use `;`, `|` or `~` as separators. RFC 1924 was written for one 128-bit number; we use the alphabet with the
4-byte grouping of Python's `b85encode` (digit order as in that codec), and send short final groups unpadded.

### 1.4 Operands

- **Decimal** for small integers: readable, and the reader knows the units from the table (0.1 °C, 1e-5 degrees,
  quarter-dB SNR, seconds). Ranges are in the table; out of range rejects.
- **Base-85** for binary: TESLA selector + tag, anchor hash prefixes (4 B → 5 chars), node lists, piece bitmaps, nonces.
  Lengths are in the table; a base-85 string must also be canonical (re-encoding gives the same string).
- Optional operands only at the end. A node that doesn't know an optional operand's value omits it.

## 2. The table

Classes: **act** changes the receiver's state or outputs and needs a TESLA tag. **req** asks for something (an answer
or a resend). **rep** reports status or a measurement. req and rep never carry a tag and never change configuration.

| Opcode | Meaning | Class | Operands (in order; [optional]) | Brownout code |
|---|---|---|---|---|
| `A` | ACK | rep | [id: int 0..2^32−1] | 1 |
| `N` | NAK | rep | [id: int 0..2^32−1], [reason: int 0..99] | 2 |
| `S` | SOS | rep | — | 3 |
| `K` | all OK | rep | — | 4 |
| `Lr` | resend message id | req | id: int 0..2^32−1 | — |
| `Ll` | repeat your last message | req | — | 5 |
| `Lg` | link good (I hear you well) | rep | — | 6 |
| `Ld` | link degraded (I hear you badly) | rep | — | 7 |
| `Lh` | link health | rep | snr_qdb: int -100..60, rssi: int -200..0 | — |
| `Lp` | switch modem preset (at interval) | act | preset: int 0..15, [at: int 0..2^32−1] | — |
| `Lc` | switch channel slot | act | slot: int 0..7 | — |
| `Lq` | go quiet for s seconds | act | seconds: int 1..86400 | — |
| `Qb` | battery? | req | — | 8 |
| `Qp` | position? | req | — | 9 |
| `Qt` | temperature? | req | — | 10 |
| `Qs` | RSSI/SNR of my packets? | req | — | 11 |
| `Qu` | uptime? | req | — | 12 |
| `Qn` | node list? | req | — | 13 |
| `Cn` | relay on | act | relay: int 0..7 | — |
| `Cf` | relay off | act | relay: int 0..7 | — |
| `Cm` | set mode | act | mode: int 0..15 | — |
| `Ci` | set report interval | act | seconds: int 10..86400 | — |
| `Cb` | reboot | act | — | — |
| `Rb` | battery | rep | mv: int 0..10000, [pct: int 0..100] | — |
| `Rp` | position (1e-5 deg, m) | rep | lat: int -9000000..9000000, lon: int -18000000..18000000, [alt: int -500..9000] | — |
| `Rt` | temperature (0.1 C) | rep | dC: int -500..1500 | — |
| `Rs` | RSSI/SNR heard from you | rep | rssi: int -200..0, snr_qdb: int -100..60 | — |
| `Ru` | uptime (s) | rep | seconds: int 0..2^32−1 | — |
| `Rn` | node list (4 B node numbers) | rep | nodes: b85 4..40 B | — |
| `Rv` | sensor value | rep | sensor: int 0..255, value: int −(2^32−1)..2^32−1 | — |
| `Ra` | alarm | rep | [code: int 0..99] | 14 |
| `Rl` | battery low | rep | — | 15 |
| `Ro` | door open | rep | — | 16 |
| `Rc` | door closed | rep | — | 17 |
| `Rm` | motion | rep | — | 18 |
| `Er` | roll call: everyone check in | req | — | 19 |
| `Ec` | check-in (here) | rep | — | 20 |
| `Em` | moving (heading deg, speed km/h) | rep | [heading: int 0..359], [kmh: int 0..300] | 21 |
| `Ex` | SOS cancelled | rep | — | 22 |
| `Pa` | request anchor piece | req | anchor: b85 4 B, piece: int 0..254 | — |
| `Pm` | request missing anchor pieces (bitmap) | req | anchor: b85 4 B, bitmap: b85 1..32 B | — |
| `Pk` | key K_j disclosed (pointer) | rep | epoch16: int 0..65535, j: int 1..65535, [where: int 0..1] | — |
| `Pd` | next key disclosure due at interval | rep | epoch16: int 0..65535, j: int 1..65535 | — |
| `Pe` | current epoch and anchor | rep | epoch: int 0..2^32−1, anchor: b85 4 B | — |
| `Pn` | time-sync nonce request | req | nonce: b85 16 B | — |
| `Pr` | time-sync reply (nonce, time, HMAC) | rep | reply: b85 48 B | — |
| `Pq` | I need the current anchor | req | — | 23 |
| `Pt` | I need a time sync | req | — | 24 |

Notes:
- `S` (SOS) and `K` (all OK) are one-character cores because they matter most when the link is worst. `A`/`N` are
  cores because they are the most frequent.
- PQ housekeeping only points at things. The anchor pieces (227 B) and key packets (75 B) themselves ride the private
  portnum in binary (S3, S4): base-85 would cost 25% more and they are never typed by hand. `Pa`/`Pm` ask for pieces;
  `Pk` says K_j is out and where (0 = mesh key packet, 1 = second path); `Pd` says when the next one is due.
- `Pr` changes the receiver's clock bound, but it is not unauthenticated: its 48 bytes are the S2 §6 / D7 nonce-sync
  reply (16 B nonce, 8 B time, 24 B HMAC-SHA-384 under the pairwise session key). Its handler passes the bytes to
  `NonceSyncClient.accept`, which drops anything that is not an authentic answer to the receiver's own outstanding
  nonce. It needs no TESLA tag because it already carries a stronger, immediate one.
- Requests can make a node transmit (an answer, a resend, a piece). A node rate-limits its answers per requester so
  an unauthenticated request cannot turn it into an airtime amplifier (inference; not simulated).

## 3. Authentication: which opcodes act

- Every **act** opcode needs the message's TESLA tag (S1, D2, D3): the 9 B selector and 24 B tag of S4 Table S4.1,
  carried as 42 base-85 characters after `/`. The tag is HMAC-SHA-384 truncated to 24 B under K'_i, over Meshtastic
  `from`, `to`, packet `id`, the selector and the **instruction text** (everything between `0:` and `/`). Nothing
  classical is added: no new MAC, no signature; this is the existing per-packet tag with the text as payload.
- A message that holds any act opcode without a tag: the act opcodes are logged as "untagged" and never run. The
  req/rep opcodes in the same message still run (they need no tag in any case).
- A tagged message waits in the receiver's pending buffer until K_i is disclosed (≈ d·T_int + L later: ~100 s on
  LONG_FAST, ~30 s on SHORT_TURBO, D2, SIM-V0-REPORT §2). Its act opcodes run only on "verified". A forged tag
  (`bad_mac`), a replay inside the window (`duplicate`), a replay after disclosure (`unsafe`), a changed opcode or
  operand, or the right text under another packet id all fail, and nothing runs. Commands are therefore never instant;
  anything that must happen faster than the disclosure delay is not an opcode command in this design.
- **The receiver is a lookup table.** Each opcode selects one handler; the table fixes the operand count, types and
  ranges; a handler gets typed integers and byte strings, never text to interpret. No opcode carries code, a file
  name, a shell string or a free-text field. An opcode without a handler on this node does nothing.

`sim/opcodes.py`: `attach(sender, t, instrs)` builds the tagged text through the simulator's `Sender.send`;
`OpcodeReceiver` wraps the simulator's `Receiver`, so the same TESLA chain, time bound and replay rules apply as for
binary packets.

## 4. Brownout tier (micro channel, pack 06 / S4)

- **The set**: the 24 operand-less req/rep opcodes marked in §2 (codes 1–24; 7 codes, 25–31, are spare; code 0 is
  NOP). Rule: an opcode is eligible only if it is req or rep and has no required operand. When sent in the brownout
  tier, optional operands are dropped (`A` means "ACK", without the id). **No act opcode is in the set and none can
  be**: a 12-bit word has no room for a 24 B tag, and the decoder can miscorrect (§4.2).
- **The word**: 12 data bits = 2-bit sequence number | opcode 1 (5 bits) | opcode 2 (5 bits, or NOP). The sequence
  number (mod 4) lets a receiver tell a new word from a repeat. Golay(24,12) makes it 24 bits = **3 bytes**.
- **Golay(24,12)**: the extended binary Golay code; generator g(x) = x^11 + x^10 + x^6 + x^5 + x^4 + x^2 + 1 for the
  cyclic (23,12) code plus an overall parity bit. Minimum distance 8 (codeword weights 0, 8, 12, 16, 24; checked in
  the tests): corrects every pattern of up to 3 bit errors in 24, detects 4. Decoding is a 4,096-entry syndrome
  table built from all 2,325 patterns of weight ≤ 3. A word that decodes to an unassigned code is dropped.
- **Repetition across packets**: the same word rides in R packets. On stock firmware a packet's bits arrive all right
  or not at all (pack 06 §1, S4 §3), so the Golay code corrects nothing there; only repetition across packets helps,
  and the copies must be spread wider than a fade (SIM-V0-REPORT §7.1). Golay earns its 12 bits only on firmware
  that passes CRC-failed frames up (pack 06 §7), which is the brownout regime proper.
- **Where it rides** (inference): 3 B in packets already being sent (after the 33 B assembly fields on the private
  portnum), or alone in a 27 B frame when there is no traffic.

### 4.1 Mapping table, 5-bit ↔ ASCII name

| 5-bit | binary | Opcode | Meaning | Class |
|---|---|---|---|---|
| 0 | 00000 | (NOP) | padding: word carries one opcode | — |
| 1 | 00001 | `A` | ACK | rep |
| 2 | 00010 | `N` | NAK | rep |
| 3 | 00011 | `S` | SOS | rep |
| 4 | 00100 | `K` | all OK | rep |
| 5 | 00101 | `Ll` | repeat your last message | req |
| 6 | 00110 | `Lg` | link good (I hear you well) | rep |
| 7 | 00111 | `Ld` | link degraded (I hear you badly) | rep |
| 8 | 01000 | `Qb` | battery? | req |
| 9 | 01001 | `Qp` | position? | req |
| 10 | 01010 | `Qt` | temperature? | req |
| 11 | 01011 | `Qs` | RSSI/SNR of my packets? | req |
| 12 | 01100 | `Qu` | uptime? | req |
| 13 | 01101 | `Qn` | node list? | req |
| 14 | 01110 | `Ra` | alarm | rep |
| 15 | 01111 | `Rl` | battery low | rep |
| 16 | 10000 | `Ro` | door open | rep |
| 17 | 10001 | `Rc` | door closed | rep |
| 18 | 10010 | `Rm` | motion | rep |
| 19 | 10011 | `Er` | roll call: everyone check in | req |
| 20 | 10100 | `Ec` | check-in (here) | rep |
| 21 | 10101 | `Em` | moving (heading deg, speed km/h) | rep |
| 22 | 10110 | `Ex` | SOS cancelled | rep |
| 23 | 10111 | `Pq` | I need the current anchor | req |
| 24 | 11000 | `Pt` | I need a time sync | req |
| 25–31 | | (spare) | | |

### 4.2 What the experiment says (sim, SIM-V0-REPORT §7)

- Stock firmware, per-packet loss: brownout word and ASCII text deliver alike (same packets lost). With independent
  loss, R copies give 1 − loss^R. With bursty (Gilbert-Elliott, mean burst 5) loss, back-to-back copies fall well
  short (3 copies at 30% loss: 0.81 instead of 0.97); copies 10 packets apart reach the independent figure.
- Airtime per copy: a word riding in existing traffic costs ~22 ms of LONG_FAST (1 ms SHORT_TURBO), against ~518 ms
  (21 ms) for the same intent as its own text packet. Alone in a 27 B frame it costs 436 ms (19 ms).
- Firmware that keeps CRC-failed frames, iid bit errors: at BER 1e-2 one Golay word gets through 99.99% of the time;
  the 96-bit text 38%. From about 3% BER Golay starts to accept wrong words (0.03% at 3%, 3.5% at 10%): another
  reason the set holds no actions. Taking a word only when two copies agree would cut that rate (not simulated).

## 5. Ham note: a published table is not a code "to obscure meaning"

- 47 CFR 97.113(a)(4) forbids "messages encoded for the purpose of obscuring their meaning"
  ([47 CFR 97.113](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-D/part-97/section-97.113), accessed
  2026-12-05; quoted in S5 §1.1). The test is purpose. An opcode table published with the protocol, like Q-codes,
  RST or APRS formats, makes the meaning available to any listener; it is an abbreviation for airtime, not a means of
  concealment (inference; S5 §1.6 recommends exactly this mitigation: publish the frame format and include a readable
  header). Our messages start with the readable version mark `0:`, and everything except the tag is readable with
  this file.
- The 24 B tag is an authenticator, not encrypted content: it hides no plaintext (S5 §1.6 discusses signatures; the
  same argument applies to a MAC, and S5 notes no FCC ruling addresses authentication directly — open question).
- D4 still holds: the ham path is a personal experiment only; the product runs license-free (Part 15), where
  97.113 does not apply. Payments and T1 never go on ham (TEST-BACKLOG).

## 6. Efficiency, and when to use ASCII or binary

Bits carried per transmitted 8-bit character:

| Field | Information per char | Efficiency vs raw binary |
|---|---|---|
| Base-85 (binary data) | 32 bits / 5 chars = 6.4 | 80% (log2 85 = 6.41 is the ceiling) |
| Decimal digit | log2 10 = 3.32 | 42% |
| Two-char opcode, full 676 space | log2 676 / 2 = 4.7 | 59% (V0 uses 48 opcodes: 5.6 bits in 8–16) |
| Framing `0:` + `.XXXX` | 16 bits of CRC in 7 chars | — |
| TESLA tag + selector | 33 B → 42 chars + `/` | 77% (+10 B) |

Frames (16 B header + 8 B protobuf + payload), sim `tools/airtime.py`:

| Intent | ASCII text | ASCII chars | LONG_FAST ASCII / binary ms | SHORT_TURBO ASCII / binary ms |
|---|---|---|---|---|
| relay 3 on, tagged | `0:Cn3/<42>.XXXX` | 53 | 805 / 682 (33 B assembly + 2 B) | 36.7 / 30.3 |
| three commands, tagged | `0:Cn3 Ci600 Qb/<42>.XXXX` | 62 | 887 / 723 | 40.5 / 31.6 |
| battery? | `0:Qb.XXXX` | 9 | 477 / 436 (1 B) | 20.0 / 17.5 |
| position report | `0:Rp4071234,-7400567,12.XXXX` | 28 | 641 / 518 (10 B) | 27.7 / 21.3 |
| SOS + position | `0:S Rp4071234,-7400567.XXXX` | 27 | 641 / 477 (9 B) | 27.7 / 20.0 |

ASCII costs 10–35% more airtime than tight binary for short messages (most of a short frame is header and preamble).

Use **ASCII (normal tier, `TEXT_MESSAGE_APP`)** when:
- a person may type or read it on a stock phone app, or a node without our firmware should still show it;
- debugging, logging and field tests (readable in the serial log);
- on the ham experiment, where readability is the 97.113 argument (§5);
- the message is short and rare, so the 10–35% doesn't matter.

Use **binary on a private portnum (≥ 256)** when:
- the content is mostly binary and long: anchor pieces, key packets, bulk telemetry (base-85 would add 25%);
- machine-to-machine at high rate, where airtime adds up;
- a frame is full (227 B): base-85 can tip a message into a second fragment.

Use **the brownout tier** only for the 24 status/request opcodes when the link is degraded, as a few bytes in packets
already being sent, with copies spread in time.

## 7. Limits

- No firmware. The receiver logic is the simulator's (`sim/node.py`); its timing on an nRF52840 is not measured.
- Commands run after the TESLA disclosure delay (~30–100 s). Instant commands would need a different design.
- The brownout bit-error model assumes iid bit errors and firmware that keeps CRC-failed frames; LoRa errors are
  symbol bursts (interleave the 24 bits across symbols in a real design). Stock firmware: repetition only.
- Answer rate limiting (§2 notes) is a rule, not simulated.
- Ham analysis is inference from the rule text and S5; no FCC ruling on authenticators was found.
