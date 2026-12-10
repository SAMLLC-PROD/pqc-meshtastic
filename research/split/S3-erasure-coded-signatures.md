# S3: Erasure-coded delivery of a 4,627-byte ML-DSA-87 signature

Question: how to deliver one ML-DSA-87 signature (4,627 B, [FIPS 204 Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf))
in pieces over lossy, mostly one-way links (the ham broadcast path, or the mesh), so that any large-enough subset of
pieces, from either path, rebuilds it; and how pieces are bound so a forged piece cannot spoil the join.
All sources accessed 2026-12-05. "(inference)" marks our reasoning. Tables come from `tools/split.py`.

## 1. Why erasure coding and not retransmission

- The ham path is one-way broadcast: receivers are receive-only (S5, S6), so there is no ACK and no selective repeat
  (inference).
- Without coding, a 22-piece signature at 90% piece success arrives whole 9.9% of the time; at 70%, 0.04%
  (Table S3.2, last column; V0 pack 03 Table 3.5 shows the same p^n effect).
- Sending every piece r times is far worse than coding: at p = 0.9 and a 99.99% target, repetition needs 132 pieces
  where an MDS code needs 33 (Table S3.2).
- On the mesh, V0 already concluded per-fragment recovery is needed (pack 03 §3). Coding also serves many receivers at
  once with one stream, which ARQ cannot (inference).

## 2. Candidate codes

| Code | Property | Spec / source | Fit here (inference) |
|---|---|---|---|
| Reed-Solomon over GF(2^8), systematic | MDS: **any k of n** pieces rebuild; n ≤ 255 | [RFC 5510](https://www.rfc-editor.org/rfc/rfc5510.txt) (RS FEC schemes, MDS codes, §1 and §8) | Best fit. k ≈ 22–37 is tiny; decoding is a k×k GF(256) solve, trivial on an MCU. n ≤ 255 allows a ~10× repair carousel at k = 22. Can also correct up to ⌊(m − k)/2⌋ wrong pieces among m received. |
| RaptorQ (fountain) | Rateless, near-MDS, linear-time, k up to 56,403 | [RFC 6330](https://www.rfc-editor.org/rfc/rfc6330.txt): "recover the source block from almost any set of encoding symbols of cardinality only slightly larger than the number of source symbols" (§1) | Built for large k. At k ≈ 22 it gives nothing RS lacks and the spec is long (tables, PRNG). The often quoted "> 99% at k, > 99.99% at k+1, > 99.9999% at k+2" is **not in RFC 6330's text**; it appears in secondary sources ([Wikipedia, Raptor code](https://en.wikipedia.org/wiki/Raptor_code); [US patent 9,455,750](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/9455750)). |
| LT / Raptor (RFC 5053) | Older fountain codes | RFC 5053 | Superseded by RaptorQ for this use (inference). |
| RLNC over GF(2^8) | Random combinations; rateless; any relay can recode | Exact rank probability computed here (Table S3.3) | Failure 3.9e-3 at exactly k pieces, 1.5e-5 at k+1. Each piece must carry its coefficients (k bytes) or a seed (2–4 bytes). Relay recoding is attractive on a mesh but breaks simple per-piece hash binding (§5). |
| Repetition / carousel of uncoded pieces | Coupon collector | — | Baseline only. |
| LoRaWAN TS004 fragmentation | Parity fragments over a fixed matrix | V0 pack 04 §6 | Same family as RLNC with a fixed generator; a deployed precedent on LoRa (V0). |

Prior art for exactly this pattern (one signature spread over many packets with an erasure code):
**SAIDA**, "Efficient Multicast Packet Authentication Using Signature Amortization" (Park, Chong, Siegel, IEEE S&P 2002;
ACM TISSEC 2003). It encodes the hashes and the signature with Rabin's Information Dispersal Algorithm, so one
signature covers a block of packets and survives loss
([paper](https://typeset.io/pdf/efficient-multicast-packet-authentication-using-signature-rqb8doptth.pdf)). Its known
weakness: a single bogus piece blocks authentication of the whole block (a pollution / DoS attack), the motivation for
later work such as distillation codes ([Karlof et al., "Distillation codes"](https://www.cs.berkeley.edu/~tygar/papers/Distillation_code.pdf)).
That weakness is the subject of §5.

## 3. Piece size

A piece = 8 B header (anchor id 4, piece index 2, k 1, flags 1) + data + optional 8 B tag (§5). k = ⌈4627 / data⌉.

### Table S3.1

| Piece data B | k | bytes per piece (no tag / tag) | fits one Meshtastic fragment (227 B)? | fits one bare LoRa frame (255 B)? |
|---|---|---|---|---|
| 211 | 22 | 219 / 227 | yes | yes |
| 200 | 24 | 208 / 216 | yes | yes |
| 128 | 37 | 136 / 144 | yes | yes |
| 64 | 73 | 72 / 80 | yes | yes |

**211-byte data, k = 22, is the natural choice (inference):** one piece fills one Meshtastic fragment exactly
(227 B, S7 §1.6) and one bare LoRa frame on a ham-path LoRa link, so the **same piece numbering works on both paths**.
Smaller pieces help only on a link whose frame error rate climbs steeply with length (long frames at SF11–12); that
trade must be measured (pack 06), not assumed.

## 4. Pieces needed at 70 / 80 / 90 % piece success

### Table S3.2 (independent losses; n = pieces sent; target = P(signature rebuilt))

| k | p | target | MDS n (n/k) | RLNC n | RaptorQ n | Repeat n | no coding, P(all k arrive) |
|---|---|---|---|---|---|---|---|
| 22 | 0.7 | 0.99 | 41 (1.86) | 41 | 41 | 154 | 3.91e-04 |
| 22 | 0.7 | 0.9999 | 49 (2.23) | 49 | 49 | 242 | 3.91e-04 |
| 22 | 0.8 | 0.99 | 35 (1.59) | 35 | 35 | 110 | 7.38e-03 |
| 22 | 0.8 | 0.9999 | 40 (1.82) | 40 | 40 | 176 | 7.38e-03 |
| 22 | 0.9 | 0.99 | 29 (1.32) | 29 | 29 | 88 | 9.85e-02 |
| 22 | 0.9 | 0.9999 | 33 (1.50) | 33 | 33 | 132 | 9.85e-02 |
| 24 | 0.8 | 0.9999 | 43 (1.79) | 43 | 43 | 192 | 4.72e-03 |
| 37 | 0.7 | 0.9999 | 74 (2.00) | 74 | 75 | 407 | 1.86e-06 |
| 37 | 0.9 | 0.9999 | 51 (1.38) | 51 | 51 | 222 | 2.03e-02 |

(Full table, k = 22/24/37 × p × target, in the tool output.)

Reading it (inference):
- **Answer to the packet's question, k = 22, 99.99%:** 33 pieces at 90%, 40 at 80%, 49 at 70% (overhead 1.50×, 1.82×,
  2.23×). At 99%: 29, 35, 41.
- At k ≈ 22 RLNC and RaptorQ cost the same n as MDS to within one piece at these targets, because the binomial
  spread of received pieces dominates the small decode-failure term. The code choice is about simplicity and binding
  (§5), not overhead.
- Smaller pieces (k = 37) lower the relative overhead a little, but each piece carries 8–16 B of header and tag, so
  total bytes rise (inference).

### Table S3.3: RLNC over GF(2^8), P(decode fails) with k + h pieces

| k | h = 0 | h = 1 | h = 2 | h = 3 |
|---|---|---|---|---|
| 22 | 3.9e-03 | 1.5e-05 | 6.0e-08 | 2.3e-10 |

(Same for k = 24 and 37 to two digits; the value is ≈ q^(−h)/(q − 1) for q = 256, independent of k at this size.)

### Table S3.4: airtime of one coded signature (k = 22, 227 B pieces)

| Preset | n = 33 (p = 0.9, 99.99%), bare LoRa s | n = 49 (p = 0.7, 99.99%), bare LoRa s | n = 33 as mesh fragments s |
|---|---|---|---|
| SHORT_TURBO | 3.0 | 4.5 | 3.3 |
| MEDIUM_TURBO | 9.6 | 14.2 | 10.4 |
| MEDIUM_FAST | 19.1 | 28.4 | 20.8 |
| LONG_TURBO | 49.2 | 73.1 | 53.6 |
| LONG_FAST | 64.4 | 95.6 | 69.8 |
| LONG_MODERATE | 235.9 | 350.2 | 257.5 |

One coded signature per epoch costs about one minute of LONG_FAST airtime, or 3 s at SHORT_TURBO (inference). Other
ham modes and their rates are in S6.

## 5. Binding pieces: stopping pollution

The final ML-DSA-87 verification catches any wrong signature, so a forged piece can never cause a forged
authentication. It can cause **denial**: one bad piece among the k used makes the rebuilt signature fail, and the
receiver does not know which piece was bad (the SAIDA weakness, §2). On the ham path anyone with a transmitter can inject
pieces (inference). Options:

| Binding | How | Cost | Blocks |
|---|---|---|---|
| **A. RS error correction + verify** | Receive m > k pieces; RS decodes with up to ⌊(m − k)/2⌋ wrong pieces; the signature check confirms (RFC 5510 codes are RS codes, which correct errors as well as erasures; the decoder must implement error decoding, inference). | None on air; more pieces needed under attack | A few injected pieces |
| **B. Per-piece tag under a group key** | 8 B HMAC-SHA-384 tag (truncated) under a key derived from the mesh channel key | 8 B per piece (included in the 227 B) | Outsiders without the channel key. Not insiders. Note: on the ham path the tag is public-verifiable only by key holders; whether a keyed tag is acceptable there is an S5 question. |
| **C. Hash commitment carried by the previous signature** | The signer pre-computes epoch e+1's anchor, signature and coded pieces before epoch e. Epoch e's signed anchor message includes H(piece_j) for every piece of epoch e+1 (truncated, e.g. 24 B each), or a Merkle root. Each piece is then checked on arrival. | n × 24 B in each anchor: 33 pieces → 792 B, about 4 more pieces per epoch; or a 48 B Merkle root plus a log2(n)·24 B path in every piece (6 × 24 = 144 B, too large for a 227 B piece) | Everyone, insiders included, from the second epoch on. Bootstrap: the first epoch's commitments come at pairing (pre-placed, pack 05). |
| D. Homomorphic hashing (Krohn, Freedman, Mazières, IEEE S&P 2004) | Verify coded blocks on the fly against the hash of the source | Discrete-log based ([paper](https://www.cs.princeton.edu/~mfreed/docs/authcodes-sp04.pdf)), so **not post-quantum**; heavy | Ruled out for the owner's suite (inference). |

Recommendation (inference): **A always, plus C** for the ham path (anyone can transmit there), **plus B** for pieces
carried on the mesh, where the channel key already exists. Option C is a hash chain of commitments: each ML-DSA-87
signature vouches for the next epoch's pieces, so the expensive object also protects its successor at about 12% more
airtime per epoch (4 of 33 pieces).

Truncation for C: second-preimage resistance of a t-byte truncated SHA-384 is 2^(8t) classically and about 2^(4t)
with Grover (inference; S1 covers the quantum bounds). t = 24 gives about 2^96 quantum work, which is why 24 B and
not 16 B (inference).

## 6. One code, two paths

- Give the pieces one index space, e.g. indices 0–127 for the ham path and 128–254 for the mesh path, from one RS
  codeword of length 255 (inference). Every piece from either path counts toward the same k.
- The ham path sends a carousel: the 22 systematic pieces, then repair pieces, cycling through all 233 repair indices
  before repeating, so a receiver that joins late still collects any 22 (inference).
- The mesh path sends repair pieces only when needed, e.g. on request from a receiver that is short by j pieces (the
  mesh is two-way; a request bitmap is V0's ACK-on-Error idea, pack 04 §6).
- S4 describes how the receiver knows which signature a mesh packet needs (the anchor hash prefix) and what happens
  when one path is down.

## Weak evidence

- Table S3.2 assumes independent piece losses. LoRa losses are bursty (collisions, fades, hidden terminals). Spreading
  a carousel over time helps; the real p and its correlation must be measured (pack 06).
- The RaptorQ figures are the commonly quoted failure model, not text from RFC 6330. The Rust `raptorq` crate
  documents a different, more pessimistic model (1 − 1/256^(h+1)), close to RLNC's (from the search snippet; not read
  in full). Neither changes the recommendation.
- SAIDA and distillation codes are cited from the authors' PDFs as surfaced by search; I did not read them end to end.
- The commitment design (C) and the shared index space are ours, not from a published scheme.
