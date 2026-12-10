# Pack S1: TESLA, hash-chain anchors, and one ML-DSA-87 signature per epoch

Question: sign ONE hash-chain anchor per epoch with ML-DSA-87, and authenticate each Meshtastic packet with a short
MAC under TESLA-style delayed key disclosure. Does it fit, what does it cost, and what does it not give?

Inputs from S7 (re-checked against primary sources there): 227 application bytes per fragment on a private portnum;
LONG_FAST full frame 2.16 s, SHORT_TURBO 0.10 s; ML-DSA-87 signature 4,627 B = 21 fragments = 44 s on LONG_FAST
([S7-verify-v0.md](S7-verify-v0.md)). Owner's suite: P-384 + ML-KEM-1024 hybrid, ML-DSA-87, AES-256, SHA-384.
All web sources accessed 2026-12-05. "(inference)" marks our arithmetic or reasoning. Arithmetic was done with
`python3` using `toa()` from `tools/airtime.py`; hop latencies come from `tools/split.py` Table S2.1.

## 0. Short answer

- TESLA fits. One ML-DSA-87 signature per sender per epoch replaces 21 fragments per packet with 19–27 B per packet
  plus one small key packet per burst (inference, §2.4).
- Recommended (inference, §5): interval 10 s, disclosure delay d = 6 on LONG_FAST at 3 hops (packets verify within
  about 70 s); MAC = HMAC-SHA-384 truncated to 24 B (16 B if bytes are tight); chain keys 48 B (full SHA-384);
  epoch 24 h; the anchor rides the ham path, with the Meshtastic path as fallback (45 s of airtime per sender per day).
- TESLA gives one-to-many source authentication. Any receiver can check that a packet came from the sender. Pairwise
  KEM keys (V0's top option) cannot do that for a broadcast. TESLA gives no per-packet non-repudiation.
- CNSA 2.0: no NSA text found on truncated MACs for general use or on hash-chain / delayed-disclosure authentication.
  One NSA-authored CNSA 1.0 RFC names `AUTH_HMAC_SHA2_384_192` (a 24 B tag) as an example of a CNSA-compliant
  integrity algorithm. The NSA FAQ tells NSS owners to consult NSA before using cryptography CNSA does not specify.
  §4 lists where we looked.

## 1. Prior art

### 1.1 The scheme family

| Scheme | Source | Idea | How the chain is bootstrapped | Note for us |
|---|---|---|---|---|
| the author Fawkes protocol | Anderson, Bergadano, Crispo, Lee, Manifavas, Needham, "A New Family of Authentication Protocols" ([PDF](https://www.cl.cam.ac.uk/~rja14/Papers/fawkes.pdf), accessed 2026-12-05) | Each message commits to the next secret by its hash and reveals the previous one. The abstract says that with a timestamping service a message can be signed with "only two computations of a hash function". | A first commitment that the receiver must already trust | The ancestor of delayed disclosure. It needs a timestamping service, not clocks (inference from the abstract). |
| Chained stream authentication | Bergadano, Cavagnino, Crispo, SAC 2000; talk at IBM Watson 1998 (cited as TESLA-like prior work in [RFC 4082 ref. 10–11](https://www.rfc-editor.org/rfc/rfc4082.html), accessed 2026-12-05) | Hash-chained keys disclosed later | Not read; cited only | Bergadano et al. is the prior work the packet calls "inf-TESLA". See the next rows. |
| TESLA | Perrig, Canetti, Tygar, Song: IEEE S&P 2000 ("Efficient authentication and signing of multicast streams over lossy channels"), NDSS 2001, and the CryptoBytes 5:2 (2002) overview ([PDF](https://people.eecs.berkeley.edu/%7Etygar/papers/TESLA_broadcast_authentication_protocol.pdf), accessed 2026-12-05); [RFC 4082](https://www.rfc-editor.org/rfc/rfc4082.html) (June 2005, Informational) | Time is split into intervals. A packet in interval i carries MAC(K'_i, M) and the old key K_{i−d}. The receiver accepts only "safe" packets, those that arrived before their key could have been disclosed. | "TESLA MUST be bootstrapped at session setup through a regular data authentication system" (RFC 4082 §2.2). The commitment "will be signed by the sender" (§3.3). | This is the template for our design. |
| μTESLA (SPINS) | Perrig, Szewczyk, Tygar, Wen, Culler, Wireless Networks 8 (2002) 521–534 ([PDF](https://css.csail.mit.edu/6.858/2009/readings/spins.pdf), accessed 2026-12-05) | Three changes for 30 B sensor packets: symmetric bootstrap instead of a signature; "µTESLA discloses the key once per epoch" instead of in every packet; fewer authenticated senders. The authors say TESLA's ~24 B per packet was too much for 30 B packets. | Pairwise SNEP keys with the base station | Its "key once per interval" disclosure fits sparse Meshtastic traffic (Option B in §2.3). |
| Multilevel μTESLA | Liu and Ning, NDSS 2003; ACM TECS 3(4) 2004 ([PDF](https://people.cs.vt.edu/~wjlou/htmls/teaching/CS6204-F11/files/MutiTesla-liu.pdf), accessed 2026-12-05) | A high-level chain authenticates the commitments of low-level chains: CDM_i = i \| K_{i+2,0} \| MAC_{K_i}(i \| K_{i+2,0}) \| K_{i−1}. | Commitment distribution messages instead of unicast | This is how to re-anchor without a new signature (§3.4). |
| TESLA++ | Studer, Bai, Bellur, Perrig, CMU-CyLab-08-010 / JCN 11(6) 2009 ([CMU record](https://kilthub.cmu.edu/articles/journal_contribution/Flexible_Extensible_and_Efficient_VANET_Authentication_CMU-CyLab-08-010_/6467903), accessed 2026-12-05) | TESLA with less receiver memory. Per the abstract it resists memory- and computation-based DoS. The authors pair it with ECDSA in "VAST". | ECDSA certificates | A model for limiting buffers (§3.6). Read at abstract level only. |
| inf-TESLA | Câmara, Anand, Pillitteri, Carmo (Inmetro/NIST), 2016 ([NIST CSRC](https://csrc.nist.gov/pubs/conference/2016/05/11/inftesla-multicast-delayed-authentication-for-powe/final), accessed 2026-12-05) | "Infinite TESLA" for synchrophasor streams of "unbounded length". It uses "Dual Offset Key Chains" to cut authentication delay and the cost of committing to a chain. | Signed commitment (per the TESLA model) | Correction to the packet: inf-TESLA is by Câmara et al., not Bergadano et al. Its "two chains offset in time" idea is the same as our overlapping epochs (§3.4). |
| BiBa | Perrig, ACM CCS 2001 ([project page](https://users.ece.cmu.edu/~adrian/projects/biba/biba.html), accessed 2026-12-05) | A few-time hash-based signature with fast verification and a large public key. The paper also builds a broadcast protocol on it that needs loose time sync. | Public key distributed in advance | An alternative to MACs: signatures with no disclosure delay, but each key covers few messages. |
| HORS | Reyzin and Reyzin, "Better than BiBa", ACISP 2002 ([ePrint 2002/014](https://eprint.iacr.org/2002/014), accessed 2026-12-05) | Few-time signature. Signing takes one hash. The search summary reports 17 hashes to verify at a high security level. Signature = k·τ bits. | Public key in advance | Signatures are hundreds of bytes and public keys are large (inference from the k·τ form). That is worse per packet than a 24 B MAC. |
| Hash-chain traversal | TESLA overview §2.1 cites Jakobsson (ISIT 2002) and Coppersmith–Jakobsson (FC 2002): "log(N) storage and log(N) computation to access an element" ([TESLA PDF](https://people.eecs.berkeley.edu/%7Etygar/papers/TESLA_broadcast_authentication_protocol.pdf); [ePrint 2002/023](https://eprint.iacr.org/2002/023); [Jakobsson abstract](https://crypto.stanford.edu/seclab/sem-01-02/jakobsson_abstract.html), all accessed 2026-12-05) | Store about log2 N "pebbles" instead of the whole chain | — | Used for the compute and storage figures in §2.6. |

### 1.2 Deployed and proposed uses, and their post-quantum status

| Domain | System | MAC / key sizes | Root-of-trust signature | PQ status |
|---|---|---|---|---|
| GNSS | Galileo OSNMA (in service) | HMAC-SHA-256 or CMAC-AES tags. Tag 40 bits at most (configurable 20–40). TESLA keys 96–256 bits ([Junquera-Sánchez et al., Table 3, App. A](https://arxiv.org/html/2312.11080v2), accessed 2026-12-05). | ECDSA P-256 or P-521 verifies the TESLA root key. The public key is checked against a Merkle tree root ([OSNMA Receiver Guidelines 1.3, Jan 2024, §2.2 Table 1, §3.1](https://www.euspa.europa.eu/sites/default/files/2024-03/Galileo_OSNMA_Receiver_Guidelines_v1.3.pdf), accessed 2026-12-05). | Not PQ. The INTA assessment (NAVIGATION 71(2), 2024) says OSNMA "is not yet ready" for the quantum threat. A Falcon signature would need 67 DSM blocks, and the paper calls authenticating large PQC keys and signatures out of band "the only quantum-resistant approach feasible nowadays" (§6.3) ([arXiv 2312.11080](https://arxiv.org/html/2312.11080v2), accessed 2026-12-05). The ESA/EUSPA E-GIANTS study (5 Aug 2025) kept a TESLA core and "explored post-quantum resistant Merkle tree architectures", saying "further study is needed" ([EUSPA news](https://www.euspa.europa.eu/newsroom-events/news/e-giants-project-concludes-study-gnss-authentication-and-security-improvements), accessed 2026-12-05). |
| GNSS time sync | OSNMA receivers | — | — | Same loose-sync rule as ours: the receiver must hold the data and tag "before the corresponding TESLA chain key is disclosed". Required accuracy T_L = 30 s, or T_L + 300 s for slow MACs (Guidelines §2.1). |
| SBAS | Neish, Walter, Enge (Stanford), NAVIGATION 66(1) 2019 ([PDF](https://web.stanford.edu/group/scpnt/gpslab/pubs/papers/Neish_IONITM_2018_QuantumAuthentication.pdf), accessed 2026-12-05) | Recommends TESLA with a hash of "output 384-bits or higher" | Rainbow suggested to sign the TESLA root | Rainbow was broken in 2022 ([Beullens, ePrint 2022/214](https://eprint.iacr.org/2022/214), accessed 2026-12-05). The structure stands: TESLA for messages, a PQ signature over the root. This is the closest prior design to ours. |
| Aviation | ADS-B: CABBA ([arXiv 2312.09870](https://arxiv.org/abs/2312.09870)) and draft-moskowitz-ads-b-auth-04, 18 Sep 2026 ([IETF](https://www.ietf.org/ietf-ftp/internet-drafts/draft-moskowitz-ads-b-auth-04.txt)), both accessed 2026-12-05 | 28-bit MAC; 128-bit keys; 5 s interval; disclosure delay 0.5–0.7 s; KMAC128 mandatory | Ed25519 certificates | Not PQ. The draft says "None of the current approved PQC algorithms are workable within these constraints". It names SNOVA as one that "MAY fit" and leaves PQC at the PKI levels "an open issue". |
| Drones | TBRD, TESLA for Broadcast Remote ID ([arXiv 2510.11343](https://arxiv.org/abs/2510.11343), accessed 2026-12-05) | Not stated in the abstract | Not stated | The abstract reports "a 50% reduction in authentication overhead" against signatures. |
| 5G | TESLA-for-5G ([arXiv 2606.26528](https://arxiv.org/abs/2606.26528)); PQ base-station bootstrapping ([arXiv 2606.30542](https://arxiv.org/abs/2606.30542)), both accessed 2026-12-05 | — | GG09 identity-based signature (TESLA-for-5G); MAYO "applied once per epoch" (2606.30542) | 2606.30542 is the only prior work found that uses an HMAC chain with a PQ signature once per epoch. It uses MAYO (multivariate, not a FIPS standard) and compares against ML-DSA and FN-DSA. |
| Vehicular | TESLA++ / VAST (above) | — | ECDSA | Not PQ |
| Power grid | inf-TESLA (above) | — | — | Not PQ |
| Research agenda | Gür and Yavuz, IEEE VTC 2025-Spring ([PDF](https://cse.usf.edu/~attilaayavuz/article/25/IEEE_VTC_2025_Spring_Paper.pdf), accessed 2026-12-05) | — | — | Position paper. It asks whether TESLA-like time-disclosed schemes can give "near-optimal PQ-safe broadcast authentication". No numbers. |
| LoRa / LoRaWAN | No TESLA or μTESLA paper for LoRa found. Nearest: a LoRaWAN hash-chain key-management protocol (unique key per message, not delayed disclosure) ([PMC8433778](https://www.ncbi.nlm.nih.gov/pmc/articles/PMC8433778/), accessed 2026-12-05). | — | — | Gap. Nothing found for Meshtastic either. |

### 1.3 What the prior art says for us

- A TESLA root signed with a PQ signature has been proposed twice: Neish et al. (Rainbow, now broken) and the 2026 5G
  paper (MAYO). No prior work found uses ML-DSA-87 or any FIPS 204 parameter set for the anchor (inference from the
  searches above; absence is weak evidence).
- Every deployed TESLA system (OSNMA, the ADS-B draft) uses a classical root signature. Their MACs are much shorter than
  ours (20–40 bit and 28 bit) because their frames are tiny.
- OSNMA hit the same wall we have: PQ signatures are too large for the broadcast channel. The INTA authors proposed
  carrying them out of band. Ron's ham path is the same move (inference).

## 2. The scheme for this project

### 2.1 Keys and chain (inference: our design, following RFC 4082 §3.2–3.4)

- Per sender, per epoch e: pick a random 48 B seed K_N. Compute K_{j−1} = F(K_j) down to the anchor K_0.
- F(K) = HMAC-SHA-384(K, "TESLA-F" ‖ sender_id ‖ epoch ‖ j), keeping the full 48 B output. RFC 4082 defines F(k) =
  f_k(0) with a PRF f. Putting sender, epoch and index into the input separates every chain step from every other one.
  LMS does the same with its "security string" so that attacks cannot "amortize their effort against multiple
  invocations of the hash function" ([RFC 8554 §7.1](https://www.rfc-editor.org/rfc/rfc8554.html), accessed
  2026-12-05).
- The MAC key is a separate derived key: K'_j = HMAC-SHA-384(K_j, "TESLA-MAC"), as in RFC 4082 §3.4 (F'(k) =
  f'_k(1)). The TESLA overview says this is because "using the same key multiple times in different cryptographic
  operations is ill-advised".
- Tag = left_t(HMAC-SHA-384(K'_j, AAD ‖ ciphertext)). AAD holds epoch, j and the header fields that relays do not
  rewrite (to, from, packet id, channel). Relays rewrite hop_limit, relay_node and next_hop
  ([pack 06](../06-micro-channel-test.md)), so those fields must stay out of the AAD. Truncation to the leftmost
  bits follows FIPS 198-1 §5.
- Encrypt-then-MAC over the AES-256 ciphertext. Receivers without the channel key can still check the source.

### 2.2 The anchor message (signed once per epoch)

| Field | Bytes | Why |
|---|---|---|
| version, suite id | 2 | ML-DSA-87 / HMAC-SHA-384 / t |
| epoch id | 4 | |
| sender node id | 4 | Meshtastic NodeNum |
| sender ML-DSA-87 key fingerprint (SHA-384, truncated) | 32 | Binds to the pre-placed 2,592 B public key |
| chain anchor K_0 | 48 | |
| start time T0 (GPS time, ms) | 8 | |
| interval length T_int (ms) | 4 | |
| disclosure delay d | 2 | |
| chain length N | 4 | |
| MAC length t | 1 | Fixed for the key's life (SP 800-224 ipd R7) |
| **body** | **109** | |
| ML-DSA-87 signature | 4,627 | [FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) Table 2 (accessed 2026-12-05) |
| **total** | **4,736** | **21 fragments** of 227 B, 31 B spare (inference) |

The field list is our design (inference). It matches what the TESLA overview says the sender must announce over an
authenticated channel: "interval duration T_int, start time T_i and index of interval i, length of one-way key chain",
"key disclosure delay d", and "a key commitment" (§3.3).

### 2.3 Two packet formats

- **Option A, classic TESLA:** each data packet carries tag (t) + interval index (3 B) + the disclosed key K_{i−d}
  (48 B or 32 B).
- **Option B, μTESLA-style:** each data packet carries tag + index only. A separate key packet with (index, K_j) is
  sent once d intervals have passed after the last data packet. A key packet is 16 + 8 + 3 + 48 = 75 B: 0.81 s on
  LONG_FAST, 0.035 s on SHORT_TURBO (inference, `toa()`). Any later key derives all earlier ones, so a lost key packet
  is repaired by the next one.

Meshtastic senders are sparse: a few packets, then silence. Option A then leaves the last packet of every burst
unverified until the sender next transmits. So Option B, or A plus a closing key packet, is needed (inference).

### 2.4 Bytes per packet against the 227 B budget (inference)

Index field 3 B (2^24 intervals). Truncated 32 B keys are discussed in §3.8 and §4.

| MAC t (B) | Option B: tag + index (B) | % of 227 | Payload left | Option A, 48 B key (B) | % of 227 | Option A, 32 B key (B) | % of 227 |
|---|---|---|---|---|---|---|---|
| 8 | 11 | 4.8 | 216 | 59 | 26.0 | 43 | 18.9 |
| 12 | 15 | 6.6 | 212 | 63 | 27.8 | 47 | 20.7 |
| 16 | 19 | 8.4 | 208 | 67 | 29.5 | 51 | 22.5 |
| 24 | 27 | 11.9 | 200 | 75 | 33.0 | 59 | 26.0 |
| 32 | 35 | 15.4 | 192 | 83 | 36.6 | 67 | 29.5 |
| 48 | 51 | 22.5 | 176 | 99 | 43.6 | 83 | 36.6 |

For comparison, signing every packet adds 21 fragments: about 44 s of LONG_FAST airtime per message (S7 fact 2.6).

### 2.5 Amortising the 4,627 B signature (inference, `toa()`, 21 fragments, 4,736 B total)

The share of channel time is for one sender, if the anchor rides the Meshtastic path. On the ham path the Meshtastic
cost is zero.

| Preset | Anchor airtime | Epoch 10 min | Epoch 1 h | Epoch 24 h |
|---|---|---|---|---|
| SHORT_TURBO | 2.1 s | 0.36 % | 0.06 % | 0.002 % |
| MEDIUM_FAST | 13.4 s | 2.2 % | 0.37 % | 0.016 % |
| LONG_FAST | 45.0 s | 7.5 % | 1.25 % | 0.052 % |
| LONG_MODERATE | 165.7 s | 27.6 % | 4.6 % | 0.19 % |

Thirty senders on LONG_FAST with 24 h epochs: 30 × 45 s = 22.5 min of airtime a day, 1.6 % (inference). Firmware
gates on 25 % and 40 % channel use (S7 fact 2.9). One anchor per sender per day is affordable even on the mesh. One
signature per packet is not.

### 2.6 Chain length and compute on an nRF52840-class MCU

Facts: the nRF52840 is a "Cortex-M4 32-bit processor with FPU, 64 MHz", 1 MB flash, 256 kB RAM. Its CryptoCell 310
accelerates "SHA-1 and SHA-2 up to 256 bit" ([nRF52840 PS key features](https://docs.nordicsemi.com/r/bundle/ps_nrf52840/page/keyfeatures_html5.html),
accessed 2026-12-05). So SHA-384 runs in software (inference). SHA-384 uses the SHA-512 compression function on
128 B blocks ([FIPS 180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf), accessed 2026-12-05).
Software speed on a Cortex-M4:

- 65.98 cycles/byte for SHA-512, hand-tuned ([D. J. Bernstein, microblog 2019-11-21](https://microblog.cr.yp.to/1197648825495818240/index.html),
  accessed 2026-12-05). He says 110 cycles/byte is the best compiled C he has seen.
- 1.202 MB/s for SHA-384 and 1.203 MB/s for SHA-512 on a 180 MHz STM32F439, CycloneCRYPTO, ARMCC -O3
  ([Oryx benchmark](https://www.oryx-embedded.com/benchmark/st/crypto-stm32f4.html), accessed 2026-12-05). That is about
  150 cycles/byte (inference).

Derived figures (inference). One compression = 128 B × 66–150 cycles/byte at 64 MHz = 0.13–0.30 ms. One F step
(HMAC with a fresh key each step, about 4 compressions) = 0.5–1.2 ms. One tag over a 227 B packet (about 5
compressions) = 0.7–1.5 ms.

| T_int | N for 24 h | Generate chain (F = HMAC) | Store whole chain | Fractal traversal: pebbles / RAM | Fractal: work per interval |
|---|---|---|---|---|---|
| 1 s | 86,400 | 46–104 s | 4.0 MiB (does not fit) | 17 / ≈ 0.8 kB | ≈ 17 F ≈ 9–20 ms |
| 10 s | 8,640 | 4.6–10 s | 405 KiB (flash only) | 14 / ≈ 0.7 kB | ≈ 14 F ≈ 7–16 ms |
| 60 s | 1,440 | 0.8–1.7 s | 68 KiB | 11 / ≈ 0.5 kB | ≈ 11 F ≈ 6–13 ms |

Chain generation can run before the epoch starts and be spread out over time. A simpler alternative to fractal
traversal is √N checkpoints: 93 × 48 B ≈ 4.5 kB for N = 8,640 (inference). Receivers do one F per interval, plus
catch-up work after a gap: m missed intervals cost m F steps, at most 8,640 F ≈ 10 s for a whole day at 10 s
intervals (inference). The ML-DSA-87 verify once per sender per epoch is the largest receiver cost. V0 pack 02 has
pqm4 figures, not re-checked here.

## 3. Security conditions

### 3.1 The safety condition

RFC 4082 §3.5: the receiver "computes an upper bound t_j on the sender's clock at the time when the packet arrived:
t_j = T + D_t" and "verifies that x < i + d", meaning the key K_i "has not yet been disclosed". Receivers "must
discard any packet that is not safe" (TESLA overview §3.5). The security assumptions are a receiver clock within Δ of
the sender, and F, F' secure PRFs with F "weak collision resistan[t]" (overview §4.1).

In our terms (inference): a packet sent in interval i is safe if

    t_arrival(receiver clock) + δ_max  <  T0 + (i + d)·T_int

Here δ_max bounds how far the receiver clock may lag the sender's. In the worst case the packet leaves at the end of
interval i, so the end-to-end latency L must satisfy L + δ_max < (d − 1)·T_int, which gives
d = ⌈(L + δ_max)/T_int⌉ + 1. This matches RFC 4082 §3.6, d = ⌈2m/T_int⌉ + 1, with "d=1" never working.

### 3.2 Disclosure delay vs airtime and hops

Managed flooding adds, at each hop, a contention wait plus one airtime. Client role: 2·CWmax·slot + rand(0,
2^CW)·slot; slot ≈ 44 ms on LONG_FAST (pack 01 §3, firmware-sourced). Worst-case 3-hop latency (`tools/split.py`
Table S2.1, idle channel): 6.8 s SHORT_TURBO, 14.9 s MEDIUM_FAST, 42.2 s LONG_FAST. Queueing under load adds more.
RFC 4082 §3.6: if the delay is longer than planned, "authentic packets may be considered unauthenticated. Still, no
inauthentic packet will be accepted as authentic." A short d costs availability, not security.

From `tools/split.py` Table S2.2 (time to verify ≤ (d+1)·T_int):

| Preset (3 hops) | T_int | d (δ ≤ 1 s) | Verified within |
|---|---|---|---|
| SHORT_TURBO | 2 s | 5 | 12 s |
| MEDIUM_FAST | 10 s | 3 | 40 s |
| LONG_FAST | 10 s | 6 | 70 s |
| LONG_FAST | 30 s | 3 | 120 s |

At 7 hops on LONG_FAST (98.6 s worst case, S2.1), T_int = 10 s needs d = 11, so packets verify within about 2 min
(inference). Pack S2 owns δ (GPS, holdover, spoofing). A GPS spoofer who drags a receiver's clock back by more than the
margin breaks the safety check. δ_max must hold under attack, not only under drift (inference).

### 3.3 Replay

- After disclosure, a replayed packet is unsafe, because its interval is past, and is dropped (inference from §3.1).
- Inside the safe window, a copy of a genuine packet verifies. Meshtastic already de-duplicates on (from, id). Put
  the id in the AAD and keep a per-sender seen-set for d + 1 intervals (inference).
- Anchors: epoch id and T0 are signed. A replayed old anchor names a past epoch and is ignored (inference). RFC 4082
  §3.5 ties freshness to the interval index in the same way.

### 3.4 Chain exhaustion and re-anchoring

- Chain length is set by epoch / T_int (§2.6). The sender must start epoch e+1 before epoch e ends.
- Overlapping epochs: sign and send the e+1 anchor well before T0(e+1), for example 1 h ahead on the ham path. This
  is the inf-TESLA "two offset chains" idea in its simplest form (inference).
- Re-anchoring without a signature: send K_0(e+1) MACed under a chain-e key, which is later disclosed. This is the
  multilevel μTESLA CDM (Liu–Ning). The ML-DSA-87 signature is then needed only by receivers that join late. It
  should still be repeated, for example hourly on the ham path, so that one broken chain cannot extend itself forever
  (inference).

### 3.5 Anchor late or lost

The receiver records each packet with its local arrival time. Safety is a fact about arrival time, so it can be
checked once the anchor arrives. The TESLA overview §4.2 notes that authentication "can also be performed after the
key is already disclosed, as long as the verifier can check that the packet arrived safely". The cost is buffer space
and a longer delay. Packets that age past the buffer limit are dropped unverified (inference). If the anchor never
arrives, the epoch's packets are never authenticated. They are not accepted.

### 3.6 DoS on the buffer

RFC 4082 §3.7: receivers "seem vulnerable to flooding attacks that cause them to buffer excess packets". On LoRa the
radio caps the attack (inference): a jammer sending 255 B frames back to back delivers at most 7 kB per 60 s on
LONG_FAST and 147 kB per 60 s on SHORT_TURBO (`toa()`). Defences (inference): per-sender quotas; drop packets from
senders with no anchor and no pending anchor; store only (index, tag, digest) until the key arrives, as in TESLA++;
use random eviction as in RFC 4082 §3.7.2.

### 3.7 What TESLA does not give

- No non-repudiation: "TESLA alone cannot support non-repudiation of the data source to third parties" (RFC 4082
  abstract). The overview says "anybody could forge 'authentic' TESLA packets after the key is disclosed" (§4.2). Only
  the anchor is signed. A third party can be shown the anchor, not a packet (inference).
- Disclosed keys are public. Any packet that reaches a receiver after its key's disclosure time must be dropped. This
  is why δ_max and d matter.
- No confidentiality. Confidentiality comes from AES-256 under the channel key or the KEM session keys (inference).

### 3.8 Post-quantum view

- **ML-DSA-87 anchor.** This is the only public-key part. It is chosen for PQ security and covered by FIPS 204.
- **HMAC tags.** HMAC is a quantum-secure PRF, even against superposition queries
  ([Song and Yun, CRYPTO 2017, ePrint 2017/509](https://eprint.iacr.org/2017/509), accessed 2026-12-05). Receivers
  answer only classical, over-the-air queries. A forger gets one guess per transmitted frame and Grover cannot speed
  that up. The online bound is q·2^−8t for q forged frames per key (inference; same form as SP 800-107r1 §5.3.5:
  "(1/2)^(λ − t)" with 2^t failed tries).
- **Offline before disclosure.** Recovering K'_i from tags is key search over 384 bits (or 256 bits with 32 B keys).
  Grover gives a square-root speedup: about 2^192 (2^128) iterations. They must finish inside the d·T_int window,
  about 60 s (inference). NIST's PQC criteria note that Grover needs a "long-running serial computation" and put
  plausible MAXDEPTH at 2^40–2^96 gates ([NIST PQC security criteria](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/evaluation-criteria/security-(evaluation-criteria)),
  accessed 2026-12-05).
- **The chain.** A forger needs any X with F(X) equal to the newest disclosed key, before that interval's safety
  window closes. That is a preimage problem with a deadline. For λ-bit outputs, preimage resistance is λ bits
  ([SP 800-107r1 §5.1](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-107r1.pdf), accessed
  2026-12-05). Grover reduces that to about 2^(λ/2): 2^192 for 48 B keys, 2^128 for 32 B keys (inference). Domain
  separation (§2.1) stops a multi-target speedup across senders, epochs and steps (inference, by analogy with RFC 8554
  §7.1). Neish et al. reasoned from collisions and gave a 384-bit chain 96-bit quantum security. That is more
  conservative than the preimage view (inference).
- **Forgery bound for a t-byte tag** (inference, `toa()`). Assumes an attacker who fills the whole channel with
  minimum-size forged frames for a year and whose every frame is accepted for testing:

| t (B) | log2 P(one success in a year), LONG_FAST (≈6.1·10^7 frames) | log2 P, SHORT_TURBO (≈1.5·10^9 frames) |
|---|---|---|
| 4 | −6 | −1 |
| 8 | −38 | −34 |
| 12 | −70 | −66 |
| 16 | −102 | −98 |
| 24 | −166 | −162 |

## 4. What CNSA 2.0, NSA and NIST say about MAC truncation and hash chains

| Document | What it says | Bearing on us |
|---|---|---|
| NSA CNSA 2.0 Algorithms CSA, Sep 2022 Ver. 1.0. media.defense.gov returned 403/HTML to curl and WebFetch; read via [Wayback 2024-12-27](https://web.archive.org/web/20241227092021/https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF) (accessed 2026-12-05) | Lists algorithms. Our text search found no "HMAC", "MAC", "message authentication", "truncat", "chain" or "one-way". | Silent. |
| NSA CNSA 2.0 FAQ, Dec 2024 Ver. 2.1. media.defense.gov 403; read via [Wayback 2025-12-23](https://web.archive.org/web/20251223232129/https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) (accessed 2026-12-05) | Table: AES 256-bit, ML-KEM-1024, ML-DSA-87, "SHA-384 or SHA-512", LMS/XMSS. "Where NSA has approved an algorithm or cryptographic application that incorporates a truncated hash value (e.g., SHA-256/192) … using those hash functions is acceptable within the scope". Symmetric algorithms "are considered secure, provided the key size is sufficiently large". "NSS owners should consult NSA before using any cryptography that CNSA 1.0 or CNSA 2.0 and other published guidance do not specify." | No word on MAC tags or delayed disclosure. Truncated hashes are allowed only inside NSA-approved designs, which TESLA is not. For an NSS, TESLA means consulting NSA. |
| [draft-becker-cnsa2-tls-profile-06](https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-06.txt) (NSA-CCSS, expires 3 May 2027), accessed 2026-12-05 | "CNSA requires the use of SHA-384 for the HMAC-based Key Derivation Function (HKDF) in TLS 1.3" | HMAC appears only inside HKDF. No tag lengths. |
| [draft-guthrie-cnsa2-ipsec-profile-05](https://www.ietf.org/archive/id/draft-guthrie-cnsa2-ipsec-profile-05.txt) (NSA-CCSS), accessed 2026-12-05 | IKE: ENCR_AES_GCM_16 (256-bit key), PRF_HMAC_SHA2_512 or _384, "Integrity Algorithm … NONE or not offered". It also lists a 384-bit ECP group alongside ML-KEM-1024 as an additional key exchange. | The only tag length implied is GCM's 16-octet ICV ([RFC 4106 §8](https://www.rfc-editor.org/rfc/rfc4106.html): transform 20 = "16 octet ICV", accessed 2026-12-05). No truncated HMAC. |
| [RFC 9151](https://www.rfc-editor.org/rfc/rfc9151.html) (CNSA 1.0 TLS, NSA), accessed 2026-12-05 | SHA-384 for the TLS PRF/HKDF; TLS_AES_256_GCM_SHA384 | No MAC truncation, no truncated_hmac. |
| [RFC 9206](https://www.rfc-editor.org/rfc/rfc9206.html) (CNSA 1.0 IPsec, Corcoran and Jenkins, NSA), accessed 2026-12-05 | §12: IKEv1 PSK installations "MUST (1) use AES-CBC in conjunction with a CNSA-compliant integrity algorithm (e.g., AUTH_HMAC_SHA2_384_192)" | The only NSA-authored text found that names a truncated HMAC: HMAC-SHA-384 cut to 192 bits (24 B). It is an example in a legacy-transition clause, not a general rule. |
| [RFC 4868](https://www.rfc-editor.org/rfc/rfc4868.html), accessed 2026-12-05 | HMAC-SHA-384-192: 384-bit key, 192-bit tag. "A truncation length of nnn/2 bits is selected because it corresponds to the birthday attack bound." | Origin of the 24 B choice. |
| [FIPS 198-1 §5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.198-1.pdf), accessed 2026-12-05 | Truncation allowed: "the λ leftmost bits … shall be used"; see SP 800-107 for the choice of λ | Allowed. |
| [SP 800-107r1 §5.3.3, §5.3.5](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-107r1.pdf), accessed 2026-12-05 | "λ, shall be no less than 32 bits." Forgery likelihood "(1/2)^(λ − t)" for 2^t allowed failures. NIST's SP 800-107r1 page says it plans to withdraw the document (search snippet, see Weak evidence). | Our t ≥ 8 B is well above the floor. |
| [SP 800-224 ipd (June 2024)](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-224.ipd.pdf), accessed 2026-12-05. A final version was not found: the guessed final URL returned 404 and the CSRC page returned 503. | R2: key ≥ 128 bits. R7: truncated tag "at least 32 bits", constant over the key's life; under 64 bits only "after careful risk analysis". R8: cap failed verifications per key. §6.3.3: forgery probability 2^(t−λ). | TESLA keys live one interval, which naturally caps tries per key (inference). |

**Answer.** No NSA text found that addresses truncated MACs as a general matter, or hash-chain / delayed-disclosure
(TESLA-style) authentication. Searched: the CNSA 2.0 CSA (Sep 2022) and FAQ (Dec 2024, v2.1) via the Wayback Machine,
the two CNSA 2.0 IETF profiles (TLS -06, IPsec -05), and CNSA 1.0 RFC 9151 and RFC 9206. The single related item is
RFC 9206 §12, which names AUTH_HMAC_SHA2_384_192 as a CNSA-compliant integrity example. The rules on truncation come
from NIST (FIPS 198-1, SP 800-107r1, SP 800-224 ipd), not NSA. NIST allows tags of 32 bits and up and does not
address delayed key disclosure either (inference from the texts read). Using 32 B chain keys (SHA-384 truncated) is
not covered by NSA text. The FAQ allows truncated hashes only inside NSA-approved designs.

## 5. Conclusion for this project

**Does it fit?** Yes (inference). The per-packet cost is a MAC and an index (11–27 B), and the signature cost moves to
one 21-fragment anchor per sender per epoch. That anchor can ride the ham path, which is Ron's split. It needs GPS
time with a trusted δ bound, which pack S2 covers.

**Recommended parameters** (inference):

| Parameter | Value | Reason |
|---|---|---|
| Interval T_int | 10 s (LONG_FAST/MEDIUM); 2 s (SHORT_TURBO) | Keeps verify delay ≈ 1 min on LONG_FAST; chain 8,640/day fits easily |
| Disclosure delay d | ⌈(L_hops + δ_max)/T_int⌉ + 1: 6 for LONG_FAST at 3 hops with δ ≤ 1 s; 11 at 7 hops | §3.1–3.2 |
| MAC | HMAC-SHA-384 truncated to **24 B** (HMAC-SHA-384-192); 16 B acceptable if bytes are tight | 24 B is the only length named in NSA-authored text (RFC 9206) and matches RFC 4868. 16 B gives ≤ 2^−98 per attacker-year (§3.8) and equals the GCM-16 ICV used by the CNSA 2.0 IPsec draft. |
| Chain key | 48 B, full SHA-384 output | No truncated-hash question with CNSA. With Option B the 16 B saving would only apply to key packets. |
| Packet format | Option B: tag + 3 B index per data packet (27 B at t = 24) plus a 75 B key packet per burst | Meshtastic traffic is sparse (§2.3) |
| Epoch | 24 h, next anchor sent ≥ 1 h early, re-sent hourly on the ham path; CDM-style re-anchoring in band | §3.4–3.5 |
| Anchor path | Ham path first; Meshtastic fallback = 21 fragments, 45 s/sender/day on LONG_FAST (0.05 %) | §2.5 |

**Compared with signing every packet:** a one-fragment message would become 22 fragments, about 44 s more airtime
each on LONG_FAST. TESLA adds 27 B (about 0.2 s at LONG_FAST's 1,074 b/s raw rate, inference) plus a 0.8 s key packet
per burst and 45 s per sender per day for the anchor. Per-packet signatures give non-repudiation and instant
verification. TESLA gives neither: packets verify after (d+1)·T_int.

**Compared with the V0 top option (pairwise KEM authentication, no per-packet signatures):** pairwise keys
authenticate one peer to another. On a broadcast or group channel, every key holder can forge as any other: the
channel PSK today is AES-CTR with no MAC (S7 fact 3.1). A per-peer MAC on a broadcast would need one tag per receiver.
TESLA gives one-to-many source authentication with one tag. The two fit together (inference): KEM sessions for DMs and
confidentiality, TESLA for broadcasts and channel traffic, and ML-DSA-87 only on anchors.

**Open points for other packs:** S2 (δ under GPS spoofing and holdover), S3 (erasure-coding the 21-fragment anchor),
S4 (the 3 B index and epoch bits are micro-channel candidates).

## Weak evidence

- TESLA++, BiBa, HORS, CABBA, TBRD and TESLA-for-5G were read at abstract or search-summary level only. The HORS
  "17 hashes" figure and the TESLA++ DoS claims come from summaries.
- The the author Fawkes paper's venue/year (1998) is taken from the packet, not checked. The PDF title page has no venue.
- "Chained stream authentication" (Bergadano et al.) is known only through RFC 4082's reference list.
- The NSA CSA and FAQ were read from Wayback Machine copies (media.defense.gov returned 403). A newer CSA revision
  could exist and not be archived. The CSA copy is Ver. 1.0, Sep 2022.
- SP 800-224 is the June 2024 initial public draft. A final version may exist; the guessed final URL returned 404 and
  CSRC returned 503. The planned SP 800-107r1 withdrawal comes from a search snippet of NIST's page.
- SHA-384 speed on the nRF52840 is not measured. It is extrapolated from Cortex-M4 SHA-512 figures (a microblog post
  and a vendor benchmark on an STM32 at 180 MHz with different flash wait states). The 0.13–0.30 ms per compression
  could be off by 2×.
- The statement that SHA-384 runs in software on the nRF52840 rests on the PS key-features line "SHA-2 up to 256
  bit". The nRF5 SDK pages list SHA-384/512 among CryptoCell library routines without saying hardware or software.
- Hop latencies are worst-case idle-channel figures from `tools/split.py` (firmware-sourced formulas, inference). No
  measured multi-hop Meshtastic latency distribution was found.
- "No LoRa/Meshtastic TESLA prior work" and "no prior ML-DSA anchor" are absence results from a few web searches.
- OSNMA parameter ranges come from the INTA paper's tables, and its Table 3 and Appendix A disagree on root-key size.
  The ICD itself was not read.
- The forgery table assumes every forged frame is tested. Real collisions and receiver limits make attacks harder.
