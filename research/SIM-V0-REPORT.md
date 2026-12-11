# SIM-V0-REPORT: host simulation of split-path PQ authentication

Generated 2026-12-10 by `sim/report.py` (`.venv/bin/python -m sim.report`, 36 s). Design under test: `research/split/SUMMARY.md`, S1–S4, DECISIONS D1–D7. Paper numbers come from `tools/split.py` and `tools/airtime.py`, imported, not copied.

**ML-DSA-87 backend: pqcrypto ml_dsa_87 (real ML-DSA-87).** Public key 2,592 B, signature 4,627 B (checked in the tests). Everything else (SHA-384, HMAC-SHA-384, Reed-Solomon, time bound, channel) is implemented in `sim/`. Every number below is simulated or computed. Nothing was measured on radios.

## 0. Short answer

- **Verification delay matches the paper.** LONG_FAST, 3 hops, T_int = 10 s, d = 6: median 70 s, p95 79 s, max 83 s (no loss) against the paper's bound d·T_int + L = 102 s ("about 100 s", D2). SHORT_TURBO, 3 hops, d = 2: median 17 s, max 24 s against 27 s ("about 30 s").
- **Anchor delivery matches Table S3.2** when losses are independent: the Monte Carlo needs the same n as the binomial formula (33 pieces for 99.99% at p = 0.9). **Bursty loss costs more**: Gilbert-Elliott with the same mean loss needs 70 pieces at mean burst 5 and 181 at mean burst 20 for the same target (§3). Real end-to-end decodes (RS + ML-DSA-87) agreed with the piece count in 60/60 trials.
- **Airtime share matches.** One RS-coded anchor (n = 33) costs 69.8 s of LONG_FAST per hop per 24 h epoch, 0.081% of the channel (paper: 69.8 s, 0.08%). Each flooding hop adds the same again (§4).
- **Attacks: 22/22 scenario rows behave as the design says; forged anchors or packets accepted: 0.** Forged pieces cause denial only, and only beyond the RS limit (§5). A clock pushed back by mesh time, a GNSS jump, a slow GNSS drag, or a forged or delayed sync reply is rejected. The contrast rows show that a receiver taking stock `FromNet` time does accept a forgery.
- **Two gaps the simulation found (§2).** (a) d sized with δ = 1 s leaves LONG_FAST at 2 hops a cap of 1.8 s, narrower than the bound a LONG_FAST nonce sync can deliver, so that receiver verifies nothing (it fails closed). Sizing d with δ ≈ 5 s fixes it at the cost of one interval. (b) The nonce sync's δ0 is its round-trip time. On LONG_FAST one hop that is 1.8 s median (2.1 s max), inside the 7.8 s cap that d = 6 leaves. Over 3 hops it is 30 s median, above the cap, so a receiver 3 hops from the hub cannot use d = 6 with a mesh-only sync. It needs a 1-hop time source (a neighbour or GNSS), or a larger d. S2 counts the round-trip time in δ, but its d = 6 recommendation assumes δ ≤ 1 s.
- **Opcodes (§7).** On stock firmware a 5-bit brownout opcode and the same intent as ASCII text are lost together, packet by packet, so they deliver alike; the brownout word costs 22 ms of LONG_FAST per copy riding in traffic against 518 ms for a text packet. Under bursty loss, 3 copies in back-to-back packets deliver 0.810 at 30% loss; spaced 10 packets apart, 0.969. Golay only helps on firmware that keeps CRC-failed frames.

## 1. What is simulated

| Design element | Where | As in the packs? |
|---|---|---|
| Hash chain K_{j−1} = HMAC-SHA-384(K_j, "TESLA-F" ‖ sender ‖ epoch ‖ j), 48 B keys; K'_j = HMAC-SHA-384(K_j, "TESLA-MAC") | `sim/tesla.py` | S1 §2.1, yes |
| Tag = HMAC-SHA-384(K'_i, from ‖ to ‖ id ‖ selector ‖ payload)[:24]; 9 B selector (ver/flags 1, epoch 2, interval 2, anchor prefix 4) | `sim/tesla.py` | S4 Table S4.1, D3, yes |
| Disclosure: K_i public from T0 + (i + d)·T_int; Option B key packets (75 B) at the start of i + d and the next 2 intervals | `sim/node.py`, `sim/experiments.py` | S1 §2.3, yes; the 2 repeats are a sim choice |
| d = floor((L + δ)/T_int) + 2, L from split.py (3 × worst rebroadcast hop), δ = 1 s | `sim/tesla.py` | S2 §1, yes |
| Anchor: 109 B body + ML-DSA-87 signature = 4,736 B, signed once per epoch per sender (the hub, D5) | `sim/anchor.py` | S1 §2.2, yes |
| RS over GF(2^8), systematic, any k = 22 of n ≤ 255 pieces; error decoding (Gao) for forged pieces | `sim/rs.py` | S3 §2, §5 option A, yes |
| Piece = 8 B header + 219 B data = 227 B; the whole 4,736 B anchor in k = 22 | `sim/anchor.py` | **Differs**: S3 codes the 4,627 B signature as 211 B data + 8 B per-piece tag. Coding the body too leaves no room for the 8 B tag at k = 22 (22 × 211 = 4,642 < 4,736). Option B (per-piece tag) is not simulated; option A + the final ML-DSA check is. |
| Time: [lower, upper] on the sender clock; upper = hi0 + e/(1 − ρ), ρ = 50 ppm; cap = T_int·(d − 1) − L | `sim/clock.py` | S2 §5, yes (exact form of δ0 + ρ·e) |
| Nonce sync: HMAC-SHA-384 under a pairwise session key; upper bound = reply stamp + round-trip time | `sim/clock.py` | S2 §6, D7; **the P-384 + ML-KEM-1024 exchange itself is not run**, its session key is given |
| GNSS: first fix may bootstrap (option); afterwards it may only raise the lower bound, never lower the upper | `sim/clock.py` | S2 §6–7 no-backward-step rule, our strict reading |
| Channel: per-hop loss, independent or Gilbert-Elliott (Good: no loss, Bad: all lost); 1–3 links in a line; airtime = Semtech ToA | `sim/channel.py` | S3 assumed independence (its weak evidence); GE is new |
| Latency: first link = original (random(0, 2^CWmin)·slot), later links = client rebroadcast (2·CWmax + random(0, 2^CWmax))·slot, + ToA | `sim/channel.py` | split.py counts every link as a rebroadcast, so its L is an upper bound for this model |

Not modelled: collisions, queueing and load, hidden terminals, many senders, epoch rollover, the second path, the S3 option C next-epoch commitments, sender clock error (the sender is the time reference).

## 2. Verification delay

Send → verified, measured at the receiver, 400 packets of 50 B at random times over 4 h, one sender, the anchor already held. Key packets travel the same lossy path. "bound" is the paper's d·T_int + L (S2 Table S2.2). GE = Gilbert-Elliott, mean burst 5 packets.

| Preset | T_int s | hops | loss | d | cap s | paper bound s | median s | p95 s | max s | verified | lost on air | unsafe | no bound |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| LONG_FAST | 10 | 1 | 0  | 3 | 5.92 | 44 | 25.6 | 30.4 | 31.1 | 400 | 0 | 0 | 0 |
| LONG_FAST | 10 | 1 | 0.1 bernoulli | 3 | 5.92 | 44 | 26.4 | 35.4 | 47.2 | 372 | 28 | 0 | 0 |
| LONG_FAST | 10 | 1 | 0.1 ge | 3 | 5.92 | 44 | 26.5 | 48.5 | 159.4 | 372 | 28 | 0 | 0 |
| LONG_FAST | 10 | 2 | 0  | 4 | 1.84 | 68 | 43.0 | 45.2 | 45.5 | 2 | 0 | 0 | 398 |
| LONG_FAST | 10 | 2 | 0.1 bernoulli | 4 | 1.84 | 68 | 42.5 | 48.8 | 52.9 | 21 | 61 | 0 | 318 |
| LONG_FAST | 10 | 2 | 0.1 ge | 4 | 1.84 | 68 | 43.6 | 69.2 | 111.9 | 37 | 76 | 0 | 287 |
| LONG_FAST | 10 | 3 | 0  | 6 | 7.76 | 102 | 70.3 | 79.2 | 82.6 | 400 | 0 | 0 | 0 |
| LONG_FAST | 10 | 3 | 0.1 bernoulli | 6 | 7.76 | 102 | 72.1 | 94.0 | 184.4 | 297 | 103 | 0 | 0 |
| LONG_FAST | 10 | 3 | 0.1 ge | 6 | 7.76 | 102 | 71.2 | 147.3 | 355.1 | 279 | 121 | 0 | 0 |
| SHORT_TURBO | 10 | 1 | 0  | 2 | 7.73 | 22 | 15.3 | 19.6 | 20.0 | 400 | 0 | 0 | 0 |
| SHORT_TURBO | 10 | 1 | 0.1 bernoulli | 2 | 7.73 | 22 | 15.6 | 25.4 | 38.1 | 364 | 36 | 0 | 0 |
| SHORT_TURBO | 10 | 1 | 0.1 ge | 2 | 7.73 | 22 | 14.8 | 38.3 | 150.3 | 366 | 34 | 0 | 0 |
| SHORT_TURBO | 10 | 2 | 0  | 2 | 5.46 | 25 | 16.2 | 20.7 | 21.9 | 400 | 0 | 0 | 0 |
| SHORT_TURBO | 10 | 2 | 0.1 bernoulli | 2 | 5.46 | 25 | 17.1 | 30.9 | 76.3 | 338 | 62 | 0 | 0 |
| SHORT_TURBO | 10 | 2 | 0.1 ge | 2 | 5.46 | 25 | 16.4 | 33.3 | 206.4 | 321 | 79 | 0 | 0 |
| SHORT_TURBO | 10 | 3 | 0  | 2 | 3.19 | 27 | 17.4 | 22.1 | 23.5 | 400 | 0 | 0 | 0 |
| SHORT_TURBO | 10 | 3 | 0.1 bernoulli | 2 | 3.19 | 27 | 20.0 | 37.0 | 125.4 | 306 | 94 | 0 | 0 |
| SHORT_TURBO | 10 | 3 | 0.1 ge | 2 | 3.19 | 27 | 18.3 | 53.6 | 310.6 | 275 | 125 | 0 | 0 |
| SHORT_TURBO | 2 | 1 | 0  | 3 | 1.73 | 8 | 5.2 | 6.0 | 6.1 | 400 | 0 | 0 | 0 |
| SHORT_TURBO | 2 | 1 | 0.1 bernoulli | 3 | 1.73 | 8 | 5.2 | 6.9 | 8.6 | 366 | 34 | 0 | 0 |
| SHORT_TURBO | 2 | 1 | 0.1 ge | 3 | 1.73 | 8 | 5.1 | 6.0 | 148.5 | 355 | 45 | 0 | 0 |
| SHORT_TURBO | 2 | 2 | 0  | 4 | 1.46 | 13 | 8.3 | 9.5 | 10.2 | 367 | 0 | 0 | 33 |
| SHORT_TURBO | 2 | 2 | 0.1 bernoulli | 4 | 1.46 | 13 | 8.5 | 11.3 | 13.3 | 301 | 72 | 0 | 27 |
| SHORT_TURBO | 2 | 2 | 0.1 ge | 4 | 1.46 | 13 | 8.4 | 10.5 | 167.4 | 311 | 68 | 0 | 21 |
| SHORT_TURBO | 2 | 3 | 0  | 5 | 1.19 | 17 | 11.4 | 13.0 | 13.4 | 288 | 0 | 0 | 112 |
| SHORT_TURBO | 2 | 3 | 0.1 bernoulli | 5 | 1.19 | 17 | 11.8 | 14.8 | 29.1 | 232 | 97 | 0 | 71 |
| SHORT_TURBO | 2 | 3 | 0.1 ge | 5 | 1.19 | 17 | 11.6 | 54.5 | 238.6 | 200 | 124 | 0 | 76 |

Reading it:
- With no loss, no verified packet is later than the paper's bound and no genuine packet is rejected as "unsafe" in any row: the simulated latency stays inside the L that d was sized for. "lost on air" = the data packet itself was lost.
- **LONG_FAST at 2 hops fails closed.** d = 4 leaves a cap of T_int·(d − 1) − L = 1.84 s. The receiver's bound after a 1-hop LONG_FAST nonce sync is already δ0 = 1.84 s wide, as wide as the cap (§2.2), so it refuses to verify ("no bound") from the start. Nothing false is accepted; nothing is verified either. d = floor((L + δ)/T_int) + 2 with δ = 1 s leaves almost no slack whenever L + 1 s falls just under a multiple of T_int.
- **SHORT_TURBO at T_int = 2 s, 2–3 hops, runs out of holdover.** Its caps are 1.2–1.5 s. The bound widens by up to 2ρ per second (it must cover a fast or a slow crystal; S2's δ0 + ρ·e is the error of a point estimate, and an upper bound can sit up to δ0 + 2ρ·e above the truth). After about 3–4 h without a re-sync the receiver stops verifying.
- With loss the maximum grows past the bound (17 rows). A lost key packet is repaired only by a later key packet, and here they come at i + d, i + d + 1 and i + d + 2 after traffic. If all three are lost, the packet waits for the next burst's keys. GE (bursty) loss loses the three together more often. The median does not move.
- S1 §3.2 says "within about 70 s" for LONG_FAST at d = 6 ((d + 1)·T_int, without the key's own travel time). S2 says 102 s (d·T_int + L). The simulated median sits at S1's figure and the loss-free maximum under S2's. S2's figure is the bound.

**Fixes, simulated** (no loss): size d with a larger δ, re-sync periodically, or both.

| Preset | T_int s | hops | loss | δ for d s | re-sync | d | cap s | paper bound s | median s | p95 s | max s | verified | lost on air | unsafe | no bound |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| LONG_FAST | 10 | 2 | 0  | 1 | — | 4 | 1.84 | 68 | 43.0 | 45.2 | 45.5 | 2 | 0 | 0 | 398 |
| LONG_FAST | 10 | 2 | 0  | 5 | — | 5 | 11.84 | 78 | 53.2 | 59.7 | 62.9 | 400 | 0 | 0 | 0 |
| LONG_FAST | 10 | 3 | 0  | 5 | — | 6 | 7.76 | 102 | 70.3 | 79.2 | 82.6 | 400 | 0 | 0 | 0 |
| SHORT_TURBO | 2 | 3 | 0  | 1 | — | 5 | 1.19 | 17 | 11.4 | 13.0 | 13.4 | 288 | 0 | 0 | 112 |
| SHORT_TURBO | 2 | 3 | 0  | 1 | 1 h | 5 | 1.19 | 17 | 11.4 | 13.0 | 14.0 | 400 | 0 | 0 | 0 |
| SHORT_TURBO | 2 | 3 | 0  | 2 | 1 h | 6 | 3.19 | 19 | 13.4 | 15.0 | 16.0 | 400 | 0 | 0 | 0 |

δ = 5 s (a 1-hop LONG_FAST sync of about 2 s plus 3 s of drift, about 8 h at 2ρ = 100 µs/s) keeps d = 6 at 3 hops and costs one interval at 2 hops. On SHORT_TURBO at T_int = 2 s, an hourly 1-hop sync (two ~40 ms packets) is enough.

### 2.2 Time bound after one nonce sync (δ0 = round-trip time)

2,000 authenticated nonce syncs over an idle path, client role. δ0 = upper − lower right after the sync.

| Preset | sync over hops | δ0 median s | δ0 p99 s | δ0 max s | cap T_int·(d − 1) − L (3-hop d) s | usable? |
|---|---|---|---|---|---|---|
| LONG_FAST | 1 | 1.84 | 2.14 | 2.14 | 7.8 | yes |
| LONG_FAST | 2 | 16.17 | 25.85 | 27.08 | 7.8 | no |
| LONG_FAST | 3 | 30.19 | 44.36 | 51.23 | 7.8 | no |
| SHORT_TURBO | 1 | 0.12 | 0.18 | 0.18 | 3.2 | yes |
| SHORT_TURBO | 2 | 2.52 | 4.28 | 4.50 | 3.2 | mostly (retry) |
| SHORT_TURBO | 3 | 4.86 | 7.43 | 8.68 | 3.2 | no |

Holdover after a median 1-hop LONG_FAST sync, 3-hop d = 6: (cap − δ0)/2ρ = 16 h at 50 ppm before the receiver must re-sync (S2 Table S2.3 uses ρ, not 2ρ, so it gives twice this). Several syncs intersect, so retrying shrinks δ0 (`TimeBound.trusted_sync`).

## 3. Anchor delivery probability vs loss

P(at least 22 of n pieces reach the receiver), loss = per-piece loss on each hop, pieces sent back to back, a relay forwards only what it got. "analytic" = binomial with p = (1 − loss)^hops (S3 Table S3.2 method); "MC" = 200,000-trial Monte Carlo, independent loss; "GE" = Gilbert-Elliott, same mean loss, mean burst 5 pieces.

**n = 33**

| loss per hop | 1 hop analytic / MC / GE | 2 hops analytic / MC / GE | 3 hops analytic / MC / GE |
|---|---|---|---|
| 0 | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 |
| 0.05 | 1.00000 / 1.0000 / 0.9720 | 0.99996 / 0.99997 / 0.9306 | 0.9987 / 0.9987 / 0.8794 |
| 0.1 | 0.99995 / 0.99995 / 0.9310 | 0.9854 / 0.9855 / 0.8166 | 0.8420 / 0.8419 / 0.6806 |
| 0.2 | 0.9784 / 0.9780 / 0.8080 | 0.4520 / 0.4533 / 0.5085 | 0.0535 / 0.0529 / 0.2665 |
| 0.3 | 0.7334 / 0.7333 / 0.6301 | 0.0311 / 0.0312 / 0.2159 | 0.0001 / 0.0001 / 0.0518 |

**n = 40**

| loss per hop | 1 hop analytic / MC / GE | 2 hops analytic / MC / GE | 3 hops analytic / MC / GE |
|---|---|---|---|
| 0 | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 |
| 0.05 | 1.00000 / 1.0000 / 0.9929 | 1.00000 / 1.0000 / 0.9789 | 1.00000 / 1.0000 / 0.9572 |
| 0.1 | 1.00000 / 1.0000 / 0.9794 | 0.99996 / 0.9999 / 0.9277 | 0.9954 / 0.9954 / 0.8421 |
| 0.2 | 0.9999 / 0.9999 / 0.9276 | 0.9100 / 0.9112 / 0.7149 | 0.3742 / 0.3741 / 0.4545 |
| 0.3 | 0.9852 / 0.9849 / 0.8249 | 0.2740 / 0.2734 / 0.4002 | 0.0057 / 0.0057 / 0.1250 |

**n = 49**

| loss per hop | 1 hop analytic / MC / GE | 2 hops analytic / MC / GE | 3 hops analytic / MC / GE |
|---|---|---|---|
| 0 | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 |
| 0.05 | 1.0000 / 1.0000 / 0.9988 | 1.00000 / 1.0000 / 0.9956 | 1.00000 / 1.0000 / 0.9891 |
| 0.1 | 1.00000 / 1.0000 / 0.9959 | 1.00000 / 1.0000 / 0.9794 | 0.99999 / 0.99999 / 0.9412 |
| 0.2 | 1.00000 / 1.0000 / 0.9810 | 0.9980 / 0.9981 / 0.8731 | 0.8474 / 0.8474 / 0.6605 |
| 0.3 | 0.9999 / 0.9999 / 0.9410 | 0.7631 / 0.7643 / 0.6196 | 0.0808 / 0.0802 / 0.2571 |

Pieces needed for a target, one hop (paper = S3 Table S3.2 formula from `tools/split.py`):

| piece success p | 99%: paper / MC / GE b=5 / GE b=20 | 99.99%: paper / MC / GE b=5 / GE b=20 |
|---|---|---|
| 0.9 | 29 / 29 / 45 / 86 | 33 / 33 / 70 / 181 |
| 0.8 | 35 / 35 / 54 / 107 | 40 / 40 / 82 / 209 |
| 0.7 | 41 / 41 / 63 / 125 | 49 / 48 / 94 / 235 |

End-to-end check: 60 trials of real pieces → 2 hops at 20% loss → RS decode → ML-DSA-87 verify. The anchor verified in 27; the outcome equals "≥ 22 pieces arrived" in 60/60 (the code is MDS: any 22 rebuild it).

Reading it: with independent loss the simulation reproduces S3's n (33 / 40 / 49 for 99.99% at p = 0.9 / 0.8 / 0.7, to within one piece of Monte Carlo noise at the threshold). Over h hops the per-piece success is p^h, so 3 hops at 10% loss per hop behaves like one hop at 27% loss. Bursts are what S3's weak-evidence note feared. Back-to-back pieces inside a fade are lost together, so n must grow, or pieces must be spread in time (a carousel) to break the correlation.

## 4. Airtime share

Per sender per 24 h epoch, one RS-coded anchor of n = 33 pieces (251 B frames), plus the 33 B per-packet fields on 200 messages of 50 B and 3 key packets for each of 100 bursts. Every hop retransmits.

| Preset | hops | anchor s | anchor share of 24 h | 33 B fields s | key packets s | auth total s | auth share |
|---|---|---|---|---|---|---|---|
| LONG_FAST | 1 | 69.8 | 0.081% | 49.2 | 241.5 | 360.4 | 0.417% |
| LONG_FAST | 2 | 139.6 | 0.162% | 98.3 | 482.9 | 720.9 | 0.834% |
| LONG_FAST | 3 | 209.4 | 0.242% | 147.5 | 724.4 | 1081.3 | 1.251% |
| SHORT_TURBO | 1 | 3.3 | 0.004% | 2.6 | 10.6 | 16.5 | 0.019% |
| SHORT_TURBO | 2 | 6.6 | 0.008% | 5.1 | 21.2 | 33.0 | 0.038% |
| SHORT_TURBO | 3 | 10.0 | 0.012% | 7.7 | 31.9 | 49.5 | 0.057% |

Paper: one anchor as 21 fragments 45 s LONG_FAST (0.05%, SUMMARY fact 2); coded n = 33 as mesh fragments 69.8 s LONG_FAST and 3.3 s SHORT_TURBO (S3 Table S3.4), "about 70 s ... 0.08% of a day" (SUMMARY). Simulated: 33 × 2.116 s = 69.8 s per hop, the same number. The event simulation of one coded anchor over 3 hops at 10% loss booked 186.2 s on LONG_FAST and 8.9 s on SHORT_TURBO (fewer than 3 × 33 transmissions, because relays drop what they lost). With this traffic the 33 B fields cost less than the anchor, but three key packets per burst cost about 3.5 times the anchor. Key beacons on the second path (S1 §5), or fewer repeats, save more airtime than anything done to the anchor.

## 5. Attack outcomes

| Attack | Expected (design) | Observed | Holds |
|---|---|---|---|
| genuine packet (control) | verified | verified | yes |
| random 24 B tag | bad_mac | bad_mac | yes |
| payload altered in flight | bad_mac | bad_mac | yes |
| forged key packet (random K_j) | bad_chain | bad_chain | yes |
| forgery with disclosed K_i, arrives 0.01 s after disclosure | unsafe | unsafe | yes |
| forgery with disclosed K_i, arrives 1 s after disclosure | unsafe | unsafe | yes |
| forgery with disclosed K_i, arrives 30 s after disclosure | unsafe | unsafe | yes |
| replay inside the safe window | duplicate | duplicate | yes |
| replay after the key was disclosed | unsafe | unsafe | yes |
| replay 1 h later (seen-set pruned) | unsafe | unsafe | yes |
| old-epoch anchor replayed after a newer one | stale_epoch | stale_epoch | yes |
| old nonce-sync reply replayed to a new request | rejected | rejected | yes |
| mesh FromNet time 60 s behind, then forgery | unsafe | unsafe | yes |
| same, receiver that trusts FromNet (stock behaviour, contrast) | verified | verified | yes |
| GNSS spoof jumps 60 s back, then forgery | unsafe | unsafe | yes |
| GNSS spoof drags back slowly inside the window, then forgery | unsafe | unsafe | yes |
| forged nonce-sync reply (wrong session key) | rejected | rejected | yes |
| nonce-sync reply delayed 30 s by an attacker: upper bound still >= true time | holds | holds | yes |
| same delay against a stamp + airtime rule (contrast) | pulled back | pulled back | yes |
| holdover 41 h without sync (delta > cap 7.8 s) | no_time_bound | no_time_bound | yes |
| forged pieces: anchor with swapped K_0, victim's signature reused | rejected (ML-DSA-87 verify fails) | rejected (ML-DSA-87 verify fails) | yes |
| forged pieces: anchor signed by the attacker's own ML-DSA-87 key | rejected (ML-DSA-87 verify fails) | rejected (ML-DSA-87 verify fails) | yes |

"unsafe" = rejected by the forgery-acceptance rule (upper bound on the sender clock at arrival ≥ disclosure time of K_i). The two contrast rows are expected to fail open: they show what the rule protects against.

### 5.1 Forged pieces: denial only, never forgery

All 33 genuine pieces arrive, plus e forged pieces of random data. *inject* = forged pieces under unused indices, shuffled into the stream. *race* = forged pieces under genuine indices, arriving first. 8 trials each. RS limit = floor((m − k)/2) wrong pieces among m.

| mode | forged e | pieces held m | RS error limit | recovered | denied | forged anchor accepted |
|---|---|---|---|---|---|---|
| inject | 0 | 33 | 5 | 8 | 0 | 0 |
| inject | 1 | 34 | 6 | 8 | 0 | 0 |
| inject | 2 | 35 | 6 | 8 | 0 | 0 |
| inject | 3 | 36 | 7 | 8 | 0 | 0 |
| inject | 4 | 37 | 7 | 8 | 0 | 0 |
| inject | 5 | 38 | 8 | 8 | 0 | 0 |
| inject | 6 | 39 | 8 | 8 | 0 | 0 |
| inject | 7 | 40 | 9 | 8 | 0 | 0 |
| inject | 8 | 41 | 9 | 8 | 0 | 0 |
| inject | 9 | 42 | 10 | 8 | 0 | 0 |
| inject | 10 | 43 | 10 | 8 | 0 | 0 |
| inject | 11 | 44 | 11 | 8 | 0 | 0 |
| inject | 12 | 45 | 11 | 3 | 5 | 0 |
| inject | 13 | 46 | 12 | 3 | 5 | 0 |
| race | 0 | 33 | 5 | 8 | 0 | 0 |
| race | 1 | 33 | 5 | 8 | 0 | 0 |
| race | 2 | 33 | 5 | 8 | 0 | 0 |
| race | 3 | 33 | 5 | 8 | 0 | 0 |
| race | 4 | 33 | 5 | 8 | 0 | 0 |
| race | 5 | 33 | 5 | 8 | 0 | 0 |
| race | 6 | 33 | 5 | 8 | 0 | 0 |
| race | 7 | 33 | 5 | 8 | 0 | 0 |
| race | 8 | 33 | 5 | 8 | 0 | 0 |
| race | 9 | 33 | 5 | 8 | 0 | 0 |
| race | 10 | 33 | 5 | 8 | 0 | 0 |
| race | 11 | 33 | 5 | 8 | 0 | 0 |
| race | 12 | 33 | 5 | 0 | 8 | 0 |
| race | 13 | 33 | 5 | 0 | 8 | 0 |

Reading it: *inject* is recovered up to e = 11 = n − k (Gao corrects ⌊(m − k)/2⌋ and m grows with e). At e ≥ 12 recovery depends on the order: it succeeds if 22 good pieces decode before the forged ones arrive. *race* would be limited to 5 if the receiver kept only the first copy. Keeping every version and treating contested indices as erasures raises it to n − k = 11. In no case is a forged anchor accepted. A whole valid codeword of a forged anchor (rows in the table above) also fails, at ML-DSA-87.

## 6. Against the paper, item by item

| Claim | Paper | Simulation | Match |
|---|---|---|---|
| Packet overhead | 33 B: 9 B selector + 24 B tag (S4.1) | 9 + 24 B, asserted in tests | yes |
| Anchor size | 4,736 B (S1 §2.2) | 4,736 B, real signature 4,627 B | yes |
| Pieces | k = 22 of 227 B (S3) | k = 22 of 227 B (219 B data, no per-piece tag) | yes, layout differs (§1) |
| d on LONG_FAST, 3 hops, δ = 1 s | 6 (S2.2) | 6 | yes |
| d on SHORT_TURBO, 3 hops, T_int 10 s | 2 (S2 §7) | 2 | yes |
| Verify delay LONG_FAST 3 hops | ≤ 102 s; "about 70 s" (S1) | median 70, max 83 s | yes |
| d from δ = 1 s works at every hop count | implied by S2.2 | LONG_FAST 2 hops: cap 1.8 s < sync δ0, nothing verifies | **no**: size d with δ ≈ 5 s |
| Holdover: δ0 + ρ·e | S2 §5, Table S2.3 | an upper bound needs δ0 + 2ρ·e; SHORT_TURBO T_int 2 s stops after ~3–4 h | **half**: re-sync hourly |
| Verify delay SHORT_TURBO 3 hops | ≤ 27 s, "about 30 s" | median 17, max 24 s | yes |
| 3-hop worst latency L | 42.2 s / 6.8 s (S2.1) | 42.2 / 6.8 s (same formula) | yes |
| n for 99.99%, p = 0.9 / 0.8 / 0.7 | 33 / 40 / 49 | 33 / 40 / 48 (independent) | yes (±1 is Monte Carlo noise at the threshold) |
| same, bursty loss (mean burst 5) | not covered (weak evidence) | 70 / 82 / 94 | new |
| Coded anchor airtime LONG_FAST | 69.8 s, 0.08%/day | 69.8 s, 0.081% per hop | yes |
| Forged pieces → denial only | S3 §5 | 0 forged anchors accepted; recovery up to n − k forged | yes |
| Clock pushed back → forgery | S2 §1, §6 | accepted only by the FromNet-trusting contrast receiver | yes |
| Replay | dropped (S1 §3.3) | duplicate in window, unsafe after disclosure, stale anchor refused | yes |
| Nonce sync gives a usable δ | "δ ≈ round-trip"; d = 6 assumes δ ≤ 1 s | 1 hop LONG_FAST: 1.8 s; 3 hops: 30 s > cap | **partly**: needs a 1-hop source |

## 7. Opcodes: brownout tier vs normal-tier ASCII (OPCODES-V0)

Spec: `research/OPCODES-V0.md`; code: `sim/opcodes.py`. The intent is "battery?" + "I need a time sync" (`Qb Pt`): one brownout word (2 × 5-bit codes + 2-bit sequence, Golay(24,12), 3 B) or the normal-tier text `0:Qb Pt.BC7E` (12 characters, 36 B frame). One hop; a copy is sent R times, one every `gap` packet slots. GE = Gilbert-Elliott, mean burst 5 packets.

### 7.1 Stock firmware: per-packet loss

A packet arrives whole or is dropped at the CRC (S4 §3), so the Golay word and the text are lost with the packet that carries them: delivery is the same for both, P(at least one of R copies arrives). The independent-loss formula is 1 − loss^R.

| loss | kind | gap | R = 1 | R = 2 | R = 3 | R = 5 | R = 8 |
|---|---|---|---|---|---|---|---|
| 0.1 | bernoulli | 1 | 0.9014 (0.9000) | 0.9899 (0.9900) | 0.9991 (0.9990) | 1.0000 (1.0000) | 1.0000 (1.0000) |
| 0.3 | bernoulli | 1 | 0.7021 (0.7000) | 0.9113 (0.9100) | 0.9726 (0.9730) | 0.9976 (0.9976) | 0.9999 (0.9999) |
| 0.5 | bernoulli | 1 | 0.5004 (0.5000) | 0.7499 (0.7500) | 0.8743 (0.8750) | 0.9691 (0.9688) | 0.9959 (0.9961) |
| 0.7 | bernoulli | 1 | 0.2995 (0.3000) | 0.5099 (0.5100) | 0.6569 (0.6570) | 0.8312 (0.8319) | 0.9418 (0.9424) |
| 0.1 | ge | 1 | 0.9008 | 0.9204 | 0.9359 | 0.9581 | 0.9785 |
| 0.1 | ge | 10 | 0.9008 | 0.9830 | 0.9971 | 0.9999 | 1.0000 |
| 0.3 | ge | 1 | 0.7008 | 0.7600 | 0.8097 | 0.8785 | 0.9378 |
| 0.3 | ge | 10 | 0.7008 | 0.9042 | 0.9687 | 0.9969 | 0.9999 |
| 0.5 | ge | 1 | 0.5005 | 0.6002 | 0.6803 | 0.7945 | 0.8955 |
| 0.5 | ge | 10 | 0.5005 | 0.7486 | 0.8740 | 0.9683 | 0.9958 |
| 0.7 | ge | 1 | 0.2998 | 0.4402 | 0.5518 | 0.7158 | 0.8536 |
| 0.7 | ge | 10 | 0.2998 | 0.5128 | 0.6563 | 0.8329 | 0.9422 |

Airtime per copy (independent of loss):

| Preset | brownout word riding in a packet already sent (+3 B, mean over 0–150 B payloads) | brownout word alone (27 B frame) | normal-tier text (own packet) |
|---|---|---|---|
| LONG_FAST | 22.2 ms | 436.2 ms | 518.1 ms |
| SHORT_TURBO | 1.1 ms | 18.8 ms | 21.3 ms |

Reading it: repetition buys the brownout tier only if the copies are spread wider than a fade. Back-to-back copies inside a GE burst are lost together and fall well short of 1 − loss^R; spaced 10 packets apart they reach the independent figure. Riding in traffic is about 20 times cheaper than a text packet per copy, but needs traffic to ride on. When the link carries none, a 27 B brownout frame is still cheaper than the text, by the 9 characters of framing and opcode text.

### 7.2 Custom firmware that keeps CRC-failed frames: bit errors

The brownout regime proper: sync held, payload bits damaged, iid at bit error rate BER (an assumption; LoRa errors come in symbol-sized bursts, so a real design interleaves). Brownout: the first copy that Golay-decodes to an assigned word is taken. Text: a copy counts only if every bit is right (its CRC-16 drops it otherwise). 100,000 trials.

| BER | R | brownout correct | brownout wrong (miscorrected) | text correct |
|---|---|---|---|---|
| 0.001 | 1 | 1.00000 | 0.00000 | 0.90724 |
| 0.001 | 3 | 1.00000 | 0.00000 | 0.99919 |
| 0.01 | 1 | 0.99995 | 0.00000 | 0.38206 |
| 0.01 | 3 | 1.00000 | 0.00000 | 0.76162 |
| 0.03 | 1 | 0.99474 | 0.00031 | 0.05403 |
| 0.03 | 3 | 0.99970 | 0.00030 | 0.15183 |
| 0.05 | 1 | 0.97061 | 0.00261 | 0.00780 |
| 0.05 | 3 | 0.99701 | 0.00296 | 0.02164 |
| 0.1 | 1 | 0.78638 | 0.03461 | 0.00009 |
| 0.1 | 3 | 0.95289 | 0.04142 | 0.00018 |

Reading it: Golay(24,12) keeps the word through BER 1e-2 where a 96-bit text gets through less than half the time. From about 3% BER the decoder starts to accept wrong words (≥ 5 errors in 24 bits). That is why the brownout set holds only requests and status: a wrong word can cause a spurious reply, never an action. Requiring two copies to agree trades delivery for a lower wrong rate (not simulated here). On stock firmware this table does not apply: the frame never reaches the application.

## 8. Limits

- The channel is an idle line of nodes. No collisions, no contention from other traffic, no SNR-weighted contention window. Real L under load is larger: measure it on the bench (SUMMARY prototype step 2).
- Loss is per packet, not per bit. Stock firmware drops CRC failures (S4 §3), so that is the right granularity. The GE parameters are guesses until pack 06 / T1 measure loss correlation.
- The KEM handshake is not run. The nonce sync takes its 48 B session key as given.
- ML-DSA-87 is real (pqcrypto ml_dsa_87 (real ML-DSA-87)). Its timing on an nRF52840 is not simulated.

## 9. Reproduce

```
python3 -m venv .venv && .venv/bin/pip install -r sim/requirements.txt
.venv/bin/python -m pytest sim/tests -q
.venv/bin/python -m sim.report        # rewrites SIM-V0-REPORT.md
```
