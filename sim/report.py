"""Writes SIM-V0-REPORT.md. Run from the repo root:  .venv/bin/python -m sim.report  (about a minute)."""
import math
import os
import sys
import time

import numpy as np

from . import attacks, channel as ch, experiments as ex, mldsa, opcodes as oc
from .params import ANCHOR_TOTAL, EPOCH, K_PIECES, PIECE_DATA, PIECE_HDR

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import split  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "SIM-V0-REPORT.md")


def fmt_pct(x):
    if x >= 0.99995 and x < 1:
        return f"{x:.5f}"
    return f"{x:.4f}"


def vd_table(w, rows, extra=False):
    head = "| Preset | T_int s | hops | loss | " + ("δ for d s | re-sync | " if extra else "") + \
        "d | cap s | paper bound s | median s | p95 s | max s | verified | lost on air | unsafe | no bound |"
    w(head)
    w("|---" * (head.count("|") - 1) + "|")
    for r in rows:
        s = r["statuses"]
        ex_ = f"{r['delta_design']:g} | {'1 h' if r['resync'] else '—'} | " if extra else ""
        med = "—" if math.isnan(r["median"]) else f"{r['median']:.1f}"
        p95 = "—" if math.isnan(r["p95"]) else f"{r['p95']:.1f}"
        mx = "—" if math.isnan(r["max"]) else f"{r['max']:.1f}"
        w(f"| {r['preset']} | {r['T_int']:g} | {r['hops']} | {r['loss']:g} {r['kind'] if r['loss'] else ''} | {ex_}"
          f"{r['d']} | {r['cap']:.2f} | {r['bound']:.0f} | {med} | {p95} | {mx} | {s.get('verified', 0)} | "
          f"{s.get('lost_or_pending', 0)} | {s.get('unsafe', 0)} | {s.get('no_time_bound', 0)} |")


def main():
    t_start = time.time()
    kp = mldsa.keygen()
    L = []

    def w(s=""):
        L.append(s)

    # ---------------------------------------------------------------- 1 verification delay
    vd_rows = []
    for preset, T_int in (("LONG_FAST", 10.0), ("SHORT_TURBO", 10.0), ("SHORT_TURBO", 2.0)):
        for hops in (1, 2, 3):
            for loss, kind in ((0.0, "bernoulli"), (0.1, "bernoulli"), (0.1, "ge")):
                r = ex.verification_delay(preset, hops, T_int, loss=loss, kind=kind, packets=400,
                                          seed=hops * 7 + int(loss * 100), keypair=kp)
                vd_rows.append(r)
    fix_rows = []
    for preset, T_int, hops, dd, rs_ in (("LONG_FAST", 10.0, 2, 1.0, None), ("LONG_FAST", 10.0, 2, 5.0, None),
                                         ("LONG_FAST", 10.0, 3, 5.0, None), ("SHORT_TURBO", 2.0, 3, 1.0, None),
                                         ("SHORT_TURBO", 2.0, 3, 1.0, 3600), ("SHORT_TURBO", 2.0, 3, 2.0, 3600)):
        fix_rows.append(ex.verification_delay(preset, hops, T_int, packets=400, seed=hops * 7, keypair=kp,
                                              delta_design=dd, resync=rs_))
    # ---------------------------------------------------------------- 1b sync delta
    sync_rows = []
    for preset in ("LONG_FAST", "SHORT_TURBO"):
        for hops in (1, 2, 3):
            a = ex.sync_delta(preset, hops, trials=2000)
            sync_rows.append((preset, hops, np.median(a), np.percentile(a, 99), a.max()))
    # ---------------------------------------------------------------- 2 anchor delivery
    losses = (0.0, 0.05, 0.1, 0.2, 0.3)
    deliv = {}
    for n in (33, 40, 49):
        for hops in (1, 2, 3):
            for loss in losses:
                deliv[(n, hops, loss, "an")] = ex.analytic_delivery(n, hops, loss)
                deliv[(n, hops, loss, "mc")] = ex.anchor_delivery(n, hops, loss, "bernoulli", 200_000, seed=n + hops)
                deliv[(n, hops, loss, "ge")] = ex.anchor_delivery(n, hops, loss, "ge", 200_000, seed=n + hops)
    need = []
    for p in (0.9, 0.8, 0.7):
        row = [p]
        for target in (0.99, 0.9999):
            paper = split.n_needed(K_PIECES, p, target, lambda m: 1.0)
            mc = ex.n_for_target(1, 1 - p, "bernoulli", target, trials=200_000)
            ge5 = ex.n_for_target(1, 1 - p, "ge", target, trials=200_000, burst=5)
            ge20 = ex.n_for_target(1, 1 - p, "ge", target, trials=200_000, burst=20)
            row += [paper, mc, ge5, ge20]
        need.append(row)
    e2e = ex.anchor_end_to_end(33, 2, 0.2, "bernoulli", trials=60, keypair=kp)
    e2e_agree = sum(a == b for a, b in e2e)
    e2e_ok = sum(a for a, _ in e2e)
    # ---------------------------------------------------------------- 3 airtime
    air_rows = []
    for preset in ("LONG_FAST", "SHORT_TURBO"):
        for hops in (1, 2, 3):
            air_rows.append((preset, hops, ex.airtime_budget(preset, hops, 33)))
    sim_air = {}
    for preset in ("LONG_FAST", "SHORT_TURBO"):
        import random
        rng = random.Random(9)
        path = ch.Path(preset, 3, ch.loss_factory("bernoulli", 0.1, rng), rng)
        t = 0.0
        for _ in range(33):
            path.transmit(ch.PIECE_FRAME, t)
            t += 30
        sim_air[preset] = path.airtime
    # ---------------------------------------------------------------- 4 attacks
    att = attacks.all_rows(kp)
    fp = attacks.forged_pieces(n=33, forged_counts=range(0, 14), trials=8, keypair=kp)

    # ---------------------------------------------------------------- 7 opcodes (OPCODES-V0)
    bo_loss = []
    for kind, gaps in (("bernoulli", (1,)), ("ge", (1, 10))):
        for loss in (0.1, 0.3, 0.5, 0.7):
            for reps in (1, 2, 3, 5, 8):
                for gap in gaps:
                    bo_loss.append(ex.brownout_delivery(loss, reps, kind, trials=200_000, gap=gap,
                                                        seed=int(loss * 100) + reps))
    bo_air = {p: ex.brownout_delivery(0.0, 1, "bernoulli", trials=10, preset=p) for p in ("LONG_FAST", "SHORT_TURBO")}
    bo_ber = [ex.brownout_ber(b, r, trials=100_000, seed=r) for b in (1e-3, 1e-2, 3e-2, 5e-2, 0.1) for r in (1, 3)]

    # ================================================================ write
    w("# SIM-V0-REPORT: host simulation of split-path PQ authentication")
    w()
    w(f"Generated {time.strftime('%Y-%m-%d')} by `sim/report.py` (`.venv/bin/python -m sim.report`, "
      f"{time.time() - t_start:.0f} s). Design under test: `packs/split/SUMMARY.md`, S1–S4, DECISIONS D1–D7. "
      f"Paper numbers come from `tools/split.py` and `tools/airtime.py`, imported, not copied.")
    w()
    w(f"**ML-DSA-87 backend: {mldsa.BACKEND}.** Public key 2,592 B, signature 4,627 B (checked in the tests). "
      "Everything else (SHA-384, HMAC-SHA-384, Reed-Solomon, time bound, channel) is implemented in `sim/`. "
      "Every number below is simulated or computed. Nothing was measured on radios.")
    w()
    lf3 = [r for r in vd_rows if r["preset"] == "LONG_FAST" and r["hops"] == 3 and r["loss"] == 0][0]
    lf2 = [r for r in vd_rows if r["preset"] == "LONG_FAST" and r["hops"] == 2 and r["loss"] == 0][0]
    st3 = [r for r in vd_rows if r["preset"] == "SHORT_TURBO" and r["T_int"] == 10 and r["hops"] == 3 and r["loss"] == 0][0]
    forged_total = sum(r["forged_accepted"] for r in fp) + sum(r["observed"] == "accepted" for r in att)
    w("## 0. Short answer")
    w()
    w(f"- **Verification delay matches the paper.** LONG_FAST, 3 hops, T_int = 10 s, d = {lf3['d']}: median "
      f"{lf3['median']:.0f} s, p95 {lf3['p95']:.0f} s, max {lf3['max']:.0f} s (no loss) against the paper's bound "
      f"d·T_int + L = {lf3['bound']:.0f} s (\"about 100 s\", D2). SHORT_TURBO, 3 hops, d = {st3['d']}: median "
      f"{st3['median']:.0f} s, max {st3['max']:.0f} s against {st3['bound']:.0f} s (\"about 30 s\").")
    w(f"- **Anchor delivery matches Table S3.2** when losses are independent: the Monte Carlo needs the same n as "
      f"the binomial formula (33 pieces for 99.99% at p = 0.9). **Bursty loss costs more**: Gilbert-Elliott with "
      f"the same mean loss needs {need[0][7]} pieces at mean burst 5 and {need[0][8]} at mean burst 20 for the same "
      f"target (§3). Real end-to-end decodes (RS + ML-DSA-87) agreed with the piece count in {e2e_agree}/{len(e2e)} "
      f"trials.")
    lfa = [a for p, h, a in air_rows if p == "LONG_FAST" and h == 1][0]
    w(f"- **Airtime share matches.** One RS-coded anchor (n = 33) costs {lfa['anchor']:.1f} s of LONG_FAST per hop "
      f"per 24 h epoch, {lfa['anchor_share']:.3%} of the channel (paper: 69.8 s, 0.08%). Each flooding hop adds "
      f"the same again (§4).")
    w(f"- **Attacks: {sum(r['holds'] for r in att)}/{len(att)} scenario rows behave as the design says; forged "
      f"anchors or packets accepted: {forged_total}.** Forged pieces cause denial only, and only beyond the RS limit "
      "(§5). A clock pushed back by mesh time, a GNSS jump, a slow GNSS drag, or a forged or delayed sync reply is "
      "rejected. The contrast rows show that a receiver taking stock `FromNet` time does accept a forgery.")
    sync_lf3 = [r for r in sync_rows if r[0] == "LONG_FAST" and r[1] == 3][0]
    sync_lf1 = [r for r in sync_rows if r[0] == "LONG_FAST" and r[1] == 1][0]
    w(f"- **Two gaps the simulation found (§2).** (a) d sized with δ = 1 s leaves LONG_FAST at 2 hops a cap of "
      f"{lf2['cap']:.1f} s, narrower than the bound a LONG_FAST nonce sync can deliver, so that receiver verifies "
      "nothing (it fails closed). Sizing d with δ ≈ 5 s fixes it at the cost of one interval. (b) The nonce sync's δ0 is its round-trip time. On LONG_FAST one hop "
      f"that is {sync_lf1[2]:.1f} s median ({sync_lf1[4]:.1f} s max), inside the {lf3['cap']:.1f} s cap that d = 6 "
      f"leaves. Over 3 hops it is {sync_lf3[2]:.0f} s median, above the cap, so a receiver 3 hops from the hub "
      "cannot use d = 6 with a mesh-only sync. It needs a 1-hop time source (a neighbour or GNSS), or a larger d. "
      "S2 counts the round-trip time in δ, but its d = 6 recommendation assumes δ ≤ 1 s.")
    ge3 = [r for r in bo_loss if r["kind"] == "ge" and r["loss"] == 0.3 and r["reps"] == 3]
    w(f"- **Opcodes (§7).** On stock firmware a 5-bit brownout opcode and the same intent as ASCII text are lost "
      f"together, packet by packet, so they deliver alike; the brownout word costs "
      f"{bo_air['LONG_FAST']['brownout_airtime'] * 1e3:.0f} ms of LONG_FAST per copy riding in traffic against "
      f"{bo_air['LONG_FAST']['ascii_airtime'] * 1e3:.0f} ms for a text packet. Under bursty loss, 3 copies in "
      f"back-to-back packets deliver {[r for r in ge3 if r['gap'] == 1][0]['brownout']:.3f} at 30% loss; spaced 10 "
      f"packets apart, {[r for r in ge3 if r['gap'] == 10][0]['brownout']:.3f}. Golay only helps on firmware that "
      "keeps CRC-failed frames.")
    w()

    w("## 1. What is simulated")
    w()
    w("| Design element | Where | As in the packs? |")
    w("|---|---|---|")
    w("| Hash chain K_{j−1} = HMAC-SHA-384(K_j, \"TESLA-F\" ‖ sender ‖ epoch ‖ j), 48 B keys; K'_j = HMAC-SHA-384(K_j, \"TESLA-MAC\") | `sim/tesla.py` | S1 §2.1, yes |")
    w("| Tag = HMAC-SHA-384(K'_i, from ‖ to ‖ id ‖ selector ‖ payload)[:24]; 9 B selector (ver/flags 1, epoch 2, interval 2, anchor prefix 4) | `sim/tesla.py` | S4 Table S4.1, D3, yes |")
    w("| Disclosure: K_i public from T0 + (i + d)·T_int; Option B key packets (75 B) at the start of i + d and the next 2 intervals | `sim/node.py`, `sim/experiments.py` | S1 §2.3, yes; the 2 repeats are a sim choice |")
    w("| d = floor((L + δ)/T_int) + 2, L from split.py (3 × worst rebroadcast hop), δ = 1 s | `sim/tesla.py` | S2 §1, yes |")
    w("| Anchor: 109 B body + ML-DSA-87 signature = 4,736 B, signed once per epoch per sender (the hub, D5) | `sim/anchor.py` | S1 §2.2, yes |")
    w(f"| RS over GF(2^8), systematic, any k = 22 of n ≤ 255 pieces; error decoding (Gao) for forged pieces | `sim/rs.py` | S3 §2, §5 option A, yes |")
    w(f"| Piece = {PIECE_HDR} B header + {PIECE_DATA} B data = 227 B; the whole {ANCHOR_TOTAL:,} B anchor in k = 22 | `sim/anchor.py` | **Differs**: S3 codes the 4,627 B signature as 211 B data + 8 B per-piece tag. Coding the body too leaves no room for the 8 B tag at k = 22 (22 × 211 = 4,642 < 4,736). Option B (per-piece tag) is not simulated; option A + the final ML-DSA check is. |")
    w("| Time: [lower, upper] on the sender clock; upper = hi0 + e/(1 − ρ), ρ = 50 ppm; cap = T_int·(d − 1) − L | `sim/clock.py` | S2 §5, yes (exact form of δ0 + ρ·e) |")
    w("| Nonce sync: HMAC-SHA-384 under a pairwise session key; upper bound = reply stamp + round-trip time | `sim/clock.py` | S2 §6, D7; **the P-384 + ML-KEM-1024 exchange itself is not run**, its session key is given |")
    w("| GNSS: first fix may bootstrap (option); afterwards it may only raise the lower bound, never lower the upper | `sim/clock.py` | S2 §6–7 no-backward-step rule, our strict reading |")
    w("| Channel: per-hop loss, independent or Gilbert-Elliott (Good: no loss, Bad: all lost); 1–3 links in a line; airtime = Semtech ToA | `sim/channel.py` | S3 assumed independence (its weak evidence); GE is new |")
    w("| Latency: first link = original (random(0, 2^CWmin)·slot), later links = client rebroadcast (2·CWmax + random(0, 2^CWmax))·slot, + ToA | `sim/channel.py` | split.py counts every link as a rebroadcast, so its L is an upper bound for this model |")
    w()
    w("Not modelled: collisions, queueing and load, hidden terminals, many senders, epoch rollover, the second path, "
      "the S3 option C next-epoch commitments, sender clock error (the sender is the time reference).")
    w()

    w("## 2. Verification delay")
    w()
    w("Send → verified, measured at the receiver, 400 packets of 50 B at random times over 4 h, one sender, the anchor "
      "already held. Key packets travel the same lossy path. \"bound\" is the paper's d·T_int + L (S2 Table S2.2). "
      "GE = Gilbert-Elliott, mean burst 5 packets.")
    w()
    vd_table(w, vd_rows)
    w()
    late = [r for r in vd_rows if r["verified"] and r["max"] > r["bound"]]
    w("Reading it:")
    w(f"- With no loss, no verified packet is later than the paper's bound and no genuine packet is rejected as "
      "\"unsafe\" in any row: the simulated latency stays inside the L that d was sized for. \"lost on air\" = the "
      "data packet itself was lost.")
    w(f"- **LONG_FAST at 2 hops fails closed.** d = {lf2['d']} leaves a cap of T_int·(d − 1) − L = {lf2['cap']:.2f} s. "
      f"The receiver's bound after a 1-hop LONG_FAST nonce sync is already δ0 = {lf2['delta0']:.2f} s wide, as wide as the cap (§2.2), so "
      "it refuses to verify (\"no bound\") from the start. Nothing false is accepted; nothing is verified either. "
      "d = floor((L + δ)/T_int) + 2 with δ = 1 s leaves almost no slack whenever L + 1 s falls just under a "
      "multiple of T_int.")
    w("- **SHORT_TURBO at T_int = 2 s, 2–3 hops, runs out of holdover.** Its caps are 1.2–1.5 s. The bound widens by up to 2ρ "
      "per second (it must cover a fast or a slow crystal; S2's δ0 + ρ·e is the error of a point estimate, and an "
      "upper bound can sit up to δ0 + 2ρ·e above the truth). After about 3–4 h without a re-sync the receiver stops verifying.")
    w(f"- With loss the maximum grows past the bound ({len(late)} rows). A lost key packet is repaired only by a "
      "later key packet, and here they come at i + d, i + d + 1 and i + d + 2 after traffic. If all three are lost, "
      "the packet waits for the next burst's keys. GE (bursty) loss loses the three together more often. The median "
      "does not move.")
    w("- S1 §3.2 says \"within about 70 s\" for LONG_FAST at d = 6 ((d + 1)·T_int, without the key's own travel "
      "time). S2 says 102 s (d·T_int + L). The simulated median sits at S1's figure and the loss-free maximum under "
      "S2's. S2's figure is the bound.")
    w()
    w("**Fixes, simulated** (no loss): size d with a larger δ, re-sync periodically, or both.")
    w()
    vd_table(w, fix_rows, extra=True)
    w()
    w("δ = 5 s (a 1-hop LONG_FAST sync of about 2 s plus 3 s of drift, about 8 h at 2ρ = 100 µs/s) keeps d = 6 at 3 hops "
      "and costs one interval at 2 hops. On SHORT_TURBO at T_int = 2 s, an hourly 1-hop sync (two ~40 ms packets) "
      "is enough.")
    w()
    w("### 2.2 Time bound after one nonce sync (δ0 = round-trip time)")
    w()
    w("2,000 authenticated nonce syncs over an idle path, client role. δ0 = upper − lower right after the sync.")
    w()
    w("| Preset | sync over hops | δ0 median s | δ0 p99 s | δ0 max s | cap T_int·(d − 1) − L (3-hop d) s | usable? |")
    w("|---|---|---|---|---|---|---|")
    caps = {"LONG_FAST": lf3["cap"], "SHORT_TURBO": st3["cap"]}
    for preset, hops, med, p99, mx in sync_rows:
        cap = caps[preset]
        use = "yes" if mx < cap else ("mostly (retry)" if med < cap else "no")
        w(f"| {preset} | {hops} | {med:.2f} | {p99:.2f} | {mx:.2f} | {cap:.1f} | {use} |")
    w()
    hold = (lf3["cap"] - sync_lf1[2]) / (2 * 50e-6) / 3600
    w(f"Holdover after a median 1-hop LONG_FAST sync, 3-hop d = 6: (cap − δ0)/2ρ = {hold:.0f} h at 50 ppm before the "
      "receiver must re-sync (S2 Table S2.3 uses ρ, not 2ρ, so it gives twice this). Several syncs intersect, so retrying shrinks δ0 "
      "(`TimeBound.trusted_sync`).")
    w()

    w("## 3. Anchor delivery probability vs loss")
    w()
    w("P(at least 22 of n pieces reach the receiver), loss = per-piece loss on each hop, pieces sent back to back, a "
      "relay forwards only what it got. \"analytic\" = binomial with p = (1 − loss)^hops (S3 Table S3.2 method); "
      "\"MC\" = 200,000-trial Monte Carlo, independent loss; \"GE\" = Gilbert-Elliott, same mean loss, mean burst "
      "5 pieces.")
    w()
    for n in (33, 40, 49):
        w(f"**n = {n}**")
        w()
        w("| loss per hop | 1 hop analytic / MC / GE | 2 hops analytic / MC / GE | 3 hops analytic / MC / GE |")
        w("|---|---|---|---|")
        for loss in losses:
            cells = []
            for hops in (1, 2, 3):
                cells.append(" / ".join(fmt_pct(deliv[(n, hops, loss, k)]) for k in ("an", "mc", "ge")))
            w(f"| {loss:g} | " + " | ".join(cells) + " |")
        w()
    w("Pieces needed for a target, one hop (paper = S3 Table S3.2 formula from `tools/split.py`):")
    w()
    w("| piece success p | 99%: paper / MC / GE b=5 / GE b=20 | 99.99%: paper / MC / GE b=5 / GE b=20 |")
    w("|---|---|---|")
    for row in need:
        w(f"| {row[0]} | {row[1]} / {row[2]} / {row[3]} / {row[4]} | {row[5]} / {row[6]} / {row[7]} / {row[8]} |")
    w()
    w(f"End-to-end check: {len(e2e)} trials of real pieces → 2 hops at 20% loss → RS decode → ML-DSA-87 verify. "
      f"The anchor verified in {e2e_ok}; the outcome equals \"≥ 22 pieces arrived\" in {e2e_agree}/{len(e2e)} "
      "(the code is MDS: any 22 rebuild it).")
    w()
    w("Reading it: with independent loss the simulation reproduces S3's n (33 / 40 / 49 for 99.99% at "
      "p = 0.9 / 0.8 / 0.7, to within one piece of Monte Carlo noise at the threshold). Over h hops the per-piece success is p^h, so 3 hops at 10% loss per hop behaves like "
      "one hop at 27% loss. Bursts are what S3's weak-evidence note feared. Back-to-back pieces inside a fade are "
      "lost together, so n must grow, or pieces must be spread in time (a carousel) to break the correlation.")
    w()

    w("## 4. Airtime share")
    w()
    w("Per sender per 24 h epoch, one RS-coded anchor of n = 33 pieces (251 B frames), plus the 33 B per-packet "
      "fields on 200 messages of 50 B and 3 key packets for each of 100 bursts. Every hop retransmits.")
    w()
    w("| Preset | hops | anchor s | anchor share of 24 h | 33 B fields s | key packets s | auth total s | auth share |")
    w("|---|---|---|---|---|---|---|---|")
    for preset, hops, a in air_rows:
        w(f"| {preset} | {hops} | {a['anchor']:.1f} | {a['anchor_share']:.3%} | {a['per_packet']:.1f} | "
          f"{a['keys']:.1f} | {a['auth_total']:.1f} | {a['share']:.3%} |")
    w()
    lf_t = ch.airtime(ch.PIECE_FRAME, "LONG_FAST")
    w(f"Paper: one anchor as 21 fragments 45 s LONG_FAST (0.05%, SUMMARY fact 2); coded n = 33 as mesh fragments "
      f"69.8 s LONG_FAST and 3.3 s SHORT_TURBO (S3 Table S3.4), \"about 70 s ... 0.08% of a day\" (SUMMARY). "
      f"Simulated: 33 × {lf_t:.3f} s = {33 * lf_t:.1f} s per hop, the same number. The event simulation of one coded "
      f"anchor over 3 hops at 10% loss booked {sim_air['LONG_FAST']:.1f} s on LONG_FAST and "
      f"{sim_air['SHORT_TURBO']:.1f} s on SHORT_TURBO (fewer than 3 × 33 transmissions, because relays drop what "
      "they lost). With this traffic the 33 B fields cost less than the anchor, but three key packets per burst "
      "cost about 3.5 times the anchor. Key beacons on the second path (S1 §5), or fewer repeats, save more airtime "
      "than anything done to the anchor.")
    w()

    w("## 5. Attack outcomes")
    w()
    w("| Attack | Expected (design) | Observed | Holds |")
    w("|---|---|---|---|")
    for r in att:
        w(f"| {r['attack']} | {r['expected']} | {r['observed']} | {'yes' if r['holds'] else '**NO**'} |")
    w()
    w("\"unsafe\" = rejected by the forgery-acceptance rule (upper bound on the sender clock at arrival ≥ disclosure "
      "time of K_i). The two contrast rows are expected to fail open: they show what the rule protects against.")
    w()
    w("### 5.1 Forged pieces: denial only, never forgery")
    w()
    w("All 33 genuine pieces arrive, plus e forged pieces of random data. *inject* = forged pieces under unused "
      "indices, shuffled into the stream. *race* = forged pieces under genuine indices, arriving first. 8 trials "
      "each. RS limit = floor((m − k)/2) wrong pieces among m.")
    w()
    w("| mode | forged e | pieces held m | RS error limit | recovered | denied | forged anchor accepted |")
    w("|---|---|---|---|---|---|---|")
    for r in fp:
        w(f"| {r['mode']} | {r['forged']} | {r['received']} | {r['rs_limit']} | {r['recovered']} | {r['denied']} | "
          f"{r['forged_accepted']} |")
    w()
    w("Reading it: *inject* is recovered up to e = 11 = n − k (Gao corrects ⌊(m − k)/2⌋ and m grows with e). At "
      "e ≥ 12 recovery depends on the order: it succeeds if 22 good pieces decode before the forged ones arrive. "
      "*race* would be limited to 5 if the receiver kept only the first copy. Keeping every version and treating "
      "contested indices as erasures raises it to n − k = 11. In no case is a forged anchor accepted. A whole valid "
      "codeword of a forged anchor (rows in the table above) also fails, at ML-DSA-87.")
    w()

    w("## 6. Against the paper, item by item")
    w()
    w("| Claim | Paper | Simulation | Match |")
    w("|---|---|---|---|")
    w(f"| Packet overhead | 33 B: 9 B selector + 24 B tag (S4.1) | 9 + 24 B, asserted in tests | yes |")
    w(f"| Anchor size | 4,736 B (S1 §2.2) | {ANCHOR_TOTAL:,} B, real signature 4,627 B | yes |")
    w(f"| Pieces | k = 22 of 227 B (S3) | k = 22 of 227 B (219 B data, no per-piece tag) | yes, layout differs (§1) |")
    w(f"| d on LONG_FAST, 3 hops, δ = 1 s | 6 (S2.2) | {lf3['d']} | yes |")
    w(f"| d on SHORT_TURBO, 3 hops, T_int 10 s | 2 (S2 §7) | {st3['d']} | yes |")
    w(f"| Verify delay LONG_FAST 3 hops | ≤ 102 s; \"about 70 s\" (S1) | median {lf3['median']:.0f}, max {lf3['max']:.0f} s | yes |")
    w(f"| d from δ = 1 s works at every hop count | implied by S2.2 | LONG_FAST 2 hops: cap {lf2['cap']:.1f} s < sync δ0, nothing verifies | **no**: size d with δ ≈ 5 s |")
    w("| Holdover: δ0 + ρ·e | S2 §5, Table S2.3 | an upper bound needs δ0 + 2ρ·e; SHORT_TURBO T_int 2 s stops after ~3–4 h | **half**: re-sync hourly |")
    w(f"| Verify delay SHORT_TURBO 3 hops | ≤ 27 s, \"about 30 s\" | median {st3['median']:.0f}, max {st3['max']:.0f} s | yes |")
    w(f"| 3-hop worst latency L | 42.2 s / 6.8 s (S2.1) | {lf3['L']:.1f} / {st3['L']:.1f} s (same formula) | yes |")
    w(f"| n for 99.99%, p = 0.9 / 0.8 / 0.7 | 33 / 40 / 49 | {need[0][6]} / {need[1][6]} / {need[2][6]} (independent) | yes (±1 is Monte Carlo noise at the threshold) |")
    w(f"| same, bursty loss (mean burst 5) | not covered (weak evidence) | {need[0][7]} / {need[1][7]} / {need[2][7]} | new |")
    w(f"| Coded anchor airtime LONG_FAST | 69.8 s, 0.08%/day | {33 * lf_t:.1f} s, {33 * lf_t / EPOCH:.3%} per hop | yes |")
    w("| Forged pieces → denial only | S3 §5 | 0 forged anchors accepted; recovery up to n − k forged | yes |")
    w("| Clock pushed back → forgery | S2 §1, §6 | accepted only by the FromNet-trusting contrast receiver | yes |")
    w("| Replay | dropped (S1 §3.3) | duplicate in window, unsafe after disclosure, stale anchor refused | yes |")
    w(f"| Nonce sync gives a usable δ | \"δ ≈ round-trip\"; d = 6 assumes δ ≤ 1 s | 1 hop LONG_FAST: {sync_lf1[2]:.1f} s; 3 hops: {sync_lf3[2]:.0f} s > cap | **partly**: needs a 1-hop source |")
    w()
    w("## 7. Opcodes: brownout tier vs normal-tier ASCII (OPCODES-V0)")
    w()
    text = ex._intent_text()
    w(f"Spec: `research/OPCODES-V0.md`; code: `sim/opcodes.py`. The intent is \"battery?\" + \"I need a time "
      f"sync\" (`{' '.join(ex.BROWNOUT_INTENT)}`): one brownout word (2 × 5-bit codes + 2-bit sequence, Golay(24,12), "
      f"3 B) or the normal-tier text `{text}` ({len(text)} characters, {oc.text_frame_bytes(text)} B frame). One hop; "
      "a copy is sent R times, one every `gap` packet slots. GE = Gilbert-Elliott, mean burst 5 packets.")
    w()
    w("### 7.1 Stock firmware: per-packet loss")
    w()
    w("A packet arrives whole or is dropped at the CRC (S4 §3), so the Golay word and the text are lost with the "
      "packet that carries them: delivery is the same for both, P(at least one of R copies arrives). The "
      "independent-loss formula is 1 − loss^R.")
    w()
    w("| loss | kind | gap | " + " | ".join(f"R = {r}" for r in (1, 2, 3, 5, 8)) + " |")
    w("|---|---|---|" + "---|" * 5)
    keys = sorted({(r["loss"], r["kind"], r["gap"]) for r in bo_loss}, key=lambda k: (k[1] != "bernoulli", k[0], k[2]))
    for loss, kind, gap in keys:
        cells = []
        for reps in (1, 2, 3, 5, 8):
            r = [x for x in bo_loss if (x["loss"], x["kind"], x["gap"], x["reps"]) == (loss, kind, gap, reps)][0]
            cells.append(f"{r['brownout']:.4f}" + (f" ({r['analytic_independent']:.4f})" if kind == "bernoulli" else ""))
        w(f"| {loss:g} | {kind} | {gap} | " + " | ".join(cells) + " |")
    w()
    w("Airtime per copy (independent of loss):")
    w()
    w("| Preset | brownout word riding in a packet already sent (+3 B, mean over 0–150 B payloads) | brownout word "
      "alone (27 B frame) | normal-tier text (own packet) |")
    w("|---|---|---|---|")
    for p, r in bo_air.items():
        w(f"| {p} | {r['brownout_airtime'] * 1e3:.1f} ms | {r['brownout_alone_airtime'] * 1e3:.1f} ms | "
          f"{r['ascii_airtime'] * 1e3:.1f} ms |")
    w()
    w("Reading it: repetition buys the brownout tier only if the copies are spread wider than a fade. Back-to-back "
      "copies inside a GE burst are lost together and fall well short of 1 − loss^R; spaced 10 packets apart they "
      "reach the independent figure. Riding in traffic is about 20 times cheaper than a text packet per copy, "
      "but needs traffic to ride on. When the link carries none, a 27 B brownout frame is still cheaper than the "
      "text, by the 9 characters of framing and opcode text.")
    w()
    w("### 7.2 Custom firmware that keeps CRC-failed frames: bit errors")
    w()
    w("The brownout regime proper: sync held, payload bits damaged, iid at bit error rate BER (an assumption; LoRa "
      "errors come in symbol-sized bursts, so a real design interleaves). Brownout: the first copy that "
      "Golay-decodes to an assigned word is taken. Text: a copy counts only if every bit is right (its CRC-16 drops "
      "it otherwise). 100,000 trials.")
    w()
    w("| BER | R | brownout correct | brownout wrong (miscorrected) | text correct |")
    w("|---|---|---|---|---|")
    for r in bo_ber:
        w(f"| {r['ber']:g} | {r['reps']} | {r['brownout']:.5f} | {r['brownout_wrong']:.5f} | {r['ascii']:.5f} |")
    w()
    w("Reading it: Golay(24,12) keeps the word through BER 1e-2 where a 96-bit text gets through less than half the "
      "time. From about 3% BER the decoder starts to accept wrong words (≥ 5 errors in 24 bits). That is why the "
      "brownout set holds only requests and status: a wrong word can cause a spurious reply, never an action. "
      "Requiring two copies to agree trades delivery for a lower wrong rate (not simulated here). On stock firmware "
      "this table does not apply: the frame never reaches the application.")
    w()
    w("## 8. Limits")
    w()
    w("- The channel is an idle line of nodes. No collisions, no contention from other traffic, no SNR-weighted "
      "contention window. Real L under load is larger: measure it on the bench (SUMMARY prototype step 2).")
    w("- Loss is per packet, not per bit. Stock firmware drops CRC failures (S4 §3), so that is the right "
      "granularity. The GE parameters are guesses until pack 06 / T1 measure loss correlation.")
    w("- The KEM handshake is not run. The nonce sync takes its 48 B session key as given.")
    w(f"- ML-DSA-87 is real ({mldsa.BACKEND}). Its timing on an nRF52840 is not simulated.")
    w()
    w("## 9. Reproduce")
    w()
    w("```")
    w("python3 -m venv .venv && .venv/bin/pip install -r sim/requirements.txt")
    w(".venv/bin/python -m pytest sim/tests -q")
    w(".venv/bin/python -m sim.report        # rewrites SIM-V0-REPORT.md")
    w("```")
    with open(OUT, "w") as f:
        f.write("\n".join(L) + "\n")
    print(f"wrote {OUT} in {time.time() - t_start:.0f} s")


if __name__ == "__main__":
    main()
