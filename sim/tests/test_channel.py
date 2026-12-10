import os
import random
import sys

import numpy as np

from sim import channel as ch
from sim import experiments as ex

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "tools"))
import airtime  # noqa: E402
import split  # noqa: E402


def test_airtime_matches_tools():
    assert ch.airtime(255, "LONG_FAST") == airtime.toa(255, 11, 250e3, 1)
    assert abs(ch.airtime(255, "SHORT_TURBO") - 0.1) < 0.01            # S1: SHORT_TURBO full frame ~0.10 s
    assert abs(33 * ch.airtime(ch.PIECE_FRAME, "LONG_FAST") - 69.8) < 0.1   # S3 Table S3.4
    assert abs(33 * ch.airtime(ch.PIECE_FRAME, "SHORT_TURBO") - 3.3) < 0.1


def test_worst_latency_matches_split_table_s21_and_bounds_samples():
    rng = random.Random(1)
    lf = ch.Path("LONG_FAST", 3, ch.loss_factory("bernoulli", 0, rng), rng)
    st = ch.Path("SHORT_TURBO", 3, ch.loss_factory("bernoulli", 0, rng), rng)
    assert abs(lf.worst_latency() - 42.2) < 0.1 and abs(st.worst_latency() - 6.8) < 0.1
    for p in (lf, st):
        lat = [p.transmit(255, 0.0) for _ in range(3000)]
        assert max(lat) <= p.worst_latency() + 1e-9


def test_loss_rates():
    rng = random.Random(2)
    b = ch.Bernoulli(0.2, rng)
    assert abs(np.mean([b.lost() for _ in range(50000)]) - 0.2) < 0.01
    g = ch.GilbertElliott(0.2, 5, rng)
    x = [g.lost() for _ in range(200000)]
    assert abs(np.mean(x) - 0.2) < 0.01
    runs, cur = [], 0                                      # mean burst length ~5
    for v in x:
        if v:
            cur += 1
        elif cur:
            runs.append(cur)
            cur = 0
    assert 4.5 < np.mean(runs) < 5.5
    m = ch.delivered_matrix(50, 1, 0.2, "ge", 20000, 3)
    assert abs(1 - m.mean() - 0.2) < 0.01


def test_monte_carlo_matches_binomial_and_table_s32():
    for hops, loss in ((1, 0.1), (2, 0.1), (3, 0.05)):
        mc = ex.anchor_delivery(33, hops, loss, "bernoulli", 200_000, seed=4)
        assert abs(mc - ex.analytic_delivery(33, hops, loss)) < 0.003
    for p, n99, n9999 in ((0.9, 29, 33), (0.8, 35, 40)):
        assert split.n_needed(22, p, 0.99, lambda m: 1.0) == n99
        assert abs(ex.n_for_target(1, 1 - p, "bernoulli", 0.99, trials=200_000) - n99) <= 1
        assert abs(ex.n_for_target(1, 1 - p, "bernoulli", 0.9999, trials=200_000) - n9999) <= 1


def test_bursty_loss_needs_more_pieces():
    iid = ex.n_for_target(1, 0.1, "bernoulli", 0.99, trials=50_000)
    ge = ex.n_for_target(1, 0.1, "ge", 0.99, trials=50_000, burst=5)
    assert ge > iid + 5
