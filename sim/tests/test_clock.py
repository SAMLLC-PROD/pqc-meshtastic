import os
import random

from sim.clock import LocalClock, NonceSyncClient, NonceSyncServer, TimeBound, safe
from sim.params import RHO


def test_upper_bound_holds_for_any_drift_within_rho():
    rng = random.Random(3)
    for _ in range(200):
        drift = rng.uniform(-RHO, RHO)
        c = LocalClock(drift, rng.uniform(-1e6, 1e6))
        b = TimeBound(RHO)
        t0 = rng.uniform(0, 1e5)
        err = rng.uniform(0, 0.5)
        b.trusted_sync(c.at(t0), t0 - err, t0 - err + 0.5)
        for dt in (0, 1, 3600, 86400, 30 * 86400):
            t = t0 + dt
            assert b.lower(c.at(t)) <= t <= b.upper(c.at(t))


def test_delta_grows_with_drift_budget():
    b = TimeBound(RHO)
    b.trusted_sync(0.0, 0.0, 1.0)
    assert abs(b.delta(0.0) - 1.0) < 1e-12
    # width grows by ~2 rho per second (upper and lower both move)
    assert abs(b.delta(86400.0) - (1.0 + 2 * RHO * 86400)) < 1e-3


def test_cap_stops_verification():
    b = TimeBound(RHO, cap=2.0)
    b.trusted_sync(0.0, 0.0, 1.0)
    assert b.usable(0.0)
    assert not b.usable(20000.0)


def test_forgery_acceptance_rule():
    # T0 = 0, T_int = 10, d = 6: K_3 disclosed at 90 s
    assert safe(89.9, 3, 0.0, 10.0, 6)
    assert not safe(90.0, 3, 0.0, 10.0, 6)


def test_from_net_is_ignored_and_gnss_cannot_step_back():
    b = TimeBound(RHO)
    b.trusted_sync(100.0, 1000.0, 1000.5)
    up = b.upper(200.0)
    assert b.from_net(200.0, 500.0) == "ignored"
    assert b.upper(200.0) == up
    assert b.gnss(200.0, 1000.0) == "refused"                 # 100 s back: a jump
    assert b.upper(200.0) == up
    assert b.gnss(200.0, b.lower(200.0) + 0.01) == "consistent"
    assert b.upper(200.0) >= up                               # never lowered
    assert b.gnss(200.0, up + 60) == "refused"                # forward jump also refused


def test_gnss_bootstrap_is_opt_in():
    b = TimeBound(RHO)
    assert b.gnss(0.0, 50.0) == "refused" and not b.synced
    assert b.gnss(0.0, 50.0, bootstrap=True) == "bootstrap" and b.synced


def test_nonce_sync_bound_and_auth():
    key = os.urandom(48)
    cli, srv = NonceSyncClient(key), NonceSyncServer(key)
    c = LocalClock(30e-6, 777.0)
    b = TimeBound(RHO)
    n = cli.request(c.at(10.0))
    rep = srv.reply(n, 11.0)                                  # sender clock = true time
    assert cli.accept(rep, c.at(12.5), b)
    assert b.lower(c.at(12.5)) <= 12.5 <= b.upper(c.at(12.5))
    assert abs(b.delta(c.at(12.5)) - 2.5) < 1e-3              # delta0 = round trip
    assert not cli.accept(rep, c.at(13.0), b)                 # no outstanding nonce: replay refused
    cli.request(c.at(20.0))
    assert not cli.accept(NonceSyncServer(os.urandom(48)).reply(cli.pending[0], 20.5), c.at(21.0), b)


def test_syncs_intersect():
    b = TimeBound(RHO)
    b.trusted_sync(0.0, 0.0, 10.0)
    b.trusted_sync(0.0, 5.0, 20.0)
    assert (b.lower(0.0), b.upper(0.0)) == (5.0, 10.0)
