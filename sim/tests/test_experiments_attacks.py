from sim import attacks
from sim import experiments as ex


def test_verification_delay_long_fast_3_hops(keypair):
    r = ex.verification_delay("LONG_FAST", 3, 10.0, packets=200, keypair=keypair)
    assert r["d"] == 6
    assert r["statuses"] == {"verified": 200}
    assert r["max"] <= r["bound"] <= 103                    # S2: about 100 s
    assert 60 < r["median"] < 85                            # S1: about 70 s


def test_verification_delay_short_turbo_3_hops(keypair):
    r = ex.verification_delay("SHORT_TURBO", 3, 10.0, packets=200, keypair=keypair)
    assert r["d"] == 2 and r["statuses"] == {"verified": 200}
    assert r["max"] <= r["bound"] <= 30                     # S2: about 30 s


def test_long_fast_2_hops_fails_closed_then_fixed(keypair):
    bad = ex.verification_delay("LONG_FAST", 2, 10.0, packets=100, keypair=keypair)
    assert bad["statuses"].get("verified", 0) < 10 and bad["statuses"].get("unsafe", 0) == 0
    good = ex.verification_delay("LONG_FAST", 2, 10.0, packets=100, keypair=keypair, delta_design=5.0)
    assert good["d"] == 5 and good["statuses"] == {"verified": 100}


def test_anchor_end_to_end_matches_piece_count(keypair):
    rows = ex.anchor_end_to_end(33, 2, 0.2, "bernoulli", trials=12, keypair=keypair)
    assert all(decoded == enough for decoded, enough in rows)


def test_airtime_budget_matches_paper():
    a = ex.airtime_budget("LONG_FAST", 1, 33)
    assert abs(a["anchor"] - 69.8) < 0.1 and abs(a["anchor_share"] - 0.0008) < 0.0001
    assert abs(ex.airtime_budget("LONG_FAST", 3, 33)["anchor"] - 3 * 69.8) < 0.3


def test_attack_rows_all_hold(keypair):
    rows = attacks.all_rows(keypair)
    failed = [r for r in rows if not r["holds"]]
    assert not failed, failed


def test_forged_pieces_never_forge(keypair):
    rows = attacks.forged_pieces(n=33, forged_counts=(0, 5, 11, 12, 20), trials=2, keypair=keypair)
    assert all(r["forged_accepted"] == 0 for r in rows)
    for r in rows:
        if r["forged"] <= 11:
            assert r["recovered"] == 2, r
        if r["mode"] == "race" and r["forged"] >= 12:
            assert r["denied"] == 2, r
