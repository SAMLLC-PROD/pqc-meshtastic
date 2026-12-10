"""Channel model: per-hop loss (independent or Gilbert-Elliott), 1-3 hops of managed flooding, airtime.

Airtime and the rebroadcast wait come from tools/airtime.py (Semtech ToA) and tools/split.py (firmware
getTxDelayMsecWeighted, client role). The chain is a line A -> relays -> C; each hop is one transmission by the node
that holds the packet, and a relay forwards only what it received. Idle channel, empty queues, as in S2.
"""
import os
import random
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
from airtime import toa  # noqa: E402
from split import preset as _preset, slot_ms, hop_worst_s  # noqa: E402

from .params import CWMIN, CWMAX, FRAG_APP, MESH_HEADER, PROTO_OVH  # noqa: E402

PIECE_FRAME = FRAG_APP + MESH_HEADER + PROTO_OVH      # 251 B: one anchor piece as a mesh fragment (split.py S3.4)


def preset(name):
    _, sf, bw, cr = _preset(name)
    return sf, bw, cr


def airtime(nbytes, name):
    return toa(nbytes, *preset(name))


def data_frame(payload_len, assembly=33):
    return MESH_HEADER + PROTO_OVH + assembly + payload_len


class Bernoulli:
    def __init__(self, loss, rng):
        self.loss, self.rng = loss, rng

    def lost(self):
        return self.rng.random() < self.loss


class GilbertElliott:
    """Two-state Markov loss, stepped once per transmission on the link. Default: Gilbert model (no loss in Good,
    all lost in Bad) parameterised by the mean loss and the mean burst length in packets."""

    def __init__(self, mean_loss, burst, rng, loss_good=0.0, loss_bad=1.0):
        self.rng = rng
        self.h, self.k = loss_bad, loss_good
        pi_b = (mean_loss - loss_good) / (loss_bad - loss_good)
        if not 0 <= pi_b < 1:
            raise ValueError("mean loss out of range for these state losses")
        self.p_bg = 1.0 / burst
        self.p_gb = pi_b * self.p_bg / (1 - pi_b) if pi_b > 0 else 0.0
        self.bad = rng.random() < pi_b          # start in the stationary distribution

    def lost(self):
        if self.bad:
            self.bad = self.rng.random() >= self.p_bg
        else:
            self.bad = self.rng.random() < self.p_gb
        return self.rng.random() < (self.h if self.bad else self.k)


class Path:
    """`hops` links in a line. transmit() returns the arrival time at the far end or None, and books airtime."""

    def __init__(self, preset_name, hops, loss_factory, rng, router=False):
        self.preset = preset_name
        self.sf, self.bw, self.cr = preset(preset_name)
        self.hops = hops
        self.links = [loss_factory() for _ in range(hops)]
        self.rng = rng
        self.router = router
        self.slot = slot_ms(self.sf, self.bw) / 1e3
        self.airtime = 0.0
        self.tx = 0

    def wait(self, original=False):
        """Firmware CSMA wait. An original transmission on an idle channel: random(0, 2^CWmin) slots
        (getTxDelayMsec with the smallest window). A rebroadcast: split.py's getTxDelayMsecWeighted."""
        s = self.slot
        if original:
            return self.rng.randrange(0, 2 ** CWMIN) * s
        if self.router:
            return self.rng.randrange(0, 2 * CWMAX) * s
        return (2 * CWMAX + self.rng.randrange(0, 2 ** CWMAX)) * s

    def worst_latency(self, nbytes=255):
        """split.py's L: every link counted as a worst-case rebroadcast. An upper bound for this model, whose
        first link is an original with a shorter wait."""
        return self.hops * hop_worst_s(self.sf, self.bw, self.cr, nbytes, self.router)

    def transmit(self, nbytes, t):
        ta = toa(nbytes, self.sf, self.bw, self.cr)
        for h, link in enumerate(self.links):
            t += self.wait(original=(h == 0)) + ta
            self.airtime += ta
            self.tx += 1
            if link.lost():
                return None
        return t


def loss_factory(kind, loss, rng, burst=5):
    if kind == "bernoulli":
        return lambda: Bernoulli(loss, rng)
    if kind == "ge":
        return lambda: GilbertElliott(loss, burst, rng)
    raise ValueError(kind)


def delivered_counts(n, hops, loss, kind, trials, seed, burst=5):
    """Vectorised Monte Carlo: number of the n pieces (sent back to back) that reach the far end, per trial."""
    return delivered_matrix(n, hops, loss, kind, trials, seed, burst).sum(axis=1)


def delivered_matrix(n, hops, loss, kind, trials, seed, burst=5):
    """trials x n booleans: piece j reached the far end. Each hop's GE chain steps once per piece slot (a fade is
    a property of time on that link, so it advances whether or not the relay had the piece to send)."""
    rng = np.random.default_rng(seed)
    ok = np.ones((trials, n), dtype=bool)
    for _ in range(hops):
        if kind == "bernoulli":
            ok &= rng.random((trials, n)) >= loss
        else:
            p_bg = 1.0 / burst
            p_gb = loss * p_bg / (1 - loss) if loss > 0 else 0.0
            bad = rng.random(trials) < loss
            for j in range(n):
                u = rng.random(trials)
                bad = np.where(bad, u >= p_bg, u < p_gb)
                ok[:, j] &= ~bad
    return ok


def seeded(seed):
    return random.Random(seed)
