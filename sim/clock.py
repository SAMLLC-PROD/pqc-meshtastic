"""Time as a growing bound (S2 §1, §5, §6, §7; D7).

The verifier never holds "the time". It holds an interval [lower, upper] on the SENDER's clock, set by the last
trusted sync and widened by crystal drift since then:

    upper(t) = hi0 + e / (1 - rho),  lower(t) = lo0 + e / (1 + rho),  e = local time elapsed since the sync

With rho the crystal tolerance this is S2's delta(t) = delta0 + rho * elapsed, written exactly so that it stays a true
bound for any drift |r| <= rho (the first-order form is off by rho^2 * e). Only an authenticated nonce sync may
shrink the interval. GNSS is a cross-check that can never move the upper bound down (no-backward-step rule);
mesh `FromNet` time is ignored. Once delta exceeds the cap the verifier stops and asks for a re-sync.
"""
import hashlib
import hmac
import os
import struct

from .params import RHO


class LocalClock:
    """A node's free-running clock: local(t) = offset + (1 + drift) * t, t = true time."""

    def __init__(self, drift=0.0, offset=0.0):
        self.drift, self.offset = drift, offset

    def at(self, t):
        return self.offset + (1 + self.drift) * t


class TimeBound:
    def __init__(self, rho=RHO, cap=None):
        self.rho = rho
        self.cap = cap
        self.synced = False
        self.lo0 = self.hi0 = self.local0 = 0.0
        self.log = []

    # ------------------------------------------------------------------ sources
    def trusted_sync(self, local_now, lo, hi):
        """Authenticated sync result: the sender's clock is in [lo, hi] at local time local_now. Both the new and
        the current interval are true bounds, so the result is their intersection."""
        if hi < lo:
            raise ValueError("empty interval")
        if self.synced:
            lo, hi = max(lo, self.lower(local_now)), min(hi, self.upper(local_now))
            if hi < lo:
                self.log.append(("sync_conflict", local_now, lo, hi))
                return False
        self.lo0, self.hi0, self.local0, self.synced = lo, hi, local_now, True
        self.log.append(("trusted_sync", local_now, lo, hi))
        return True

    def from_net(self, local_now, claimed):
        """Stock Meshtastic RTCQualityFromNet: unauthenticated. Always ignored (S2 §6)."""
        self.log.append(("from_net_ignored", local_now, claimed))
        return "ignored"

    def gnss(self, local_now, reading, accuracy=1e-3, bootstrap=False):
        """GNSS reading (may be spoofed). With no bound yet and `bootstrap` set, the first fix becomes the bound
        (trust on first fix: weaker, a spoofer present at boot wins). Afterwards a reading is only a cross-check
        inside the current window: it can raise the lower bound but never lower the upper bound, so a spoofer
        cannot pull the clock back (no backward step). A reading outside the window is refused as a jump."""
        if not self.synced:
            if bootstrap:
                self.trusted_sync(local_now, reading - accuracy, reading + accuracy)
                self.log.append(("gnss_bootstrap", local_now, reading))
                return "bootstrap"
            self.log.append(("gnss_refused_unsynced", local_now, reading))
            return "refused"
        lo, hi = self.lower(local_now), self.upper(local_now)
        if reading + accuracy < lo or reading - accuracy > hi:
            self.log.append(("gnss_jump_refused", local_now, reading))
            return "refused"
        self.lo0, self.hi0, self.local0 = max(lo, reading - accuracy), hi, local_now
        self.log.append(("gnss_consistent", local_now, reading))
        return "consistent"

    # ------------------------------------------------------------------ queries
    def elapsed(self, local_now):
        return max(0.0, local_now - self.local0)

    def upper(self, local_now):
        if not self.synced:
            return float("inf")
        return self.hi0 + self.elapsed(local_now) / (1 - self.rho)

    def lower(self, local_now):
        if not self.synced:
            return float("-inf")
        return self.lo0 + self.elapsed(local_now) / (1 + self.rho)

    def delta(self, local_now):
        return self.upper(local_now) - self.lower(local_now)

    def usable(self, local_now):
        return self.synced and (self.cap is None or self.delta(local_now) <= self.cap)


def safe(upper_at_arrival, i, T0, T_int, d):
    """S1 §3.1 / S2 §1 forgery-acceptance rule: accept a packet of interval i only if, by the receiver's upper bound
    on the sender's clock at arrival, K_i could not yet have been disclosed (disclosure at T0 + (i + d) * T_int)."""
    return upper_at_arrival < T0 + (i + d) * T_int


# ---------------------------------------------------------------- nonce sync (S2 §6, D7)
class NonceSyncServer:
    """The sender side. `session_key` stands in for the P-384 + ML-KEM-1024 pairwise session key (D1); the
    simulator does not run the KEM, only the HMAC-SHA-384 that the session key would feed."""

    def __init__(self, session_key):
        self.key = session_key

    def reply(self, nonce, sender_time):
        body = nonce + struct.pack(">d", sender_time)
        return body + hmac.new(self.key, b"SYNC" + body, hashlib.sha384).digest()[:24]


class NonceSyncClient:
    def __init__(self, session_key):
        self.key = session_key
        self.pending = None

    def request(self, local_now):
        self.pending = (os.urandom(16), local_now)
        return self.pending[0]

    def accept(self, reply, local_now, bound: TimeBound, rho=RHO):
        """Returns True and syncs `bound` only for an authentic reply to the outstanding nonce."""
        if self.pending is None or len(reply) != 16 + 8 + 24:
            return False
        body, tag = reply[:24], reply[24:]
        nonce, local_sent = self.pending
        if not hmac.compare_digest(hmac.new(self.key, b"SYNC" + body, hashlib.sha384).digest()[:24], tag):
            return False
        if body[:16] != nonce:
            return False
        (t_s,) = struct.unpack(">d", body[16:])
        self.pending = None
        rtt = (local_now - local_sent) / (1 - rho)
        # The reply was made after the request left and before it arrived: sender clock now in [t_s, t_s + rtt].
        return bound.trusted_sync(local_now, t_s, t_s + rtt)
