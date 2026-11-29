"""Usage gate for the Claude Max subscription (CLAUDE.md practice lane).

A new challenge may start only if
    five_hour% + expected_cost% * safety  <= cap_5h      (default 70)
    weekly%    + expected_cost% * safety  <= cap_weekly  (default 70)
and the reading is fresh. Missing, partial or stale readings DENY (fail-closed). The cap
is our own discipline — the server only stops us at 100%, so the margin for a challenge
that is already running must come from `expected_cost` (p95 of measured past costs).

Where the numbers come from is deliberately pluggable (`UsageSnapshot.from_*`): the
statusLine JSON (`rate_limits.five_hour/seven_day.used_percentage`, `resets_at`) and
the Agent-SDK usage report are both documented; which one is readable from an
unattended `claude -p` worker is measured on the gram before the gate goes live.
"""
import time
from dataclasses import dataclass
from typing import Optional


@dataclass
class UsageSnapshot:
    five_hour_pct: Optional[float]
    weekly_pct: Optional[float]
    five_hour_resets_at: Optional[float] = None
    weekly_resets_at: Optional[float] = None
    taken_at: float = 0.0
    source: str = ""

    @classmethod
    def from_statusline(cls, obj, now=None):
        rl = (obj or {}).get("rate_limits") or {}
        h5, wk = rl.get("five_hour") or {}, rl.get("seven_day") or {}
        return cls(_num(h5.get("used_percentage")), _num(wk.get("used_percentage")),
                   _num(h5.get("resets_at")), _num(wk.get("resets_at")),
                   time.time() if now is None else now, "statusline")

    @classmethod
    def from_usage_report(cls, limits, now=None):
        """`limits`: list of {kind|group, percent, resets_at}. percent may be 0-1 or 0-100.

        If every percent is <= 1.0 the report is treated as fractions (x100). A genuinely
        tiny usage then reads high, which only makes the gate more conservative.
        """
        limits = list(limits or [])
        pcts = [_num(i.get("percent")) for i in limits]
        frac = bool(pcts) and all(p is not None and p <= 1.0 for p in pcts)
        h5 = wk = None
        for item, pct in zip(limits, pcts):
            name = f"{item.get('kind', '')} {item.get('group', '')}".lower()
            if pct is not None and frac:
                pct *= 100.0
            entry = (pct, _num(item.get("resets_at")))
            if any(k in name for k in ("five", "5h", "session", "hour")):
                h5 = entry
            elif any(k in name for k in ("week", "seven", "7d")):
                wk = entry
        return cls(h5[0] if h5 else None, wk[0] if wk else None,
                   h5[1] if h5 else None, wk[1] if wk else None,
                   time.time() if now is None else now, "usage_report")


def _num(v):
    try:
        return None if v is None else float(v)
    except (TypeError, ValueError):
        return None


@dataclass
class Decision:
    allow: bool
    reason: str
    wait_until: Optional[float] = None


class CostModel:
    """Per-challenge cost in percentage points of the 5-hour window; p95 of recent runs."""

    def __init__(self, prior_pct=4.0, min_samples=3, keep=50):
        self.prior_pct, self.min_samples, self.keep = prior_pct, min_samples, keep
        self.samples = []

    def add(self, pct):
        if pct is not None and pct >= 0:
            self.samples = (self.samples + [float(pct)])[-self.keep:]

    def expected(self):
        if len(self.samples) < self.min_samples:
            return self.prior_pct
        s = sorted(self.samples)
        return s[min(len(s) - 1, int(round(0.95 * (len(s) - 1))))]


class UsageGate:
    def __init__(self, cap_5h=70.0, cap_weekly=70.0, max_age_s=900, safety=1.2):
        self.cap_5h, self.cap_weekly = cap_5h, cap_weekly
        self.max_age_s, self.safety = max_age_s, safety

    def decide(self, snap, expected_cost_pct, concurrency=1, now=None):
        now = time.time() if now is None else now
        if snap is None or snap.five_hour_pct is None or snap.weekly_pct is None:
            return Decision(False, "no usage signal (fail-closed)")
        if now - snap.taken_at > self.max_age_s:
            return Decision(False, f"usage signal stale ({int(now - snap.taken_at)}s old)")
        need = expected_cost_pct * self.safety * max(1, concurrency)
        if snap.weekly_pct + need > self.cap_weekly:
            return Decision(False, f"weekly {snap.weekly_pct:.0f}% + {need:.1f} > {self.cap_weekly:.0f}%",
                            snap.weekly_resets_at)
        if snap.five_hour_pct + need > self.cap_5h:
            return Decision(False, f"5h {snap.five_hour_pct:.0f}% + {need:.1f} > {self.cap_5h:.0f}%",
                            snap.five_hour_resets_at)
        return Decision(True, f"ok: 5h {snap.five_hour_pct:.0f}%, week {snap.weekly_pct:.0f}%, need {need:.1f}")
