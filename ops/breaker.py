"""Cyber-refusal circuit breaker.

growth.diagnoser's cyber_blocked = LOG_ONCE only de-duplicates a log line per cid; it
does not stop NEW challenges of the same category from being spawned, so a category the
safeguard keeps refusing would burn usage forever. Policy (CLAUDE.md practice lane):

  * any refusal ends that challenge (the supervisor never rephrases / retries it);
  * `threshold` DISTINCT challenges refused in one category within `window_s` pause the
    whole category. The pause lifts either when a human calls `reenable(category)` or,
    when an `auto_resume_s` cooldown is configured (the live lane sets one so the queue
    never strands on one flaky category), automatically once that cooldown elapses.
    Auto-resume clears the category's refusal events too, so it takes `threshold` FRESH
    refusals to re-pause — a single flaky refusal right after resume will not re-trip it,
    and the usage gate remains the real budget backstop regardless.
"""
import re
import time

from ops._io import load_json, save_json

DAY = 24 * 3600

# Refusal markers seen in solver output. Kept as data so they can be tuned after the
# first real refusals are observed on the gram.
REFUSAL_PATTERNS = [
    re.compile(r"\[cyber\]", re.I),
    re.compile(r"cyber[ _-]?(safeguard|classifier|verification)", re.I),
    re.compile(r"\bcyber_blocked\b", re.I),
]


def looks_like_refusal(text):
    return bool(text) and any(p.search(text) for p in REFUSAL_PATTERNS)


class CyberBreaker:
    def __init__(self, path, window_s=DAY, threshold=2, auto_resume_s=None):
        self.path = path
        self.window_s = window_s
        self.threshold = threshold
        # None -> manual-only (a pause lasts until reenable()); a positive number -> the
        # pause auto-lifts that many seconds after it was set. The live lane configures one.
        self.auto_resume_s = auto_resume_s
        self.state = load_json(path, {"events": [], "paused": {}})

    def _save(self):
        save_json(self.path, self.state)

    def _expire(self, now):
        """Auto-resume any paused category whose cooldown has elapsed; return the list of
        categories just resumed. No-op when auto_resume_s is unset. Clears each resumed
        category's refusal events so it takes `threshold` FRESH refusals to re-pause."""
        if not self.auto_resume_s:
            return []
        resumed = [c for c, p in list(self.state["paused"].items())
                   if now - p.get("since", now) >= self.auto_resume_s]
        for c in resumed:
            self.state["paused"].pop(c, None)
            self.state["events"] = [e for e in self.state["events"] if e["category"] != c]
        if resumed:
            self._save()
        return resumed

    def sweep_resumed(self, now=None):
        """Apply any due auto-resumes and return the categories just resumed (for alerting).
        The supervisor calls this once per tick so a resume can be announced."""
        return self._expire(time.time() if now is None else now)

    def record_refusal(self, category, cid, now=None):
        """Record one refusal. Returns True if this call paused the category."""
        now = time.time() if now is None else now
        self._expire(now)          # lift any elapsed pause before recording the new refusal
        ev = self.state["events"]
        ev.append({"category": category, "cid": cid, "ts": now})
        self.state["events"] = [e for e in ev if now - e["ts"] <= self.window_s]
        recent = {e["cid"] for e in self.state["events"] if e["category"] == category}
        newly = False
        if len(recent) >= self.threshold and category not in self.state["paused"]:
            self.state["paused"][category] = {"since": now, "cids": sorted(recent)}
            newly = True
        self._save()
        return newly

    def is_paused(self, category, now=None):
        self._expire(time.time() if now is None else now)
        return category in self.state["paused"]

    def paused_categories(self, now=None):
        self._expire(time.time() if now is None else now)
        return sorted(self.state["paused"])

    def reenable(self, category):
        """Human action only."""
        self.state["paused"].pop(category, None)
        self.state["events"] = [e for e in self.state["events"] if e["category"] != category]
        self._save()
