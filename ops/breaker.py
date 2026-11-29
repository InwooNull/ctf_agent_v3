"""Cyber-refusal circuit breaker.

growth.diagnoser's cyber_blocked = LOG_ONCE only de-duplicates a log line per cid; it
does not stop NEW challenges of the same category from being spawned, so a category the
safeguard keeps refusing would burn usage forever. Policy (CLAUDE.md practice lane):

  * any refusal ends that challenge (the supervisor never rephrases / retries it);
  * `threshold` DISTINCT challenges refused in one category within `window_s` pause the
    whole category until a human calls `reenable(category)` (no automatic un-pause —
    the safeguard is structural, waiting does not change it).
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
    def __init__(self, path, window_s=DAY, threshold=2):
        self.path = path
        self.window_s = window_s
        self.threshold = threshold
        self.state = load_json(path, {"events": [], "paused": {}})

    def _save(self):
        save_json(self.path, self.state)

    def record_refusal(self, category, cid, now=None):
        """Record one refusal. Returns True if this call paused the category."""
        now = time.time() if now is None else now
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

    def is_paused(self, category):
        return category in self.state["paused"]

    def paused_categories(self):
        return sorted(self.state["paused"])

    def reenable(self, category):
        """Human action only."""
        self.state["paused"].pop(category, None)
        self.state["events"] = [e for e in self.state["events"] if e["category"] != category]
        self._save()
