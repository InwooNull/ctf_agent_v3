"""Alerts with fixed templates (Discord webhook; always mirrored to a local log).

Only the supervisor (which has no LLM in it) sends alerts, and only from a fixed set of
kinds with short, sanitized fields — solver free text is never forwarded, so a prompt
injected into a challenge cannot turn alerts into an exfiltration channel.
The webhook URL comes from env DISCORD_WEBHOOK_URL or config/practice.env (gitignored).
"""
import json
import os
import re
import time
import urllib.request
from pathlib import Path

TEMPLATES = {
    "started":  "▶️ practice lane started ({detail})",
    "waiting":  "⏸ usage gate: {detail}",
    "resumed":  "▶️ resumed: {detail}",
    "solved":   "✅ solved {cid} [{category}] in {minutes} min",
    "failed":   "❌ gave up {cid} [{category}]: {detail}",
    "breaker":  "🛑 category {category} paused after repeated cyber refusals — re-enable by hand",
    "killswitch": "🚨 kill switch: {detail} — everything stopped, needs you",
    "error":    "⚠️ supervisor error: {detail}",
    "daily":    "📊 daily: {detail}",
    "collected": "📥 collected {detail} new problems ({source})",
    "dreamhack_auth": "🔑 Dreamhack session expired — auto-collect paused; refresh DREAMHACK_COOKIE and restart",
}
_SAFE = re.compile(r"[^\w\s.:/%+\-()\[\],#=]")


def _clean(v, n=200):
    return _SAFE.sub("", str(v).replace("\n", " "))[:n]


def _from_env(project_root, key):
    val = os.environ.get(key)
    env = Path(project_root) / "config" / "practice.env"
    if not val and env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.startswith(key + "="):
                val = line.split("=", 1)[1].strip()
    return val or None


def webhook_from_env(project_root):
    return _from_env(project_root, "DISCORD_WEBHOOK_URL")


def ntfy_from_env(project_root):
    """ntfy phone push: NTFY_URL=https://ntfy.sh/<your-topic> (no account; subscribe in the ntfy app)."""
    return _from_env(project_root, "NTFY_URL")


class Notifier:
    def __init__(self, log_path, webhook_url=None, ntfy_url=None, timeout=10):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.webhook_url, self.ntfy_url, self.timeout = webhook_url, ntfy_url, timeout

    # higher-priority phone push for the alerts that actually need you
    _URGENT = {"killswitch", "breaker", "dreamhack_auth", "error"}

    def send(self, kind, **fields):
        if kind not in TEMPLATES:
            raise ValueError(f"unknown alert kind {kind!r}")
        safe = {k: _clean(v) for k, v in fields.items()}
        text = TEMPLATES[kind].format_map(_Default(safe))
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(f"{stamp} {kind} {text}\n")
        ok = False
        if self.webhook_url:          # Discord: JSON body
            ok = self._post(self.webhook_url, json.dumps({"content": text}).encode(),
                            {"Content-Type": "application/json"}, stamp) or ok
        if self.ntfy_url:             # ntfy: raw text body -> phone push
            headers = {"Title": "ctf-gram", "Tags": "warning",
                       "Priority": "high" if kind in self._URGENT else "default"}
            ok = self._post(self.ntfy_url, text.encode("utf-8"), headers, stamp) or ok
        return ok

    def _post(self, url, data, headers, stamp):
        # Discord (Cloudflare) 403s the default urllib User-Agent, so always set one.
        hdrs = {"User-Agent": "ctf-gram-notifier/1.0", **headers}
        try:
            req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
            urllib.request.urlopen(req, timeout=self.timeout).read()
            return True
        except Exception as e:  # alerting must never crash the supervisor
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(f"{stamp} notify-failed {type(e).__name__}\n")
            return False


class _Default(dict):
    def __missing__(self, key):
        return "?"
