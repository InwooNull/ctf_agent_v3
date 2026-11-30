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


def webhook_from_env(project_root):
    url = os.environ.get("DISCORD_WEBHOOK_URL")
    env = Path(project_root) / "config" / "practice.env"
    if not url and env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.startswith("DISCORD_WEBHOOK_URL="):
                url = line.split("=", 1)[1].strip()
    return url or None


class Notifier:
    def __init__(self, log_path, webhook_url=None, timeout=10):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.webhook_url, self.timeout = webhook_url, timeout

    def send(self, kind, **fields):
        if kind not in TEMPLATES:
            raise ValueError(f"unknown alert kind {kind!r}")
        safe = {k: _clean(v) for k, v in fields.items()}
        text = TEMPLATES[kind].format_map(_Default(safe))
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(f"{stamp} {kind} {text}\n")
        if not self.webhook_url:
            return False
        try:
            req = urllib.request.Request(self.webhook_url, data=json.dumps({"content": text}).encode(),
                                         headers={"Content-Type": "application/json"}, method="POST")
            urllib.request.urlopen(req, timeout=self.timeout).read()
            return True
        except Exception as e:  # alerting must never crash the supervisor
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(f"{stamp} notify-failed {type(e).__name__}\n")
            return False


class _Default(dict):
    def __missing__(self, key):
        return "?"
