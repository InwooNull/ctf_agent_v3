"""Read the live usage signal by asking `claude -p "/usage"` and parsing the result.

Confirmed on the gram (2026-11-30, claude 2.1.332): an unattended `claude -p` on the
subscription returns a result event whose text carries the 5-hour and weekly used-%,
and the stream carries structured rate_limits[].resets_at. The supervisor calls
`probe_usage()` before each challenge; a failure returns None so the gate fails closed.
"""
import json
import os
import subprocess

from ops.usage_gate import UsageSnapshot


def probe_usage(timeout_s=90):
    env = {k: v for k, v in os.environ.items()
           if k not in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")}
    try:
        p = subprocess.run(["claude", "-p", "/usage", "--output-format", "stream-json", "--verbose"],
                           capture_output=True, text=True, timeout=timeout_s, env=env)
    except (subprocess.TimeoutExpired, OSError):
        return None
    return parse_usage_stream(p.stdout)


def parse_usage_stream(stream_text):
    result_text, rate_limits = "", None
    for line in (stream_text or "").splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if isinstance(ev.get("rate_limits"), dict):
            rate_limits = ev["rate_limits"].get("limits")
        if ev.get("type") == "result":
            result_text = str(ev.get("result", ""))
    if not result_text:
        return None
    snap = UsageSnapshot.from_cli_text(result_text, rate_limits)
    return snap if snap.five_hour_pct is not None and snap.weekly_pct is not None else None
