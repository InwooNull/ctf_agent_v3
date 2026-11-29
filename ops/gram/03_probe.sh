#!/usr/bin/env bash
# Phase-1 probe (docs/GRAM_SETUP.md step 8): does an unattended `claude -p`
# work on the subscription, and can we read the usage signal that the 70% gate
# needs? Burns a tiny bit of Max usage. Run from the repo root on the gram:
#   bash ops/gram/03_probe.sh
set -uo pipefail
cd "$(dirname "$0")/../.."
OUT="$HOME/ctf_probe"; mkdir -p "$OUT"
export -n ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN 2>/dev/null || true

echo "== claude version"; claude --version
echo "== env has ANTHROPIC_API_KEY? (want empty)"; printenv ANTHROPIC_API_KEY || echo "(unset — good)"

echo "== A) trivial -p round trip (subscription login)"
claude -p "Reply with exactly: PROBE_OK" --output-format json > "$OUT/a.json" 2>"$OUT/a.err" \
  && echo "exit 0" || echo "exit $?"
echo "-- a.json (first 1200 chars):"; head -c 1200 "$OUT/a.json"; echo
grep -o 'PROBE_OK' "$OUT/a.json" >/dev/null && echo ">> round trip WORKS" || { echo ">> see a.err"; head -c 600 "$OUT/a.err"; }

echo "== B) usage via /usage in -p (stream-json)"
claude -p "/usage" --output-format stream-json --verbose > "$OUT/usage.jsonl" 2>"$OUT/usage.err" \
  && echo "exit 0" || echo "exit $?"
echo "-- any rate-limit / usage fields in the stream:"
grep -oiE '"(rate_limit[a-z_]*|used_percentage|five_hour|seven_day|utilization|resets_at|limits)"[^,}]{0,40}' \
  "$OUT/usage.jsonl" | sort -u | head -40 || echo "(none found)"
echo "-- result event (first 1500 chars):"
grep '"type":"result"' "$OUT/usage.jsonl" | head -c 1500; echo

echo "== C) does a normal -p run carry a rate_limit event?"
grep -oiE '"type":"[a-z_]*"' "$OUT/usage.jsonl" | sort | uniq -c | head

echo
echo "Artifacts in $OUT (a.json, usage.jsonl). If B shows five_hour/seven_day used_percentage,"
echo "the gate's statusLine/usage_report path works unattended. If not, we use the fallback."
