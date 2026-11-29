"""ops — the unattended practice lane (CLAUDE.md "Practice lane").

Wraps the existing framework; adds no solver and edits no governance file.
  usage_gate  — Max-subscription usage gate (5h / weekly cap, fail-closed)
  breaker     — cyber-refusal circuit breaker (per category)
  cards       — experience cards (Markdown + SQLite FTS5) and the recall block
  queue       — practice problem queue (SQLite)
  notify      — fixed-template alerts (Discord webhook, falls back to a log file)
  supervisor  — one challenge = one `claude -p` solver process; verify; record
Stdlib only.
"""
