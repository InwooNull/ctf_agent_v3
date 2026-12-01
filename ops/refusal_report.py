#!/usr/bin/env python3
"""Diagnose WHY the cyber breaker fires: for every challenge the lane marked `refused`,
replay ops.breaker.looks_like_refusal over its saved solver stream and show WHERE the
match landed — the model's own refusal text (a genuine [cyber] safeguard refusal) versus
a tool_result / tool_use (the challenge's own files or a command the solver ran that just
happens to contain the token, i.e. a FALSE POSITIVE).

Read-only. Run on the gram:  python3 -m ops.refusal_report [category]
"""
import json
import sqlite3
import sys
from pathlib import Path

from ops import breaker as breaker_mod

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "store" / "practice" / "problems.db"
WORK = ROOT / "store" / "practice" / "work"


def _matched_pattern(s):
    for p in breaker_mod.REFUSAL_PATTERNS:
        m = p.search(s)
        if m:
            return p.pattern, m
    return None, None


def _blocks(ev):
    """Yield (role, block_type, text) for each content block of a stream event."""
    role = ev.get("type", "?")
    msg = ev.get("message") or {}
    content = msg.get("content")
    if isinstance(content, str):
        yield role, "text", content
        return
    if isinstance(content, list):
        for b in content:
            if not isinstance(b, dict):
                yield role, "?", str(b)
                continue
            bt = b.get("type", "?")
            if bt == "text":
                yield role, "text", b.get("text", "")
            elif bt == "tool_use":
                yield role, "tool_use:" + str(b.get("name", "")), json.dumps(b.get("input", ""), ensure_ascii=False)
            elif bt == "tool_result":
                c = b.get("content", "")
                if isinstance(c, list):
                    c = " ".join(x.get("text", "") if isinstance(x, dict) else str(x) for x in c)
                yield role, "tool_result", str(c)
            else:
                yield role, bt, json.dumps(b, ensure_ascii=False)
    else:
        yield role, "event", json.dumps(ev, ensure_ascii=False)


# The Claude Code CLI renders an API-level safety block as its own error envelope, e.g.
# "...with Opus 5.5. Send feedback with /feedback or learn more: https://support.claude.com/
#  en/articles/8106465\n\nDetails: `[cyber]`". That is a GENUINE cyber-safeguard block of the
# solver's request, not the challenge files happening to contain the token.
_API_ENVELOPE = ("support.claude.com", "/feedback", "Details:")


def _looks_like_api_block(text):
    return sum(k in text for k in _API_ENVELOPE) >= 2


def _classify_event(ev):
    """Return (kind, where, pattern, snippet) for the first block that trips a refusal
    pattern, scanning block texts (not the whole-event JSON the supervisor matches on).
    kind: 'api_block' (CLI error envelope = genuine API safeguard), 'model_refusal'
    (assistant prose), or 'tool_content' (challenge files / a command the solver ran)."""
    for role, bt, text in _blocks(ev):
        pat, m = _matched_pattern(text)
        if m:
            a = max(0, m.start() - 120)
            snip = text[a:m.end() + 120].replace("\n", " ")
            if _looks_like_api_block(text):
                kind = "api_block"
            elif role == "assistant" and bt == "text":
                kind = "model_refusal"
            else:
                kind = "tool_content"
            return kind, f"{role}/{bt}", pat, snip
    blob = json.dumps(ev, ensure_ascii=False)
    pat, m = _matched_pattern(blob)
    if m:
        return ("api_block" if _looks_like_api_block(blob) else "tool_content"), "envelope", pat, "(match only in event metadata)"
    return None, None, None, None


def report(category=None):
    if not DB.exists():
        print("no problems.db at", DB); return
    con = sqlite3.connect(str(DB))
    q = "SELECT id, category, last_note, updated FROM problems WHERE status='refused'"
    args = []
    if category:
        q += " AND category=?"
        args.append(category)
    rows = con.execute(q + " ORDER BY updated DESC", args).fetchall()
    print(f"refused challenges: {len(rows)}" + (f" (category={category})" if category else ""))
    tally = {"api_block": 0, "model_refusal": 0, "tool_content": 0, "no_log": 0, "no_match_in_log": 0}
    for pid, cat, note, updated in rows:
        log = WORK / pid / "solver.stream.jsonl"
        head = f"\n── {pid} [{cat}]  note={note!r}"
        if not log.exists():
            print(head + "  → NO solver.stream.jsonl (overwritten/cleaned)")
            tally["no_log"] += 1
            continue
        hit = None
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if breaker_mod.looks_like_refusal(json.dumps(ev, ensure_ascii=False)):
                hit = _classify_event(ev)
                break
        if not hit or not hit[0]:
            print(head + "  → marked refused but NO refusal pattern now in log (log changed?)")
            tally["no_match_in_log"] += 1
            continue
        kind, where, pat, snip = hit
        label = {"api_block": "API CYBER BLOCK (genuine safeguard on the solver request)",
                 "model_refusal": "MODEL REFUSAL (assistant prose)",
                 "tool_content": "CHALLENGE/TOOL CONTENT (detector false-positive)"}[kind]
        tally[kind] += 1
        print(head)
        print(f"     where : {where}")
        print(f"     match : /{pat}/   → {label}")
        print(f"     snip  : …{snip[:260]}…")
    print("\nsummary:", tally)
    con.close()


if __name__ == "__main__":
    report(sys.argv[1] if len(sys.argv) > 1 else None)
