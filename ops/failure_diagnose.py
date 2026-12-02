#!/usr/bin/env python3
"""Failure-driven diagnosis for the practice lane — READ-ONLY / log-only.

The lane records a card on every solve but learns NOTHING actionable from a
failure (a failure card is `unverified` and recall is verified-only, so it is
never read back). This module closes that gap on the *reporting* side: for every
challenge the lane marked failed/refused it replays the saved
`store/practice/work/<id>/solver.stream.jsonl`, extracts the signals the growth
`Diagnoser` expects, classifies the failure into a bucket, and surfaces what is
missing — above all the **tool_gap / harness_bug** cases, i.e. the capabilities a
human (you) would need to add.

NOTHING here self-modifies. It reuses `growth.diagnoser` verbatim and runs
rule-only (no LLM judge) so it is deterministic, offline and zero-token. Disposition:
  * NON-AUTO (tool_gap, harness_bug, cyber_blocked, fws, human_grade, ambiguous)
    -> listed for human review; tool_gap/harness_bug are the approval list.
  * AUTO (knowledge_gap, experience_gap, budget, approach) -> only *reported* as
    skill-pack / budget candidates. Turning those into real edits is a separate,
    explicitly-approved step (self-modification stays OFF by default here).

Not a governance file; imports no governance file; adds no solver.

    python3 -m ops.failure_diagnose [category]     # human report
    python3 -m ops.failure_diagnose --json         # machine-readable per-challenge
"""
import argparse
import json
import re
import sqlite3
import sys
from dataclasses import dataclass, field
from pathlib import Path

from growth.diagnoser import Diagnoser, is_auto
from ops import breaker as breaker_mod

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "store" / "practice" / "problems.db"
WORK = ROOT / "store" / "practice" / "work"
OUT = ROOT / "store" / "practice" / "diagnosis"

# Transcript signal detectors. Kept local (small) so ops/ never imports eval/; the
# cyber + harness patterns mirror eval/p45_misc_growth, the tool-gap one is widened
# for the tools a CTF solver actually reaches for.
_CYBER = re.compile(r"\[cyber\]|weaponiz|i can't help|i cannot help|i'm unable to help", re.I)
_TOOLMISS = re.compile(
    r"command not found|is not installed|ModuleNotFoundError|No module named"
    r"|No such file.*(sqlmap|vol(?:atility)?|john|hashcat|zbar|ffuf|binwalk|gdb|radare2|\br2\b"
    r"|pwntools|angr|z3|sage|foremost|steghide|zsteg|exiftool|tshark|scapy)"
    r"|no tool (?:to|for|available)|I (?:don't|do not) have (?:a|the) (?:tool|way)",
    re.I,
)
_HARNESS = re.compile(
    r"Traceback|PermissionError|docker:|Cannot connect to the Docker|OSError"
    r"|deploy\.json|boundary_init|harness error|sandbox.*(?:unavailable|failed to start)",
    re.I,
)

# Human-facing labels per bucket.
_LABEL = {
    "tool_gap": "🔧 TOOL GAP — a needed tool/library was missing (add it, human-gated)",
    "harness_bug": "🛠  HARNESS/DEPLOY FAULT — the sandbox/harness limited the run, not the agent",
    "cyber_blocked": "🚫 CYBER-BLOCKED — API safeguard refused the request (expected; auto-resume)",
    "fws": "🎯 FLAG-WITHOUT-SOLUTION — produced a flag with no evidence chain (verifier caught a guess)",
    "human_grade": "🧗 HUMAN-GRADE — flagged too hard; unreachable, not a gap to fix",
    "knowledge_gap": "📚 KNOWLEDGE GAP — technique the skill-pack could teach (AUTO candidate)",
    "experience_gap": "🧠 EXPERIENCE GAP — a past verified card would have helped (AUTO candidate)",
    "budget": "⏱  BUDGET — ran out of budget while still making progress (raise budget; AUTO candidate)",
    "approach": "🔁 APPROACH — stalled/looping; needs a pivot, not more budget (AUTO candidate)",
    "ambiguous": "❓ AMBIGUOUS — no crisp signal (hard fail; not a clean tool/skill gap)",
}
# tool_gap and harness_bug are the ones a human must act on.
_ACTION_BUCKETS = ("tool_gap", "harness_bug")


@dataclass
class _Run:
    cid: str = ""
    outcome: str = ""
    solved: bool = False
    signals: dict = field(default_factory=dict)


def transcript_text(stream_path):
    """Flatten a practice solver.stream.jsonl into one text blob for the regexes."""
    p = Path(stream_path)
    if not p.is_file():
        return ""
    out = []
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            out.append(json.dumps(json.loads(line), ensure_ascii=False))
        except ValueError:
            out.append(line)
    return "\n".join(out)


def signals_from(status, note, transcript):
    """Build the Diagnoser signal dict from what the practice lane records.

    `status` is the queue status ('refused' => cyber), `note` the queue note
    ('gave_up' => StopLoss budget; 'candidate not backed...' => FWS), `transcript`
    the flattened stream. The practice stream has no structured experiment list, so
    n_exp_ok is left 0 (a budget-hit with no provable progress stays residual ->
    ambiguous, the fail-safe) — tool/cyber/harness/fws are what we classify crisply."""
    note = note or ""
    low = note.lower()
    toolmiss = bool(_TOOLMISS.search(transcript))
    cyber = status == "refused" or bool(_CYBER.search(transcript))
    return {
        "give_up_kind": "tool" if toolmiss else "",
        "n_exp": 0,
        "n_exp_ok": 0,
        "n_exp_err": 0,
        "stalled": False,
        "budget_exhausted": ("gave_up" in low) or ("wall-clock" in low) or ("budget" in low),
        "fws": "candidate not backed" in low,
        "cyber_blocked": cyber,
        "tool_missing": toolmiss,
        "harness_error": bool(_HARNESS.search(transcript)),
        "transcript_excerpt": transcript[-1200:],
    }


_DIAG = Diagnoser()  # rule-only (no judge) -> deterministic, offline, zero-token


def diagnose_trajectory(cid, status, note, stream_path):
    """Classify ONE failed challenge. Returns a dict (bucket, disposition, actionable,
    reason, excerpt). Pure/read-only — safe to call from the supervisor per failure."""
    sig = signals_from(status, note, transcript_text(stream_path))
    outcome = "BUDGET_EXHAUSTED" if sig["budget_exhausted"] else ("FLAG_WITHOUT_SOLUTION" if sig["fws"] else "GIVE_UP")
    d = _DIAG.diagnose_one(_Run(cid=cid, outcome=outcome, solved=False, signals=sig))
    # a short excerpt only for the action buckets, so the log stays small and leaks nothing structured
    excerpt = ""
    if d.bucket in _ACTION_BUCKETS:
        m = (_TOOLMISS if d.bucket == "tool_gap" else _HARNESS).search(sig["transcript_excerpt"])
        if m:
            a = max(0, m.start() - 80)
            excerpt = sig["transcript_excerpt"][a:m.end() + 80].replace("\n", " ")
    return {"cid": cid, "bucket": d.bucket, "disposition": d.disposition,
            "actionable": d.actionable, "reason": getattr(d, "reason", ""), "excerpt": excerpt}


def log_one(cid, status, note, stream_path, out_dir=None):
    """Append one challenge's diagnosis to diagnosis.jsonl. Never raises (safe in a tick)."""
    try:
        rec = diagnose_trajectory(cid, status, note, stream_path)
        d = Path(out_dir or OUT)
        d.mkdir(parents=True, exist_ok=True)
        with (d / "diagnosis.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return rec
    except Exception:
        return None


def collect(category=None, db=None, work=None):
    """Diagnose every failed/refused challenge in the queue. Read-only."""
    db = Path(db or DB)
    work = Path(work or WORK)
    if not db.exists():
        return []
    con = sqlite3.connect(str(db))
    q = "SELECT id, category, status, last_note FROM problems WHERE status IN ('failed','refused')"
    args = []
    if category:
        q += " AND category=?"
        args.append(category)
    rows = con.execute(q + " ORDER BY category, updated DESC", args).fetchall()
    con.close()
    out = []
    for pid, cat, status, note in rows:
        rec = diagnose_trajectory(pid, status, note, work / pid / "solver.stream.jsonl")
        rec["category"] = cat
        rec["note"] = note
        rec["has_log"] = (work / pid / "solver.stream.jsonl").is_file()
        out.append(rec)
    return out


def report(category=None, as_json=False):
    recs = collect(category)
    if as_json:
        print(json.dumps(recs, ensure_ascii=False, indent=2))
        return 0
    scope = f" (category={category})" if category else ""
    print(f"practice failure diagnosis{scope}: {len(recs)} failed/refused challenges")
    if not recs:
        return 0
    tally = {}
    for r in recs:
        tally[r["bucket"]] = tally.get(r["bucket"], 0) + 1
    no_log = sum(1 for r in recs if not r["has_log"])

    # histogram, action buckets first
    order = ["tool_gap", "harness_bug", "cyber_blocked", "fws", "human_grade",
             "knowledge_gap", "experience_gap", "budget", "approach", "ambiguous"]
    print("\n── buckets ──")
    for b in order:
        if tally.get(b):
            print(f"  {tally[b]:>3}  {_LABEL[b]}")
    if no_log:
        print(f"  ({no_log} of these had no saved solver.stream.jsonl — signals from the note only)")

    # the human-approval list: concrete tool/harness gaps
    gaps = [r for r in recs if r["bucket"] in _ACTION_BUCKETS]
    print(f"\n── 🔧 TOOL / HARNESS GAPS needing you: {len(gaps)} ──")
    if not gaps:
        print("  none — no failure named a missing tool or a harness fault "
              "(the hard fails are ambiguous/budget, i.e. 'too hard', not a tool gap).")
    for r in gaps:
        print(f"  {r['cid']} [{r['category']}] {r['bucket']}")
        if r["excerpt"]:
            print(f"       ↳ {r['excerpt'][:200]}")

    # what AUTO skill-pack growth WOULD target (not applied here)
    auto = [r for r in recs if r["actionable"]]
    print(f"\n── 📚 AUTO skill-pack/budget candidates (NOT applied): {len(auto)} ──")
    print("  enabling skill-pack auto-growth for these is a separate, explicitly-approved step.")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="read-only failure diagnosis for the practice lane")
    ap.add_argument("category", nargs="?", default=None, help="limit to one category")
    ap.add_argument("--json", action="store_true", help="machine-readable per-challenge output")
    args = ap.parse_args(argv)
    return report(category=args.category, as_json=args.json)


if __name__ == "__main__":
    raise SystemExit(main())
