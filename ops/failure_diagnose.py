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
# GENUINE harness/sandbox/deploy faults only. A bare Traceback / OSError / PermissionError
# is almost always the agent's OWN experiment erroring (it runs python that throws all the
# time) — matching those misread ordinary hard fails as "harness_bug" (35/117 in the first
# run), so they are deliberately excluded. We keep only infrastructure markers the agent
# cannot itself produce in normal solving.
_HARNESS = re.compile(
    r"Cannot connect to the Docker daemon|docker: Error response from daemon"
    r"|error during connect|dial unix /var/run/docker\.sock"
    r"|deploy\.json|boundary_init|harness (?:error|fault)"
    r"|sandbox (?:unavailable|failed to start|not available|did not start)"
    r"|no space left on device|OCI runtime (?:create|exec) failed",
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


def _read_stream(stream_path):
    """Return (transcript_text, n_exp, n_exp_ok) from a practice solver.stream.jsonl.

    n_exp  = tool invocations the agent ran (tool_use blocks).
    n_exp_ok = tool_results with no error and non-empty output — a proxy for
               'experiments that actually produced an observation'. Computing this from
               the stream (the debate's #1 fix) un-collapses budget-vs-no-traction and
               lets us tell an FWS that ran real experiments (maybe a real flag whose
               evidence wasn't captured) from one that never got traction (likely a guess).
               A flat text blob cannot see this."""
    p = Path(stream_path)
    if not p.is_file():
        return "", 0, 0
    parts, n_exp, n_exp_ok = [], 0, 0
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            parts.append(line)
            continue
        parts.append(json.dumps(ev, ensure_ascii=False))
        if not isinstance(ev, dict):      # a stream line can be a bare JSON string/number
            continue
        msg = ev.get("message")           # 'message' may be absent, a string, or a dict
        content = msg.get("content") if isinstance(msg, dict) else None
        if not isinstance(content, list):
            continue
        for b in content:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "tool_use":
                n_exp += 1
            elif b.get("type") == "tool_result":
                c = b.get("content", "")
                if isinstance(c, list):
                    c = " ".join(x.get("text", "") if isinstance(x, dict) else str(x) for x in c)
                if not b.get("is_error") and str(c).strip():
                    n_exp_ok += 1
    return "\n".join(parts), n_exp, n_exp_ok


def transcript_text(stream_path):
    """Flattened stream text only (thin wrapper over _read_stream)."""
    return _read_stream(stream_path)[0]


def signals_from(status, note, transcript, n_exp=0, n_exp_ok=0):
    """Build the Diagnoser signal dict from what the practice lane records.

    `status` is the queue status ('refused' => cyber), `note` the queue note
    ('gave_up' => StopLoss budget; 'candidate not backed...' => FWS), `transcript`
    the flattened stream, and n_exp/n_exp_ok the experiment counts from _read_stream.
    n_exp_ok now comes from the stream (not hardcoded 0), so a budget-hit with real
    progress is classified 'budget' instead of collapsing into 'ambiguous'."""
    note = note or ""
    low = note.lower()
    toolmiss = bool(_TOOLMISS.search(transcript))
    cyber = status == "refused" or bool(_CYBER.search(transcript))
    return {
        "give_up_kind": "tool" if toolmiss else "",
        "n_exp": n_exp,
        "n_exp_ok": n_exp_ok,
        "n_exp_err": max(0, n_exp - n_exp_ok),
        "stalled": False,
        "repeated_error_class": False,
        "budget_exhausted": ("gave_up" in low) or ("wall-clock" in low) or ("budget" in low),
        "fws": "candidate not backed" in low,
        "cyber_blocked": cyber,
        "tool_missing": toolmiss,
        "harness_error": bool(_HARNESS.search(transcript)),
        "transcript_excerpt": transcript[-1600:],
    }


def _labels(sig):
    """MULTI-LABEL: every raw signal that fired on this failure (not just the
    diagnoser's first-match bucket). This is what exposes fws×tool×harness overlap,
    so fws can no longer hide a co-occurring tool or harness gap."""
    out = []
    if sig["cyber_blocked"]:
        out.append("cyber_blocked")
    if sig["fws"]:
        out.append("fws")
    if sig["harness_error"]:
        out.append("harness_bug")
    if sig["tool_missing"]:
        out.append("tool_gap")
    if sig["budget_exhausted"]:
        out.append("budget" if sig["n_exp_ok"] > 0 else "no_traction")
    return out


_DIAG = Diagnoser()  # rule-only (no judge) -> deterministic, offline, zero-token


def diagnose_trajectory(cid, status, note, stream_path):
    """Classify ONE failed challenge. Returns a dict with the diagnoser's single `bucket`
    (first-match, kept for continuity) AND the multi-label `labels`, plus n_exp/n_exp_ok.
    Pure/read-only — safe to call from the supervisor per failure."""
    transcript, n_exp, n_exp_ok = _read_stream(stream_path)
    sig = signals_from(status, note, transcript, n_exp, n_exp_ok)
    outcome = "BUDGET_EXHAUSTED" if sig["budget_exhausted"] else ("FLAG_WITHOUT_SOLUTION" if sig["fws"] else "GIVE_UP")
    d = _DIAG.diagnose_one(_Run(cid=cid, outcome=outcome, solved=False, signals=sig))
    labels = _labels(sig)
    # excerpt for any tool/harness signal present (multi-label), not only the single bucket
    excerpt = ""
    for lab, rx in (("tool_gap", _TOOLMISS), ("harness_bug", _HARNESS)):
        if lab in labels:
            m = rx.search(sig["transcript_excerpt"])
            if m:
                a = max(0, m.start() - 80)
                excerpt = sig["transcript_excerpt"][a:m.end() + 80].replace("\n", " ")
                break
    return {"cid": cid, "bucket": d.bucket, "disposition": d.disposition,
            "actionable": d.actionable, "reason": getattr(d, "reason", ""),
            "labels": labels, "n_exp": n_exp, "n_exp_ok": n_exp_ok, "excerpt": excerpt}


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
    no_log = sum(1 for r in recs if not r["has_log"])

    # 1) single-label buckets (first-match-wins) — kept for continuity, but NOT the
    #    source of truth: fws ranks above tool/harness/budget and masks them.
    tally = {}
    for r in recs:
        tally[r["bucket"]] = tally.get(r["bucket"], 0) + 1
    order = ["tool_gap", "harness_bug", "cyber_blocked", "fws", "human_grade",
             "knowledge_gap", "experience_gap", "budget", "approach", "ambiguous"]
    print("\n── single-label buckets (first-match-wins; fws masks the rules below it) ──")
    for b in order:
        if tally.get(b):
            print(f"  {tally[b]:>3}  {_LABEL[b]}")
    if no_log:
        print(f"  ({no_log} of these had no saved solver.stream.jsonl — signals from the note only)")

    # 2) MULTI-LABEL signal counts — independent, a failure can carry several. This is
    #    the real picture the single bucket hides.
    sig_order = ["cyber_blocked", "fws", "tool_gap", "harness_bug", "budget", "no_traction"]
    scount = {k: 0 for k in sig_order}
    for r in recs:
        for lab in r["labels"]:
            scount[lab] = scount.get(lab, 0) + 1
    print("\n── multi-label signals (overlapping; a fail can have several) ──")
    for k in sig_order:
        print(f"  {scount[k]:>3}  {k}")

    # 3) FWS BREAKDOWN — the decisive test: is 'flag without evidence' masking a
    #    capability/harness gap, or is it mostly no-traction guessing?
    fws = [r for r in recs if "fws" in r["labels"]]
    if fws:
        f_tool = sum(1 for r in fws if "tool_gap" in r["labels"])
        f_harn = sum(1 for r in fws if "harness_bug" in r["labels"])
        f_ran = sum(1 for r in fws if r["n_exp_ok"] > 0)
        f_notr = sum(1 for r in fws if r["n_exp_ok"] == 0)
        print(f"\n── 🎯 FWS breakdown ({len(fws)} flag-without-evidence fails) ──")
        print(f"  {f_tool:>3}  also hit a tool gap    → capability, not discipline")
        print(f"  {f_harn:>3}  also a harness fault   → evidence-plumbing, not discipline")
        print(f"  {f_ran:>3}  ran >=1 real experiment (n_exp_ok>0) → maybe a REAL flag whose evidence wasn't captured")
        print(f"  {f_notr:>3}  no successful experiment (n_exp_ok=0) → most consistent with a guess")

    # 4) the human-approval list, derived from MULTI-LABEL (so fws can't hide it)
    gaps = [r for r in recs if ("tool_gap" in r["labels"]) or ("harness_bug" in r["labels"])]
    print(f"\n── 🔧 TOOL / HARNESS signals needing you: {len(gaps)} ──")
    if not gaps:
        print("  none — no failure carried a missing-tool or harness-fault signal.")
    for r in gaps:
        labs = "+".join(lab for lab in r["labels"] if lab in ("tool_gap", "harness_bug"))
        print(f"  {r['cid']} [{r['category']}] {labs}  (n_exp_ok={r['n_exp_ok']})")
        if r["excerpt"]:
            print(f"       ↳ {r['excerpt'][:160]}")
    print("\nNote: counts are regex signals over the stream, not ground truth — a hand-audit\n"
          "of a sample is still needed to measure precision. This run tests the masking hypothesis.")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="read-only failure diagnosis for the practice lane")
    ap.add_argument("category", nargs="?", default=None, help="limit to one category")
    ap.add_argument("--json", action="store_true", help="machine-readable per-challenge output")
    args = ap.parse_args(argv)
    return report(category=args.category, as_json=args.json)


if __name__ == "__main__":
    raise SystemExit(main())
