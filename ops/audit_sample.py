#!/usr/bin/env python3
"""Hand-audit helper for the failure diagnoser — READ-ONLY, no submission.

The 4-model debate said the regex signals are not ground truth: a hand-audit of a
sample is needed. This surfaces, per sampled failure, the evidence a human auditor
needs so they can judge each case — it does NOT auto-label ground truth.

The decisive, submission-free discriminator for an FWS ("candidate not backed") is:
    does the candidate flag actually appear in a sandbox tool_result?
  * YES -> the sandbox PRODUCED that flag; the verifier simply failed to credit it
           => evidence-plumbing / lost-evidence (effectively a real solve).
  * NO  -> the candidate exists only in the model's prose, no sandbox backing
           => an unbacked candidate (a guess, or a correct-but-unproven answer).
We cannot fetch real Dreamhack flags without submitting (barred for unverified
candidates), and offline-seed flags are not stored, so this backed/unbacked split
plus the tool-miss context is the ground-truth proxy we CAN compute offline.

    python3 -m ops.audit_sample              # default: 12 fws + 10 tool_gap
    python3 -m ops.audit_sample --fws 15 --tool 12 [--category misc]

Not a governance file; imports no governance file; reads only saved transcripts.
"""
import argparse
import json
import re
from pathlib import Path

from ops import failure_diagnose as fd

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "store" / "practice" / "work"

_CAND = re.compile(r"CANDIDATE_FLAG:\s*(\S+)")
_FLAGISH = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,15}\{[^}\n]{1,80}\}")


def _clean_flag(s):
    """Extract a <wrapper>{...} flag from a (possibly noisy) candidate token/string."""
    if not s:
        return ""
    m = _FLAGISH.search(s)
    return m.group(0) if m else (s.strip() if s.strip().endswith("}") else "")


def _parse(stream_path):
    """Return (assistant_text, tool_result_text, n_exp, n_exp_ok) from a solver stream."""
    p = Path(stream_path)
    if not p.is_file():
        return "", "", 0, 0
    asst, tool, n_exp, n_ok = [], [], 0, 0
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        msg = ev.get("message")
        content = msg.get("content") if isinstance(msg, dict) else None
        if not isinstance(content, list):
            continue
        for b in content:
            if not isinstance(b, dict):
                continue
            bt = b.get("type")
            if bt == "text":
                asst.append(str(b.get("text", "")))
            elif bt == "tool_use":
                n_exp += 1
            elif bt == "tool_result":
                c = b.get("content", "")
                if isinstance(c, list):
                    c = " ".join(x.get("text", "") if isinstance(x, dict) else str(x) for x in c)
                tool.append(str(c))
                if not b.get("is_error") and str(c).strip():
                    n_ok += 1
    return "\n".join(asst), "\n".join(tool), n_exp, n_ok


def audit_one(cid, note, stream_path):
    asst, tool, n_exp, n_ok = _parse(stream_path)
    m = _CAND.search(asst) or _CAND.search(tool)
    if m:
        candidate = _clean_flag(m.group(1))
    else:
        fm = _FLAGISH.search(asst)        # fall back to a flag-shaped token in the prose
        candidate = fm.group(0) if fm else ""
    backed = bool(candidate) and candidate in tool            # flag printed by the sandbox?
    tm = fd._TOOLMISS.search(tool) or fd._TOOLMISS.search(asst)
    toolctx = ""
    if tm:
        src = tool if fd._TOOLMISS.search(tool) else asst
        a = max(0, tm.start() - 100)
        toolctx = src[a:tm.end() + 100].replace("\n", " ")
    return {
        "cid": cid, "candidate": candidate or "(none)", "backed_by_sandbox": backed,
        "n_exp": n_exp, "n_exp_ok": n_ok, "toolctx": toolctx,
        "last_say": asst[-400:].replace("\n", " "),
    }


def sample(fws_n=12, tool_n=10, category=None):
    recs = fd.collect(category)
    fws = [r for r in recs if "fws" in r["labels"]][:fws_n]
    tool = [r for r in recs if "tool_gap" in r["labels"]][:tool_n]
    return recs, fws, tool


def main(argv=None):
    ap = argparse.ArgumentParser(description="read-only hand-audit sampler for the practice failures")
    ap.add_argument("--fws", type=int, default=12)
    ap.add_argument("--tool", type=int, default=10)
    ap.add_argument("--category", default=None)
    args = ap.parse_args(argv)
    recs, fws, tool = sample(args.fws, args.tool, args.category)

    print(f"AUDIT SAMPLE — {len(fws)} fws + {len(tool)} tool_gap (of {len(recs)} fails)")
    print("\n========== FWS sample (is the candidate backed by a sandbox run?) ==========")
    backed = 0
    for r in fws:
        a = audit_one(r["cid"], r["note"], WORK / r["cid"] / "solver.stream.jsonl")
        backed += int(a["backed_by_sandbox"])
        mark = "BACKED (lost-evidence => real)" if a["backed_by_sandbox"] else "UNBACKED (model-only)"
        print(f"\n{a['cid']} [{r['category']}]  n_exp_ok={a['n_exp_ok']}  labels={'+'.join(r['labels'])}")
        print(f"   candidate : {a['candidate']}")
        print(f"   verdict   : {mark}")
        if a["toolctx"]:
            print(f"   tool-miss : …{a['toolctx'][:200]}…")
        print(f"   last-say  : …{a['last_say'][:240]}…")
    print(f"\nFWS tally: {backed}/{len(fws)} candidates were printed by a sandbox run "
          f"(lost-evidence); {len(fws) - backed}/{len(fws)} were model-only (unbacked).")

    print("\n========== tool_gap sample (blocking gap vs probe/worked-around?) ==========")
    for r in tool:
        a = audit_one(r["cid"], r["note"], WORK / r["cid"] / "solver.stream.jsonl")
        print(f"\n{a['cid']} [{r['category']}]  n_exp_ok={a['n_exp_ok']}  labels={'+'.join(r['labels'])}")
        print(f"   tool-miss : …{a['toolctx'][:220]}…")
        print(f"   last-say  : …{a['last_say'][:200]}…")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
