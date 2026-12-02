#!/usr/bin/env python3
"""Tests for ops.failure_diagnose — the read-only, log-only failure diagnoser."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from ops import failure_diagnose as fd


def _stream(text):
    """One-event practice solver.stream.jsonl carrying `text` as assistant prose."""
    d = Path(tempfile.mkdtemp())
    p = d / "solver.stream.jsonl"
    p.write_text(json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}}))
    return p


def _stream_exps(n_ok, n_err=0, prose=""):
    """A stream with n_ok successful and n_err failed tool_result events (+ optional prose)."""
    d = Path(tempfile.mkdtemp())
    p = d / "solver.stream.jsonl"
    lines = []
    if prose:
        lines.append(json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": prose}]}}))
    for _ in range(n_ok):
        lines.append(json.dumps({"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Bash", "input": {}}]}}))
        lines.append(json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "content": "output", "is_error": False}]}}))
    for _ in range(n_err):
        lines.append(json.dumps({"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Bash", "input": {}}]}}))
        lines.append(json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "content": "boom", "is_error": True}]}}))
    p.write_text("\n".join(lines))
    return p


class ClassifyTest(unittest.TestCase):
    def _bucket(self, status, note, text):
        return fd.diagnose_trajectory("dh_x", status, note, _stream(text))["bucket"]

    def test_refused_is_cyber_blocked(self):
        self.assertEqual(self._bucket("refused", "cyber refusal", "nothing special"), "cyber_blocked")

    def test_cyber_token_in_transcript(self):
        self.assertEqual(self._bucket("failed", "gave_up", "Details: `[cyber]`"), "cyber_blocked")

    def test_missing_command_is_tool_gap(self):
        self.assertEqual(self._bucket("failed", "gave_up", "bash: sqlmap: command not found"), "tool_gap")

    def test_missing_module_is_tool_gap(self):
        self.assertEqual(self._bucket("failed", "gave_up", "ModuleNotFoundError: No module named 'pwn'"), "tool_gap")

    def test_candidate_not_backed_is_fws(self):
        self.assertEqual(
            self._bucket("failed", "candidate not backed by a sandbox execution", "flag is DH{guess}"), "fws")

    def test_harness_fault(self):
        self.assertEqual(self._bucket("failed", "gave_up", "docker: Cannot connect to the Docker daemon"), "harness_bug")

    def test_agent_traceback_is_not_harness(self):
        # the agent's OWN python erroring must NOT be read as a harness fault
        tb = "Traceback (most recent call last):\n  File x\nValueError: bad pad"
        self.assertEqual(self._bucket("failed", "gave_up", tb), "ambiguous")
        self.assertEqual(self._bucket("failed", "gave_up", "PermissionError: [Errno 13] denied"), "ambiguous")
        self.assertEqual(self._bucket("failed", "gave_up", "OSError: broken pipe"), "ambiguous")

    def test_plain_giveup_is_ambiguous_not_a_gap(self):
        # a hard fail with no crisp signal must NOT be mislabelled a tool/skill gap
        r = fd.diagnose_trajectory("dh_x", "failed", "gave_up", _stream("tried a few ideas, no luck"))
        self.assertEqual(r["bucket"], "ambiguous")
        self.assertFalse(r["actionable"])

    def test_tool_gap_is_non_auto_and_carries_excerpt(self):
        r = fd.diagnose_trajectory("dh_x", "failed", "gave_up", _stream("bash: binwalk: command not found"))
        self.assertEqual(r["disposition"], "HUMAN_GATE")  # a human must add the tool
        self.assertFalse(r["actionable"])                 # never self-applied
        self.assertIn("binwalk", r["excerpt"])

    def test_missing_log_still_classifies_from_note(self):
        r = fd.diagnose_trajectory("dh_x", "failed", "candidate not backed by a sandbox execution",
                                   Path("/nonexistent/solver.stream.jsonl"))
        self.assertEqual(r["bucket"], "fws")


class MultiLabelTest(unittest.TestCase):
    def test_fws_and_tool_gap_both_labelled(self):
        # fws (note) co-occurring with a tool gap (transcript) must expose BOTH — the
        # single bucket would show only fws and hide the tool gap.
        r = fd.diagnose_trajectory("dh_x", "failed", "candidate not backed by a sandbox execution",
                                   _stream("ModuleNotFoundError: No module named 'pwn'"))
        self.assertIn("fws", r["labels"])
        self.assertIn("tool_gap", r["labels"])

    def test_n_exp_ok_counted_from_stream(self):
        r = fd.diagnose_trajectory("dh_x", "failed", "gave_up", _stream_exps(n_ok=3, n_err=1))
        self.assertEqual(r["n_exp_ok"], 3)
        self.assertEqual(r["n_exp"], 4)

    def test_budget_with_progress_is_budget_not_ambiguous(self):
        # gave_up WITH successful experiments => budget (AUTO), not the ambiguous sink
        r = fd.diagnose_trajectory("dh_x", "failed", "gave_up", _stream_exps(n_ok=2))
        self.assertIn("budget", r["labels"])
        self.assertEqual(r["bucket"], "budget")
        self.assertTrue(r["actionable"])

    def test_nondict_stream_lines_dont_crash(self):
        # real streams can have a line that is a bare JSON string/number, not an object
        d = Path(tempfile.mkdtemp())
        p = d / "solver.stream.jsonl"
        p.write_text('"just a string"\n42\n{"type":"result","message":"plain string msg"}\n'
                     '{"type":"assistant","message":{"content":[{"type":"text","text":"gdb: command not found"}]}}')
        r = fd.diagnose_trajectory("dh_x", "failed", "gave_up", p)
        self.assertIn("tool_gap", r["labels"])

    def test_giveup_without_traction_is_no_traction(self):
        # gave_up with zero successful experiments => no_traction label, ambiguous bucket
        r = fd.diagnose_trajectory("dh_x", "failed", "gave_up", _stream_exps(n_ok=0, n_err=2))
        self.assertIn("no_traction", r["labels"])
        self.assertEqual(r["bucket"], "ambiguous")


class CollectReportTest(unittest.TestCase):
    def _db(self, rows):
        d = Path(tempfile.mkdtemp())
        con = sqlite3.connect(str(d / "problems.db"))
        con.execute("CREATE TABLE problems (id TEXT, category TEXT, status TEXT, last_note TEXT, updated REAL)")
        for i, (cat, status, note) in enumerate(rows):
            con.execute("INSERT INTO problems VALUES (?,?,?,?,?)", (f"dh_{i}", cat, status, note, float(i)))
        con.commit()
        con.close()
        return d / "problems.db", d / "work"

    def test_collect_only_failed_and_refused(self):
        db, work = self._db([("misc", "solved", "0.5"), ("misc", "failed", "gave_up"),
                             ("rev", "refused", "cyber refusal")])
        recs = fd.collect(db=db, work=work)
        self.assertEqual(len(recs), 2)                      # solved excluded
        buckets = {r["cid"]: r["bucket"] for r in recs}
        self.assertEqual(buckets["dh_1"], "ambiguous")
        self.assertEqual(buckets["dh_2"], "cyber_blocked")

    def test_log_one_appends_jsonl_and_is_safe(self):
        out = Path(tempfile.mkdtemp())
        rec = fd.log_one("dh_z", "failed", "gave_up", _stream("gdb: command not found"), out_dir=out)
        self.assertEqual(rec["bucket"], "tool_gap")
        line = json.loads((out / "diagnosis.jsonl").read_text().strip())
        self.assertEqual(line["cid"], "dh_z")
        # a broken path must not raise
        self.assertIsNone(fd.log_one("dh_q", "failed", "x", Path("/no/such"), out_dir=Path("/proc/nonwritable/x")))


if __name__ == "__main__":
    unittest.main()
