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
