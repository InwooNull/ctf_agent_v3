#!/usr/bin/env python3
"""Tests for ops.audit_sample — the read-only hand-audit sampler."""
import json
import tempfile
import unittest
from pathlib import Path

from ops import audit_sample as A


def _stream(asst_texts, tool_texts):
    d = Path(tempfile.mkdtemp())
    p = d / "solver.stream.jsonl"
    lines = []
    for t in asst_texts:
        lines.append(json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": t}]}}))
    for t in tool_texts:
        lines.append(json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "content": t, "is_error": False}]}}))
    p.write_text("\n".join(lines))
    return p


class AuditTest(unittest.TestCase):
    def test_candidate_in_tool_result_is_backed(self):
        a = A.audit_one("dh_x", "candidate not backed by a sandbox execution",
                        _stream(["CANDIDATE_FLAG: flag{abc123}"], ["recovered flag{abc123} from params"]))
        self.assertEqual(a["candidate"], "flag{abc123}")
        self.assertTrue(a["backed_by_sandbox"])     # lost-evidence => effectively a real solve

    def test_candidate_only_in_prose_is_unbacked(self):
        a = A.audit_one("dh_x", "candidate not backed by a sandbox execution",
                        _stream(["CANDIDATE_FLAG: flag{guessed}"], ["output with no flag"]))
        self.assertEqual(a["candidate"], "flag{guessed}")
        self.assertFalse(a["backed_by_sandbox"])    # model-only => a guess / unproven

    def test_no_candidate(self):
        a = A.audit_one("dh_x", "gave_up", _stream(["tried things"], ["nothing"]))
        self.assertEqual(a["candidate"], "(none)")
        self.assertFalse(a["backed_by_sandbox"])

    def test_noisy_candidate_token_is_cleaned(self):
        a = A.audit_one("dh_x", "candidate not backed by a sandbox execution",
                        _stream(["CANDIDATE_FLAG: flag{abc}\\nTECHNIQUE: xor"], ["flag{abc} printed"]))
        self.assertEqual(a["candidate"], "flag{abc}")
        self.assertTrue(a["backed_by_sandbox"])


if __name__ == "__main__":
    unittest.main()
