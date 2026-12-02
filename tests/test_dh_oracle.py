"""Offline tests for the DH verification oracle (Lever 1). No network: urlopen is mocked."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import urllib.error

from connector import dreamhack_client as dh
from connector.ctfd_client import RateLimited
from ops import dh_oracle
from ops import supervisor as sup_mod


class _Resp:
    def __init__(self, body, ctype="application/json"):
        self._b = body.encode() if isinstance(body, str) else body
        self.headers = {"content-type": ctype}
        self.status = 200

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _http_error(code, body=b"", ctype="application/json"):
    return urllib.error.HTTPError("http://x", code, "err", {"content-type": ctype},
                                  __import__("io").BytesIO(body))


class SubmitResultTest(unittest.TestCase):
    def test_mapping_is_defensive(self):
        self.assertEqual(dh._submit_result(b'{"solved": true}', "application/json")[0], "correct")
        self.assertEqual(dh._submit_result(b'{"solved": false}', "application/json")[0], "incorrect")
        self.assertEqual(dh._submit_result(b'{"message": "Wrong flag"}', "application/json")[0], "incorrect")
        self.assertEqual(dh._submit_result(b'{"message": "already solved"}', "application/json")[0], "already_solved")
        self.assertEqual(dh._submit_result(b'{"result": "correct"}', "application/json")[0], "correct")
        # unknown shape must NEVER come back as a false 'correct'
        self.assertEqual(dh._submit_result(b'<html>weird</html>', "text/html")[0], "error")
        # a bare 2xx with no verdict is NEVER a solve (no false verified card)
        self.assertEqual(dh._submit_result(b'{"id": 5, "created_at": "x"}', "application/json", 200)[0], "error")
        # HTTP status only ever asserts 'incorrect' (DRF 4xx on a wrong flag)
        self.assertEqual(dh._submit_result(b'{"detail": "nope"}', "application/json", 400)[0], "incorrect")
        # Korean verdicts
        self.assertEqual(dh._submit_result("정답입니다".encode(), "application/json", 200)[0], "correct")
        self.assertEqual(dh._submit_result("오답입니다".encode(), "application/json", 400)[0], "incorrect")
        self.assertEqual(dh._submit_result("이미 해결한 문제".encode(), "application/json", 200)[0], "already_solved")
        # Dreamhack /auth/ score-state shape: correct when current score > previous
        up = b'{"previous":{"wargame_score":42},"current":{"wargame_score":56}}'
        self.assertEqual(dh._submit_result(up, "application/json", 200)[0], "correct")
        same = b'{"previous":{"wargame_score":42},"current":{"wargame_score":42}}'
        self.assertEqual(dh._submit_result(same, "application/json", 200)[0], "incorrect")
        # only 'previous', no higher 'current' -> DH processed it and the score didn't rise
        # => a WRONG flag (incorrect), not an indeterminate 'error'. Still never a false correct.
        self.assertEqual(dh._submit_result(b'{"previous":{"wargame_score":42}}', "application/json", 200)[0], "incorrect")
        # a genuinely unrecognised shape (no score state at all) stays 'error' (indeterminate)
        self.assertEqual(dh._submit_result(b'{"foo":1}', "application/json", 200)[0], "error")


class SubmitterTest(unittest.TestCase):
    def setUp(self):
        self.sub = dh.DreamhackSubmitter("csrf_token=abc; sessionid=x", rate=0)

    def test_correct(self):
        with mock.patch("urllib.request.urlopen", return_value=_Resp('{"solved": true}')):
            self.assertEqual(self.sub.submit_flag("42", "DH{x}")[0], "correct")

    def test_wrong_flag_as_400_body(self):
        with mock.patch("urllib.request.urlopen", side_effect=_http_error(400, b'{"solved": false}')):
            self.assertEqual(self.sub.submit_flag("42", "DH{bad}")[0], "incorrect")

    def test_429_raises_ratelimited(self):
        with mock.patch("urllib.request.urlopen", side_effect=_http_error(429)):
            with self.assertRaises(RateLimited):
                self.sub.submit_flag("42", "DH{x}")

    def test_403_raises_autherror(self):
        with mock.patch("urllib.request.urlopen", side_effect=_http_error(403)):
            with self.assertRaises(dh.AuthError):
                self.sub.submit_flag("42", "DH{x}")


class CleanFlagTest(unittest.TestCase):
    def test_extracts_flag(self):
        self.assertEqual(dh_oracle._clean_flag("DH{abc}"), "DH{abc}")
        self.assertEqual(dh_oracle._clean_flag("DH{real}\\nTECHNIQUE: xor"), "DH{real}")
        self.assertEqual(dh_oracle._clean_flag("B1N4RY{k3y_l0g1c}"), "B1N4RY{k3y_l0g1c}")
        self.assertEqual(dh_oracle._clean_flag("  WaRP{x}  "), "WaRP{x}")
        self.assertEqual(dh_oracle._clean_flag("flag is DH{z} ok"), "DH{z}")
        self.assertEqual(dh_oracle._clean_flag("deadbeef0123"), "")
        self.assertEqual(dh_oracle._clean_flag(""), "")


class OracleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.log = Path(self.tmp) / "sub.jsonl"

    def _oracle(self):
        return dh_oracle.DhOracle("csrf_token=abc; sessionid=x", log_path=self.log, rate=0)

    def test_bad_format_never_submits(self):
        orc = self._oracle()
        with mock.patch("urllib.request.urlopen") as m:
            self.assertIsNone(orc.confirm({"id": "dh_1", "flag_format": "DH{...}"}, "deadbeef"))
            m.assert_not_called()

    def test_polluted_candidate_is_cleaned_and_submitted(self):
        # the CANDIDATE_FLAG parser sometimes captures trailing 'TECHNIQUE:' noise
        orc = self._oracle()
        with mock.patch("urllib.request.urlopen", return_value=_Resp('{"solved": true}')):
            self.assertTrue(orc.confirm({"id": "dh_5", "flag_format": "DH{...}"},
                                        "DH{real_flag}\\nTECHNIQUE: xor"))

    def test_nonstandard_wrapper_accepted(self):
        # collector's flag_format guess (DH{...}) is wrong; real flag is B1N4RY{...}
        orc = self._oracle()
        with mock.patch("urllib.request.urlopen", return_value=_Resp('{"solved": true}')):
            self.assertTrue(orc.confirm({"id": "dh_6", "flag_format": "DH{...}"},
                                        "B1N4RY{dyn4m1c_k3y}"))

    def test_non_dh_problem_skipped(self):
        orc = self._oracle()
        with mock.patch("urllib.request.urlopen") as m:
            self.assertIsNone(orc.confirm({"id": "ctfd_9", "flag_format": "DH{...}"}, "DH{x}"))
            m.assert_not_called()

    def test_correct_then_dup_guarded(self):
        orc = self._oracle()
        with mock.patch("urllib.request.urlopen", return_value=_Resp('{"solved": true}')):
            self.assertTrue(orc.confirm({"id": "dh_7", "flag_format": "DH{...}"}, "DH{win}"))
        # challenge now marked solved in the gate log -> a second confirm must NOT re-POST
        with mock.patch("urllib.request.urlopen") as m:
            self.assertIsNone(orc.confirm({"id": "dh_7", "flag_format": "DH{...}"}, "DH{win}"))
            m.assert_not_called()

    def test_incorrect(self):
        orc = self._oracle()
        with mock.patch("urllib.request.urlopen", return_value=_Resp('{"solved": false}')):
            self.assertFalse(orc.confirm({"id": "dh_8", "flag_format": "DH{...}"}, "DH{nope}"))

    def test_attempt_cap(self):
        orc = dh_oracle.DhOracle("csrf_token=abc", log_path=self.log, max_attempts=2, rate=0)
        with mock.patch("urllib.request.urlopen", return_value=_Resp('{"solved": false}')):
            self.assertFalse(orc.confirm({"id": "dh_9", "flag_format": "DH{...}"}, "DH{a}"))
            self.assertFalse(orc.confirm({"id": "dh_9", "flag_format": "DH{...}"}, "DH{b}"))
        with mock.patch("urllib.request.urlopen") as m:   # cap (2) reached -> no 3rd POST
            self.assertIsNone(orc.confirm({"id": "dh_9", "flag_format": "DH{...}"}, "DH{c}"))
            m.assert_not_called()

    def test_build_off_by_default(self):
        root = Path(self.tmp)
        (root / "config").mkdir()
        (root / "config" / "practice.env").write_text("DREAMHACK_COOKIE=csrf_token=z\n")
        with mock.patch.dict("os.environ", {}, clear=False):
            import os
            os.environ.pop("DH_ORACLE", None)
            self.assertIsNone(dh_oracle.build(root))              # disabled unless DH_ORACLE set

    def test_build_enabled(self):
        root = Path(self.tmp)
        (root / "config").mkdir()
        (root / "config" / "practice.env").write_text("DREAMHACK_COOKIE=csrf_token=z\nDH_ORACLE=1\n")
        import os
        os.environ.pop("DH_ORACLE", None)
        self.assertTrue(callable(dh_oracle.build(root)))


class _FakeQueue:
    def __init__(self):
        self.marks = []

    def mark(self, pid, status, note=None, count_attempt=False):
        self.marks.append((pid, status, note))


class _FakeCards:
    def __init__(self):
        self.added = []

    def add(self, cat, key, title, body, **kw):
        self.added.append({"cat": cat, "trust": kw.get("trust"), "source": kw.get("source")})

    def search(self, *a, **k):
        return []


class _FakeNotify:
    def __init__(self):
        self.sent = []

    def send(self, kind, **f):
        self.sent.append((kind, f))


class SupervisorHookTest(unittest.TestCase):
    def _sup(self, oracle):
        state = tempfile.mkdtemp()
        return sup_mod.Supervisor(_FakeQueue(), None, None, None, _FakeCards(),
                                  _FakeNotify(), None, state_dir=state, oracle=oracle)

    def _res(self):
        return sup_mod.SolveResult(status="gave_up", candidate="DH{x}", run_dir="",
                                   techniques=["t1"], minutes=1.0)

    def _problem(self):
        return {"id": "dh_7", "category": "misc", "flag_format": "DH{...}", "meta": {"title": "m"}}

    def test_oracle_confirms_promotes_to_solved_verified_card(self):
        sup = self._sup(lambda p, c: True)
        self.assertEqual(sup._record(self._problem(), self._res()), "solved")
        self.assertEqual(sup.queue.marks[-1][1], "solved")
        self.assertTrue(any(a["trust"] == "verified" for a in sup.cards.added))
        self.assertTrue(any(k == "solved" for k, _ in sup.notify.sent))

    def test_oracle_wrong_falls_through_to_failed(self):
        sup = self._sup(lambda p, c: False)
        self.assertEqual(sup._record(self._problem(), self._res()), "failed")
        self.assertEqual(sup.queue.marks[-1][1], "failed")
        self.assertTrue(all(a["trust"] != "verified" for a in sup.cards.added))

    def test_no_oracle_unchanged(self):
        sup = self._sup(None)
        self.assertEqual(sup._record(self._problem(), self._res()), "failed")


if __name__ == "__main__":
    unittest.main()
