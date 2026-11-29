"""Layer7 connector tests against a loopback mock — ZERO live access."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from connector import layer7_client as l7  # noqa: E402
from connector.ctfd_client import AuthError  # noqa: E402
from connector.mock_layer7 import MockLayer7, VALID  # noqa: E402

CHALS = [
    {"id": 3, "title": "babyweb", "category": "Web", "points": 500,
     "description": "find it", "connection_info": "http://chal.example:8080",
     "has_file": True, "file_name": "../../src.zip", "is_locked": False},
    {"id": 5, "title": "rsa", "category": "Crypto", "points": 400,
     "description": "math", "connection_info": "", "has_file": False,
     "file_name": None, "is_locked": False},
    {"id": 9, "title": "stage2", "category": "Forensic", "points": 300,
     "description": "", "has_file": False, "is_locked": True},
]


def _cli(srv):
    return l7.Layer7Client(srv.base_url + "/challenges", email=VALID["email"],
                           password=VALID["password"], sleep=lambda s: None)


class Auth(unittest.TestCase):
    def test_login_sets_division_and_base(self):
        with MockLayer7(challenges=CHALS) as srv:
            c = _cli(srv)
            self.assertEqual(c.base, srv.base_url)
            self.assertEqual(c.login()["id"], 207)
            self.assertEqual(c.division_id, 1)
            self.assertEqual(c.whoami()["username"], "player")

    def test_bad_password(self):
        with MockLayer7() as srv:
            c = l7.Layer7Client(srv.base_url, email=VALID["email"], password="no")
            with self.assertRaises(AuthError):
                c.login()

    def test_expired_access_token_refreshes(self):
        with MockLayer7(challenges=CHALS) as srv:
            c = _cli(srv)
            c.login()
            srv.state.expire_access()
            _, chals = c.challenges_raw()
            self.assertEqual(len(chals), 3)
            self.assertIn(("POST", "/api/auth/refresh"), srv.state.requests)

    def test_from_env(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "layer7.env"
            p.write_text("LAYER7_URL=https://ctf2026.layer7.kr\nLAYER7_EMAIL=a@b\n"
                         "LAYER7_PASSWORD=x$y@z\nLAYER7_DIVISION_ID=4\n")
            c = l7.Layer7Client.from_env(p)
            self.assertEqual((c.password, c.division_id), ("x$y@z", 4))
            p.write_text("LAYER7_URL=https://x\n")
            with self.assertRaises(l7.Layer7Error):
                l7.Layer7Client.from_env(p)


class Collect(unittest.TestCase):
    def test_fetch_all_writes_arena(self):
        with MockLayer7(challenges=CHALS, files={3: b"PK\x03\x04zip"}, solved={5}) as srv, \
                tempfile.TemporaryDirectory() as d:
            arena, store = Path(d) / "arena", Path(d) / "store"
            res, man, state = l7.fetch_all(_cli(srv), arena=arena, store=store)
            self.assertEqual(state, "active")
            by = {r["cid"]: r for r in res}
            self.assertEqual(by["l7_3"]["fetched_files"], ["src.zip"])   # traversal stripped
            self.assertEqual((arena / "l7_3" / "src.zip").read_bytes(), b"PK\x03\x04zip")
            cj = json.loads((arena / "l7_3" / "challenge.json").read_text())
            self.assertEqual(cj["category"], "web")
            self.assertEqual(cj["flag_format"], "Layer7{...}")
            self.assertEqual(cj["connection_info"], "http://chal.example:8080")
            self.assertEqual(cj["description"], "find it")
            self.assertTrue(by["l7_5"]["solved"])
            self.assertTrue(by["l7_9"]["locked"])
            self.assertFalse((arena / "l7_9").exists())
            self.assertEqual(json.loads((store / l7.MANIFEST_NAME).read_text()), man)
            # collection itself never submits
            self.assertFalse(any("submit" in p for _, p in srv.state.requests))

    def test_not_started_collects_nothing(self):
        with MockLayer7(challenges=CHALS, ctf_state="not_started") as srv, \
                tempfile.TemporaryDirectory() as d:
            res, man, state = l7.fetch_all(_cli(srv), arena=Path(d) / "a",
                                           store=Path(d) / "s")
            self.assertEqual((res, man, state), ([], {}, "not_started"))

    def test_dry_run_downloads_nothing(self):
        with MockLayer7(challenges=CHALS, files={3: b"x"}) as srv, \
                tempfile.TemporaryDirectory() as d:
            res, _, _ = l7.fetch_all(_cli(srv), dry_run=True, arena=Path(d) / "a",
                                     store=Path(d) / "s")
            self.assertEqual(len(res), 3)
            self.assertFalse((Path(d) / "a").exists())

    def test_category_fallback(self):
        self.assertEqual(l7.normalize_category("Pwnable"), "pwn")
        self.assertEqual(l7.normalize_category("Reversing"), "rev")
        self.assertEqual(l7.normalize_category("Something new"), "misc")


class GuardedSubmit(unittest.TestCase):
    def _go(self, srv, d, chal, flag, ev="ev0001_exec"):
        return l7.submit_guarded(_cli(srv), chal, flag, ev, store=d,
                                 sleep=lambda s: None)

    def test_correct_then_ledger_blocks_resubmit(self):
        with MockLayer7(challenges=CHALS, flags={3: "Layer7{ok}"}) as srv, \
                tempfile.TemporaryDirectory() as d:
            self.assertEqual(self._go(srv, d, 3, "Layer7{ok}")[0], "correct")
            self.assertEqual(self._go(srv, d, 3, "Layer7{other}")[0], "already_solved")
            self.assertEqual(len(srv.state.submits), 1)

    def test_format_and_evidence_refused_without_post(self):
        with MockLayer7(challenges=CHALS, flags={3: "Layer7{ok}"}) as srv, \
                tempfile.TemporaryDirectory() as d:
            self.assertEqual(self._go(srv, d, 3, "flag{ok}")[0], "refused")
            self.assertEqual(self._go(srv, d, 3, "Layer7{ok}", ev="")[0], "refused")
            self.assertEqual(srv.state.submits, [])

    def test_same_wrong_flag_never_resent_and_wrong_cap(self):
        with MockLayer7(challenges=CHALS, flags={3: "Layer7{ok}"}) as srv, \
                tempfile.TemporaryDirectory() as d:
            self.assertEqual(self._go(srv, d, 3, "Layer7{a}")[0], "incorrect")
            self.assertEqual(self._go(srv, d, 3, "Layer7{a}")[0], "refused")
            self._go(srv, d, 3, "Layer7{b}")
            self._go(srv, d, 3, "Layer7{c}")
            st, why = self._go(srv, d, 3, "Layer7{ok}")
            self.assertEqual(st, "refused")
            self.assertIn("wrong", why)
            self.assertEqual(len(srv.state.submits), l7.MAX_WRONG)

    def test_409_is_already_solved(self):
        with MockLayer7(challenges=CHALS, flags={5: "Layer7{x}"}, solved={5}) as srv, \
                tempfile.TemporaryDirectory() as d:
            self.assertEqual(self._go(srv, d, 5, "Layer7{x}")[0], "already_solved")

    def test_429_not_retried(self):
        with MockLayer7(challenges=CHALS, flags={3: "Layer7{ok}"}, submit_429=True) as srv, \
                tempfile.TemporaryDirectory() as d:
            self.assertEqual(self._go(srv, d, 3, "Layer7{ok}")[0], "ratelimited")
            n = sum(1 for m, p in srv.state.requests if p.endswith("/submit"))
            self.assertEqual(n, 1)

    def test_spacing_across_calls(self):
        slept = []
        with MockLayer7(challenges=CHALS, flags={3: "Layer7{ok}", 5: "Layer7{y}"}) as srv, \
                tempfile.TemporaryDirectory() as d:
            l7.submit_guarded(_cli(srv), 3, "Layer7{ok}", "ev", store=d, sleep=slept.append)
            l7.submit_guarded(_cli(srv), 5, "Layer7{y}", "ev", store=d, sleep=slept.append)
            self.assertEqual(len(slept), 1)
            self.assertGreater(slept[0], 0)


if __name__ == "__main__":
    unittest.main()
