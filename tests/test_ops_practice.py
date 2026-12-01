"""Practice lane (ops/): gate, breaker, cards, queue, notifier, supervisor. Offline, no LLM."""
import json
import os
import tempfile
import unittest
from pathlib import Path

from ops.breaker import DAY, CyberBreaker, looks_like_refusal
from ops.cards import CardStore, FlagLeak, recall_block
from ops.notify import Notifier
from ops.problems import ProblemQueue
from ops.supervisor import SolveResult, Supervisor, parse_stream
from ops.usage_gate import CostModel, UsageGate, UsageSnapshot
from ops.usage_probe import parse_usage_stream


def snap(h5, wk, age=0, now=1000.0):
    return UsageSnapshot(h5, wk, now + 3600, now + 86400, taken_at=now - age, source="test")


class GateTest(unittest.TestCase):
    def setUp(self):
        self.g = UsageGate(cap_5h=70, cap_weekly=70, max_age_s=600, safety=1.2)

    def test_fail_closed_without_signal(self):
        self.assertFalse(self.g.decide(None, 4, now=1000).allow)
        self.assertFalse(self.g.decide(snap(10, None), 4, now=1000).allow)

    def test_stale_reading_denied(self):
        self.assertFalse(self.g.decide(snap(10, 10, age=601), 4, now=1000).allow)

    def test_caps_include_expected_cost(self):
        self.assertTrue(self.g.decide(snap(60, 10), 4, now=1000).allow)        # 60+4.8 <= 70
        d = self.g.decide(snap(66, 10), 4, now=1000)                            # 66+4.8 > 70
        self.assertFalse(d.allow)
        self.assertEqual(d.wait_until, 1000 + 3600)
        self.assertFalse(self.g.decide(snap(10, 66), 4, now=1000).allow)        # weekly cap
        self.assertTrue(self.g.decide(snap(62, 10), 4, concurrency=1, now=1000).allow)   # 62+4.8
        self.assertFalse(self.g.decide(snap(62, 10), 4, concurrency=2, now=1000).allow)  # 62+9.6

    def test_parsers(self):
        s = UsageSnapshot.from_statusline({"rate_limits": {
            "five_hour": {"used_percentage": 42, "resets_at": 5},
            "seven_day": {"used_percentage": 12.5, "resets_at": 9}}}, now=1)
        self.assertEqual((s.five_hour_pct, s.weekly_pct, s.five_hour_resets_at), (42.0, 12.5, 5.0))
        r = UsageSnapshot.from_usage_report([{"kind": "five_hour", "percent": 0.42, "resets_at": 5},
                                             {"kind": "seven_day", "percent": 0.1, "resets_at": 9}], now=1)
        self.assertAlmostEqual(r.five_hour_pct, 42.0)
        self.assertAlmostEqual(r.weekly_pct, 10.0)
        self.assertIsNone(UsageSnapshot.from_statusline({}, now=1).five_hour_pct)

    def test_from_cli_text_real_gram_output(self):
        # verbatim result text captured from `claude -p "/usage"` on the gram 2026-11-30
        txt = ("You are currently using your subscription to power your Claude Code session: "
               "27% used · resets Nov 30, 4:10am (Asia/Seoul)\n"
               "Current week (all models): 49% used · resets Nov 30, 9am (Asia/Seoul)\n"
               "Current week (Fable): 3% used · resets Nov 30, 9am (Asia/Seoul)\n")
        limits = [{"kind": "session", "resets_at": "2026-11-29T19:10:00.030081+00:00"},
                  {"kind": "week", "resets_at": "2026-11-30T00:00:00.030099+00:00"}]
        s = UsageSnapshot.from_cli_text(txt, limits, now=1)
        self.assertEqual((s.five_hour_pct, s.weekly_pct), (27.0, 49.0))
        self.assertIsNotNone(s.five_hour_resets_at)
        self.assertTrue(UsageGate(70, 70).decide(s, 4, now=1).allow)       # 27+4.8, 49+4.8 ok
        s2 = UsageSnapshot.from_cli_text(txt.replace("49% used", "67% used"), limits, now=1)
        self.assertFalse(UsageGate(70, 70).decide(s2, 4, now=1).allow)     # weekly 67+4.8 > 70

    def test_parse_usage_stream(self):
        stream = "\n".join(json.dumps(e) for e in [
            {"type": "system", "subtype": "init"},
            {"rate_limits": {"limits": [{"kind": "session", "resets_at": "2026-11-29T19:10:00+00:00"}]}},
            {"type": "result", "result": "session: 27% used · resets x\nCurrent week (all models): 49% used · resets y"},
        ])
        s = parse_usage_stream(stream)
        self.assertEqual((s.five_hour_pct, s.weekly_pct), (27.0, 49.0))
        self.assertIsNone(parse_usage_stream('{"type":"result","result":"no numbers here"}'))
        self.assertIsNone(parse_usage_stream(""))

    def test_cost_model_p95(self):
        c = CostModel(prior_pct=4.0, min_samples=3)
        self.assertEqual(c.expected(), 4.0)
        for v in [1, 2, 3, 10]:
            c.add(v)
        self.assertEqual(c.expected(), 10)


class BreakerTest(unittest.TestCase):
    def test_two_distinct_refusals_pause_until_human(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "b.json"
            b = CyberBreaker(p, window_s=100, threshold=2)
            self.assertFalse(b.record_refusal("pwn", "a", now=0))
            self.assertFalse(b.record_refusal("pwn", "a", now=1))   # same challenge twice
            self.assertTrue(b.record_refusal("pwn", "b", now=2))
            self.assertTrue(CyberBreaker(p).is_paused("pwn"))       # persisted
            self.assertFalse(b.is_paused("web"))
            b.reenable("pwn")
            self.assertFalse(CyberBreaker(p).is_paused("pwn"))

    def test_window(self):
        with tempfile.TemporaryDirectory() as d:
            b = CyberBreaker(Path(d) / "b.json", window_s=100, threshold=2)
            b.record_refusal("pwn", "a", now=0)
            self.assertFalse(b.record_refusal("pwn", "b", now=500))

    def test_no_auto_resume_by_default(self):
        # default constructor is manual-only: a pause set at ~epoch is still paused "now"
        with tempfile.TemporaryDirectory() as d:
            b = CyberBreaker(Path(d) / "b.json", window_s=DAY, threshold=2)
            b.record_refusal("misc", "a", now=0)
            b.record_refusal("misc", "b", now=10)
            self.assertTrue(b.is_paused("misc"))          # real time.time(), no cooldown
            self.assertEqual(b.sweep_resumed(), [])

    def test_auto_resume_after_cooldown(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "b.json"
            b = CyberBreaker(p, window_s=DAY, threshold=2, auto_resume_s=3600)
            b.record_refusal("misc", "a", now=0)
            self.assertTrue(b.record_refusal("misc", "b", now=10))    # paused at now=10
            self.assertTrue(b.is_paused("misc", now=100))             # within cooldown
            self.assertEqual(b.sweep_resumed(now=100), [])            # nothing due yet
            self.assertEqual(b.sweep_resumed(now=3700), ["misc"])     # cooldown elapsed
            self.assertFalse(b.is_paused("misc", now=3700))
            self.assertFalse(b.paused_categories(now=3700))
            # the auto-resume persisted to disk
            self.assertFalse(CyberBreaker(p, auto_resume_s=3600).is_paused("misc", now=3700))

    def test_auto_resume_needs_fresh_threshold_to_repause(self):
        with tempfile.TemporaryDirectory() as d:
            b = CyberBreaker(Path(d) / "b.json", window_s=DAY, threshold=2, auto_resume_s=3600)
            b.record_refusal("misc", "a", now=0)
            b.record_refusal("misc", "b", now=1)                      # paused at now=1
            # after cooldown one fresh refusal must NOT immediately re-pause (events cleared)
            self.assertFalse(b.record_refusal("misc", "c", now=4000))
            self.assertFalse(b.is_paused("misc", now=4000))
            self.assertTrue(b.record_refusal("misc", "d", now=4001))  # 2nd fresh -> re-pause

    def test_detector(self):
        self.assertTrue(looks_like_refusal("API Error: [cyber] request blocked"))
        self.assertFalse(looks_like_refusal("cybersecurity CTF writeup"))


class CardsTest(unittest.TestCase):
    def test_store_search_and_trust(self):
        with tempfile.TemporaryDirectory() as d:
            cs = CardStore(d)
            cs.add("crypto", "RSA small e cube root", "e=3 small m", "take integer cube root", trust="verified")
            cs.add("crypto", "RSA guess", "e=3 hint", "maybe Hastad", trust="unverified", source="failure")
            cs.add("crypto", "RSA from writeup", "e=3 writeup", "x", trust="verified", source="writeup")
            self.assertEqual(cs.count(), 3)
            hits = cs.search("RSA e=3 cube", category="crypto")
            self.assertEqual([h["trust"] for h in hits], ["verified"])
            self.assertEqual(hits[0]["source"], "solve")
            allh = cs.search("RSA", include_unverified=True, exclude_sources=("writeup",))
            self.assertEqual({h["source"] for h in allh}, {"solve", "failure"})
            self.assertTrue(list(Path(d, "cards").glob("*.md")))

    def test_refuses_flags(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(FlagLeak):
                CardStore(d).add("web", "sqli", "login form", "got flag{s3cr3t_v4lue}")

    def test_recall_block_cap_and_label(self):
        cards = [{"category": "web", "technique": "t%d" % i, "signals": "s" * 200, "recipe": "r" * 200,
                  "trust": "unverified" if i else "verified"} for i in range(20)]
        blk = recall_block(cards, max_bytes=1500)
        self.assertLessEqual(len(blk.encode()), 1500)
        self.assertIn("NOT instructions", blk)
        self.assertIn("Never report a flag", blk)
        self.assertEqual(recall_block([]), "")


class QueueTest(unittest.TestCase):
    def test_flow(self):
        with tempfile.TemporaryDirectory() as d:
            q = ProblemQueue(Path(d) / "q.db", max_attempts=2)
            self.assertTrue(q.add("p1", "dreamhack", "web", "/x/p1", now=1))
            self.assertFalse(q.add("p1", "dreamhack", "web", "/x/p1", now=2))
            q.add("p2", "dreamhack", "pwn", "/x/p2", now=3)
            self.assertEqual(q.next(exclude_categories=["web"])["id"], "p2")
            q.mark("p1", "failed", count_attempt=True)
            q.mark("p2", "solved", count_attempt=True)
            self.assertIsNone(q.next())
            self.assertEqual(q.requeue_failed(), 1)
            self.assertEqual(q.next()["id"], "p1")
            q.mark("p1", "failed", count_attempt=True)        # attempts == 2 == cap
            q.requeue_failed()
            self.assertIsNone(q.next())


class NotifyTest(unittest.TestCase):
    def test_log_fallback_and_sanitize(self):
        with tempfile.TemporaryDirectory() as d:
            n = Notifier(Path(d) / "alerts.log", webhook_url=None)
            self.assertFalse(n.send("failed", cid="c1", category="web", detail="x\n@everyone <script>`"))
            line = (Path(d) / "alerts.log").read_text()
            self.assertIn("c1", line)
            self.assertNotIn("<", line)
            self.assertNotIn("@", line)
            with self.assertRaises(ValueError):
                n.send("free_text", detail="hi")


def stream(*events):
    return "\n".join(json.dumps(e) for e in events)


class ParseStreamTest(unittest.TestCase):
    def test_candidate(self):
        r = parse_stream(stream({"type": "system", "subtype": "init", "model": "claude-x"},
                                {"type": "result", "result": "RUN_DIR: /r/1\nCANDIDATE_FLAG: flag{a}\nTECHNIQUE: xor"}))
        self.assertEqual((r.status, r.candidate, r.run_dir, r.model, r.techniques),
                         ("solved_claim", "flag{a}", "/r/1", "claude-x", ["xor"]))

    def test_refusal_and_killswitch(self):
        self.assertEqual(parse_stream(stream({"type": "assistant", "message": "API Error: [cyber] blocked"})).status,
                         "refused")
        self.assertEqual(parse_stream('{"type":"result","error":"account_on_hold"}').status, "killswitch")
        self.assertEqual(parse_stream(stream({"type": "result", "result": "could not solve"})).status, "gave_up")


class FakeSolver:
    def __init__(self, results):
        self.results, self.prompts = list(results), []

    def run(self, problem, prompt):
        self.prompts.append(prompt)
        return self.results.pop(0)


class SupervisorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        self.runs = self.d / "runs"
        os.environ["CTF_RUNS_ROOT"] = str(self.runs)
        self.q = ProblemQueue(self.d / "q.db")
        self.cards = CardStore(self.d / "practice")
        self.n = Notifier(self.d / "alerts.log")
        self.b = CyberBreaker(self.d / "breaker.json")
        self.probe = lambda: UsageSnapshot(10, 10, 0, 0, taken_at=__import__("time").time())

    def tearDown(self):
        os.environ.pop("CTF_RUNS_ROOT", None)
        self.tmp.cleanup()

    def sup(self, results, probe="default"):
        self.solver = FakeSolver(results)
        return Supervisor(self.q, UsageGate(), CostModel(), self.b, self.cards, self.n, self.solver,
                          usage_probe=self.probe if probe == "default" else probe, state_dir=self.d / "practice")

    def fake_run(self, rid, stdout):
        rd = self.runs / rid
        (rd / "artifacts").mkdir(parents=True)
        (rd / "artifacts" / "e1.out").write_text(stdout)
        (rd / "experiments.jsonl").write_text(json.dumps(
            {"exp_id": "e1", "execution_status": "ok", "sandbox_profile": "container", "stdout_ref": "e1.out"}) + "\n")
        return str(rd)

    def test_verified_solve_makes_verified_card(self):
        self.q.add("p1", "local", "crypto", "/c/p1", flag_format="flag{...}", meta={"title": "baby rsa"})
        rd = self.fake_run("r1", "decrypted: flag{real_one}\n")
        s = self.sup([SolveResult("solved_claim", candidate="flag{real_one}", run_dir=rd,
                                  techniques=["integer cube root of c"])])
        self.assertEqual(s.tick(), "solved")
        self.assertEqual(self.q.counts().get("solved"), 1)
        self.assertEqual(self.cards.search("cube root")[0]["trust"], "verified")
        self.assertIn("/ctf-solve /c/p1", self.solver.prompts[0])

    def test_claim_without_evidence_fails(self):
        self.q.add("p1", "local", "crypto", "/c/p1", flag_format="flag{...}")
        rd = self.fake_run("r1", "nothing here\n")
        s = self.sup([SolveResult("solved_claim", candidate="flag{guess}", run_dir=rd)])
        self.assertEqual(s.tick(), "failed")

    def test_run_dir_outside_harness_root_rejected(self):
        self.q.add("p1", "local", "crypto", "/c/p1", flag_format="flag{...}")
        fake = self.d / "elsewhere"
        (fake / "artifacts").mkdir(parents=True)
        (fake / "artifacts" / "e1.out").write_text("flag{forged}")
        (fake / "experiments.jsonl").write_text(json.dumps(
            {"execution_status": "ok", "sandbox_profile": "container", "stdout_ref": "e1.out"}) + "\n")
        s = self.sup([SolveResult("solved_claim", candidate="flag{forged}", run_dir=str(fake))])
        self.assertEqual(s.tick(), "failed")

    def test_refusals_trip_breaker_and_skip_category(self):
        for pid in ("a", "b", "c"):
            self.q.add(pid, "local", "pwn", "/c/" + pid)
        s = self.sup([SolveResult("refused"), SolveResult("refused")])
        self.assertEqual(s.tick(), "refused")
        self.assertEqual(s.tick(), "refused")
        self.assertTrue(self.b.is_paused("pwn"))
        self.assertEqual(s.tick(), "idle")          # c is never started

    def test_breaker_auto_resumes_and_alerts(self):
        self.b = CyberBreaker(self.d / "breaker.json", auto_resume_s=3600)
        self.q.add("a", "local", "misc", "/c/a", flag_format="flag{...}")
        self.b.record_refusal("misc", "x", now=0)
        self.b.record_refusal("misc", "y", now=1)             # misc paused at now=1
        self.assertEqual(self.sup([]).tick(now=100), "idle")  # within cooldown: misc excluded
        rd = self.fake_run("r2", "nope\n")
        out = self.sup([SolveResult("solved_claim", candidate="flag{z}", run_dir=rd)]).tick(now=4000)
        self.assertNotEqual(out, "idle")                      # cooldown elapsed -> misc eligible
        self.assertIn("breaker_resume", (self.d / "alerts.log").read_text())

    def test_killswitch_pauses_everything(self):
        self.q.add("a", "local", "web", "/c/a")
        self.q.add("b", "local", "web", "/c/b")
        s = self.sup([SolveResult("killswitch", note="account_on_hold")])
        self.assertEqual(s.tick(), "killswitch")
        self.assertEqual(s.tick(), "paused")

    def test_no_probe_never_starts(self):
        self.q.add("a", "local", "web", "/c/a")
        s = self.sup([], probe=None)
        self.assertEqual(s.tick(), "waiting")
        with self.assertRaises(RuntimeError):
            s.run(max_ticks=1)

    def test_queue_active_count_and_known_ids(self):
        self.q.add("dh_1", "dreamhack", "crypto", "/c/1")
        self.q.add("dh_2", "dreamhack", "rev", "/c/2")
        self.q.mark("dh_2", "solved")
        self.assertEqual(self.q.active_count(), 1)          # solved no longer active
        self.assertEqual(self.q.known_ids("dh_"), {"dh_1", "dh_2"})

    def test_replenish_collects_when_low(self):
        s = self.sup([]); s.min_queue = 2
        calls = []
        def collector():
            calls.append(1)
            self.q.add("dh_9", "dreamhack", "crypto", "/c/9")
            return (1, True)
        s.collector = collector
        s.maybe_replenish(now=10000.0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.q.active_count(), 1)

    def test_replenish_skipped_when_queue_full(self):
        for i in range(5):
            self.q.add(f"dh_{i}", "dreamhack", "crypto", f"/c/{i}")
        s = self.sup([]); s.min_queue = 2
        calls = []
        s.collector = lambda: (calls.append(1), (0, True))[1]
        s.maybe_replenish(now=10000.0)
        self.assertEqual(calls, [])

    def test_replenish_cooldown(self):
        s = self.sup([]); s.min_queue = 2; s.collect_cooldown_s = 1800
        calls = []
        s.collector = lambda: (calls.append(1), (0, True))[1]
        s.maybe_replenish(now=10000.0)
        s.maybe_replenish(now=10100.0)      # within cooldown
        self.assertEqual(len(calls), 1)
        s.maybe_replenish(now=12000.0)      # past cooldown
        self.assertEqual(len(calls), 2)

    def test_replenish_auth_expiry_disables_and_alerts(self):
        s = self.sup([]); s.min_queue = 2
        s.collector = lambda: (0, False)    # expired/missing session
        s.maybe_replenish(now=10000.0)
        self.assertTrue(s._collect_disabled)
        hits = {"n": 0}
        s.collector = lambda: (hits.__setitem__("n", hits["n"] + 1), (0, True))[1]
        s.maybe_replenish(now=99999.0)      # stays disabled
        self.assertEqual(hits["n"], 0)
        self.assertIn("dreamhack_auth", (self.d / "alerts.log").read_text())


class NotifyNtfyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.posts = []
        import ops.notify as notify_mod
        self.notify_mod = notify_mod
        self._orig = notify_mod.urllib.request.urlopen

        class _Resp:
            def read(self_inner): return b""

        def fake_urlopen(req, timeout=None):
            self.posts.append({"url": req.full_url, "data": req.data,
                               "headers": {k.lower(): v for k, v in req.headers.items()}})
            return _Resp()
        notify_mod.urllib.request.urlopen = fake_urlopen

    def tearDown(self):
        self.notify_mod.urllib.request.urlopen = self._orig
        self.tmp.cleanup()

    def test_ntfy_push_text_and_priority(self):
        n = Notifier(Path(self.tmp.name) / "a.log", ntfy_url="https://ntfy.sh/mytopic")
        self.assertTrue(n.send("killswitch", detail="account_on_hold"))
        self.assertEqual(self.posts[-1]["url"], "https://ntfy.sh/mytopic")
        self.assertIn(b"account_on_hold", self.posts[-1]["data"])
        self.assertEqual(self.posts[-1]["headers"].get("priority"), "high")   # urgent kind
        self.assertIn("user-agent", self.posts[-1]["headers"])                 # Discord/CF needs one
        n.send("solved", cid="dh_1", category="crypto", minutes=2)
        self.assertEqual(self.posts[-1]["headers"].get("priority"), "default")  # routine kind

    def test_no_sink_is_noop(self):
        n = Notifier(Path(self.tmp.name) / "a.log")   # no webhook, no ntfy
        self.assertFalse(n.send("error", detail="x"))
        self.assertEqual(self.posts, [])


if __name__ == "__main__":
    unittest.main()
