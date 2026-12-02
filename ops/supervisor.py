"""Practice-lane supervisor: one challenge = one `claude -p` solver process.

The supervisor is plain Python (no LLM): it picks a problem, checks the usage gate and
the cyber breaker, launches ONE solver process with a recall block of past experience,
then re-verifies the outcome itself from the harness logs (it never trusts the solver's
own claim), records an experience card, and writes a heartbeat. Secrets (webhook, git
credentials) live only here; the solver gets none of them.

Phase-1 note: which usage signal is readable from an unattended worker, the exact solver
permission set, and the per-challenge cost are measured on the gram first (see
docs/GRAM_SETUP.md step 8). Until then `run()` refuses to start without a usage probe.
"""
import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional

from ops import breaker as breaker_mod
from ops.cards import recall_block
from solver import contest_evidence
from orchestrator import triage

PROJECT_ROOT = Path(__file__).resolve().parents[1]
KILL_PATTERNS = [re.compile(p, re.I) for p in (
    r"account_on_hold", r"oauth_org_not_allowed", r"billing_error", r"authentication_error",
    r"invalid api key", r"credit balance", r"account (has been )?(suspended|disabled)")]


@dataclass
class SolveResult:
    status: str                       # solved_claim | gave_up | refused | killswitch | timeout | error
    candidate: str = ""
    run_dir: str = ""
    model: str = ""
    note: str = ""
    minutes: float = 0.0
    techniques: List[str] = field(default_factory=list)


def evidence_texts(run_dir, max_bytes=200_000):
    """stdout of real container executions recorded by the category harness."""
    rd = Path(run_dir)
    out, total = [], 0
    exp = rd / "experiments.jsonl"
    if not exp.exists():
        return out
    for line in exp.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("sandbox_profile") != "container" or rec.get("execution_status") not in ("ok", "error", "timeout"):
            continue
        ref = rec.get("stdout_ref")
        p = rd / "artifacts" / Path(ref).name if ref else None
        if p and p.exists():
            t = p.read_text(errors="replace")[:20_000]
            out.append(t)
            total += len(t)
            if total > max_bytes:
                break
    return out


def runs_root_for_judge():
    """Where category harnesses write store/runs/<run_id>/ (overridable for tests)."""
    return os.environ.get("CTF_RUNS_ROOT", str(PROJECT_ROOT / "store" / "runs"))


def judge(candidate, flag_format, run_dir):
    """Supervisor-side verification: format + the flag printed by a real execution."""
    if not candidate or not run_dir or triage.is_decoy(candidate, evidence_refs=["run"]):
        return contest_evidence.CANDIDATE_UNVERIFIED
    # evidence must come from a harness run dir, not from a path the solver made up
    runs_root = Path(runs_root_for_judge()).resolve()
    if runs_root not in Path(run_dir).resolve().parents:
        return contest_evidence.CANDIDATE_UNVERIFIED
    return contest_evidence.classify(candidate, flag_format or None, evidence_texts(run_dir))["verdict"]


class ClaudeCLISolver:
    """Runs `claude -p` (subscription login, never --bare) for one challenge."""

    def __init__(self, model="", allowed_tools=None, wall_s=2 * 3600, workdir_root=None,
                 extra_args=None):
        self.model = model
        self.allowed_tools = allowed_tools or []
        self.wall_s = wall_s
        self.workdir_root = Path(workdir_root or PROJECT_ROOT / "store" / "practice" / "work")
        self.extra_args = extra_args or []

    def argv(self, prompt):
        # --strict-mcp-config: ignore the host's global connectors (Gmail/Notion/Drive/...).
        # The solver needs none of them, and excluding them is both a security boundary and
        # what keeps headless init from stalling on cloud MCP handshakes.
        a = ["claude", "-p", prompt, "--output-format", "stream-json", "--verbose",
             "--strict-mcp-config", "--permission-mode", "dontAsk", "--permission-prompts", "none"]
        if self.allowed_tools:
            a += ["--allowedTools", ",".join(self.allowed_tools)]
        if self.model:
            a += ["--model", self.model]
        return a + self.extra_args

    @staticmethod
    def env():
        env = {k: v for k, v in os.environ.items()
               if k not in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "DISCORD_WEBHOOK_URL")}
        env["BASH_DEFAULT_TIMEOUT_MS"] = str(10 * 60 * 1000)
        return env

    def run(self, problem, prompt):
        cwd = self.workdir_root / problem["id"]
        cwd.mkdir(parents=True, exist_ok=True)       # clean dir: no .claude/ or .mcp.json
        log = cwd / "solver.stream.jsonl"
        start = time.time()
        res = SolveResult("error")
        try:
            with log.open("w", encoding="utf-8") as fh:
                proc = subprocess.run(self.argv(prompt), cwd=cwd, env=self.env(), stdout=fh,
                                      stderr=subprocess.STDOUT, timeout=self.wall_s, text=True)
            res = parse_stream(log.read_text(encoding="utf-8", errors="replace"))
            if proc.returncode != 0 and res.status == "gave_up" and not res.note:
                res.note = f"exit {proc.returncode}"
        except subprocess.TimeoutExpired:
            res = parse_stream(log.read_text(encoding="utf-8", errors="replace"))
            if res.status not in ("killswitch", "refused"):
                res.status, res.note = "timeout", "wall-clock cap reached"
        res.minutes = round((time.time() - start) / 60, 1)
        return res


CAND_RE = re.compile(r"CANDIDATE_FLAG:\s*(\S+)")
RUNDIR_RE = re.compile(r"RUN_DIR:\s*(\S+)")
TECH_RE = re.compile(r"TECHNIQUE:\s*(.+)")


def parse_stream(text):
    """Read the solver's stream-json transcript; never executes anything from it."""
    res = SolveResult("gave_up")
    for line in text.splitlines():
        if any(p.search(line) for p in KILL_PATTERNS):
            res.status, res.note = "killswitch", _short(line)
            return res
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "system" and ev.get("subtype") == "init":
            res.model = ev.get("model", "")
        blob = json.dumps(ev, ensure_ascii=False)
        if breaker_mod.looks_like_refusal(blob):
            res.status, res.note = "refused", "cyber refusal"
            return res
        if ev.get("type") == "result":
            final = str(ev.get("result", ""))
            m = CAND_RE.search(final)
            if m:
                res.status, res.candidate = "solved_claim", m.group(1)
            r = RUNDIR_RE.search(final)
            if r:
                res.run_dir = r.group(1)
            res.techniques = [t.strip() for t in TECH_RE.findall(final)][:5]
            if ev.get("is_error"):
                res.note = _short(final)
    return res


def _short(s, n=160):
    return re.sub(r"\s+", " ", str(s))[:n]


def build_prompt(problem, recall):
    return (
        f"/ctf-solve {problem['path']}\n\n"
        "Unattended PRACTICE lane (CLAUDE.md 'Practice lane'). Solve this one challenge alone, "
        "no sub-agents. Run every experiment through the category sandbox harness. "
        f"Flag format: {problem.get('flag_format') or 'unknown'}. "
        f"Target (only this host may be contacted): {problem.get('target') or 'none (offline files)'}.\n"
        "Finish with these lines exactly:\n"
        "RUN_DIR: <harness run dir>\nCANDIDATE_FLAG: <flag, only if a sandbox execution printed it>\n"
        "TECHNIQUE: <one line per technique that worked or that you ruled out>\n"
        "If you cannot solve it, omit CANDIDATE_FLAG and say why in one line."
        + recall)


class Supervisor:
    def __init__(self, queue, gate, cost_model, breaker, cards, notifier, solver,
                 usage_probe: Optional[Callable] = None, state_dir=None, concurrency=1,
                 collector: Optional[Callable] = None, min_queue=4, collect_cooldown_s=1800,
                 oracle: Optional[Callable] = None):
        self.queue, self.gate, self.cost = queue, gate, cost_model
        self.breaker, self.cards, self.notify, self.solver = breaker, cards, notifier, solver
        self.usage_probe, self.concurrency = usage_probe, concurrency
        # Lever 1 (opt-in, off unless wired): oracle(problem, candidate) -> True|False|None,
        # a second-chance verification against the wargame's own scorer when sandbox
        # evidence can't self-confirm a produced candidate. None = behave exactly as before.
        self.oracle = oracle
        self.state_dir = Path(state_dir or PROJECT_ROOT / "store" / "practice")
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.pause_file = self.state_dir / "PAUSE"
        self._last_wait = None
        # auto-replenish: keep the queue fed so the solver never idles for lack of work.
        # collector() -> (added:int, auth_ok:bool); auth_ok False means the session expired.
        self.collector = collector
        self.min_queue, self.collect_cooldown_s = min_queue, collect_cooldown_s
        self._last_collect = 0.0
        self._collect_disabled = False

    def maybe_replenish(self, now):
        """Top up the queue from the collector when it runs low. Runs independently of the
        usage gate (collection spends no model usage), so the queue is full when usage resets."""
        if not self.collector or self._collect_disabled:
            return
        if self.queue.active_count(exclude_categories=self.breaker.paused_categories(now)) >= self.min_queue:
            return
        if now - self._last_collect < self.collect_cooldown_s:
            return
        self._last_collect = now
        self.heartbeat("collecting")
        try:
            added, auth_ok = self.collector()
        except Exception as e:                       # a transient collect error never kills the loop
            self.notify.send("error", detail=f"collect: {type(e).__name__}: {e}")
            return
        if not auth_ok:                              # expired/missing session: stop trying, alert once
            self._collect_disabled = True
            self.notify.send("dreamhack_auth")
            return
        if added:
            self.notify.send("collected", detail=added, source="dreamhack")

    def heartbeat(self, status):
        (self.state_dir / "heartbeat.json").write_text(json.dumps({"ts": time.time(), "status": status}))

    def tick(self, now=None):
        now = time.time() if now is None else now
        if self.pause_file.exists():
            self.heartbeat("paused"); return "paused"
        for cat in self.breaker.sweep_resumed(now):   # auto-lift elapsed cyber pauses
            self.notify.send("breaker_resume", category=cat)
        self.maybe_replenish(now)   # keep the queue fed (no model usage; before the gate)
        problem = self.queue.next(exclude_categories=self.breaker.paused_categories(now))
        if not problem:
            self.heartbeat("idle"); return "idle"
        snap = self.usage_probe() if self.usage_probe else None
        decision = self.gate.decide(snap, self.cost.expected(), self.concurrency, now)
        if not decision.allow:
            if decision.reason != self._last_wait:
                self.notify.send("waiting", detail=decision.reason)
                self._last_wait = decision.reason
            self.heartbeat("waiting"); return "waiting"
        if self._last_wait:
            self.notify.send("resumed", detail=decision.reason)
            self._last_wait = None

        self.queue.mark(problem["id"], "running", count_attempt=True)
        self.heartbeat("solving")
        hits = self.cards.search(" ".join([problem["category"], problem.get("meta", {}).get("title", ""),
                                           problem.get("meta", {}).get("description", "")]),
                                 k=5, category=problem["category"], exclude_sources=("writeup",))
        res = self.solver.run(problem, build_prompt(problem, recall_block(hits)))
        after = self.usage_probe() if self.usage_probe else None
        if snap and after and snap.five_hour_pct is not None and after.five_hour_pct is not None \
                and after.five_hour_pct >= snap.five_hour_pct:
            self.cost.add(after.five_hour_pct - snap.five_hour_pct)
        return self._record(problem, res)

    def _record(self, problem, res):
        pid, cat = problem["id"], problem["category"]
        if res.status == "killswitch":
            self.pause_file.write_text(f"killswitch: {res.note}\n")
            self.queue.mark(pid, "error", res.note)
            self.notify.send("killswitch", detail=res.note)
            return "killswitch"
        if res.status == "refused":
            self.queue.mark(pid, "refused", "cyber refusal")
            self._diagnose(pid, "refused", "cyber refusal")
            if self.breaker.record_refusal(cat, pid):
                self.notify.send("breaker", category=cat)
            return "refused"
        verdict = judge(res.candidate, problem.get("flag_format"), res.run_dir) if res.candidate else None
        if verdict == contest_evidence.VERIFIED:
            self.queue.mark(pid, "solved", f"{res.minutes} min")
            self._card_each(cat, pid, problem, res.techniques[:3], "verified", "solve", res.model)
            self.notify.send("solved", cid=pid, category=cat, minutes=res.minutes)
            return "solved"
        # Lever 1 (opt-in): sandbox evidence couldn't self-verify a produced candidate —
        # confirm it once against the wargame's own scorer (SubmitGate-guarded). A DH
        # "correct" is ground truth, so it counts as a verified solve + a verified card.
        if res.candidate and self.oracle:
            try:
                confirmed = self.oracle(problem, res.candidate)
            except Exception as e:                       # oracle must never break a tick
                confirmed, _ = None, self.notify.send("error", detail=f"oracle: {type(e).__name__}")
            if confirmed:
                self.queue.mark(pid, "solved", f"{res.minutes} min (oracle)")
                self._card_each(cat, pid, problem, res.techniques[:3], "verified", "solve", res.model)
                self.notify.send("solved", cid=pid, category=cat, minutes=res.minutes)
                return "solved"
        note = res.note or ("candidate not backed by a sandbox execution" if res.candidate else res.status)
        self.queue.mark(pid, "failed", note)
        self._card_each(cat, pid, problem, res.techniques[:2], "unverified", "failure", res.model)
        self._diagnose(pid, "failed", note)
        self.notify.send("failed", cid=pid, category=cat, detail=note)
        return "failed"

    def _diagnose(self, pid, status, note):
        """Log-only failure diagnosis (read-only; classifies WHY it failed and surfaces
        tool/harness gaps for a human). Reuses growth.diagnoser; never breaks a tick."""
        try:
            from ops import failure_diagnose as fd
            root = getattr(self.solver, "workdir_root", self.state_dir / "work")
            fd.log_one(pid, status, note, Path(root) / pid / "solver.stream.jsonl",
                       out_dir=self.state_dir / "diagnosis")
        except Exception:
            pass

    def _card_each(self, cat, pid, problem, techniques, trust, source, model):
        """Record one card per technique; never let a bad/leaky line fail the tick."""
        title = problem.get("meta", {}).get("title", pid)
        for t in techniques:
            try:
                self.cards.add(cat, t[:120], title, t, trust=trust, source=source,
                               challenge_ref=pid, model=model)
            except Exception:  # e.g. FlagLeak: a technique line echoed the flag — just skip it
                continue

    def run(self, poll_s=60, max_ticks=None):
        if self.usage_probe is None:
            raise RuntimeError("no usage probe configured — the gate would be blind (fail-closed)")
        self.notify.send("started", detail=f"concurrency {self.concurrency}")
        n = 0
        while max_ticks is None or n < max_ticks:
            n += 1
            try:
                st = self.tick()
            except Exception as e:
                self.notify.send("error", detail=f"{type(e).__name__}: {e}")
                st = "error"
            if st in ("idle", "waiting", "paused", "error"):
                time.sleep(poll_s)
