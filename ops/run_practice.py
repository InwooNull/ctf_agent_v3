#!/usr/bin/env python3
"""Single entry point for the unattended practice lane.

    python3 -m ops.run_practice            # run the loop (gate + solve + grow)
    python3 -m ops.run_practice --once     # one tick (for a supervised trial)
    python3 -m ops.run_practice --status   # print queue + usage + breaker state

Wires the existing framework pieces together; adds no solver and edits no
governance file. Reads config/practice.env (gitignored) for the Discord webhook
and any overrides. The usage signal is the live `claude -p "/usage"` probe, which
is confirmed working unattended on the gram; if it cannot be read, the gate fails
closed and nothing starts. Self-modification stays OFF here — this loop only
collects, solves, verifies, and records experience cards.
"""
import argparse
import os
from pathlib import Path

from connector import dreamhack_client as dreamhack
from ops import dh_oracle
from ops.breaker import CyberBreaker
from ops.cards import CardStore
from ops.notify import Notifier, ntfy_from_env, webhook_from_env
from ops.problems import ProblemQueue
from ops.supervisor import ClaudeCLISolver, Supervisor
from ops.usage_gate import CostModel, UsageGate
from ops.usage_probe import probe_usage

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / "store" / "practice"
SOLVER_TOOLS = ["Bash", "BashOutput", "Read", "Write", "Edit", "Glob", "Grep", "Agent", "Skill", "TodoWrite"]

# Auto-collect (replenish) config — overridable via env OR config/practice.env.
# The live service has no systemd EnvironmentFile, so os.environ alone never carries
# these; _env_flag reads practice.env directly (os.environ still wins when set), the
# same way the cookie / webhook / DH_ORACLE flags are read.
def _cfg(key, default=""):
    return dh_oracle._env_flag(ROOT, key) or default

DH_CATEGORIES = tuple(c.strip() for c in _cfg("DREAMHACK_CATEGORIES", "crypto,misc,rev").split(",") if c.strip())
DH_MAX_TIER = int(_cfg("DREAMHACK_MAX_TIER", "6"))
DH_BATCH = int(_cfg("DREAMHACK_BATCH", "12"))
DH_INBOX = _cfg("DREAMHACK_INBOX") or str(ROOT.parent / "ctf_inbox")


def _autoresume_s():
    """Cyber-pause auto-resume cooldown, in seconds. Default 2h so the unattended lane
    never strands on one repeatedly-refused category (the usage gate stays the real budget
    backstop). Override with CYBER_AUTORESUME_H in config/practice.env; 0 or a non-positive
    value restores manual-only re-enable."""
    raw = dh_oracle._env_flag(ROOT, "CYBER_AUTORESUME_H")
    try:
        hours = float(raw) if raw else 2.0
    except ValueError:
        hours = 2.0
    return hours * 3600 if hours > 0 else None


def _dreamhack_collector(queue):
    """Closure the supervisor calls when the queue is low. Returns (added, auth_ok).
    No cookie / expired session -> (0, False) so auto-collect pauses with one alert."""
    def collect_once():
        cookie = dreamhack._cookie_from_env(ROOT)
        if not cookie:
            return (0, False)
        try:
            added, _ = dreamhack.collect(queue, categories=DH_CATEGORIES, limit=DH_BATCH,
                                         max_tier=DH_MAX_TIER, out_root=DH_INBOX, cookie=cookie,
                                         log=lambda *a: None)
            return (added, True)
        except dreamhack.AuthError:
            return (0, False)
    return collect_once


def build(cap=70.0):
    STATE.mkdir(parents=True, exist_ok=True)
    queue = ProblemQueue(STATE / "problems.db")
    queue.reset_running()   # recover challenges a prior killed run left mid-solve
    gate = UsageGate(cap_5h=cap, cap_weekly=cap)
    cost = CostModel(prior_pct=4.0)
    breaker = CyberBreaker(STATE / "breaker.json", auto_resume_s=_autoresume_s())
    cards = CardStore(STATE / "cards_store")
    notifier = Notifier(STATE / "alerts.log", webhook_url=webhook_from_env(ROOT),
                        ntfy_url=ntfy_from_env(ROOT))
    solver = ClaudeCLISolver(model=os.environ.get("PRACTICE_MODEL", ""),
                             allowed_tools=SOLVER_TOOLS, wall_s=2 * 3600)
    # Wire auto-collect only when a Dreamhack cookie is configured (else leave it off).
    collector = _dreamhack_collector(queue) if dreamhack._cookie_from_env(ROOT) else None
    oracle = dh_oracle.build(ROOT)   # Lever 1: None unless DH_ORACLE=1 (off by default)
    sup = Supervisor(queue, gate, cost, breaker, cards, notifier, solver,
                     usage_probe=probe_usage, state_dir=STATE, collector=collector, oracle=oracle)
    return sup, queue, breaker


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true", help="run a single tick and exit")
    ap.add_argument("--status", action="store_true", help="print state and exit")
    ap.add_argument("--cap", type=float, default=70.0, help="usage cap %% (5h and weekly)")
    ap.add_argument("--poll", type=float, default=60.0)
    args = ap.parse_args(argv)
    sup, queue, breaker = build(args.cap)

    if args.status:
        snap = probe_usage()
        print("queue:", queue.counts())
        print("usage:", None if snap is None else
              f"5h {snap.five_hour_pct}% / weekly {snap.weekly_pct}% (cap {args.cap}%)")
        print("paused categories:", breaker.paused_categories())
        print("cyber auto-resume:", f"{breaker.auto_resume_s / 3600:.1f}h cooldown"
              if breaker.auto_resume_s else "off (manual re-enable)")
        print("cards:", sup.cards.count())
        print("dh_oracle:", "ON" if sup.oracle else "OFF (Lever 1; set DH_ORACLE=1 to enable)")
        return 0
    if args.once:
        print("tick ->", sup.tick())
        return 0
    sup.run(poll_s=args.poll)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
