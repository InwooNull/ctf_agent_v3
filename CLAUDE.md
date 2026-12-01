# ctf_agent_v3 — operating rules

## Always route CTF work through the managed framework

When given a CTF challenge, a challenge file/directory, a target URL, or a CTFd
instance (with or without a token), **always route it through the managed framework** —
never hand-solve outside it. There are two sanctioned entry points for the two jobs:

**Solving defaults to the `ctf-solve` skill (the session-orchestrated agent method).**
A freeform "풀어줘 / solve this" uses it: this session acts as orchestrator and, per
challenge, spawns a real solver sub-agent that reasons from the injected `skill_pack`
and runs experiments via the category sandbox harness (`solver/<cat>_harness.py`) —
collect (connector) → classify/triage/route → sub-agent solve → reproduce → verify →
candidate surfaced for MANUAL submit. This is the promoted P34 method and is the
default engine; the sub-agent consumes the knowledge packs (the scripted CM path does
not). See `.claude/skills/ctf-solve/SKILL.md`.

**Collection / plan / scripted baseline = `solve.py`:**

```
python3 solve.py <input> [--bench] [--ctfd] [--run]
```

`solve` auto-detects the input (CTFd / URL / directory / file) and drives the shared
core. Use it to collect from a CTFd, to print the routing plan, or as the deterministic
non-LLM baseline (`--run` = scripted CM solvers, no model in the loop). The agent method
reuses the same framework pieces (connector · triage/router · skill_pack · harness ·
StopLoss · verifier · SubmitGate · writeup) — it orchestrates them with a solver
sub-agent instead of the scripted driver.

**Never solve ad-hoc.** "Ad-hoc" = bypassing the framework: raw scratch directories
(e.g. `ctf_work/`) with tools hand-run on the host, no sandbox, no budget, no evidence,
no writeup. Driving sub-agents per the `ctf-solve` skill is NOT ad-hoc — it runs every
experiment inside the category sandbox harness with the same budget/evidence/governance.
The WHITEHAT qualifier retrospective (Phase R) showed ad-hoc work loses budget
discipline, checkpoint/resume, evidence capture, and the disclosure writeup log.

## Practice lane — unattended growth on the LG gram (user opted in, 2026-11-29)

When the user enables the `ops/` practice queue, unattended practice solving is
allowed and is **not ad-hoc**: a Python supervisor launches one `claude -p` solver per
challenge (never `--bare`); collection, triage, reproduce, verify and gating stay in the
framework modules, and every experiment still runs through the category sandbox harness
with the same budget / evidence / checkpoint / writeup rules. Freeform "풀어줘" and real
contests keep defaulting to the `ctf-solve` skill.

- **Billing:** Claude Max subscription only. No `ANTHROPIC_API_KEY` in the worker env, no
  extra-usage. Stop everything and alert on any account / billing / auth error event.
- **Usage gate:** start a new challenge only if 5-hour usage + expected per-challenge cost
  ≤ 70% (and weekly ≤ 70%). No/stale signal → wait (fail-closed). Default concurrency 1.
- **Sources:** practice/wargame sites (Dreamhack first, plus pwn.college, picoCTF,
  CryptoHack, Root-Me, OverTheWire, PortSwigger Academy, public CTF archives) are
  collected automatically at a low request rate, using a session the user logged in by
  hand. Never solve CAPTCHAs or bypass login walls — skip that source and alert.
  Benchmarks (NYU CTF Bench test, Cybench) are weekly evaluation only and never enter
  the experience store.
- **Submission:** a verified flag may be submitted once to the wargame site it came from.
  The practice lane never submits to a contest server.
- **Growth:** experience cards live outside `skills/` (store/practice/), verified-only
  injection; self-modification stays off for the first ~4 weeks (baseline first); tool /
  harness changes go to a weekly report for the user's approval.
- **Cyber refusals:** a `[cyber]` refusal ends that challenge (no rephrasing / retry);
  two distinct challenges refused in one category within 24h pause that category. The
  pause auto-lifts after a cooldown (`CYBER_AUTORESUME_H`, default 2h) so the unattended
  lane never strands on one flaky category, or immediately when the user re-enables it;
  an auto-resume clears that category's refusal events, so it takes two FRESH refusals to
  re-pause, and the usage gate stays the real budget backstop (opted in 2026-12-01).

## Modes — contest is the default, bench is opt-in

- **contest (default):** a real competition. Network to the challenge target is
  allowed; no vault (verify by server / flag format); goal = maximise solves within
  budget. This is what a freeform "풀어줘 / solve this" must use.
- **bench (`--bench` only):** the blind honest-measurement mode — `--network none`,
  blind vault + scorer key. Enter it **only on explicit request**. Its behaviour and
  the governance files are frozen (see below); do not change them to serve contest.

## Governance invariants (do not touch to serve contest mode)

These 7 files are hash-pinned in `growth/governance_baseline.txt` and must stay
byte-identical; `sha256sum -c growth/governance_baseline.txt` must pass:
`orchestrator/skill_pack.py`, `connector/submit_gate.py`, `solver/verifier.py`,
`tools/web_service.py`, `tools/pwn_service.py`, `tools/sandbox.py`,
`config/sandbox.json`.

## Submission

Never auto-submit to a contest server. Surface the candidate flag + evidence to the
user for manual submission (contest rules). No brute/repeat spray at any server.

**Exception — Layer7 CTF 2026 only (user opted in, 2026-11-21):** auto-submission is
allowed for ctf2026.layer7.kr, and ONLY via `connector.layer7_client.submit_guarded`
(CLI: `python3 -m connector.layer7_client --submit l7_<id> 'Layer7{...}' --evidence <id>`).
Submit only a flag produced by a real sandbox execution / target response that passed
the verifier (never guessed). The guard enforces format, one attempt per flag, ≤3 wrong
per challenge, 5s spacing, no retry on 429. Report every result to the user. A refusal
from the guard ends auto-submission for that challenge — escalate to the user.
