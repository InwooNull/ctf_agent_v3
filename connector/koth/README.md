# connector/koth — Layer7 KoTH automation pipeline

Reusable, proven King-of-the-Hill client, promoted from the Layer7 CTF 2026 run
(all 6 stages reached; 5 scoring exploits submitted valid, each before its round-1
cutoff). This is the single most reusable artifact from that contest — a
poll → fetch kit → fuzz-verify → auto-submit loop that catches each stage's
opening round without a human in the loop.

**Not a governance file.** Additive helper; does not touch the 7 hash-pinned files.
Secrets come only from the environment; the on-disk cookie jar is git-ignored.

## Setup
- `LAYER7_KOTH_TOKEN` must be exported (lives in `config/layer7.env`, git-ignored).
- `BASE` is pinned to `https://koth2026.layer7.kr` in `koth.py` — edit per contest.
- Run every script **from inside this directory** (`cd connector/koth`) so the
  sibling `import koth` resolves and the cookie jar (`cookies.pkl`) is reused.

## The pipeline (per stage)
1. **Warm the session / wait for rollover** — `poll_epoch.py <TARGET_EPOCH>`
   polls `/api/status` every ~22 s, re-logs-in on transient 502/logout, prints
   `epoch/round/next_epoch_at/cost_weight`, and exits `EPOCH REACHED` +
   `FULLSTATUS <json>` the instant the stage flips. Dispatch it as a background
   task targeting the next stage so you catch round 1.
2. **Fetch the new kit** — `get_kit.py <out_dir>` downloads
   `/downloads/glasshouse-kit.zip`, prints its sha, and flat-extracts into a fresh
   dir (each stage ships a new `glasshouse.py` VM with a new opcode mask / ruleset).
3. **Write the exploit** (`*.ghb`, ≤512 B) against that stage's `glasshouse.py`.
   This is the human/solver-agent step — read the new VM, find the OOB / UAF /
   confusion primitive, emit the smallest payload. Size dominates cost
   (`cost = bytes × W + gas`), so minimize bytes first, gas second.
4. **Fuzz-verify before submitting** — `fuzz_verify.py <kit_dir> <payload.ghb> [N]`
   imports the kit's own VM, runs the payload against N random beacon/flag pairs
   (default 5000), and asserts `output == flag` exactly. Report the pass count and
   gas stats. **Never submit a payload that is not 5000/5000.** This is the no-guess
   bar for KoTH: the exploit must be proven against the real VM, not reasoned about.
5. **Submit** — `submit.py <payload.ghb>` re-scrapes the `/submissions` CSRF from
   `/dashboard`, POSTs the file as multipart field `payload`, and echoes the top of
   the submission history so you can confirm `valid`. One attempt; submit only the
   fuzz-verified payload, before the round-1 cutoff (`next_epoch_at + ~5 min`).

## Cost model (Layer7 2026 schedule — re-check each contest)
`cost = bytes × W + gas`, per-round gas summed over the stage's 3 grading runs.
Weight `W` schedule across a stage's 12 rounds: `512,256,128,64,32,16,8,6,4,3,2,1`.
Earliest rounds weight bytes 512×, so a tight payload at round 1 dominates ranking —
hence the "catch round 1" design.

## Lessons baked in (why it's shaped this way)
- **Poller must survive logout.** Early versions died on a transient 502 / CSRF
  miss and missed a rollover. `poll_epoch.py` swallows `SystemExit` from `login`
  and re-logs-in rather than crashing. Run it as a *background* task, not inline.
- **Fuzz-verify is mandatory, not optional.** Each stage's VM is bespoke; a payload
  that "should" work often desyncs on one opcode. 5000-case exact-match is cheap
  insurance against burning the one-shot submission on a dud.
- **Re-scrape CSRF every submit.** It rotates; a cached token 403s.
- **Token only ever goes to `/login`.** Never echo it, never put it in a kit dir,
  never pass it to a subagent.

## Files
| file | role |
|------|------|
| `koth.py` | session + cookie jar + `login()` / `status()` helpers (token from env) |
| `poll_epoch.py` | background stage-rollover watcher (keeps session warm) |
| `get_kit.py` | download + flat-extract the per-stage kit zip |
| `fuzz_verify.py` | exact-match verifier vs the kit's own VM (the no-guess gate) |
| `submit.py` | CSRF-scrape + multipart submit + read-back history |
