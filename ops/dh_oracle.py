"""DH verification oracle — practice-lane Lever 1. OFF by default.

When the supervisor's sandbox re-verification can't self-confirm a produced candidate
flag (the dominant misc/crypto failure, `candidate not backed by a sandbox execution`),
this confirms the flag against Dreamhack's OWN scorer by submitting it ONCE, guarded by
connector.submit_gate.SubmitGate (unmodified, hash-pinned): one flag at most once,
<=5 scored attempts/challenge, 429 backoff, append-only sha256 log, crash-safe.

Not a governance file. Enable with DH_ORACLE=1 (config/practice.env or env); without it
build() returns None and the supervisor behaves exactly as before. Submits only to
Dreamhack (the wargame the problem came from) and only a value that matches the flag
format — never a contest server, never a blind guess.
"""
import os
import re
from pathlib import Path

from connector import dreamhack_client as dh
from connector import submit_gate as sg

ROOT = Path(__file__).resolve().parents[1]
_FALSEY = ("", "0", "false", "off", "no")


def _dh_numeric_id(problem):
    pid = str(problem.get("id", ""))
    return pid[3:] if pid.startswith("dh_") and pid[3:] else None


# A flag is <wrapper>{...}. Accept ANY wrapper, not just the collector's guessed
# flag_format: that guess defaults to DH{...} and is often wrong (real challenges use
# B1N4RY{...}, WaRP{...}, ...), so trusting it rejected correctly-shaped flags.
_FLAG_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,19}\{[^}\s]{1,160}\}")


def _clean_flag(candidate):
    """Extract a <wrapper>{...} flag from a candidate that may carry trailing noise the
    solver appended on the same token (e.g. 'DH{x}\\nTECHNIQUE: ...' captured greedily by
    the CANDIDATE_FLAG parser). Returns the flag, or '' if the candidate isn't flag-shaped
    (a hex digest, an error string) — in which case the oracle spends no submit."""
    if not candidate:
        return ""
    m = _FLAG_RE.search(str(candidate).strip())
    return m.group(0) if m else ""


def _env_flag(root, key):
    v = os.environ.get(key, "")
    if not v:
        env = Path(root) / "config" / "practice.env"
        if env.exists():
            for line in env.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line.startswith(key + "="):
                    v = line.split("=", 1)[1].strip().strip('"').strip("'")
                    break
    return v


class DhOracle:
    def __init__(self, cookie, log_path=None, max_attempts=5, rate=5.0):
        self.gate = sg.SubmitGate.for_orchestrator(
            dh.DreamhackSubmitter(cookie, rate=rate),
            log_path=log_path or (ROOT / "store" / "practice" / "submissions.jsonl"),
            max_attempts_per_challenge=max_attempts)

    def confirm(self, problem, candidate):
        """True (DH says correct), False (DH says wrong), or None (no/again indeterminate:
        not a DH problem, bad format, dup/cap/auth/rate, or an unrecognised response).
        Never raises; never submits more than the gate allows."""
        cid = _dh_numeric_id(problem)
        flag = _clean_flag(candidate)
        if not cid or not flag:
            return None
        try:
            status, _ = self.gate.submit_flag_value(cid, flag)
        except (sg.SubmitGateError, dh.AuthError):
            return None                      # dup / cap / not-authorized / expired session
        except Exception:
            return None
        if status == "correct":
            return True
        if status == "incorrect":
            return False
        return None                          # already_solved / error: can't attribute to THIS flag


def build(root=ROOT):
    """Return a confirm(problem, candidate) callable, or None when the oracle is disabled
    (DH_ORACLE unset/falsey) or no Dreamhack cookie is configured."""
    if _env_flag(root, "DH_ORACLE").lower() in _FALSEY:
        return None
    cookie = dh._cookie_from_env(root)
    if not cookie:
        return None
    return DhOracle(cookie).confirm
