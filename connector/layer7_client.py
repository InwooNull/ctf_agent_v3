"""Layer7 CTF platform client + collector (stdlib urllib only).

Layer7 CTF (https://ctf2026.layer7.kr) runs a custom SPA backend — NOT CTFd — so
connector.ctfd_client does not fit. This module is its read-only adapter: it logs
in, lists challenges, downloads attachments, and writes the same arena layout as
connector.fetch so the rest of the pipeline (contest_run / ctf-solve) is unchanged.

API surface (reverse-read from the site's JS bundle, 2026-11):
  POST /api/auth/login     {email, password}  -> sets access_token / refresh_token
                                                 (HttpOnly) + csrf_token cookies
  POST /api/auth/refresh                       -> renews access_token (on 401)
  GET  /api/me                                 -> user {id, username, division_id, ...}
  GET  /api/config                             -> {ctf_start_at, ctf_end_at, ...}
  GET  /api/challenges?division_id=<d>         -> {ctf_state, challenges:[...]}
  GET  /api/challenges/<id>                    -> detail {title, category, points,
                                                  description, connection_info,
                                                  has_file, file_name, is_locked, ...}
  POST /api/challenges/<id>/file/download      -> {url}  (then GET url for bytes)
  GET  /api/users/<uid>/solved                 -> [{challenge_id, ...}]
State-changing requests carry the csrf_token cookie back as `X-CSRF-Token`.

AUTO-SUBMISSION (user opted in for Layer7 2026 only; see CLAUDE.md exception) goes
ONLY through submit_guarded(), which enforces: strict `Layer7{...}` format, one
attempt per (challenge, flag) ever (persistent ledger), at most MAX_WRONG distinct
wrong flags per challenge, skip already-solved, a global MIN_INTERVAL between posts,
and a hard stop (no retry) on 429. Never call submit_flag() directly.
  POST /api/challenges/<id>/submit  {flag} -> {correct: bool, ctf_state?}; 409 = solved

Credentials come from config/layer7.env (git-ignored, chmod 600):
  LAYER7_URL=https://ctf2026.layer7.kr
  LAYER7_EMAIL=...
  LAYER7_PASSWORD=...
  LAYER7_DIVISION_ID=1        (optional; defaults to the logged-in user's division)

CLI:
  python3 -m connector.layer7_client [--env PATH] [--dry-run] [--only CAT]
"""
import argparse
import http.cookiejar
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from connector.ctfd_client import (
    CATEGORY_MAP, CTFdError, AuthError, RateLimited, load_env,
)
from connector.retry import (
    NETWORK_RETRIES, is_transient_network_error, network_backoff,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ENV = PROJECT_ROOT / "config" / "layer7.env"
ARENA = PROJECT_ROOT / "arena" / "live"
STORE = PROJECT_ROOT / "store" / "live"
MANIFEST_NAME = "layer7_manifest.json"
FLAG_FORMAT = "Layer7{...}"
LOGIN_PATH = "/api/auth/login"
REFRESH_PATH = "/api/auth/refresh"
CSRF_COOKIE = "csrf_token"
CSRF_HEADER = "X-CSRF-Token"
MAX_FILE_BYTES = 1 << 30          # 1 GiB hard cap per attachment
HOST_HINTS = ("layer7.kr",)

# Layer7 labels on top of the shared map; unknown labels fall back to misc (not
# "ai" as on ACDC — Layer7 has no AI-security track).
_EXTRA_CATS = {
    "forensic": "misc", "reversing": "rev", "reverse": "rev", "system": "pwn",
    "pwnable": "pwn", "network": "misc", "blockchain": "misc", "ai": "ai",
}

_SAFE = re.compile(r"[^A-Za-z0-9._-]")


class Layer7Error(CTFdError):
    def __init__(self, msg, code=None):
        super().__init__(msg)
        self.code = code


FLAG_RE = re.compile(r"^Layer7\{[\x21-\x7e]{1,256}\}$")
LEDGER_NAME = "layer7_submissions.json"
MAX_WRONG = 3            # distinct wrong flags allowed per challenge
MIN_INTERVAL = 5.0       # seconds between any two submit POSTs


def is_layer7_url(url):
    host = (urllib.parse.urlsplit(url or "").hostname or "").lower()
    return any(host == h or host.endswith("." + h) for h in HOST_HINTS)


def normalize_category(label):
    key = (label or "").strip().lower()
    if not key:
        return "misc"
    return _EXTRA_CATS.get(key) or CATEGORY_MAP.get(key) or "misc"


def safe_name(name, fallback):
    base = Path(str(name or "")).name or fallback
    base = _SAFE.sub("_", base).lstrip(".") or fallback
    return base[:128]


def cid_for(chal_id):
    return f"l7_{int(chal_id)}"


class Layer7Client:
    def __init__(self, base_url, email=None, password=None, division_id=None,
                 timeout=30, user_agent="ctfagent-layer7/0.1", sleep=time.sleep):
        if not base_url:
            raise Layer7Error("base_url is required")
        parts = urllib.parse.urlsplit(base_url)
        self.base = f"{parts.scheme}://{parts.netloc}"   # drop any /challenges path
        self.email = email
        self.password = password
        self.division_id = int(division_id) if division_id else None
        self.timeout = timeout
        self.user_agent = user_agent
        self._sleep = sleep
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cj))
        self._authed = False
        self.user = None
        self.last_rate_limit = None

    @classmethod
    def from_env(cls, path=None, **kw):
        env = load_env(path or DEFAULT_ENV)

        def g(k):
            return env.get(k) or os.environ.get(k)
        url, email, pw = g("LAYER7_URL"), g("LAYER7_EMAIL"), g("LAYER7_PASSWORD")
        if not url or not email or not pw:
            raise Layer7Error(
                f"LAYER7_URL / LAYER7_EMAIL / LAYER7_PASSWORD missing in {path or DEFAULT_ENV}")
        return cls(url, email=email, password=pw,
                   division_id=g("LAYER7_DIVISION_ID"), **kw)

    # ---- low-level HTTP -------------------------------------------------
    def _csrf(self):
        for c in self.cj:
            if c.name == CSRF_COOKIE:
                return c.value
        return None

    def _headers(self, method, has_body):
        h = {"Accept": "application/json", "User-Agent": self.user_agent,
             "Origin": self.base, "Referer": f"{self.base}/challenges"}
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            tok = self._csrf()
            if tok:
                h[CSRF_HEADER] = tok
        if has_body:
            h["Content-Type"] = "application/json"
        return h

    def _open(self, method, url, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers=self._headers(method, body is not None))
        return self.opener.open(req, timeout=self.timeout)

    def _request(self, method, path, body=None, _retry=0, _net=0):
        url = path if path.startswith("http") else f"{self.base}{path}"
        try:
            with self._open(method, url, body) as resp:
                raw = resp.read()
                self._note_rate_limit(resp.headers)
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:500]
            self._note_rate_limit(e.headers)
            if e.code == 429:
                raise RateLimited(f"429 rate limited on {method} {path}: {detail}")
            auth_path = path in (LOGIN_PATH, REFRESH_PATH)
            if e.code == 401 and self._authed and not auth_path and _retry == 0:
                self._reauth()
                return self._request(method, path, body, _retry + 1, _net)
            if e.code in (401, 403):
                raise AuthError(f"HTTP {e.code} on {method} {path}: {detail}")
            raise Layer7Error(f"HTTP {e.code} on {method} {path}: {detail}", code=e.code)
        except urllib.error.URLError as e:
            if is_transient_network_error(e) and _net < NETWORK_RETRIES:
                self._sleep(network_backoff(_net + 1))
                return self._request(method, path, body, _retry, _net + 1)
            raise Layer7Error(f"network error on {method} {path}: {e}")
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            raise Layer7Error(f"non-JSON from {method} {path}: {e}")

    def _note_rate_limit(self, headers):
        if headers is None:
            return
        lim = headers.get("x-ratelimit-limit")
        if lim is not None:
            self.last_rate_limit = {
                "limit": lim, "remaining": headers.get("x-ratelimit-remaining"),
                "reset": headers.get("x-ratelimit-reset")}

    def _reauth(self):
        """Access token expired: try the refresh endpoint, else log in afresh."""
        try:
            self._request("POST", REFRESH_PATH, _retry=1)
            return
        except CTFdError:
            pass
        self._authed = False
        self.cj.clear()
        self.login()

    # ---- auth -----------------------------------------------------------
    def login(self):
        resp = self._request("POST", LOGIN_PATH,
                             body={"email": self.email, "password": self.password})
        user = (resp or {}).get("user") if isinstance(resp, dict) else None
        if not user:
            raise AuthError(f"login failed: {resp}")
        self._authed = True
        self.user = user
        if self.division_id is None and user.get("division_id"):
            self.division_id = int(user["division_id"])
        return user

    def _ensure_auth(self):
        if not self._authed:
            self.login()

    def whoami(self):
        self._ensure_auth()
        return self._request("GET", "/api/me")

    def config(self):
        return self._request("GET", "/api/config")

    # ---- API surface ----------------------------------------------------
    def challenges_raw(self):
        """-> (ctf_state, [challenge dicts])"""
        self._ensure_auth()
        q = urllib.parse.urlencode({"division_id": self.division_id or 1})
        resp = self._request("GET", f"/api/challenges?{q}") or {}
        chals = resp.get("challenges") if isinstance(resp, dict) else None
        return (resp.get("ctf_state", "active") if isinstance(resp, dict) else "active",
                chals if isinstance(chals, list) else [])

    def solved_ids(self):
        self._ensure_auth()
        uid = (self.user or {}).get("id")
        if uid is None:
            return set()
        try:
            rows = self._request("GET", f"/api/users/{int(uid)}/solved") or []
        except CTFdError:
            return set()
        if isinstance(rows, dict):
            rows = rows.get("solved") or rows.get("challenges") or []
        out = set()
        for r in rows if isinstance(rows, list) else []:
            cid = r.get("challenge_id", r.get("id")) if isinstance(r, dict) else r
            try:
                out.add(int(cid))
            except (TypeError, ValueError):
                pass
        return out

    def get_challenge(self, chal_id):
        self._ensure_auth()
        return self._request("GET", f"/api/challenges/{int(chal_id)}") or {}

    def download_to(self, chal_id, dest_path, max_bytes=MAX_FILE_BYTES):
        """Request a download URL for the challenge's single file and stream it to
        dest_path. Returns the byte count. Raises if the CTF has not started."""
        self._ensure_auth()
        resp = self._request("POST", f"/api/challenges/{int(chal_id)}/file/download") or {}
        url = resp.get("url") if isinstance(resp, dict) else None
        if not url:
            raise Layer7Error(f"no download url for challenge {chal_id}: {resp}")
        if not url.startswith("http"):
            url = urllib.parse.urljoin(self.base + "/", url)
        req = urllib.request.Request(url, headers={"User-Agent": self.user_agent})
        n = 0
        tmp = Path(str(dest_path) + ".part")
        try:
            with self.opener.open(req, timeout=max(self.timeout, 120)) as r, \
                    open(tmp, "wb") as fh:
                while True:
                    chunk = r.read(1 << 16)
                    if not chunk:
                        break
                    n += len(chunk)
                    if n > max_bytes:
                        raise Layer7Error(f"file for {chal_id} exceeds {max_bytes} bytes")
                    fh.write(chunk)
            tmp.replace(dest_path)
        except urllib.error.URLError as e:
            raise Layer7Error(f"download failed for {chal_id}: {e}")
        finally:
            if tmp.exists():
                tmp.unlink()
        return n


# ---- guarded auto-submission ---------------------------------------------------

def _submit_raw(client, chal_id, flag):
    """One POST. -> 'correct' | 'incorrect' | 'already_solved' | 'not_started' | 'ended'."""
    client._ensure_auth()
    try:
        resp = client._request("POST", f"/api/challenges/{int(chal_id)}/submit",
                               body={"flag": flag}) or {}
    except Layer7Error as e:
        if e.code == 409:
            return "already_solved"
        raise
    if resp.get("correct"):
        return "correct"
    st = resp.get("ctf_state")
    return st if st in ("not_started", "ended") else "incorrect"


class SubmitLedger:
    """Persistent record of every submit attempt — survives restarts, so a flag is
    never re-sent and the per-challenge wrong cap holds across sessions."""

    def __init__(self, path):
        self.path = Path(path)
        try:
            self.rows = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.rows = []

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.rows, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(self.path)

    def for_chal(self, chal_id):
        return [r for r in self.rows if r["chal_id"] == int(chal_id)]

    def add(self, chal_id, flag, result, evidence):
        self.rows.append({"chal_id": int(chal_id), "flag": flag, "result": result,
                          "evidence": evidence, "ts": time.time()})
        # NOTE: ts is wall-clock; submit_guarded spaces posts against it
        self._save()


def submit_guarded(client, chal_id, flag, evidence, store=STORE,
                   clock=time.time, sleep=time.sleep):
    """The ONLY sanctioned auto-submit path. Returns (status, reason).
    status: correct | incorrect | already_solved | refused | ratelimited | <ctf_state>."""
    flag = (flag or "").strip()
    if not FLAG_RE.match(flag):
        return "refused", "flag does not match Layer7{...}"
    if not (evidence or "").strip():
        return "refused", "no evidence (flag must come from a real sandbox run / target)"
    ledger = SubmitLedger(Path(store) / LEDGER_NAME)
    prior = ledger.for_chal(chal_id)
    if any(r["result"] in ("correct", "already_solved") for r in prior):
        return "already_solved", "ledger: challenge already solved"
    if any(r["flag"] == flag for r in prior):
        return "refused", "ledger: this exact flag was already submitted"
    wrong = sum(1 for r in prior if r["result"] == "incorrect")
    if wrong >= MAX_WRONG:
        return "refused", f"ledger: {wrong} wrong flags already — escalate to the user"
    # spacing is measured from the ledger, so it holds across separate CLI processes
    last = max((r.get("ts", 0) for r in ledger.rows), default=0)
    wait = MIN_INTERVAL - (clock() - last)
    if wait > 0:
        sleep(min(wait, MIN_INTERVAL))
    try:
        result = _submit_raw(client, chal_id, flag)
    except RateLimited as e:
        ledger.add(chal_id, flag, "ratelimited", evidence)
        return "ratelimited", f"{e} — not retried"
    ledger.add(chal_id, flag, result, evidence)
    return result, ""


# ---- collector (arena layout, same shape as connector.fetch) --------------------

def _merge(summary, detail):
    out = dict(summary or {})
    out.update({k: v for k, v in (detail or {}).items() if v not in (None, "")})
    return out


def fetch_all(client, only=None, dry_run=False, arena=ARENA, store=STORE):
    """Collect every visible challenge into <arena>/l7_<id>/ and write
    <store>/layer7_manifest.json. Returns (results, manifest, ctf_state)."""
    state, summary = client.challenges_raw()
    solved = client.solved_ids() if summary else set()
    manifest, results = {}, []
    for ch in summary:
        chal_id = ch.get("id")
        if chal_id is None:
            continue
        cat = normalize_category(ch.get("category"))
        if only and cat != only:
            continue
        cid = cid_for(chal_id)
        rec = {"cid": cid, "chal_id": int(chal_id), "category": cat,
               "title": ch.get("title", ""), "value": ch.get("points"),
               "solved": int(chal_id) in solved or bool(ch.get("solved")),
               "locked": bool(ch.get("is_locked")), "fetched_files": [],
               "connection_info": ch.get("connection_info") or "", "error": None}
        if dry_run or rec["locked"]:
            results.append(rec)
            manifest[cid] = {k: rec[k] for k in
                             ("chal_id", "category", "title", "value", "solved", "locked")}
            continue

        try:
            detail = client.get_challenge(chal_id)
        except CTFdError as e:
            detail, rec["error"] = {}, f"detail: {e}"
        info = _merge(ch, detail)
        rec["connection_info"] = info.get("connection_info") or ""
        dest = Path(arena) / cid
        dest.mkdir(parents=True, exist_ok=True)
        fnames = []
        if info.get("has_file") or info.get("file_name"):
            fname = safe_name(info.get("file_name"), "file0")
            if fname == "challenge.json":
                fname = "file_challenge.json"
            try:
                client.download_to(chal_id, dest / fname)
                fnames.append(fname)
            except CTFdError as e:
                rec["error"] = f"download: {e}"
        rec["fetched_files"] = fnames

        desc = info.get("description", "") or ""
        chal_json = {
            "id": cid,
            "category": cat,
            "title": info.get("title", rec["title"]),
            "description": desc,
            "files": fnames,
            "flag_format": FLAG_FORMAT,
            "ctfd_id": int(chal_id),               # kept for pipeline compatibility
            "ctfd_category": info.get("category", ""),
            "value": info.get("points"),
            "solved": rec["solved"],
            "connection_info": rec["connection_info"],
            "platform": "layer7",
        }
        (dest / "challenge.json").write_text(
            json.dumps(chal_json, ensure_ascii=False, indent=1), encoding="utf-8")
        results.append(rec)
        manifest[cid] = {k: rec[k] for k in
                         ("chal_id", "category", "title", "value", "solved", "locked")}

    if not dry_run and manifest:
        Path(store).mkdir(parents=True, exist_ok=True)
        (Path(store) / MANIFEST_NAME).write_text(
            json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
    return results, manifest, state


def main(argv=None):
    ap = argparse.ArgumentParser(description="Collect Layer7 CTF challenges into arena/live/")
    ap.add_argument("--env", default=None, help="path to layer7.env (default config/layer7.env)")
    ap.add_argument("--dry-run", action="store_true", help="list only, download nothing")
    ap.add_argument("--only", choices=["crypto", "pwn", "web", "rev", "misc", "ai"])
    ap.add_argument("--submit", nargs=2, metavar=("CHAL", "FLAG"),
                    help="guarded auto-submit one flag (CHAL = l7_<id> or <id>)")
    ap.add_argument("--evidence", default="",
                    help="with --submit: evidence id/path the flag came from (required)")
    args = ap.parse_args(argv)
    if args.submit:
        chal, flag = args.submit
        chal_id = int(chal[3:] if chal.startswith("l7_") else chal)
        try:
            client = Layer7Client.from_env(args.env)
            status, why = submit_guarded(client, chal_id, flag, args.evidence)
        except CTFdError as e:
            print(f"[layer7] SUBMIT ERROR: {e}", file=sys.stderr)
            return 2
        print(f"[layer7] submit l7_{chal_id}: {status}{'  (' + why + ')' if why else ''}")
        return 0 if status in ("correct", "already_solved") else 1
    try:
        client = Layer7Client.from_env(args.env)
        user = client.login()
        results, _, state = fetch_all(client, only=args.only, dry_run=args.dry_run)
    except CTFdError as e:
        print(f"[layer7] ERROR: {e}", file=sys.stderr)
        return 2
    print(f"[layer7] user={user.get('username')} division={client.division_id} "
          f"ctf_state={state}")
    if state == "not_started":
        print("[layer7] CTF not started yet — nothing to collect.")
    by_cat = {}
    for r in results:
        by_cat[r["category"]] = by_cat.get(r["category"], 0) + 1
    tag = "DRY-RUN " if args.dry_run else ""
    print(f"[layer7] {tag}{len(results)} challenges  {dict(sorted(by_cat.items()))}")
    for r in results:
        mark = "✓" if r["solved"] else ("🔒" if r["locked"] else " ")
        extra = f"  files={r['fetched_files']}" if r["fetched_files"] else ""
        conn = f"  conn={r['connection_info']!r}" if r["connection_info"] else ""
        err = f"  ERR={r['error']}" if r["error"] else ""
        print(f"  [{mark}] {r['cid']:8} {r['category']:6} {r['value'] or '':>4} "
              f"{r['title']}{extra}{conn}{err}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
