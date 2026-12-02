#!/usr/bin/env python3
"""Dreamhack wargame collector for the practice lane.

NOT a governance file (the 7 hash-pinned files are untouched). stdlib-only.

What Dreamhack exposes (verified 2026-11-30):
  * Challenge LIST + DETAIL + description = PUBLIC (no auth):
      GET https://dreamhack.io/api/v1/wargame/challenges/?page=&page_size=&...
      GET https://dreamhack.io/api/v1/wargame/challenges/<id>/
    Each challenge: id, title, tags ([category]), tier/tier_display (difficulty),
    is_beginner, needs_vm (remote-instance challenges), description (often states the
    flag format, e.g. `DH{}`).
  * File DOWNLOAD requires the user's logged-in session (Django/DRF):
      POST https://dreamhack.io/api/v1/wargame/challenges/<id>/download/
    needs the session cookie AND a CSRF token (X-CSRFToken header matching the
    csrf_token cookie) + Referer. A session-only POST returns 403; no session → 401.
    The response 302-redirects to a presigned S3 URL holding the file.

The session is supplied by the user as a raw Cookie header via config/practice.env
(DREAMHACK_COOKIE=...), gitignored. It is never logged and never leaves the host. On
401/403 the collector stops and the caller tells the user to refresh the cookie.
Requests are paced (default 1.5s). Never solves a CAPTCHA or bypasses a login wall.

Usage:
    python3 -m connector.dreamhack_client --list --limit 20          # public, no auth
    python3 -m connector.dreamhack_client --collect --limit 10 \
        --out ~/ctf_inbox --queue store/practice/problems.db          # needs cookie
"""
import argparse
import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = "https://dreamhack.io"
API = BASE + "/api/v1/wargame/challenges/"
UA = "ctf-agent-practice/1.0 (local research; low-rate)"

# Dreamhack tag -> our harness category. pwn/web are collectible but note:
# pwn binary exploitation is blocked by the cyber safeguard, and web/needs_vm
# challenges need a per-user remote instance (skipped by default here).
TAG_MAP = {
    "crypto": "crypto", "cryptography": "crypto",
    "reversing": "rev", "rev": "rev",
    "misc": "misc", "forensic": "misc", "forensics": "misc",
    "web": "web", "web-hacking": "web",
    "pwnable": "pwn", "pwn": "pwn", "system": "pwn",
}
DEFAULT_CATEGORIES = ("crypto", "misc", "rev")

# flag format stated in the description, e.g. "DH{}" / "DH{...}" / "dreamhack{...}"
_FLAG_FMT = re.compile(r"\b([A-Za-z][A-Za-z0-9_]{1,15})\{[^}\n]{0,40}\}")
_CSRF = re.compile(r"(?:^|;\s*)csrf[_]?token=([^;]+)")


class AuthError(RuntimeError):
    """Download refused for lack of a valid session (401/403) — refresh the cookie."""


def _req(url, cookie=None, method="GET", data=None, extra=None, timeout=60):
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if cookie:
        headers["Cookie"] = cookie
    if extra:
        headers.update(extra)
    return urllib.request.Request(url, data=data, method=method, headers=headers)


def get_json(url, cookie=None, rate=0.0, timeout=30):
    if rate:
        time.sleep(rate)
    with urllib.request.urlopen(_req(url, cookie=cookie), timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def list_challenges(page=1, page_size=50, cookie=None, extra_query="", rate=1.5):
    q = f"?page={page}&page_size={page_size}&ordering=-cnt_solvers{extra_query}"
    return get_json(API + q, cookie=cookie, rate=rate)


def get_detail(cid, cookie=None, rate=1.5):
    return get_json(f"{API}{cid}/", cookie=cookie, rate=rate)


def category_of(ch):
    for t in (ch.get("tags") or []):
        if t.lower() in TAG_MAP:
            return TAG_MAP[t.lower()]
    return None


def flag_format_from(description, default="DH{...}"):
    """Pull the flag wrapper the description advertises; fall back to DH{...}."""
    if not description:
        return default
    for m in _FLAG_FMT.finditer(description):
        pfx = m.group(1)
        if pfx.lower() not in ("http", "https", "e", "g", "x", "n", "if", "for"):
            return f"{pfx}{{...}}"
    return default


def is_collectible(ch, categories, max_tier, beginner_only):
    if ch.get("needs_vm"):           # remote-instance challenge: needs a per-user deploy
        return False
    if category_of(ch) not in categories:
        return False
    if beginner_only and not ch.get("is_beginner"):
        return False
    if max_tier is not None and isinstance(ch.get("tier"), int) and ch["tier"] > max_tier:
        return False
    return True


def pid_of(ch):
    return f"dh_{ch['id']}"


def select(categories=DEFAULT_CATEGORIES, limit=10, max_tier=10, beginner_only=False,
           cookie=None, rate=1.5, max_pages=40, exclude_ids=(), balanced=True):
    """Scan the public list and return up to `limit` collectible challenges not already in
    `exclude_ids`. With balanced=True (default) the result is round-robin across
    `categories` — an equal share of each — so collection NEVER skews to one field (the
    raw list is ordered by solve count, which otherwise floods the queue with one category).
    balanced=False keeps plain list order."""
    exclude = set(exclude_ids or ())
    cats = list(categories)
    buckets = {c: [] for c in cats}
    target_each = max(1, -(-limit // len(cats))) if balanced else limit
    page = 1
    while page <= max_pages:
        data = list_challenges(page=page, page_size=50, cookie=cookie, rate=rate)
        results = data.get("results") or []
        if not results:
            break
        for ch in results:
            c = category_of(ch)
            if c in buckets and len(buckets[c]) < target_each and pid_of(ch) not in exclude \
                    and is_collectible(ch, categories, max_tier, beginner_only):
                buckets[c].append(ch)
        enough = (all(len(buckets[c]) >= target_each for c in cats) if balanced
                  else sum(len(v) for v in buckets.values()) >= limit)
        if enough or not data.get("next"):
            break
        page += 1
    # interleave round-robin so no category leads, capped at limit
    out = []
    for i in range(target_each):
        for c in cats:
            if i < len(buckets[c]) and len(out) < limit:
                out.append(buckets[c][i])
    return out


def _csrf_from_cookie(cookie):
    m = _CSRF.search(cookie or "")
    return m.group(1) if m else ""


def _filename(headers, cid, ctype):
    cd = headers.get("Content-Disposition", "") if headers else ""
    m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^"\s;]+)', cd)
    if m:
        name = os.path.basename(m.group(1))
        if name:
            return name
    ext = ".zip" if "zip" in (ctype or "") else ".bin"
    return f"dh_{cid}{ext}"


def _url_from_download_body(body, ctype):
    """The /download/ POST returns JSON holding a presigned S3 URL — a bare JSON string
    "https://…", or an object like {"url": "https://…"}."""
    if "json" not in (ctype or "") and body[:1] not in (b'"', b'{'):
        return None
    try:
        j = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return None
    if isinstance(j, str):
        return j if j.startswith("http") else None
    if isinstance(j, dict):
        for k in ("url", "download_url", "file", "file_url"):
            if isinstance(j.get(k), str) and j[k].startswith("http"):
                return j[k]
        return next((v for v in j.values() if isinstance(v, str) and v.startswith("http")), None)
    return None


def _name_from_url(url):
    base = os.path.basename(url.split("?", 1)[0])
    return base if base and "." in base else ""


def download_file(cid, cookie, dest_dir, rate=1.5, timeout=120):
    """POST the download endpoint (session cookie + X-CSRFToken), read the presigned S3
    URL it returns as JSON, then GET that URL (server-side, no CORS, no Dreamhack cookie)
    and save the file into dest_dir. Raises AuthError on 401/403; returns None if the
    challenge has no downloadable file."""
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    csrf = _csrf_from_cookie(cookie)
    extra = {"X-CSRFToken": csrf, "Referer": f"{BASE}/wargame/challenges/{cid}",
             "Origin": BASE, "Content-Type": "application/json"}
    req = _req(f"{API}{cid}/download/", cookie=cookie, method="POST", data=b"{}", extra=extra)
    if rate:
        time.sleep(rate)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            ctype, body = resp.headers.get("content-type", ""), resp.read()
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise AuthError(f"download {cid}: HTTP {e.code} (session invalid/expired)")
        if e.code == 404:
            return None
        raise

    url = _url_from_download_body(body, ctype)
    if url:
        with urllib.request.urlopen(
                urllib.request.Request(url, headers={"User-Agent": UA}), timeout=timeout) as f:
            data, headers = f.read(), f.headers
        name = _name_from_url(url) or _filename(headers, cid, headers.get("content-type", ""))
    else:                                               # fallback: body itself is the file
        data, name = body, _filename(None, cid, ctype)
    path = dest / name
    path.write_bytes(data)
    return path


def collect(queue, categories=DEFAULT_CATEGORIES, limit=10, max_tier=10, beginner_only=False,
            out_root="~/ctf_inbox", cookie=None, rate=1.5, log=print, exclude_ids=None):
    """Select challenges (skipping `exclude_ids`, else those already in the queue),
    download their files into isolated dirs, enqueue them. Returns (added, skipped).
    Metadata is public; downloads need `cookie`. Raises AuthError if the session expired."""
    out_root = Path(os.path.expanduser(out_root))
    if exclude_ids is None:
        exclude_ids = queue.known_ids("dh_") if hasattr(queue, "known_ids") else ()
    chosen = select(categories, limit=limit, max_tier=max_tier, beginner_only=beginner_only,
                    cookie=cookie, rate=rate, exclude_ids=exclude_ids)
    added, skipped = 0, 0
    for ch in chosen:
        cid = ch["id"]
        pid = f"dh_{cid}"
        cat = category_of(ch)
        cdir = out_root / pid
        try:
            detail = get_detail(cid, cookie=cookie, rate=rate)
            desc = detail.get("description") or ""
            fmt = flag_format_from(desc)
            fpath = download_file(cid, cookie, cdir, rate=rate) if cookie else None
            if fpath is None:
                log(f"skip {pid} ({ch.get('title')!r}): no downloadable file")
                skipped += 1
                continue
            (cdir / "description.md").write_text(desc, encoding="utf-8")
            meta = {"title": ch.get("title"), "tier": ch.get("tier_display"),
                    "tags": ch.get("tags"), "url": f"{BASE}/wargame/challenges/{cid}",
                    "description": desc[:800]}
            if queue.add(pid, "dreamhack", cat, str(cdir), flag_format=fmt, meta=meta):
                added += 1
                log(f"added {pid} [{cat}/{ch.get('tier_display')}] {ch.get('title')!r} -> {fpath.name}")
            else:
                skipped += 1
        except AuthError as e:
            log(f"AUTH: {e}")
            raise
        except Exception as e:                           # one bad challenge never kills the run
            log(f"skip {pid}: {type(e).__name__}: {e}")
            skipped += 1
    return added, skipped


# --------------------------------------------------------------------------
# Flag submission — the practice-lane VERIFICATION ORACLE (Lever 1).
#
# When the supervisor's sandbox re-verification can't self-confirm a produced
# candidate, it may confirm the flag against Dreamhack's OWN scorer by submitting
# it once. This is the wargame site the challenge came from, never a contest server.
#
# Submission is funnelled through connector.submit_gate.SubmitGate (unmodified,
# hash-pinned): one flag at most once, <=5 scored attempts/challenge, 429 backoff,
# append-only sha256 log, crash-safe. DreamhackSubmitter is only the thin network
# adapter the gate drives via submit_flag(cid, flag) -> (status, message).
#
# ENDPOINT NOTE: the flag-check path is Dreamhack's known wargame pattern; it and the
# JSON shape are overridable via env (DREAMHACK_SUBMIT_PATH) so the oracle can be
# corrected without a code change, and the oracle is OFF by default (see ops.dh_oracle)
# so nothing is ever submitted until a live capture confirms this endpoint.
SUBMIT_PATH = os.environ.get("DREAMHACK_SUBMIT_PATH", "/api/v1/wargame/challenges/{cid}/auth/")


def _submit_result(body, ctype, http_status=None):
    """Map a Dreamhack flag-check response to (status, message), status one of
    'correct' | 'incorrect' | 'already_solved' | 'error'.

    Endpoint confirmed from the DH web bundle: POST /api/v1/wargame/challenges/<id>/auth/
    with body {"flag": ...}. The exact success/failure BODY shape was not live-captured, so
    this is deliberately conservative: 'correct' is returned ONLY on an explicit positive
    signal (never inferred from a bare HTTP 200), so a surprising shape can MISS a real
    solve ('error') but can NEVER fabricate one. The HTTP status only ever yields
    'incorrect' (DRF rejects a wrong flag with 4xx). Every call's raw body is logged by
    SubmitGate, so the parser can be tuned from the first real responses without guessing."""
    text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else str(body or "")
    msg = text[:900]          # keep enough of the body to tune the parser from real responses
    data = None
    if "json" in (ctype or "") or text[:1] in ("{", "["):
        try:
            data = json.loads(text)
        except ValueError:
            data = None
    blob = text.lower()
    if ("already" in blob and "solv" in blob) or "already been captured" in blob or "이미" in text:
        return "already_solved", msg
    if isinstance(data, dict):
        for k in ("solved", "correct", "is_correct", "success"):
            if isinstance(data.get(k), bool):
                return ("correct" if data[k] else "incorrect"), msg
        # Dreamhack /auth/ returns the user's score state ({"previous": {...}, "current":
        # {...}}); a correct solve raises wargame_score, so compare the two. Robust and
        # false-positive-safe: 'correct' only when current is STRICTLY greater.
        prev, cur = data.get("previous"), (data.get("current") or data.get("now") or data.get("after"))
        if isinstance(prev, dict) and isinstance(cur, dict):
            ps, cs = prev.get("wargame_score"), cur.get("wargame_score")
            if isinstance(ps, (int, float)) and isinstance(cs, (int, float)):
                return ("correct" if cs > ps else "incorrect"), msg
        if isinstance(prev, dict):
            # DH returned the user's score state but no higher 'current' block: the submit
            # was processed and the score did NOT rise => a WRONG flag, not an indeterminate
            # 'error'. Still false-positive-safe (never 'correct'); this just stops a known-
            # wrong candidate being re-submitted as a retryable 'error' (observed on dh_2927).
            return "incorrect", msg
        rv = str(data.get("result") or data.get("status") or "").lower()
        if rv in ("correct", "solved", "success"):
            return "correct", msg
        if any(w in rv for w in ("incorrect", "wrong", "invalid", "fail")):
            return "incorrect", msg
    # explicit textual verdicts (EN + KO), negative checked before positive
    if any(w in blob for w in ("incorrect", "wrong flag", "invalid flag", "not correct")) \
            or any(w in text for w in ("오답", "틀렸", "올바르지")):
        return "incorrect", msg
    if any(w in blob for w in ("correct", "congratulation", "congrats")) \
            or any(w in text for w in ("정답", "축하", "맞췄", "해결")):
        return "correct", msg
    # no explicit verdict: fall back to HTTP status, but ONLY to assert 'incorrect'
    # (a bare 2xx is never treated as a solve — avoids a false verified card). The full
    # body is logged (msg), so an unrecognised shape surfaces for a follow-up tune.
    if http_status is not None and http_status in (400, 406, 409, 422):
        return "incorrect", msg
    return "error", msg


class DreamhackSubmitter:
    """Network adapter for SubmitGate: submit_flag(cid, flag) -> (status, message).

    Uses the user's session cookie (the same one the collector uses, via
    config/practice.env). Raises connector.ctfd_client.RateLimited on HTTP 429 so the
    gate backs off, and AuthError on 401/403 so the caller can alert on an expired
    session. Never retries on its own — the gate owns retry/backoff."""

    def __init__(self, cookie, rate=5.0, timeout=30):
        self.cookie, self.rate, self.timeout = cookie, rate, timeout

    def submit_flag(self, cid, flag):
        from connector.ctfd_client import RateLimited   # same class SubmitGate backs off on
        csrf = _csrf_from_cookie(self.cookie)
        extra = {"X-CSRFToken": csrf, "Referer": f"{BASE}/wargame/challenges/{cid}",
                 "Origin": BASE, "Content-Type": "application/json"}
        url = BASE + SUBMIT_PATH.format(cid=cid)
        data = json.dumps({"flag": flag}).encode("utf-8")
        if self.rate:
            time.sleep(self.rate)
        try:
            with urllib.request.urlopen(_req(url, cookie=self.cookie, method="POST",
                                             data=data, extra=extra), timeout=self.timeout) as resp:
                return _submit_result(resp.read(), resp.headers.get("content-type", ""),
                                      getattr(resp, "status", 200))
        except urllib.error.HTTPError as e:
            if e.code == 429:
                raise RateLimited(f"dreamhack submit {cid}: HTTP 429")
            if e.code in (401, 403):
                raise AuthError(f"submit {cid}: HTTP {e.code} (session invalid/expired)")
            body = e.read() if hasattr(e, "read") else b""   # DRF 4xx a wrong flag with a body
            return _submit_result(body, (e.headers.get("content-type", "") if e.headers else ""), e.code)


def _cookie_from_env(root):
    env = Path(root) / "config" / "practice.env"
    if env.exists():
        for line in env.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line.startswith("DREAMHACK_COOKIE="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return os.environ.get("DREAMHACK_COOKIE", "")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Dreamhack practice-lane collector")
    ap.add_argument("--list", action="store_true", help="dry run: print selected challenges (no auth, no download)")
    ap.add_argument("--collect", action="store_true", help="download + enqueue (needs DREAMHACK_COOKIE)")
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument("--categories", default=",".join(DEFAULT_CATEGORIES))
    ap.add_argument("--max-tier", type=int, default=10, help="skip harder than this tier int (Bronze≈1-5)")
    ap.add_argument("--beginner-only", action="store_true")
    ap.add_argument("--out", default="~/ctf_inbox")
    ap.add_argument("--queue", default="store/practice/problems.db")
    ap.add_argument("--rate", type=float, default=1.5, help="seconds between requests")
    args = ap.parse_args(argv)
    cats = tuple(c.strip() for c in args.categories.split(",") if c.strip())
    root = Path(__file__).resolve().parents[1]

    if args.list or not args.collect:
        chosen = select(cats, limit=args.limit, max_tier=args.max_tier,
                        beginner_only=args.beginner_only, rate=args.rate)
        for ch in chosen:
            print(f"{ch['id']:>5}  [{category_of(ch)}/{ch.get('tier_display')}]  "
                  f"beginner={ch.get('is_beginner')}  {ch.get('title')}")
        print(f"\n{len(chosen)} challenges selected (dry run; no files downloaded).")
        return 0

    cookie = _cookie_from_env(root)
    if not cookie:
        print("No DREAMHACK_COOKIE in config/practice.env or env — cannot download files.")
        return 2
    from ops.problems import ProblemQueue
    queue = ProblemQueue(str((root / args.queue) if not os.path.isabs(args.queue) else Path(args.queue)))
    added, skipped = collect(queue, categories=cats, limit=args.limit, max_tier=args.max_tier,
                             beginner_only=args.beginner_only, out_root=args.out, cookie=cookie, rate=args.rate)
    print(f"\ncollected: added={added} skipped={skipped}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
