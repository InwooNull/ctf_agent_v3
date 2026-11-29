"""Loopback stdlib mock of the Layer7 CTF backend, for offline connector tests.

NOT part of the agent runtime. Reproduces the behaviours the client depends on:
  * cookie auth (access_token / refresh_token HttpOnly + csrf_token) from
    POST /api/auth/login {email, password}; 401 without a valid access_token;
  * POST requests require X-CSRF-Token == csrf_token cookie (403 otherwise);
  * POST /api/auth/refresh renews an expired access token;
  * ctf_state gating ("not_started" -> empty list, detail 403);
  * POST /api/challenges/<id>/file/download -> {url} pointing at /files/<tok>.
"""
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VALID = {"email": "player@example.com", "password": "pw"}
USER = {"id": 207, "username": "player", "division_id": 1, "role": "user"}


class Layer7State:
    def __init__(self, challenges=None, files=None, solved=(), ctf_state="active",
                 flags=None, submit_429=False):
        self.flags = dict(flags or {})              # chal_id -> correct flag
        self.submit_429 = submit_429
        self.submits = []                           # (chal_id, flag) received
        self.challenges = challenges or []          # list of detail dicts
        self.files = dict(files or {})              # chal_id -> bytes
        self.solved = set(solved)
        self.ctf_state = ctf_state
        self.access = set()
        self.refresh = set()
        self.csrf = set()
        self.n = 0
        self.requests = []                          # (method, path)

    def tok(self, p):
        self.n += 1
        return f"{p}{self.n}"

    def expire_access(self):
        self.access.clear()


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    @property
    def st(self):
        return self.server.state

    def _cookies(self):
        out = {}
        for part in self.headers.get("Cookie", "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out[k] = v
        return out

    def _send(self, code, obj=None, raw=None, cookies=()):
        body = raw if raw is not None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type",
                         "application/octet-stream" if raw is not None else "application/json")
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        return self._cookies().get("access_token") in self.st.access

    def _csrf_ok(self):
        c = self._cookies().get("csrf_token")
        return c and c in self.st.csrf and self.headers.get("X-CSRF-Token") == c

    def _issue(self):
        a, r, c = self.st.tok("a"), self.st.tok("r"), self.st.tok("c")
        self.st.access.add(a)
        self.st.refresh.add(r)
        self.st.csrf.add(c)
        return [f"access_token={a}; Path=/; HttpOnly", f"refresh_token={r}; Path=/; HttpOnly",
                f"csrf_token={c}; Path=/"]

    def _chal(self, cid):
        for c in self.st.challenges:
            if int(c["id"]) == cid:
                return c
        return None

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        p = u.path
        self.st.requests.append(("GET", p))
        if p.startswith("/files/"):
            cid = int(p.rsplit("/", 1)[-1])
            return self._send(200, raw=self.st.files.get(cid, b""))
        if p == "/api/config":
            return self._send(200, {"ctf_start_at": "x", "ctf_end_at": "y"})
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        if p == "/api/me":
            return self._send(200, USER)
        if p == "/api/challenges":
            if self.st.ctf_state != "active":
                return self._send(200, {"ctf_state": self.st.ctf_state, "challenges": []})
            summ = [{k: v for k, v in c.items() if k != "description"}
                    for c in self.st.challenges]
            return self._send(200, {"ctf_state": "active", "challenges": summ})
        if p == f"/api/users/{USER['id']}/solved":
            return self._send(200, [{"challenge_id": i} for i in sorted(self.st.solved)])
        if p.startswith("/api/challenges/"):
            if self.st.ctf_state != "active":
                return self._send(403, {"error": "ctf not started"})
            c = self._chal(int(p.rsplit("/", 1)[-1]))
            if c is None:
                return self._send(404, {"error": "not found"})
            if c.get("is_locked"):
                return self._send(403, {"error": "locked"})
            return self._send(200, c)
        return self._send(404, {"error": "nf"})

    def do_POST(self):
        p = urllib.parse.urlsplit(self.path).path
        self.st.requests.append(("POST", p))
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}") if n else {}
        if p == "/api/auth/login":
            if body.get("email") == VALID["email"] and body.get("password") == VALID["password"]:
                return self._send(200, {"user": USER}, cookies=self._issue())
            return self._send(401, {"error": "invalid credentials"})
        if p == "/api/auth/refresh":
            if self._cookies().get("refresh_token") in self.st.refresh and self._csrf_ok():
                a = self.st.tok("a")
                self.st.access.add(a)
                return self._send(200, {"ok": True},
                                  cookies=[f"access_token={a}; Path=/; HttpOnly"])
            return self._send(401, {"error": "refresh failed"})
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        if not self._csrf_ok():
            return self._send(403, {"error": "csrf"})
        if p.endswith("/submit"):
            cid = int(p.split("/")[3])
            if self.st.submit_429:
                return self._send(429, {"error": "too many"})
            self.st.submits.append((cid, body.get("flag")))
            if cid in self.st.solved:
                return self._send(409, {"error": "already solved"})
            ok = self.st.flags.get(cid) == body.get("flag")
            if ok:
                self.st.solved.add(cid)
            return self._send(200, {"correct": ok})
        if p.endswith("/file/download"):
            cid = int(p.split("/")[3])
            if cid not in self.st.files:
                return self._send(404, {"error": "no file"})
            return self._send(200, {"url": f"/files/{cid}"})
        return self._send(404, {"error": "nf"})


class MockLayer7:
    def __init__(self, **kw):
        self.state = Layer7State(**kw)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.httpd.state = self.state
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def __enter__(self):
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()
