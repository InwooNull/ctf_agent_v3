#!/usr/bin/env python3
"""Layer7 KoTH 2026 client helper. Keeps a persistent cookie jar on disk."""
import os, re, sys, json, pickle, pathlib

import requests

BASE = "https://koth2026.layer7.kr"
HERE = pathlib.Path(__file__).resolve().parent
JAR = HERE / "cookies.pkl"
TOKEN = os.environ.get("LAYER7_KOTH_TOKEN", "")

def session():
    s = requests.Session()
    s.headers["User-Agent"] = "koth-client/1.0"
    if JAR.exists():
        try:
            s.cookies.update(pickle.loads(JAR.read_bytes()))
        except Exception:
            pass
    return s

def save(s):
    JAR.write_bytes(pickle.dumps(s.cookies))

def login(s):
    r = s.get(BASE + "/login", timeout=20)
    m = re.search(r'name=["\']csrf["\']\s+value=["\']([^"\']+)["\']', r.text)
    if not m:
        m = re.search(r'name=["\']csrf["\'][^>]*value=["\']([^"\']+)["\']', r.text)
    if not m:
        print("CSRF not found. login page snippet:", file=sys.stderr)
        print(r.text[:2000], file=sys.stderr)
        raise SystemExit("no csrf")
    csrf = m.group(1)
    r2 = s.post(BASE + "/login", data={"csrf": csrf, "token": TOKEN},
                allow_redirects=False, timeout=20)
    save(s)
    return r2.status_code, dict(r2.headers)

def status(s):
    r = s.get(BASE + "/api/status", timeout=20)
    try:
        return r.json()
    except Exception:
        return {"_status_code": r.status_code, "_text": r.text[:500]}

if __name__ == "__main__":
    s = session()
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "login":
        code, hdr = login(s)
        print("login http", code)
        print("location:", hdr.get("Location"))
        print("set-cookie present:", "Set-Cookie" in hdr)
    elif cmd == "status":
        print(json.dumps(status(s), ensure_ascii=False, indent=2))
    elif cmd == "get":
        r = s.get(BASE + sys.argv[2], timeout=20)
        print("HTTP", r.status_code, "len", len(r.text))
        sys.stdout.write(r.text)
