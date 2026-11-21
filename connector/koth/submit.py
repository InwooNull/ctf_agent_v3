#!/usr/bin/env python3
"""KoTH submit helper: scrape csrf from /dashboard, POST .ghb to /submissions, read result."""
import sys, re, time
import koth

def scrape_csrf(s):
    r = s.get(koth.BASE + "/dashboard", timeout=20)
    if r.status_code != 200:
        # try login then retry
        koth.login(s)
        r = s.get(koth.BASE + "/dashboard", timeout=20)
    m = re.search(r'action="/submissions"[^>]*>.*?name=["\']csrf["\']\s+value=["\']([^"\']+)["\']',
                  r.text, re.S)
    if not m:
        m = re.search(r'name=["\']csrf["\']\s+value=["\']([^"\']+)["\']', r.text)
    if not m:
        raise SystemExit("no csrf on dashboard; logged out?")
    return m.group(1), r.text

def history(text):
    # return list of (id, stage, time, file, size, status, result)
    rows = []
    for tr in re.findall(r'<tr>(.*?)</tr>', text, re.S):
        tds = re.findall(r'<td>(.*?)</td>', tr, re.S)
        if len(tds) >= 7 and tds[0].strip().startswith('#'):
            clean = [re.sub(r'<[^>]+>', '', x).strip() for x in tds[:7]]
            rows.append(clean)
    return rows

def submit(path):
    s = koth.session()
    csrf, _ = scrape_csrf(s)
    with open(path, 'rb') as f:
        data = f.read()
    import os
    fn = os.path.basename(path)
    r = s.post(koth.BASE + "/submissions",
               data={"csrf": csrf},
               files={"payload": (fn, data, "application/octet-stream")},
               allow_redirects=True, timeout=30)
    koth.save(s)
    print("submit HTTP", r.status_code, "bytes", len(data), "file", fn)
    # fetch fresh dashboard to read status
    time.sleep(1.0)
    r2 = s.get(koth.BASE + "/dashboard", timeout=20)
    rows = history(r2.text)
    print("=== submission history (top 5) ===")
    for row in rows[:5]:
        print(" | ".join(row))
    return rows

if __name__ == "__main__":
    submit(sys.argv[1])
