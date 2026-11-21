#!/usr/bin/env python3
"""Download the (new) glasshouse-kit.zip and extract into a fresh dir."""
import sys, os, io, zipfile, hashlib
import koth

OUT = sys.argv[1] if len(sys.argv) > 1 else "kit_s2/glasshouse-kit"
s = koth.session()
r = s.get(koth.BASE + "/downloads/glasshouse-kit.zip", timeout=30)
print("download HTTP", r.status_code, "bytes", len(r.content), "sha", hashlib.sha256(r.content).hexdigest()[:16])
if r.status_code != 200 or len(r.content) < 100:
    print("BAD DOWNLOAD"); sys.exit(1)
os.makedirs(OUT, exist_ok=True)
zf = zipfile.ZipFile(io.BytesIO(r.content))
print("names:", zf.namelist())
# extract flattening any top dir
for n in zf.namelist():
    if n.endswith('/'):
        continue
    base = os.path.basename(n)
    with zf.open(n) as f:
        open(os.path.join(OUT, base), 'wb').write(f.read())
print("extracted to", OUT)
for f in sorted(os.listdir(OUT)):
    print("  ", f, os.path.getsize(os.path.join(OUT, f)))
