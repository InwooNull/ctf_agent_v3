#!/usr/bin/env python3
"""Generic fuzz-verifier for a glasshouse payload against the kit's VM.
Usage: python3 fuzz_verify.py <kit_dir> <payload.ghb> [N] [FLAG_SIZE]
Imports glasshouse from kit_dir, generates N random beacon/flag pairs, runs the
payload, and checks output == flag exactly. Reports pass count, gas stats."""
import sys, os, random, importlib.util

kit_dir = sys.argv[1]
payload = sys.argv[2]
N = int(sys.argv[3]) if len(sys.argv) > 3 else 5000

spec = importlib.util.spec_from_file_location("gh_kit", os.path.join(kit_dir, "glasshouse.py"))
gh = importlib.util.module_from_spec(spec)
sys.modules["gh_kit"] = gh
spec.loader.exec_module(gh)

FLAG_SIZE = getattr(gh, "FLAG_SIZE", 48)
code = open(payload, "rb").read()
print(f"kit={kit_dir} payload={payload} bytes={len(code)} FLAG_SIZE={FLAG_SIZE} MASK=0x{getattr(gh,'OPCODE_MASK',0):02x} N={N}")

rng = random.Random(1234)
ok = 0
fail_examples = []
gmin = 10**9; gmax = 0; gsum = 0
ALNUM = [c for c in range(0x21, 0x7f)]
for i in range(N):
    beacon = bytes(rng.randrange(256) for _ in range(8))
    # realistic flag: Layer7{...} with printable body
    body = bytes(rng.choice(ALNUM) for _ in range(FLAG_SIZE - 8))
    flag = b"Layer7{" + body + b"}"
    assert len(flag) == FLAG_SIZE, len(flag)
    try:
        res = gh.run(code, beacon, flag)
        out = res.output
        g = res.gas
    except Exception as e:
        if len(fail_examples) < 5:
            fail_examples.append((beacon.hex(), "EXC:" + repr(e)))
        continue
    if out == flag:
        ok += 1
        gmin = min(gmin, g); gmax = max(gmax, g); gsum += g
    else:
        if len(fail_examples) < 5:
            fail_examples.append((beacon.hex(), f"out={out[:60]!r} flag={flag[:60]!r}"))

print(f"PASS {ok}/{N}")
if ok:
    print(f"gas: min={gmin} max={gmax} avg={gsum/ok:.1f}  (3-run gas sum ~= {3*gsum//ok})")
if fail_examples:
    print("FAIL examples:")
    for b, info in fail_examples:
        print("  beacon", b, info)
