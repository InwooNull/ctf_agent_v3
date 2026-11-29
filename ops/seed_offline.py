#!/usr/bin/env python3
"""Seed the practice queue with self-contained OFFLINE crypto challenges.

A stop-gap problem source until the site collectors are added (those need a
hand-logged-in session, which is a user step). These are generated locally with
known answers, written to an isolated per-challenge dir under ~/ctf_inbox, and
queued. Solving them exercises the whole autonomous pipeline (gate -> solve ->
verify -> experience card) without any network, login, or user action, and with
real (if modest) crypto variety. Flags are embedded in the artifacts; the
supervisor still only accepts a flag a sandbox execution actually printed.

    python3 -m ops.seed_offline            # add the default set
    python3 -m ops.seed_offline --n 8
"""
import argparse
import base64
import json
import os
import random
from pathlib import Path

from ops.problems import ProblemQueue

ROOT = Path(__file__).resolve().parents[1]
INBOX = Path(os.environ.get("CTF_INBOX", Path.home() / "ctf_inbox"))


def _mr(n, k=20):
    if n < 2:
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        if all((x := pow(x, 2, n)) != n - 1 for _ in range(r - 1)):
            return False
    return True


def _prime(bits):
    while True:
        c = random.getrandbits(bits) | 1 | (1 << (bits - 1))
        if _mr(c):
            return c


def gen_rsa_cube(flag):
    m = int.from_bytes(flag.encode(), "big")
    n = _prime(390) * _prime(390)
    assert m ** 3 < n
    return ("crypto", {"n": str(n), "e": 3, "c": str(pow(m, 3, n))},
            "RSA with e=3, unpadded. params.json has n, e, c. Recover the flag flag{...}.")


def gen_rsa_smallfactor(flag):
    m = int.from_bytes(flag.encode(), "big")
    # small balanced primes so factoring n is the intended, feasible path
    p, q = _prime(140), _prime(140)
    n = p * q
    while n <= m:
        q = _prime(150)
        n = p * q
    e = 65537
    from math import gcd
    phi = (p - 1) * (q - 1)
    if gcd(e, phi) != 1:
        return None
    d = pow(e, -1, phi)
    return ("crypto", {"n": str(n), "e": e, "c": str(pow(m, e, n))},
            "RSA with a small (factorable) modulus. params.json has n, e, c. Recover flag{...}.")


def gen_xor_singlebyte(flag):
    k = random.randrange(1, 256)
    ct = bytes(b ^ k for b in flag.encode())
    return ("crypto", {"hex_ciphertext": ct.hex()},
            "Single-byte XOR. cipher.json has hex_ciphertext. Recover the flag flag{...}.")


def gen_base_layers(flag):
    data = flag.encode()
    for _ in range(3):
        data = base64.b64encode(data)
    return ("misc", {"blob": data.decode()},
            "The flag is wrapped in several layers of base64. data.json has blob. Recover flag{...}.")


GENERATORS = [gen_rsa_cube, gen_rsa_smallfactor, gen_xor_singlebyte, gen_base_layers]


def seed(n=6, seed_val=None):
    random.seed(seed_val)
    INBOX.mkdir(parents=True, exist_ok=True)
    (ROOT / "store" / "practice").mkdir(parents=True, exist_ok=True)
    q = ProblemQueue(ROOT / "store" / "practice" / "problems.db")
    added = 0
    i = 0
    while added < n:
        g = GENERATORS[i % len(GENERATORS)]
        i += 1
        flag = "flag{" + "".join(random.choice("abcdef0123456789") for _ in range(12)) + "}"
        res = g(flag)
        if res is None:
            continue
        category, params, desc = res
        pid = f"seed_{added:02d}_{g.__name__[4:]}"
        d = INBOX / pid
        d.mkdir(parents=True, exist_ok=True)
        fname = "params.json" if "n" in params else ("cipher.json" if "hex_ciphertext" in params
                                                     else "data.json")
        (d / fname).write_text(json.dumps(params, indent=2))
        (d / "challenge.json").write_text(json.dumps(
            {"id": pid, "category": category, "flag_format": "flag{...}", "files": [fname],
             "description": desc}, indent=2))
        if q.add(pid, "seed_offline", category, str(d), flag_format="flag{...}"):
            added += 1
    print(f"seeded {added} offline challenges into {INBOX}; queue={q.counts()}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=6)
    ap.add_argument("--seed", type=int, default=None)
    seed(**{"n": ap.parse_args().n, "seed_val": ap.parse_args().seed})
