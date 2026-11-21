#!/usr/bin/env python3
"""Poll /api/status until current_epoch >= 2, keeping session warm. Exits when stage flips."""
import sys, time, json
import koth

TARGET = int(sys.argv[1]) if len(sys.argv) > 1 else 2
s = koth.session()

def safe_login():
    try:
        koth.login(s); return True
    except BaseException as e:   # koth.login raises SystemExit on transient 502/no-csrf
        print("login err", e, flush=True); return False

# ensure logged in
try:
    st = koth.status(s)
    if "current_epoch" not in st:
        safe_login(); st = koth.status(s)
except BaseException:
    safe_login(); st = koth.status(s)

while True:
    try:
        st = koth.status(s)
        if "current_epoch" not in st:
            raise RuntimeError("no epoch in status: %r" % st)
    except BaseException as e:
        print("poll err", e, flush=True)
        safe_login()
        time.sleep(10); continue
    ep = st.get("current_epoch")
    now = st.get("server_now"); nxt = st.get("next_epoch_at"); sl = st.get("seconds_left")
    print(f"epoch={ep} round={st.get('current_round')} now={now} next_epoch_at={st.get('next_epoch_at')} cost_w={st.get('cost_weight')}", flush=True)
    koth.save(s)
    if ep is not None and ep >= TARGET:
        print("EPOCH REACHED", ep, flush=True)
        print("FULLSTATUS", json.dumps(st), flush=True)
        break
    time.sleep(22)
