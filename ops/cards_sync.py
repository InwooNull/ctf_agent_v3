#!/usr/bin/env python3
"""Portable export / import for experience cards, so the gram practice lane's
growth reaches other boxes (above all the interactive `ctf-solve` contest
solver, which reads the SAME store via ops.recall).

Why NDJSON and not the raw SQLite db:
  * text -> git-trackable, diffable, reviewable (the raw cards.db is gitignored
    runtime state and a binary blob that merges badly),
  * import is idempotent: cards are keyed by their content-derived card_id, so
    re-importing the same file adds nothing and two boxes never double-count,
  * the gram is the sole writer, every other box only imports -> no conflicts.

Invariants preserved (same as ops.cards):
  * never carries a flag: export cannot emit one (ops.cards.add already refuses
    flag-shaped card text on write), and import re-checks FLAG_RE defensively and
    skips any card that would leak one,
  * trust / source / card_id / created are copied verbatim, so a `verified` card
    stays verified and recall's verified-only default keeps holding,
  * touches no governance file and adds no solver; it only moves existing rows.

    # on the gram (writer):
    python3 -m ops.cards_sync export growth/cards_export.ndjson
    # on any reader box, after pulling the file:
    python3 -m ops.cards_sync import growth/cards_export.ndjson
"""
import argparse
import json
import sqlite3
import time
from pathlib import Path

from ops.cards import CardStore, FLAG_RE

ROOT = Path(__file__).resolve().parents[1]
STORE = ROOT / "store" / "practice" / "cards_store"
# the 9 columns of the FTS5 `cards` table, in table order (see ops.cards.CardStore)
COLUMNS = ("card_id", "category", "technique", "signals", "recipe",
           "trust", "source", "model", "created")


def export_cards(store_dir, out_path):
    """Dump every card row to NDJSON, sorted deterministically. Returns the count.

    A missing store is not an error: it writes an empty file (0 cards), so the
    gram can run this before it has solved anything and the reader still sees a
    valid, empty export."""
    store_dir = Path(store_dir)
    db_path = store_dir / "cards.db"
    rows = []
    if db_path.exists():
        db = sqlite3.connect(str(db_path))
        try:
            rows = db.execute(
                "SELECT card_id, category, technique, signals, recipe, trust, "
                "source, model, created FROM cards ORDER BY created, card_id"
            ).fetchall()
        finally:
            db.close()
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(dict(zip(COLUMNS, r)), sort_keys=True, ensure_ascii=False)
             for r in rows]
    out_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return len(lines)


def _md_for(rec):
    """Rebuild the Obsidian-readable card .md for an imported row (same shape as
    ops.cards.add writes)."""
    try:
        created_f = float(rec.get("created") or time.time())
    except (TypeError, ValueError):
        created_f = time.time()
    return (f"---\nid: {rec.get('card_id','')}\ncategory: {rec.get('category','')}\n"
            f"technique: {rec.get('technique','')}\ntrust: {rec.get('trust','unverified')}\n"
            f"source: {rec.get('source','solve')}\nmodel: {rec.get('model','')}\nchallenge: \n"
            f"created: {time.strftime('%Y-%m-%d', time.gmtime(created_f))}\n---\n\n"
            f"## Signals\n{rec.get('signals','')}\n\n## Recipe\n{rec.get('recipe','')}\n")


def import_cards(store_dir, in_path):
    """Upsert NDJSON cards into the local store. Idempotent: a card_id already
    present is skipped. Returns the number of NEW cards added."""
    store_dir = Path(store_dir)
    cards = CardStore(store_dir)   # creates cards.db + cards/ if absent
    existing = {r[0] for r in cards.db.execute("SELECT card_id FROM cards").fetchall()}
    added = 0
    for line in Path(in_path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        cid = rec.get("card_id")
        if not cid or cid in existing:
            continue
        text = "\n".join([rec.get("category", ""), rec.get("technique", ""),
                          rec.get("signals", ""), rec.get("recipe", "")])
        if FLAG_RE.search(text):
            continue   # defensive: a card must never carry a flag, even via import
        cards.db.execute(
            "INSERT INTO cards VALUES (?,?,?,?,?,?,?,?,?)",
            (cid, rec.get("category", ""), rec.get("technique", ""),
             rec.get("signals", ""), rec.get("recipe", ""),
             rec.get("trust", "unverified"), rec.get("source", "solve"),
             rec.get("model", ""), rec.get("created") or time.time()))
        (cards.dir / f"{cid}.md").write_text(_md_for(rec), encoding="utf-8")
        existing.add(cid)
        added += 1
    cards.db.commit()
    return added


def main(argv=None):
    ap = argparse.ArgumentParser(description="export/import experience cards (NDJSON)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pe = sub.add_parser("export", help="dump the card store to an NDJSON file")
    pe.add_argument("out")
    pe.add_argument("--store", default="", help="override card store dir (default: practice store)")
    pi = sub.add_parser("import", help="load an NDJSON file into the card store (idempotent)")
    pi.add_argument("inp")
    pi.add_argument("--store", default="", help="override card store dir (default: practice store)")
    args = ap.parse_args(argv)
    store = Path(args.store) if args.store else STORE
    if args.cmd == "export":
        n = export_cards(store, args.out)
        print(f"exported {n} cards -> {args.out}")
        return 0
    if args.cmd == "import":
        n = import_cards(store, args.inp)
        print(f"imported {n} new cards <- {args.inp}")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
