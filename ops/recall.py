#!/usr/bin/env python3
"""Verified experience recall for the CONTEST path (the `ctf-solve` skill).

The practice lane grows experience cards in store/practice/cards_store (ops.cards).
Until now those cards were injected only inside the practice supervisor; the
contest solver never saw them. This module is the one bridge: it reads the SAME
card store and prints a recall block to paste into a contest solver sub-agent's
brief.

It reuses ops.cards verbatim, so the growth invariants hold unchanged:
  * VERIFIED-ONLY by default (include_unverified stays False),
  * writeup-derived cards excluded,
  * the block is labelled untrusted reference data and restates the no-guess rule,
  * cards never contain a flag (ops.cards.add refuses flag-shaped text).
It imports no governance file and adds no solver. Prints nothing (exit 0) when
there is no verified experience, so the orchestrator can inject it unconditionally.

    python3 -m ops.recall --category crypto --query "RSA small exponent cube root"
"""
import argparse
from pathlib import Path

from ops.cards import CardStore, recall_block

ROOT = Path(__file__).resolve().parents[1]
STORE = ROOT / "store" / "practice" / "cards_store"


def recall_text(category, query, k=5, max_bytes=2000, store_dir=None,
                include_unverified=False):
    """Verified-only recall block for a challenge's category + title/description.

    Returns "" (not an error) when the store is missing or has no matching
    verified card, so the caller injects it unconditionally.
    """
    store_dir = Path(store_dir) if store_dir else STORE
    if not (store_dir / "cards.db").exists():
        return ""
    cards = CardStore(store_dir)
    q = " ".join(s for s in (category or "", query or "") if s)
    hits = cards.search(q, k=k, category=category or None,
                        include_unverified=include_unverified,
                        exclude_sources=("writeup",))
    return recall_block(hits, max_bytes=max_bytes)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--category", default="", help="challenge category (crypto/web/rev/pwn/misc)")
    ap.add_argument("--query", default="", help="title + brief description of the challenge")
    ap.add_argument("--k", type=int, default=5)
    ap.add_argument("--max-bytes", type=int, default=2000)
    ap.add_argument("--store", default="", help="override card store dir (tests)")
    ap.add_argument("--include-unverified", action="store_true",
                    help="also surface unverified hints (off by default; contest stays verified-only)")
    args = ap.parse_args(argv)
    text = recall_text(args.category, args.query, k=args.k, max_bytes=args.max_bytes,
                       store_dir=args.store or None, include_unverified=args.include_unverified)
    if text:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
