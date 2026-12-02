"""Tests for ops.cards_sync (portable experience-card export/import)."""
import json
import tempfile
import unittest
from pathlib import Path

from ops import cards_sync
from ops.cards import CardStore


class CardsSyncTest(unittest.TestCase):
    def setUp(self):
        self.src = Path(tempfile.mkdtemp()) / "src"
        self.dst = Path(tempfile.mkdtemp()) / "dst"
        self.ndjson = Path(tempfile.mkdtemp()) / "cards.ndjson"

    def _seed(self, store_dir):
        cs = CardStore(store_dir)
        cs.add("crypto", "rsa small-e cube root", "e=3 tiny n", "iroot(c,3)",
               trust="verified", source="solve", model="m1")
        cs.add("misc", "zsteg lsb", "png with hidden lsb", "zsteg -a f.png",
               trust="unverified", source="failure", model="m2")
        return cs

    def test_roundtrip_preserves_cards(self):
        self._seed(self.src)
        n = cards_sync.export_cards(self.src, self.ndjson)
        self.assertEqual(n, 2)
        added = cards_sync.import_cards(self.dst, self.ndjson)
        self.assertEqual(added, 2)
        dst = CardStore(self.dst)
        self.assertEqual(dst.count(), 2)
        # verified card survives as verified (recall's verified-only default holds)
        hits = dst.search("rsa cube root", category="crypto")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["trust"], "verified")
        # the .md companion is rebuilt for Obsidian
        self.assertTrue(any(dst.dir.glob("*.md")))

    def test_import_is_idempotent(self):
        self._seed(self.src)
        cards_sync.export_cards(self.src, self.ndjson)
        self.assertEqual(cards_sync.import_cards(self.dst, self.ndjson), 2)
        # re-importing the same export adds nothing (card_id dedup)
        self.assertEqual(cards_sync.import_cards(self.dst, self.ndjson), 0)
        self.assertEqual(CardStore(self.dst).count(), 2)

    def test_incremental_merge(self):
        cs = self._seed(self.src)
        cards_sync.export_cards(self.src, self.ndjson)
        cards_sync.import_cards(self.dst, self.ndjson)
        # gram grows one more card, re-exports; reader picks up only the new one
        cs.add("rev", "angr symbolic", "flag check loop", "angr explore",
               trust="verified", source="solve")
        cards_sync.export_cards(self.src, self.ndjson)
        self.assertEqual(cards_sync.import_cards(self.dst, self.ndjson), 1)
        self.assertEqual(CardStore(self.dst).count(), 3)

    def test_flag_leaking_card_skipped_on_import(self):
        # a hand-crafted NDJSON line whose recipe carries a flag must never land
        rec = {"card_id": "deadbeef0001", "category": "misc", "technique": "t",
               "signals": "s", "recipe": "answer is FLAG{leaked_secret}",
               "trust": "verified", "source": "solve", "model": "", "created": 1.0}
        self.ndjson.write_text(json.dumps(rec) + "\n", encoding="utf-8")
        self.assertEqual(cards_sync.import_cards(self.dst, self.ndjson), 0)
        self.assertEqual(CardStore(self.dst).count(), 0)

    def test_empty_store_exports_empty(self):
        n = cards_sync.export_cards(self.src, self.ndjson)   # store never created
        self.assertEqual(n, 0)
        self.assertEqual(self.ndjson.read_text(), "")
        self.assertEqual(cards_sync.import_cards(self.dst, self.ndjson), 0)

    def test_cli_export_import(self):
        self._seed(self.src)
        self.assertEqual(cards_sync.main(["export", str(self.ndjson), "--store", str(self.src)]), 0)
        self.assertEqual(cards_sync.main(["import", str(self.ndjson), "--store", str(self.dst)]), 0)
        self.assertEqual(CardStore(self.dst).count(), 2)


if __name__ == "__main__":
    unittest.main()
