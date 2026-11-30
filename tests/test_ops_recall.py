"""The contest-path experience bridge (ops.recall): verified-only, category-scoped."""
import tempfile
import unittest
from pathlib import Path

from ops.cards import CardStore
from ops.recall import recall_text


def _seed(tmp):
    store = Path(tmp) / "cards_store"
    s = CardStore(store)
    s.add("crypto", "small-exponent cube root",
          "e=3 and ciphertext small; no padding",
          "take the integer cube root of the ciphertext when e=3",
          trust="verified", source="solve")
    s.add("crypto", "wiener small private exponent",
          "d small relative to modulus",
          "continued-fraction convergents of e over N",
          trust="unverified", source="failure")
    s.add("web", "union-based sqli",
          "error reflects the injected input",
          "UNION SELECT to dump columns",
          trust="verified", source="solve")
    return store


class RecallTest(unittest.TestCase):
    def test_injects_only_verified_in_category(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = _seed(tmp)
            block = recall_text("crypto", "RSA e=3 cube root small exponent", store_dir=store)
            self.assertIn("cube root", block)            # verified crypto card is in
            self.assertNotIn("wiener", block.lower())    # unverified card excluded
            self.assertNotIn("union", block.lower())     # other-category card excluded
            self.assertIn("Never report a flag", block)  # no-guess reminder preserved

    def test_can_opt_into_unverified(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = _seed(tmp)
            block = recall_text("crypto", "small private exponent wiener", store_dir=store,
                                include_unverified=True)
            self.assertIn("wiener", block.lower())
            self.assertIn("[UNVERIFIED hint]", block)

    def test_empty_when_store_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(recall_text("crypto", "anything", store_dir=Path(tmp) / "nope"), "")


if __name__ == "__main__":
    unittest.main()
