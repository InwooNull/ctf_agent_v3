"""Offline unit tests for the Dreamhack collector logic (no network)."""
import unittest

from connector import dreamhack_client as dh


class DreamhackLogicTest(unittest.TestCase):
    def test_category_mapping(self):
        self.assertEqual(dh.category_of({"tags": ["crypto"]}), "crypto")
        self.assertEqual(dh.category_of({"tags": ["reversing"]}), "rev")
        self.assertEqual(dh.category_of({"tags": ["forensic"]}), "misc")
        self.assertEqual(dh.category_of({"tags": ["pwnable"]}), "pwn")
        self.assertIsNone(dh.category_of({"tags": ["blockchain"]}))
        self.assertIsNone(dh.category_of({"tags": []}))

    def test_flag_format_parsing(self):
        self.assertEqual(dh.flag_format_from("인증은 `DH{}` 포맷"), "DH{...}")
        self.assertEqual(dh.flag_format_from("flag is dreamhack{some_value}"), "dreamhack{...}")
        self.assertEqual(dh.flag_format_from("no format here"), "DH{...}")  # fallback
        self.assertEqual(dh.flag_format_from(""), "DH{...}")

    def test_is_collectible_filters(self):
        cats = ("crypto", "misc", "rev")
        easy = {"tags": ["crypto"], "needs_vm": False, "is_beginner": True, "tier": 3}
        self.assertTrue(dh.is_collectible(easy, cats, max_tier=10, beginner_only=False))
        # remote-instance challenge excluded
        self.assertFalse(dh.is_collectible({**easy, "needs_vm": True}, cats, 10, False))
        # wrong category excluded
        self.assertFalse(dh.is_collectible({**easy, "tags": ["web"]}, cats, 10, False))
        # too hard excluded
        self.assertFalse(dh.is_collectible({**easy, "tier": 20}, cats, 10, False))
        # beginner_only excludes non-beginner
        self.assertFalse(dh.is_collectible({**easy, "is_beginner": False}, cats, 10, True))

    def test_csrf_extraction(self):
        self.assertEqual(dh._csrf_from_cookie("a=1; csrf_token=TOKEN123; b=2"), "TOKEN123")
        self.assertEqual(dh._csrf_from_cookie("csrftoken=XYZ"), "XYZ")
        self.assertEqual(dh._csrf_from_cookie("nothing=here"), "")

    def test_filename_from_disposition(self):
        class H(dict):
            def get(self, k, d=""):
                return dict.get(self, k, d)
        self.assertEqual(dh._filename(H({"Content-Disposition": 'attachment; filename="prob.zip"'}), 9, ""), "prob.zip")
        self.assertEqual(dh._filename(H({}), 9, "application/zip"), "dh_9.zip")
        self.assertEqual(dh._filename(H({}), 9, ""), "dh_9.bin")


if __name__ == "__main__":
    unittest.main()
