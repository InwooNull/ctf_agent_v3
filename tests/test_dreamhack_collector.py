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

    def test_download_body_url_parsing(self):
        # bare JSON string (what Dreamhack actually returns)
        self.assertEqual(dh._url_from_download_body(b'"https://s3/f.zip?sig=x"', "application/json"),
                         "https://s3/f.zip?sig=x")
        # object form
        self.assertEqual(dh._url_from_download_body(b'{"url":"https://s3/f.bin"}', "application/json"),
                         "https://s3/f.bin")
        # not a url
        self.assertIsNone(dh._url_from_download_body(b'"not a url"', "application/json"))
        self.assertIsNone(dh._url_from_download_body(b'binary\x00stuff', "application/octet-stream"))

    def test_name_from_url(self):
        self.assertEqual(dh._name_from_url("https://s3.aws.com/path/chal.zip?X-Amz-Sig=abc"), "chal.zip")
        self.assertEqual(dh._name_from_url("https://s3.aws.com/path/noext?sig=1"), "")

    def test_select_excludes_known_and_pages(self):
        pages = {
            1: {"results": [{"id": 1, "tags": ["crypto"], "needs_vm": False, "is_beginner": True, "tier": 3},
                            {"id": 2, "tags": ["crypto"], "needs_vm": False, "is_beginner": True, "tier": 3}],
                "next": "p2"},
            2: {"results": [{"id": 3, "tags": ["reversing"], "needs_vm": False, "is_beginner": True, "tier": 3}],
                "next": None},
        }
        orig = dh.list_challenges
        dh.list_challenges = lambda page=1, **k: pages.get(page, {"results": [], "next": None})
        try:
            sel = dh.select(("crypto", "rev"), limit=5, max_tier=10, rate=0, exclude_ids={"dh_1"})
        finally:
            dh.list_challenges = orig
        self.assertEqual([c["id"] for c in sel], [2, 3])   # dh_1 skipped; page 1 -> 2 traversed

    def test_select_balances_across_categories(self):
        # a rev-flooded feed (raw list is solve-count ordered); balanced select must NOT skew
        feed = [{"id": i, "tags": ["reversing"], "needs_vm": False, "is_beginner": True, "tier": 3} for i in range(1, 31)]
        feed += [{"id": 100 + i, "tags": ["crypto"], "needs_vm": False, "is_beginner": True, "tier": 3} for i in range(10)]
        feed += [{"id": 200 + i, "tags": ["misc"], "needs_vm": False, "is_beginner": True, "tier": 3} for i in range(10)]
        orig = dh.list_challenges
        dh.list_challenges = lambda page=1, **k: ({"results": feed, "next": None} if page == 1
                                                  else {"results": [], "next": None})
        try:
            sel = dh.select(("crypto", "misc", "rev"), limit=6, max_tier=10, rate=0)
        finally:
            dh.list_challenges = orig
        cats = [dh.category_of(c) for c in sel]
        self.assertEqual(cats.count("crypto"), 2)   # 6 split evenly over 3 fields -> 2 each
        self.assertEqual(cats.count("misc"), 2)
        self.assertEqual(cats.count("rev"), 2)      # NOT 6 rev despite the flood

    def test_filename_from_disposition(self):
        class H(dict):
            def get(self, k, d=""):
                return dict.get(self, k, d)
        self.assertEqual(dh._filename(H({"Content-Disposition": 'attachment; filename="prob.zip"'}), 9, ""), "prob.zip")
        self.assertEqual(dh._filename(H({}), 9, "application/zip"), "dh_9.zip")
        self.assertEqual(dh._filename(H({}), 9, ""), "dh_9.bin")


if __name__ == "__main__":
    unittest.main()
