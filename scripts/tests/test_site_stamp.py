"""The "Last updated" stamp of the published site: stable when nothing changed, new when the page changed."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from site_stamp import STAMP, stamped  # noqa: E402

PAGE = "<html><body>\n<p>{}</p>\n</body></html>\n"


class SiteStamp(unittest.TestCase):
    def test_new_page_is_dated_today(self):
        out = stamped(PAGE.format("a"), None, "2026-01-02")
        self.assertEqual(STAMP.findall(out), ["2026-01-02"])

    def test_unchanged_page_keeps_its_date(self):
        old = stamped(PAGE.format("a"), None, "2026-01-02")
        self.assertEqual(stamped(PAGE.format("a"), old, "2026-03-04"), old)

    def test_changed_page_gets_the_new_date(self):
        old = stamped(PAGE.format("a"), None, "2026-01-02")
        self.assertEqual(STAMP.findall(stamped(PAGE.format("b"), old, "2026-03-04")), ["2026-03-04"])

    def test_page_without_body_end_is_an_error(self):
        with self.assertRaises(ValueError):
            stamped("", None, "2026-01-02")


if __name__ == "__main__":
    unittest.main()
