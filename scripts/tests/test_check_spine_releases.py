"""scripts/check_spine_releases.py: a module release the spine was not joined from fails."""
import os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import check_spine_releases as c  # noqa: E402


class Case(unittest.TestCase):
    def test_matching_releases_pass(self):
        self.assertEqual(c.problems({"stig_a": "V1R2", "stig_old": "V1R1"}, {"stig_a": "V1R2"}, {"stig_old"}), [])

    def test_a_newer_module_release_fails(self):
        self.assertEqual(c.problems({"stig_a": "V1R3"}, {"stig_a": "V1R2"}, set()),
                         ["stig_a: module implements V1R3, spine joined from V1R2"])

    def test_a_missing_record_fails(self):
        self.assertIn("no release recorded", c.problems({"stig_a": "V1R2"}, {}, set())[0])

    def test_unknown_key_and_stale_exception_fail(self):
        found = c.problems({"stig_a": "V1R2"}, {"stig_a": "V1R2", "stig_b": "V1R1"}, {"stig_a"})
        self.assertEqual(len(found), 2)


if __name__ == "__main__":
    unittest.main()
