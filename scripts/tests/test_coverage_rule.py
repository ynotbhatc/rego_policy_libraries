"""The "which package does this test package test" rule, shared by the coverage scripts."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import check_test_floor  # noqa: E402
import coverage_report  # noqa: E402
import coverage_stamp  # noqa: E402


class NamedPackage(unittest.TestCase):
    def test_only_a_test_suffix_is_removed(self):
        for test_pkg, policy in {
            "a.security_testing": "a.security_testing",
            "a.security_testing_test": "a.security_testing",
            "cis_rhel9.main_test": "cis_rhel9.main",
            "pci_dss_tests.x_test": "pci_dss.x",
        }.items():
            self.assertEqual(coverage_report.named_package(test_pkg), policy)

    def test_floor_counts_security_testing_under_its_own_name(self):
        policies = {"a.security_testing"}
        self.assertEqual(check_test_floor.owner("a.security_testing_test", "", policies), "a.security_testing")

    def test_stamp_uses_the_report_rule(self):
        self.assertIs(coverage_stamp.tested_packages, coverage_report.tested_packages)


if __name__ == "__main__":
    unittest.main()
