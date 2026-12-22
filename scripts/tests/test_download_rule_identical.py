#!/usr/bin/env python3
"""The rule "a download that is executed" stands in two gates, because a module may not call another package's functions
(scripts/check_per_file_load.py). This test fails when the two copies, or the two test tables, differ."""
from __future__ import annotations

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2] / "enforcement"


def between(path: pathlib.Path, name: str) -> str:
    text = path.read_text()
    begin, end = f"# >>> {name}", f"# <<< {name}"
    if text.count(begin) != 1 or text.count(end) != 1:
        raise AssertionError(f"{path}: expected one '{begin}' and one '{end}'")
    return text.split(begin, 1)[1].split(end, 1)[0]


class DownloadRule(unittest.TestCase):
    maxDiff = None

    def test_rule_is_the_same_text_in_both_gates(self) -> None:
        self.assertEqual(
            between(ROOT / "cicd/cicd_pipeline.rego", "download rule"),
            between(ROOT / "dockerfile/sentinel_dockerfile.rego", "download rule"),
        )

    def test_table_is_the_same_in_both_tests(self) -> None:
        self.assertEqual(
            between(ROOT / "cicd/tests/test_cicd_pipeline_downloads.rego", "download table"),
            between(ROOT / "dockerfile/tests/test_sentinel_dockerfile_downloads.rego", "download table"),
        )


if __name__ == "__main__":
    unittest.main()
