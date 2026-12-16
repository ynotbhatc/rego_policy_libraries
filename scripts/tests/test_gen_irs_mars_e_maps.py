"""Tests for scripts/gen_irs_1075_framework_map.py and scripts/gen_mars_e_framework_map.py (no network, no PDF).

Run: python3 -m unittest scripts/tests/test_gen_irs_mars_e_maps.py
"""
import json, pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import gen_irs_1075_framework_map as irs  # noqa: E402
import gen_mars_e_framework_map as mars  # noqa: E402

TEXT = """
4.0 NIST 800-53 SECURITY AND PRIVACY CONTROLS ____ 88
 4.1 ACCESS CONTROL ____ 88
   AC-2 Account Management ____ 88
   AC-7: Unsuccessful Logon Attempts ____ 92
Exhibit 1 IRC ____ 188
4.0 NIST 800-53 SECURITY AND PRIVACY CONTROLS
4.1 ACCESS CONTROL
AC-2 Account Management
    a. Define and document
Control Enhancements:
(CE-1) Automated System Account Management: Support
(CE-13): Disable Accounts for High-Risk Individual: Disable
IRS-Defined: something with no id; see AC-7 (CE-2) in running text
AC-7: Unsuccessful Logon Attempts
Supplemental Guidance: a designation in running text, (CE-2), is not an entry
Exhibit 1 IRC
"""

CATALOG = {"active": ["AC-2", "AC-7", "MA-1", "MA-4", "IA-2(1)", "IA-2(2)", "PT-2"], "withdrawn": ["MA-4(2)", "SC-19"]}


class Irs(unittest.TestCase):
    def test_headings_and_ce_designations_are_read_in_order(self):
        self.assertEqual(irs.parse(TEXT), ["AC-2", "AC-2(1)", "AC-2(13)", "AC-7"])

    def test_a_heading_the_contents_do_not_list_stops_the_build(self):
        with self.assertRaises(SystemExit):
            irs.parse(TEXT.replace("AC-7: Unsuccessful Logon Attempts\nSupp", "AC-8: System Use Notification\nSupp"))

    def test_an_id_the_catalog_does_not_know_stops_the_build(self):
        doc = json.loads(irs.LIST.read_text())["irs_1075_controls"]
        doc = dict(doc, controls=["AC-2", "ZZ-9"])
        with self.assertRaises(SystemExit):
            irs.entry(doc, CATALOG)

    def test_the_committed_list_builds_the_shipped_entry(self):
        self.assertEqual(irs.main(["--check"]), 0)


class MarsE(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads(mars.TABLES.read_text())["nist_800_53_r4_to_r5"]
        self.catalog = json.loads(mars.OUT.read_text())["catalog_800_53"]

    def test_the_committed_tables_build_the_shipped_entry(self):
        self.assertEqual(mars.main(["--check"]), 0)

    def test_every_row_is_joined_or_listed_and_nothing_else(self):
        e = mars.entry(self.doc, self.catalog)
        ids = mars.module_ids()
        self.assertEqual(sorted(list(e["map"]) + list(e["not_joined"])), sorted(ids))
        self.assertEqual(set(e["map"]), set(e["chain"]))

    def test_a_withdrawn_row_takes_only_the_controls_nist_names(self):
        e = mars.entry(self.doc, self.catalog)
        self.assertEqual(e["map"]["IA-5 (11)"], ["IA-2(1)", "IA-2(2)"])
        self.assertEqual(e["map"]["MA-4 (2)"], ["MA-1", "MA-4"])
        self.assertNotIn("SC-19", e["map"])
        self.assertEqual(e["not_joined"]["SC-19"]["r5"], [])

    def test_a_successor_that_is_not_an_active_rev_5_id_stops_the_build(self):
        doc = json.loads(json.dumps(self.doc))
        doc["withdrawn_in_rev5"]["MA-4(2)"] = "Incorporated into MA-99"
        with self.assertRaises(SystemExit):
            mars.entry(doc, self.catalog)

    def test_a_row_nist_lists_as_new_in_rev_5_stops_the_build(self):
        doc = json.loads(json.dumps(self.doc))
        doc["carried_under_the_same_id"].remove("AC-7")
        with self.assertRaises(SystemExit):
            mars.entry(doc, self.catalog)


if __name__ == "__main__":
    unittest.main()
