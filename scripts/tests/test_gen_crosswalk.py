"""tools/stig_generators/gen_crosswalk.py: rule ids DISA reuses across STIGs must survive a re-join of either STIG.

Each test builds a small CCI list, catalogs and a data.json in a temp directory and runs the generator's two
modes against them: main() (one catalog per prefix) and add() (catalogs that may share ids with another STIG).
"""
import contextlib, hashlib, io, json, os, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "tools", "stig_generators"))
import gen_crosswalk as g  # noqa: E402

CCI = """<?xml version="1.0"?>
<cci_list xmlns="http://iase.disa.mil/cci"><metadata><version>test</version></metadata><cci_items>
%s</cci_items></cci_list>"""
ITEM = '<cci_item id="%s"><references><reference version="5" index="%s"/></references></cci_item>\n'
CCIS = {"CCI-1": "AC-6 (1)", "CCI-2": "AU-10", "CCI-3": "AU-12", "CCI-4": "CM-6"}


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        os.mkdir(os.path.join(d, "catalogs"))
        self.cci = os.path.join(d, "cci.xml")
        open(self.cci, "w").write(CCI % "".join(ITEM % kv for kv in CCIS.items()))
        self.data = os.path.join(d, "data.json")
        json.dump({"meta": {"source": "test"}, "map": {}}, open(self.data, "w"))
        self._old = (g.CATS, g.DATA)
        g.CATS, g.DATA = os.path.join(d, "catalogs"), self.data

    def tearDown(self):
        g.CATS, g.DATA = self._old
        self.tmp.cleanup()

    def catalog(self, key, rules):
        json.dump({"benchmark": key, "version": "V1R1", "release_date": "01 Jan 2026",
                   "rules": [{"stig_id": k, "ccis": v} for k, v in rules.items()]},
                  open(os.path.join(g.CATS, f"{key}.json"), "w"))

    def run_main(self, *keys):
        with contextlib.redirect_stdout(io.StringIO()):
            g.main(self.cci, list(keys))
        return json.load(open(self.data))

    def run_add(self, *pairs):
        with contextlib.redirect_stdout(io.StringIO()):
            g.add(self.cci, list(pairs))
        return json.load(open(self.data))

    # the controls a report naming `fw` (or none) reads for rule k: crosswalk/correlation.rego's lookup
    @staticmethod
    def controls(d, k, fw=None):
        return d.get("overrides", {}).get(fw, {}).get(k, d["map"].get(k))

    # ---- default mode against ids an --add benchmark owns (finding: main() replaced every entry of the prefix)
    def test_default_join_keeps_entries_an_add_benchmark_owns(self):
        self.catalog("xe", {"CISC-ND-000010": ["CCI-1"], "CISC-ND-000020": ["CCI-2"]})
        self.catalog("nx", {"CISC-ND-000010": ["CCI-1"], "CISC-ND-000900": ["CCI-4"]})
        self.run_main("xe")
        d = self.run_add("nx=stig_nx")
        self.assertEqual(d["meta"]["benchmarks"]["stig_nx"]["ids"], ["CISC-ND-000900"])
        self.assertEqual(d["meta"]["benchmarks"]["stig_nx"]["shared"], ["CISC-ND-000010"])
        d = self.run_main("xe")   # the documented default command, re-run
        self.assertEqual(d["map"]["CISC-ND-000900"], ["CM-6"], "the NX-OS-only rule must still be mapped")
        self.assertEqual(d["map"]["CISC-ND-000020"], ["AU-10"])
        self.assertEqual(d["meta"]["benchmarks"]["stig_nx"]["ids"], ["CISC-ND-000900"])

    def test_default_join_refuses_to_overwrite_an_owned_entry_with_other_controls(self):
        self.catalog("nx", {"CISC-ND-000900": ["CCI-4"]})
        self.run_add("nx=stig_nx")
        self.catalog("xe", {"CISC-ND-000900": ["CCI-2"]})
        before = open(self.data).read()
        with self.assertRaises(SystemExit) as e:
            self.run_main("xe")
        self.assertIn("--add xe=<framework key>", str(e.exception))
        self.assertIn("CISC-ND-000900 [stig_nx]", str(e.exception))
        self.assertEqual(open(self.data).read(), before, "a refused join must not write")

    def test_default_join_that_drops_a_shared_id_hands_it_to_the_benchmark_that_shares_it(self):
        self.catalog("xe", {"CISC-ND-000010": ["CCI-1"], "CISC-ND-000020": ["CCI-2"]})
        self.catalog("nx", {"CISC-ND-000010": ["CCI-1"]})
        self.run_main("xe")
        self.run_add("nx=stig_nx")
        self.catalog("xe", {"CISC-ND-000020": ["CCI-2"]})   # a new IOS XE release drops 000010
        d = self.run_main("xe")
        self.assertEqual(self.controls(d, "CISC-ND-000010", "stig_nx"), ["AC-6"])
        self.assertEqual(d["meta"]["benchmarks"]["stig_nx"]["ids"], ["CISC-ND-000010"])
        self.assertEqual(d["meta"]["benchmarks"]["stig_nx"]["shared"], [])

    def test_default_join_that_changes_a_shared_id_leaves_the_other_benchmark_its_controls(self):
        self.catalog("xe", {"CISC-ND-000010": ["CCI-1"]})
        self.catalog("nx", {"CISC-ND-000010": ["CCI-1"]})
        self.run_main("xe")
        self.run_add("nx=stig_nx")
        self.catalog("xe", {"CISC-ND-000010": ["CCI-3"]})
        d = self.run_main("xe")
        self.assertEqual(self.controls(d, "CISC-ND-000010"), ["AU-12"])
        self.assertEqual(self.controls(d, "CISC-ND-000010", "stig_nx"), ["AC-6"])
        self.assertEqual(d["meta"]["benchmarks"]["stig_nx"]["overrides"], 1)

    # ---- --add against --add (finding: an id shared under the same controls had only the first STIG as owner)
    def test_add_records_a_shared_id_under_the_second_benchmark(self):
        self.catalog("a", {"AD.0017": ["CCI-1"], "AD.0100": ["CCI-2"]})
        self.catalog("b", {"AD.0017": ["CCI-1"], "AD.0200": ["CCI-3"]})
        d = self.run_add("a=stig_a", "b=stig_b")
        self.assertEqual(d["meta"]["benchmarks"]["stig_a"]["ids"], ["AD.0017", "AD.0100"])
        self.assertEqual(d["meta"]["benchmarks"]["stig_b"]["ids"], ["AD.0200"])
        self.assertEqual(d["meta"]["benchmarks"]["stig_b"]["shared"], ["AD.0017"])

    def test_first_benchmark_dropping_a_shared_id_does_not_unmap_the_second(self):
        self.catalog("a", {"AD.0017": ["CCI-1"], "AD.0100": ["CCI-2"]})
        self.catalog("b", {"AD.0017": ["CCI-1"]})
        self.run_add("a=stig_a", "b=stig_b")
        self.catalog("a", {"AD.0100": ["CCI-2"]})
        d = self.run_add("a=stig_a")   # A alone is re-joined
        self.assertEqual(self.controls(d, "AD.0017", "stig_b"), ["AC-6"])
        self.assertEqual(d["meta"]["benchmarks"]["stig_b"]["ids"], ["AD.0017"])
        self.assertNotIn("AD.0017", d["meta"]["benchmarks"]["stig_a"]["ids"])

    def test_first_benchmark_changing_a_shared_id_does_not_remap_the_second(self):
        self.catalog("a", {"AD.0017": ["CCI-1"]})
        self.catalog("b", {"AD.0017": ["CCI-1"]})
        self.run_add("a=stig_a", "b=stig_b")
        self.catalog("a", {"AD.0017": ["CCI-3"]})
        d = self.run_add("a=stig_a")
        self.assertEqual(self.controls(d, "AD.0017", "stig_a"), ["AU-12"])
        self.assertEqual(self.controls(d, "AD.0017", "stig_b"), ["AC-6"])
        self.assertEqual(d["overrides"], {"stig_b": {"AD.0017": ["AC-6"]}})
        d = self.run_add("b=stig_b")   # re-joining B afterwards reaches the same state
        self.assertEqual(d["overrides"], {"stig_b": {"AD.0017": ["AC-6"]}})
        self.assertEqual(d["meta"]["benchmarks"]["stig_b"]["shared"], [])

    def test_an_id_with_no_other_carrier_is_still_removed_and_rewritten(self):
        self.catalog("a", {"AD.0017": ["CCI-1"], "AD.0100": ["CCI-2"]})
        self.run_add("a=stig_a")
        self.catalog("a", {"AD.0100": ["CCI-3"]})
        d = self.run_add("a=stig_a")
        self.assertEqual(d["map"], {"AD.0100": ["AU-12"]})
        self.assertNotIn("overrides", {k: v for k, v in d.items() if v})

    def test_rejoining_everything_is_stable(self):
        self.catalog("a", {"AD.0017": ["CCI-1"], "AD.0100": ["CCI-2"]})
        self.catalog("b", {"AD.0017": ["CCI-3"], "AD.0100": ["CCI-2"]})
        first = self.run_add("a=stig_a", "b=stig_b")
        again = self.run_add("a=stig_a", "b=stig_b")
        for d in (first, again):
            d["meta"].pop("generated", None)
        self.assertEqual(first, again)
        self.assertEqual(first["overrides"], {"stig_b": {"AD.0017": ["AU-12"]}})
        self.assertEqual(first["meta"]["benchmarks"]["stig_b"]["shared"], ["AD.0100"])

    # ---- the pin: which list the map was joined from
    def test_a_join_records_the_list_it_read(self):
        json.dump({"meta": {"source": "DISA; CCI List 2000-01-01; more"}, "map": {}}, open(self.data, "w"))
        xml = open(self.cci).read().replace("<version>test</version>", "<version>2001-02-03</version>")
        open(self.cci, "w").write(xml)
        self.catalog("a", {"AD.0017": ["CCI-1"]})
        for d in (self.run_add("a=stig_a"), self.run_main("a")):
            self.assertEqual(d["meta"]["cci_list"], "2001-02-03")
            self.assertEqual(d["meta"]["source"], "DISA; CCI List 2001-02-03; more")
            self.assertEqual(d["meta"]["cci_list_url"], g.CCI_URL)
            self.assertEqual(d["meta"]["cci_list_sha256"], hashlib.sha256(xml.encode()).hexdigest())

    def test_a_rejoin_keeps_the_platform_key_the_map_already_has(self):
        json.dump({"meta": {"source": "test", "platforms": {"WN22": "win V0R9 (01 Jan 2025)"}}, "map": {}},
                  open(self.data, "w"))
        self.catalog("win", {"WN22-00-000010": ["CCI-1"], "WN22-AU-000010": ["CCI-2"]})
        self.catalog("eleven", {"WN11-00-000010": ["CCI-1"], "WN11-AU-000010": ["CCI-2"]})
        d = self.run_main("win", "eleven")
        self.assertEqual(d["meta"]["platforms"], {"WN22": "win V1R1 (01 Jan 2026)",
                                                  "WN11": "eleven V1R1 (01 Jan 2026)"})

    def test_a_join_records_its_release_and_a_retire_does_not(self):
        self.catalog("a", {"AD.0017": ["CCI-1"]})
        self.catalog("win", {"WN22-00-000010": ["CCI-1"]})
        self.run_main("win")
        d = self.run_add("a=stig_a")
        first = {"version": "V1R1", "release_date": "01 Jan 2026"}
        self.assertEqual(d["meta"]["joined_from"], {"stig_win": first, "stig_a": first})
        cat = json.load(open(os.path.join(g.CATS, "win.json")))
        json.dump(dict(cat, version="V9R9"), open(os.path.join(g.CATS, "win.json"), "w"))
        with contextlib.redirect_stdout(io.StringIO()):
            g.retire(["win=WN22"])
        d = json.load(open(self.data))
        self.assertEqual(d["meta"]["joined_from"]["stig_win"], first)


if __name__ == "__main__":
    unittest.main()
