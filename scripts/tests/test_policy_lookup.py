"""policy_lookup.py: search matching, the download filter and the archive reader (no network, no opa)."""
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import policy_lookup as pl  # noqa: E402

ROWS = {"schema": 1, "library_version": "0.0.0", "rows": [
    {"key": "stig_rhel_9", "internal": False, "standards": [{"standard": "DISA Red Hat Enterprise Linux 9 STIG", "version": "V2R10", "publisher": "DISA"}],
     "class": ["security"], "domains": ["linux", "rhel"], "directories": ["benchmarks/stig/rhel_9"], "paths": ["benchmarks/stig/rhel_9"],
     "depends_on": [], "entrypoints": ["data.stig.rhel_9.main.compliance_report"], "policy_files": 1, "label": "partial", "example": None,
     "gaps": ["evidence-incomplete"]},
    {"key": "stig_rhel_8", "internal": False, "standards": [{"standard": "DISA Red Hat Enterprise Linux 8 STIG", "version": "V2R9", "publisher": "DISA"}],
     "class": ["security"], "domains": ["linux", "rhel"], "directories": ["benchmarks/stig/rhel_8"], "paths": ["benchmarks/stig/rhel_8", "crosswalk/x.rego"],
     "depends_on": ["crosswalk"], "entrypoints": [], "policy_files": 1, "label": "experimental", "example": None,
     "gaps": ["no-main-entrypoint", "not-run-on-real-evidence"]},
]}


def archive(members: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            if data is None:
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
            else:
                info.size = len(data)
            tf.addfile(info, io.BytesIO(data or b""))
    return buf.getvalue()


class Match(unittest.TestCase):
    def keys(self, words, version=None):
        return [r["key"] for r in pl.match(ROWS, words, version)]

    def test_short_word_is_a_whole_token(self):
        # "9" must not match the 9 inside V2R9
        self.assertEqual(self.keys(["rhel", "9"]), ["stig_rhel_9"])

    def test_long_word_may_be_part_of_a_token(self):
        self.assertEqual(self.keys(["enterp"]), ["stig_rhel_9", "stig_rhel_8"])

    def test_every_word_must_match(self):
        self.assertEqual(self.keys(["rhel", "windows"]), [])

    def test_version_filter_ignores_a_leading_v(self):
        self.assertEqual(self.keys(["stig"], "v2r10"), ["stig_rhel_9"])
        self.assertEqual(self.keys([], "2R9"), ["stig_rhel_8"])

    def test_dotted_word_is_split(self):
        self.assertEqual(self.keys(["rhel_9"]), ["stig_rhel_9"])


class Get(unittest.TestCase):
    def run_get(self, key, members):
        with tempfile.TemporaryDirectory() as d:
            src, idx, out = Path(d, "src.tgz"), Path(d, "lookup.json"), Path(d, "out")
            src.write_bytes(archive(members))
            idx.write_text(json.dumps(ROWS))
            a = SimpleNamespace(key=key, out=str(out), tar=None, source_tar=str(src), ref=None, lookup=str(idx))
            pl.cmd_get(a)
            return sorted(str(p.relative_to(out)) for p in out.rglob("*") if p.is_file())

    def test_only_the_keys_paths_are_written(self):
        got = self.run_get("stig_rhel_8", {
            "repo-x/benchmarks/stig/rhel_8/a.rego": b"package a\n",
            "repo-x/benchmarks/stig/rhel_8/tests/test_a.rego": b"package a_test\n",
            "repo-x/benchmarks/stig/rhel_80/b.rego": b"package b\n",   # a sibling with the same prefix is not a match
            "repo-x/crosswalk/x.rego": b"package x\n",
            "repo-x/crosswalk/y.rego": b"package y\n",
            "repo-x/README.md": b"hi\n",
        })
        self.assertEqual(got, ["benchmarks/stig/rhel_8/a.rego", "benchmarks/stig/rhel_8/tests/test_a.rego", "crosswalk/x.rego"])

    def test_links_and_parent_paths_are_never_written(self):
        got = self.run_get("stig_rhel_9", {
            "repo-x/benchmarks/stig/rhel_9/ok.rego": b"package ok\n",
            "repo-x/benchmarks/stig/rhel_9/link.rego": None,
            "repo-x/benchmarks/stig/rhel_9/../../../escape.rego": b"package e\n",
        })
        self.assertEqual(got, ["benchmarks/stig/rhel_9/ok.rego"])

    def test_unknown_key_exits_with_a_suggestion(self):
        with self.assertRaises(SystemExit) as e:
            pl.one(ROWS, "rhel")
        self.assertIn("stig_rhel_9", str(e.exception))


class Helpers(unittest.TestCase):
    def test_collapse_keeps_a_directory_only_when_all_of_it_is_wanted(self):
        tracked = {"a/x.rego", "a/y.rego", "b/x.rego", "b/y.rego"}
        self.assertEqual(pl.collapse(["a/x.rego", "a/y.rego", "b/x.rego"], tracked), ["a", "b/x.rego"])

    def test_eval_line_names_the_output_directory(self):
        self.assertIn("-d out ", pl.eval_line(ROWS["rows"][0], "out/"))
        self.assertIsNone(pl.eval_line(ROWS["rows"][1], "out"))

    def test_a_ref_without_the_index_is_explained(self):
        import urllib.error
        from unittest import mock
        err = urllib.error.HTTPError("u", 404, "Not Found", None, None)
        with mock.patch("urllib.request.urlopen", side_effect=err), self.assertRaises(SystemExit) as e:
            pl.fetch("https://raw.githubusercontent.com/x/y/v2.7.0/" + pl.LOOKUP_JSON)
        self.assertIn("--ref main", str(e.exception))

    def test_title_words_match_and_several_documents_keep_their_versions(self):
        row = dict(ROWS["rows"][0], key="pqc", title="Post-Quantum Cryptography (PQC) Readiness", standards=[
            {"standard": "NIST FIPS 203 / 204 / 205", "version": "203", "publisher": "NIST"},
            {"standard": "NSA CNSA 2.0", "version": "2.0", "publisher": "NSA"}])
        doc = {"rows": [row]}
        for words in (["quantum"], ["readiness"], ["cnsa"], ["fips", "203"]):
            self.assertEqual(len(pl.match(doc, words, None)), 1, words)
        self.assertEqual(pl.match(doc, ["quantum"], "3.0"), [])
        std, ver, pub = pl.std_cell(row)
        self.assertEqual((ver, pub), ("2 documents", "NIST + NSA"))
        self.assertIn("NSA CNSA 2.0 (2.0)", std)

    def test_fetch_refuses_anything_but_https(self):
        with self.assertRaises(SystemExit):
            pl.fetch("file:///etc/passwd")


if __name__ == "__main__":
    unittest.main()
