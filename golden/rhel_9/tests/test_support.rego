package golden.rhel_9.support_test

# Shared by the control tests. A case starts from one of the two passing hosts, damages it, and says which check must
# answer what. `wrong` lists the cases where the module answered differently, or where another check changed too.

import data.golden.rhel_9.fixtures_test as fixtures
import rego.v1

host("stig") := fixtures.host_stig_facts

host("cis") := fixtures.host_cis_facts

# set: {path: value}, remove: [path], edit: [[path, old text, new text]]
facts(c) := edited if {
	set := [{"op": "add", "path": p, "value": v} | some p, v in object.get(c, "set", {})]
	gone := [{"op": "remove", "path": p} | some p in object.get(c, "remove", [])]
	base := json.patch(host(c.host), array.concat(set, gone))
	edits := [{"op": "replace", "path": e[0], "value": t} |
		some e in object.get(c, "edit", [])
		old := object.get(base, split(trim_prefix(e[0], "/"), "/"), "")
		contains(old, e[1])
		t := replace(old, e[1], e[2])
	]
	count(edits) == count(object.get(c, "edit", []))
	edited := json.patch(base, edits)
}

not_passing(results) := {r.id: r.status | some r in results; not r.status in {"pass", "not_applicable"}}

expected(c) := object.union({c.check: c.status}, object.get(c, "also", {})) if c.status in {"fail", "evidence_missing"}

expected(c) := object.get(c, "also", {}) if c.status in {"pass", "not_applicable"}

status_of(results, id) := [r.status | some r in results; r.id == id][0]
