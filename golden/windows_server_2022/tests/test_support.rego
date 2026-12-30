package golden.windows_server_2022.support_test

# Shared by the control tests. A case starts from one of the two passing hosts, damages it, and says which check must
# answer what. `wrong` lists the cases where the module answered differently, or where another check changed too.

import data.golden.windows_server_2022.fixtures_test as fixtures
import rego.v1

host("member") := fixtures.host_member

host("dc") := fixtures.host_dc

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

# the facts of a host that a module's checks read, without the rest
narrow(host, checks) := object.union(
	{section: v | some section, v in host; section in ["cis_profile", "system_info"]; _uses(checks, "role")},
	{section: v |
		some section, wanted in _wanted(checks)
		v := _part(section, host, wanted)
		count(v) > 0
	},
)

_uses(checks, field) if {
	some c in checks
	object.get(c, field, null) != null
}

_wanted(checks) := {
	"registry": {[lower(s[0]), lower(s[1])] | some c in checks; some s in object.get(c, "registry", [])},
	"registry_users": {[lower(s[0]), lower(s[1])] | some c in checks; some s in object.get(c, "user_registry", [])},
	"audit_policy": {object.get(c, "audit", "") | some c in checks},
	"windows_features": {object.get(c, "feature", "") | some c in checks},
	"directory_service": {object.get(c, "fact", [["", ""]])[0][1] | some c in checks},
	"secedit": {object.get(c, "policy", [object.get(c, "right", "")])[0] | some c in checks},
}

_part("registry", host, wanted) := _values(host.registry, wanted)

_part("registry_users", host, wanted) := {sid: v | some sid, hive in host.registry_users; v := _values(hive, wanted); count(v) > 0}

_part("audit_policy", host, wanted) := object.filter(host.audit_policy, wanted)

_part(section, host, wanted) := object.filter(host[section], wanted) if section in {"windows_features", "directory_service"}

_part("secedit", host, wanted) := {name: v | some name, all in host.secedit; v := object.filter(all, wanted); count(v) > 0}

_values(keys, wanted) := {k: v |
	some k, all in keys
	v := {n: x | some n, x in all; [lower(k), lower(n)] in wanted}
	count(v) > 0
}
