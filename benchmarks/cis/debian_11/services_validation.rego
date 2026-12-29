# METADATA
# title: "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Sections 2.1.x, 2.2.x, 2.3.x:..."
# custom:
#   class: security
#   framework: cis_debian_11
#   source: cis
#   domains: [linux, debian]
#   coverage:
#     checks: 43
#     cited: 11
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_debian_11.services

# DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Sections 2.1.x, 2.2.x, 2.3.x: Service Configuration
# Numbering: the section and recommendation numbers in this file are those of benchmarks/cis/ubuntu_20_04,
# an earlier layout of the Ubuntu benchmark. They do not follow the numbering of the Ubuntu v3.0.0 text and
# are not CIS Debian Linux 11 Benchmark numbers (see cis_debian_11_complete.rego).

import rego.v1

default compliant := false

compliant if {
	count(violations) == 0
}

# The input document, or an empty object when OPA is queried with no input document at all. object.get(input, ...)
# is undefined then, so every evidence finding built on it would vanish (and the report with it); reading the
# facts through this rule makes "no input" the same as "empty input".
default input_doc := {}

input_doc := input

base_violations := array.concat(
	array.concat(
		[v | some v in autofs_violations],
		[v | some v in time_sync_violations],
	),
	array.concat(
		[v | some v in unnecessary_service_violations],
		[v | some v in package_violations],
	),
)

violations := array.concat(base_violations, [v | some v in control_facts_violations])

# Missing evidence fails closed.
# (reported per fact at the end of this file: autofs.installed, the two unnecessary_services lists and
# <section>.any_installed for webserver, client_packages and x11)

# CIS 2.1.x: Disable automounting
autofs_violations contains violation if {
	input.autofs.installed == true
	input.autofs.active == true
	violation := "CIS 2.1.x: autofs service is active (should be disabled)"
}

autofs_violations contains violation if {
	input.autofs.installed == true
	input.autofs.enabled == true
	violation := "CIS 2.1.x: autofs service is enabled (should be disabled)"
}

# CIS 2.1.1: Time synchronization
time_sync_violations contains violation if {
	input.time_synchronization.has_active_service == false
	violation := "CIS 2.1.1: No time synchronization service is active (chrony, systemd-timesyncd, or ntp)"
}

time_sync_violations contains violation if {
	input.time_synchronization.compliant == false
	violation := "CIS 2.1.1: Time synchronization not properly configured"
}

# The selected service under one name. Debian and Ubuntu call the unit chrony, other systems chronyd; a collector may
# send the unit name with or without its suffix.
time_service := object.get({"chrony": "chronyd"}, name, name) if {
	name := trim_suffix(lower(trim_space(input.time_synchronization.active_service)), ".service")
}

# the services 2.1.1 names; ntp has no facts of its own here and is judged by has_active_service and compliant
known_time_services := {"chronyd", "systemd-timesyncd", "ntp", "ntpd", "ntpsec"}

time_sync_violations contains violation if {
	time_service != ""
	not time_service in known_time_services
	violation := sprintf("CIS 2.1.1: time_synchronization.active_service '%s' is not a time service this check knows (systemd-timesyncd, chrony or ntp)", [input.time_synchronization.active_service])
}

# systemd-timesyncd (Ubuntu default) or chrony
time_sync_violations contains violation if {
	time_service == "systemd-timesyncd"
	input.timesyncd.service_active == false
	violation := "CIS 2.1.1: systemd-timesyncd is selected but not active"
}

time_sync_violations contains violation if {
	time_service == "chronyd"
	input.chronyd.service_active == false
	violation := "CIS 2.1.1: chronyd is selected but not active"
}

time_sync_violations contains violation if {
	time_service == "chronyd"
	input.chronyd.has_time_sources == false
	violation := "CIS 2.1.1: chronyd has no time sources configured"
}

# CIS 2.2.x: Unnecessary services. non_compliant is the collector's selection from analysis; a service that is active or
# enabled is a finding in either list.
unnecessary_service_rows contains row if some row in input.unnecessary_services.non_compliant

unnecessary_service_rows contains row if some row in input.unnecessary_services.analysis

unnecessary_service_violations contains violation if {
	some service in unnecessary_service_rows
	service.active == true
	violation := sprintf("CIS 2.2.x: Unnecessary service '%s' is active (risk: %s)", [
		object.get(service, "service", "not collected"),
		object.get(service, "risk_level", "unknown"),
	])
}

unnecessary_service_violations contains violation if {
	some service in unnecessary_service_rows
	service.enabled == true
	service.active == false
	violation := sprintf("CIS 2.2.x: Unnecessary service '%s' is enabled (risk: %s)", [
		object.get(service, "service", "not collected"),
		object.get(service, "risk_level", "unknown"),
	])
}

unnecessary_service_violations contains violation if {
	some service in input.unnecessary_services.analysis
	service.service == "inetd"
	service.active == true
	violation := "CIS 2.2.x: inetd is active (legacy super-server should be removed)"
}

unnecessary_service_violations contains violation if {
	some service in input.unnecessary_services.analysis
	service.service == "telnet"
	service.active == true
	violation := "CIS 2.3.4: telnet server is active (CRITICAL: uses cleartext authentication)"
}

unnecessary_service_violations contains violation if {
	some service in input.unnecessary_services.analysis
	service.service == "avahi-daemon"
	service.active == true
	violation := "CIS 2.2.2: Avahi server is active (WARNING: broadcasts system information)"
}

unnecessary_service_violations contains violation if {
	some service in input.unnecessary_services.analysis
	service.service == "cups"
	service.active == true
	violation := "CIS 2.2.4: CUPS print server is active (should be disabled on non-print servers)"
}

# CIS 2.2.x: Web server packages
package_violations contains violation if {
	some pkg in input.webserver.packages
	pkg.installed == true
	violation := sprintf("CIS 2.2.12: Web server package installed: %s (%s)", [
		object.get(pkg, "package", "not collected"),
		object.get(pkg, "version", "unknown"),
	])
}

# CIS 2.3.x: Client packages (Ubuntu uses apt names)
package_violations contains violation if {
	some pkg in package_rows.client_packages
	violation := sprintf("CIS 2.3.x: Unnecessary client package installed: %s (%s, severity: %s)", [
		object.get(pkg, "package", "not collected"),
		object.get(pkg, "version", "unknown"),
		object.get(pkg, "severity", "unknown"),
	])
}

package_violations contains violation if {
	some pkg in input.client_packages.analysis
	pkg["package"] == "telnet"
	pkg.installed == true
	violation := "CIS 2.3.4: telnet client is installed (CRITICAL: cleartext protocol)"
}

package_violations contains violation if {
	some pkg in input.client_packages.analysis
	pkg["package"] == "rsh-client"
	pkg.installed == true
	violation := "CIS 2.3.2: rsh client is installed (CRITICAL: cleartext protocol)"
}

package_violations contains violation if {
	some pkg in input.client_packages.analysis
	pkg["package"] == "nis"
	pkg.installed == true
	violation := "CIS 2.3.1: NIS client (nis) is installed (CRITICAL: legacy authentication)"
}

# CIS 2.2.1: X Window System
package_violations contains violation if {
	some pkg in input.x11.packages
	pkg.installed == true
	violation := sprintf("CIS 2.2.1: X Window System package installed on server: %s (%s)", [
		object.get(pkg, "package", "not collected"),
		object.get(pkg, "version", "unknown"),
	])
}

# ---------------------------------------------------------------------------
# Evidence rule: a yes/no fact is answered only by a JSON boolean. A missing fact, null, a string
# ("true", "false", "no") or a number is an evidence problem: the control fails and the finding names it.
# ---------------------------------------------------------------------------
flag_problem(path) := "not collected" if is_null(object.get(input_doc, path, null))

flag_problem(path) := sprintf("is not a boolean (got %s)", [type_name(v)]) if {
	v := object.get(input_doc, path, null)
	not is_null(v)
	not is_boolean(v)
}

flag_evidence(prefix, path) := sprintf("%s: evidence missing — %s %s", [prefix, concat(".", path), flag_problem(path)])

# the same for a yes/no field of one collected row
row_flag_problem(row, key) := "not collected" if is_null(object.get(row, key, null))

row_flag_problem(row, key) := sprintf("is not a boolean (got %s)", [type_name(v)]) if {
	v := object.get(row, key, null)
	not is_null(v)
	not is_boolean(v)
}

# yes/no facts read unconditionally: [finding prefix, input path]
required_flags := [
	["CIS 2.1.1", ["time_synchronization", "has_active_service"]],
	["CIS 2.1.1", ["time_synchronization", "compliant"]],
]

time_sync_violations contains msg if {
	some [prefix, path] in required_flags
	msg := flag_evidence(prefix, path)
}

# autofs state is judged only when autofs is installed; autofs.installed itself must be an answer
autofs_violations contains msg if {
	msg := flag_evidence("CIS 2.1.x", ["autofs", "installed"])
}

autofs_violations contains msg if {
	input.autofs.installed == true
	some key in ["active", "enabled"]
	msg := flag_evidence("CIS 2.1.x", ["autofs", key])
}

# the facts of the selected time service
time_service_flags := {
	"systemd-timesyncd": [["timesyncd", "service_active"]],
	"chronyd": [["chronyd", "service_active"], ["chronyd", "has_time_sources"]],
}

time_sync_violations contains msg if {
	some path in time_service_flags[time_service]
	msg := flag_evidence("CIS 2.1.1", path)
}

# any_installed and the package rows are two statements of one fact: an installed row is a finding whatever the summary
# says, and a summary that says yes is a finding when no row names the package. For the client packages the rows are
# those of installed_packages and the installed ones of analysis.
package_rows := {
	"webserver": [row | some row in input.webserver.packages; row.installed == true],
	"client_packages": ({row | some row in input.client_packages.installed_packages} | {row | some row in input.client_packages.analysis; row.installed == true}),
	"x11": [row | some row in input.x11.packages; row.installed == true],
}

package_violations contains msg if {
	some section, ctl in package_summaries
	input[section].any_installed == true
	not count(object.get(package_rows, section, [])) > 0
	msg := sprintf("CIS %s: %s.any_installed is true (the installed packages were not collected)", [ctl, section])
}

# package summaries: any_installed must be an answer
package_summaries := {"webserver": "2.2.12", "client_packages": "2.3.x", "x11": "2.2.1"}

package_violations contains msg if {
	some section, ctl in package_summaries
	msg := flag_evidence(sprintf("CIS %s", [ctl]), [section, "any_installed"])
}

# yes/no fields of collected rows: every row must answer with a boolean
unnecessary_service_violations contains msg if {
	is_array(input.unnecessary_services.non_compliant)
	some i, row in input.unnecessary_services.non_compliant
	some key in ["active", "enabled"]
	msg := sprintf("CIS 2.2.x: evidence missing — unnecessary_services.non_compliant[%d].%s %s", [i, key, row_flag_problem(row, key)])
}

# yes/no fields of collected rows: every row must answer with a boolean
unnecessary_service_violations contains msg if {
	is_array(input.unnecessary_services.analysis)
	some i, row in input.unnecessary_services.analysis
	some key in ["active"]
	msg := sprintf("CIS 2.2.x: evidence missing — unnecessary_services.analysis[%d].%s %s", [i, key, row_flag_problem(row, key)])
}

# yes/no fields of collected rows: every row must answer with a boolean
package_violations contains msg if {
	is_array(input.webserver.packages)
	some i, row in input.webserver.packages
	some key in ["installed"]
	msg := sprintf("CIS 2.2.12: evidence missing — webserver.packages[%d].%s %s", [i, key, row_flag_problem(row, key)])
}

# yes/no fields of collected rows: every row must answer with a boolean
package_violations contains msg if {
	is_array(input.client_packages.analysis)
	some i, row in input.client_packages.analysis
	some key in ["installed"]
	msg := sprintf("CIS 2.3.x: evidence missing — client_packages.analysis[%d].%s %s", [i, key, row_flag_problem(row, key)])
}

# yes/no fields of collected rows: every row must answer with a boolean
package_violations contains msg if {
	is_array(input.x11.packages)
	some i, row in input.x11.packages
	some key in ["installed"]
	msg := sprintf("CIS 2.2.1: evidence missing — x11.packages[%d].%s %s", [i, key, row_flag_problem(row, key)])
}

time_sync_violations contains msg if {
	not is_string(object.get(input_doc, ["time_synchronization", "active_service"], null))
	msg := "CIS 2.1.1: evidence missing — time_synchronization.active_service not collected"
}

# ---------------------------------------------------------------------------
# Text facts a rule selects or compares on. A row (or section) that lacks one used to drop out of the check:
# `row.x == "v"` and `row.x != "v"` are both undefined when x is missing. Each is now an evidence finding
# under the control that reads it.
# ---------------------------------------------------------------------------
text_problem(obj, key) := "not collected" if is_null(object.get(obj, key, null))

text_problem(obj, key) := sprintf("is not a string (got %s)", [type_name(v)]) if {
	v := object.get(obj, key, null)
	not is_null(v)
	not is_string(v)
}

text_problem(obj, key) := "is empty" if trim_space(object.get(obj, key, null)) == ""

unnecessary_service_violations contains msg if {
	is_array(input.unnecessary_services.analysis)
	some i, row in input.unnecessary_services.analysis
	msg := sprintf("CIS 2.2.x: evidence missing — unnecessary_services.analysis[%d].service %s", [i, text_problem(row, "service")])
}

package_violations contains msg if {
	is_array(input.client_packages.analysis)
	some i, row in input.client_packages.analysis
	msg := sprintf("CIS 2.3.x: evidence missing — client_packages.analysis[%d].package %s", [i, text_problem(row, "package")])
}

# Evidence each control reads. A control that fails only when a bad value is present counts as passed when the
# value was never collected, so each control id below gets a finding of its own when a fact it reads is missing
# (a gated fact only where its gate fact is true). One rule per control and fact, so the paths read stay literal.
control_facts_violations contains "CIS 2.2.2: evidence missing — unnecessary_services.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["unnecessary_services", "analysis"], null))
}

control_facts_violations contains "CIS 2.2.4: evidence missing — unnecessary_services.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["unnecessary_services", "analysis"], null))
}

control_facts_violations contains "CIS 2.3.4: evidence missing — unnecessary_services.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["unnecessary_services", "analysis"], null))
}

control_facts_violations contains "CIS 2.3.4: evidence missing — client_packages.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["client_packages", "analysis"], null))
}

control_facts_violations contains "CIS 2.3.1: evidence missing — client_packages.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["client_packages", "analysis"], null))
}

control_facts_violations contains "CIS 2.3.2: evidence missing — client_packages.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["client_packages", "analysis"], null))
}

# the same for a list of rows: anything that is not a list of objects
_unusable_rows(v) if _unusable(v)

_unusable_rows([])

_unusable_rows(v) if {
	not is_null(v)
	not is_array(v)
}

_unusable_rows(v) if {
	is_array(v)
	some row in v
	not is_object(row)
}

# a fact that was not sent, is null, or holds a null (a list or object with an empty slot) is not evidence
_unusable(v) if is_null(v)

_unusable(v) if {
	[_, x] := walk(v)
	is_null(x)
}

# ---------------------------------------------------------------------------
# Lists the checks above iterate. `some row in x` over something that is not a list, and a comparison on an entry
# of another kind than its rule reads, are undefined: they give no finding, and the control counted as passed. So each
# of these lists must be a list, and each entry readable. One line per list: [finding prefix, input path, kinds of
# entry, "sent" (must be there, may be empty) / "entries" (must hold at least one) / "optional" (another fact of the
# section answers without it; checked when it is there)].
# ---------------------------------------------------------------------------
list_facts := [
	["CIS 2.2.x", ["unnecessary_services", "analysis"], {"object"}, "entries"],
	["CIS 2.2.x", ["unnecessary_services", "non_compliant"], {"object"}, "sent"],
	["CIS 2.2.12", ["webserver", "packages"], {"object"}, "optional"],
	["CIS 2.3.x", ["client_packages", "analysis"], {"object"}, "entries"],
	["CIS 2.3.x", ["client_packages", "installed_packages"], {"object"}, "optional"],
	["CIS 2.2.1", ["x11", "packages"], {"object"}, "optional"],
]

list_violations contains msg if {
	some [prefix, path, kinds, need] in list_facts
	some problem in list_problems(path, kinds, need)
	msg := sprintf("%s: evidence missing — %s%s", [prefix, concat(".", path), problem])
}

list_problems(path, _, need) := {" not collected"} if {
	need != "optional"
	is_null(object.get(input_doc, path, null))
}

list_problems(path, _, "optional") := {" is not a list (got null)"} if {
	is_null(object.get(input_doc, path, null))
	list_sent(path)
}

list_problems(path, _, _) := {sprintf(" is not a list (got %s)", [type_name(v)])} if {
	v := object.get(input_doc, path, null)
	not is_null(v)
	not is_array(v)
}

list_problems(path, _, "entries") := {" not collected"} if object.get(input_doc, path, null) == []

list_problems(path, kinds, _) := {sprintf("[%d] %s", [i, problem]) | some i, row in v; problem := entry_problem(row, kinds)} if {
	v := object.get(input_doc, path, null)
	is_array(v)
	count(v) > 0
}

# the key is in the input document, whatever it holds
list_sent(path) if {
	parent := object.get(input_doc, array.slice(path, 0, count(path) - 1), {})
	path[count(path) - 1] in object.keys(parent)
}

entry_problem(row, kinds) := sprintf("cannot be read (got %s, expected %s)", [type_name(row), concat(" or ", sort(kinds))]) if not type_name(row) in kinds

entry_problem(row, kinds) := "is empty" if {
	"string" in kinds
	trim_space(row) == ""
}

unnecessary_service_violations contains msg if {
	some msg in list_violations
	startswith(msg, "CIS 2.2.x: ")
}

package_violations contains msg if {
	some msg in list_violations
	some prefix in ["CIS 2.2.12: ", "CIS 2.3.x: ", "CIS 2.2.1: "]
	startswith(msg, prefix)
}

report := {
	"compliant": compliant,
	"total_violations": count(violations),
	"violations": violations,
	"autofs_violations": count(autofs_violations),
	"time_sync_violations": count(time_sync_violations),
	"unnecessary_service_violations": count(unnecessary_service_violations),
	"package_violations": count(package_violations),
	"controls_checked": 18,
	"section": "2.1-2.3 Service Configuration",
	"benchmark": "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 (applied to Debian 11)",
}

# Library entrypoint name; `report` stays for existing callers.
compliance_report := report
