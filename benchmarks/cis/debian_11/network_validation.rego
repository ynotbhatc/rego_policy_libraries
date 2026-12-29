# METADATA
# title: "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Sections 3.1/3.2/3.3: Network..."
# custom:
#   class: security
#   framework: cis_debian_11
#   source: cis
#   domains: [linux, debian]
#   coverage:
#     checks: 53
#     cited: 16
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_debian_11.network

# DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 — applied to Debian 11 (provenance: see README) - Sections 3.1/3.2/3.3: Network Configuration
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

# a number sent as its own field: a JSON number, or the plain decimal text of a whole one, because an Ansible template
# gives "365" where 365 was meant. Nothing else is read: not null, a boolean, an empty or padded text, or digits with a
# leading zero. File modes are not numbers and have their own rule.
number_of(v) := v if is_number(v)

number_of(v) := to_number(v) if {
	is_string(v)
	regex.match(`^-?(0|[1-9][0-9]*)$`, v)
}

base_violations := array.concat(
	array.concat([v | some v in sysctl_violations], [v | some v in ip_forwarding_violations]),
	array.concat([v | some v in ipv6_violations], [v | some v in network_interface_violations]),
)

violations := array.concat(base_violations, [v | some v in control_facts_violations])

has_key(obj, k) if {
	_ = obj[k]
}

ip_forwarding_violations contains msg if {
	some k in ["ipv4_forwarding", "ipv6_forwarding"]
	number_missing(["ip_forwarding", k])
	msg := sprintf("CIS 3.1.1: evidence missing — ip_forwarding.%s not collected", [k])
}

ipv6_violations contains msg if {
	not is_object(object.get(input_doc, "ipv6", null))
	msg := "CIS 3.3.1: evidence missing — ipv6 not collected"
}

network_interface_violations contains msg if {
	not is_object(object.get(input_doc, "wireless_interfaces", null))
	msg := "CIS 3.3.2: evidence missing — wireless_interfaces not collected"
}

network_interface_violations contains msg if {
	not is_object(object.get(input_doc, "firewall", null))
	msg := "CIS 3.5.x: evidence missing — firewall not collected"
}

# CIS 3.x: Kernel sysctl parameters
sysctl_violations contains msg if {
	some param in input.sysctl_parameters.non_compliant_params
	msg := sprintf("CIS 3.x: Kernel parameter '%s' has incorrect value (current: %s, expected: %s) - %s", [object.get(param, "parameter", "not collected"), object.get(param, "current_value", "not collected"), object.get(param, "expected_value", "not collected"), object.get(param, "description", "not collected")])
}

sysctl_violations contains msg if {
	some param in input.sysctl_parameters.analysis
	param.parameter == "net.ipv4.tcp_syncookies"
	param.current_value != "1"
	msg := "CIS 3.2.8: TCP SYN cookies not enabled (vulnerable to SYN flood attacks)"
}

sysctl_violations contains msg if {
	some param in input.sysctl_parameters.analysis
	param.parameter == "net.ipv4.conf.all.rp_filter"
	param.current_value != "1"
	msg := "CIS 3.2.7: Reverse path filtering not enabled (vulnerable to IP spoofing)"
}

sysctl_violations contains msg if {
	some param in input.sysctl_parameters.analysis
	param.parameter == "net.ipv4.conf.all.log_martians"
	param.current_value != "1"
	msg := "CIS 3.2.4: Martian packet logging not enabled (won't detect spoofing attempts)"
}

sysctl_violations contains msg if {
	some param in input.sysctl_parameters.analysis
	param.parameter == "net.ipv4.icmp_echo_ignore_broadcasts"
	param.current_value != "1"
	msg := "CIS 3.2.5: Broadcast ICMP not ignored (vulnerable to Smurf attacks)"
}

# CIS 3.1.1: IP forwarding disabled
ip_forwarding_violations contains msg if {
	number_of(input.ip_forwarding.ipv4_forwarding) != 0
	msg := sprintf("CIS 3.1.1: IPv4 forwarding is enabled (value: %v, expected: 0)", [number_of(input.ip_forwarding.ipv4_forwarding)])
}

ip_forwarding_violations contains msg if {
	number_of(input.ip_forwarding.ipv6_forwarding) != 0
	msg := sprintf("CIS 3.1.1: IPv6 forwarding is enabled (value: %v, expected: 0)", [number_of(input.ip_forwarding.ipv6_forwarding)])
}

# CIS 3.1.2: Packet redirect sending disabled
sysctl_violations contains msg if {
	some param in input.sysctl_parameters.analysis
	param.parameter == "net.ipv4.conf.all.send_redirects"
	param.current_value != "0"
	msg := "CIS 3.1.2: Sending ICMP redirects is enabled (man-in-the-middle risk)"
}

sysctl_violations contains msg if {
	some param in input.sysctl_parameters.analysis
	param.parameter == "net.ipv4.conf.default.send_redirects"
	param.current_value != "0"
	msg := "CIS 3.1.2: Sending ICMP redirects enabled on default interface"
}

# CIS 3.2.1: Source routed packets rejected
sysctl_violations contains msg if {
	some param in input.sysctl_parameters.analysis
	startswith(param.parameter, "net.ipv4.conf.")
	endswith(param.parameter, ".accept_source_route")
	param.current_value != "0"
	msg := sprintf("CIS 3.2.1: Source routed packets accepted on %s (firewall bypass risk)", [object.get(param, "parameter", "not collected")])
}

# CIS 3.2.2: ICMP redirects not accepted
sysctl_violations contains msg if {
	some param in input.sysctl_parameters.analysis
	contains(param.parameter, "accept_redirects")
	param.current_value != "0"
	msg := sprintf("CIS 3.2.2: ICMP redirects accepted on %s (man-in-the-middle risk)", [object.get(param, "parameter", "not collected")])
}

# CIS 3.2.3: Secure ICMP redirects not accepted
sysctl_violations contains msg if {
	some param in input.sysctl_parameters.analysis
	contains(param.parameter, "secure_redirects")
	param.current_value != "0"
	msg := sprintf("CIS 3.2.3: Secure ICMP redirects accepted on %s", [object.get(param, "parameter", "not collected")])
}

# CIS 3.3.1: IPv6 disabled if required
ipv6_violations contains msg if {
	input.require_ipv6_disabled == true
	input.ipv6.disabled == false
	number_of(input.ipv6.address_count) > 0
	msg := sprintf("CIS 3.3.1: IPv6 is enabled but should be disabled (status: %v, addresses: %d)", [object.get(input.ipv6, "status", "unknown"), number_of(input.ipv6.address_count)])
}

ipv6_violations contains msg if {
	input.require_ipv6_disabled == true
	input.ipv6.disabled == false
	not number_of(object.get(input_doc, ["ipv6", "address_count"], 0))
	msg := "CIS 3.3.1: evidence missing — ipv6.address_count is not a number"
}

ipv6_violations contains msg if {
	input.require_ipv6_disabled == true
	input.ipv6.disabled == false
	number_missing(["ipv6", "address_count"])
	msg := "CIS 3.3.1: evidence missing — ipv6.address_count not collected"
}

# CIS 3.2.9: IPv6 router advertisements disabled
ipv6_violations contains msg if {
	not input.ipv6.disabled == true
	some param in input.sysctl_parameters.analysis
	contains(param.parameter, "ipv6.conf.")
	contains(param.parameter, ".accept_ra")
	param.current_value != "0"
	msg := sprintf("CIS 3.2.9: IPv6 router advertisements accepted on %s (rogue router risk)", [object.get(param, "parameter", "not collected")])
}

# CIS 3.3.2: Wireless interfaces on servers (a listed interface is a finding whatever the summary says)
network_interface_violations contains msg if {
	some iface in input.wireless_interfaces.interfaces
	msg := sprintf("CIS 3.3.2: Wireless interface detected on server: %s", [iface])
}

network_interface_violations contains msg if {
	input.wireless_interfaces.has_wireless == true
	not count(object.get(input_doc, ["wireless_interfaces", "interfaces"], [])) > 0
	msg := "CIS 3.3.2: wireless_interfaces.has_wireless is true (the interface names were not collected)"
}

network_interface_violations contains msg if {
	input.wireless_interfaces.compliant == false
	msg := sprintf("CIS 3.3.2: %v wireless interfaces found on server (should have 0)", [object.get(input.wireless_interfaces, "count", "unknown number of")])
}

# CIS 3.5.x: Firewall (Ubuntu uses ufw or nftables)
network_interface_violations contains msg if {
	input.firewall.active == false
	msg := sprintf("CIS 3.5.x: No active firewall detected (type: %v)", [object.get(input.firewall, "type", "unknown")])
}

# the type as a word, whatever its case and padding: "UFW" is judged as ufw
firewall_type := lower(trim_space(input.firewall.type))

network_interface_violations contains msg if {
	firewall_type == "iptables"
	msg := "CIS 3.5.x: Using legacy iptables instead of ufw or nftables"
}

# "none", "iptables-legacy" or any other word is not a firewall this section knows how to judge
network_interface_violations contains msg if {
	firewall_type != ""
	not firewall_type in {"ufw", "nftables", "firewalld", "iptables"}
	msg := sprintf("CIS 3.5.x: firewall.type '%s' is not a supported firewall (ufw, nftables or firewalld)", [input.firewall.type])
}

# UFW-specific: default deny incoming
network_interface_violations contains msg if {
	firewall_type == "ufw"
	not lower(trim_space(input.firewall.default_incoming)) in {"deny", "reject"}
	msg := sprintf("CIS 3.5.1.1: UFW default incoming policy is '%s', should be deny or reject", [input.firewall.default_incoming])
}

# Risk assessment
risk_level := "critical" if {
	number_of(input.ip_forwarding.ipv4_forwarding) != 0
} else := "critical" if {
	not input.firewall.active == true
} else := "high" if {
	number_of(input.sysctl_parameters.non_compliant_count) > 5
} else := "medium" if {
	input.wireless_interfaces.has_wireless == true
} else := "low"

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

# a number that must be collected: missing and null are "not collected" (a wrong type is reported by the rule that reads it)
number_missing(path) if is_null(object.get(input_doc, path, null))

# yes/no facts read unconditionally. require_ipv6_disabled is the site's switch for 3.3.1 and must say
# so either way; ipv6.disabled decides whether the IPv6 checks apply, so it must be an answer too.
# (a section that was not collected at all is reported once, by the rules at the top)
required_flags_ipv6 := [
	["CIS 3.3.1", ["require_ipv6_disabled"]],
	["CIS 3.3.1", ["ipv6", "disabled"]],
]

ipv6_violations contains msg if {
	some [prefix, path] in required_flags_ipv6
	section_collected(path)
	msg := flag_evidence(prefix, path)
}

section_collected(path) if count(path) == 1

section_collected(path) if is_object(input[path[0]])

required_flags_interfaces := [
	["CIS 3.3.2", ["wireless_interfaces", "has_wireless"]],
	["CIS 3.3.2", ["wireless_interfaces", "compliant"]],
	["CIS 3.5.x", ["firewall", "active"]],
]

network_interface_violations contains msg if {
	some [prefix, path] in required_flags_interfaces
	section_collected(path)
	msg := flag_evidence(prefix, path)
}

# forwarding values are numbers (0 or 1); the collector's own verdict is optional, but a boolean when sent. It
# does not decide the control: a forwarding value other than 0 is a finding whatever the verdict says.
ip_forwarding_violations contains msg if {
	some key in ["ipv4_forwarding", "ipv6_forwarding"]
	v := object.get(input_doc, ["ip_forwarding", key], null)
	not is_null(v)
	not number_of(v)
	msg := sprintf("CIS 3.1.1: evidence missing — ip_forwarding.%s is not a number (got %s)", [key, type_name(v)])
}

ip_forwarding_violations contains msg if {
	some key in ["ipv4_compliant", "ipv6_compliant"]
	v := object.get(input_doc, ["ip_forwarding", key], null)
	not is_null(v)
	not is_boolean(v)
	msg := sprintf("CIS 3.1.1: evidence missing — ip_forwarding.%s is not a boolean (got %s)", [key, type_name(v)])
}

# collector tallies: sysctl_parameters.non_compliant_count feeds risk_level and wireless_interfaces.count is
# quoted in the 3.3.2 finding. Both are optional (the analysis rows and the has_wireless / compliant flags are
# what is judged), but a number when sent
optional_counts := [
	["CIS 3.x", ["sysctl_parameters", "non_compliant_count"]],
	["CIS 3.3.2", ["wireless_interfaces", "count"]],
]

# a fact that is present in the input document, whatever it holds (null included): an optional fact that is sent
# must be what it says it is
fact_sent(path) if {
	parent := object.get(input_doc, array.slice(path, 0, count(path) - 1), {})
	_ = parent[path[count(path) - 1]]
}

count_violations contains msg if {
	some [prefix, path] in optional_counts
	fact_sent(path)
	v := object.get(input_doc, path, null)
	not number_of(v)
	msg := sprintf("%s: evidence missing — %s is not a number (got %s)", [prefix, concat(".", path), type_name(v)])
}

sysctl_violations contains msg if {
	some msg in count_violations
	startswith(msg, "CIS 3.x:")
}

network_interface_violations contains msg if {
	some msg in count_violations
	startswith(msg, "CIS 3.3.2:")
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

sysctl_violations contains msg if {
	is_array(input.sysctl_parameters.analysis)
	some i, param in input.sysctl_parameters.analysis
	some key in ["parameter", "current_value"]
	msg := sprintf("CIS 3.x: evidence missing — sysctl_parameters.analysis[%d].%s %s", [i, key, text_problem(param, key)])
}

# the firewall type decides which firewall rules apply; with ufw the default incoming policy is read
network_interface_violations contains msg if {
	is_object(input.firewall)
	msg := sprintf("CIS 3.5.x: evidence missing — firewall.type %s", [text_problem(input.firewall, "type")])
}

network_interface_violations contains msg if {
	firewall_type == "ufw"
	msg := sprintf("CIS 3.5.1.1: evidence missing — firewall.default_incoming %s", [text_problem(input.firewall, "default_incoming")])
}

# A control reads the row of its own parameter: a list without that row says nothing about it. The IPv4 parameters
# exist on every Linux kernel; accept_ra only where IPv6 is on.
required_parameters := {
	"net.ipv4.conf.all.send_redirects": "3.1.2", "net.ipv4.conf.default.send_redirects": "3.1.2",
	"net.ipv4.conf.all.accept_source_route": "3.2.1", "net.ipv4.conf.all.accept_redirects": "3.2.2",
	"net.ipv4.conf.all.secure_redirects": "3.2.3", "net.ipv4.conf.all.log_martians": "3.2.4",
	"net.ipv4.icmp_echo_ignore_broadcasts": "3.2.5", "net.ipv4.conf.all.rp_filter": "3.2.7",
	"net.ipv4.tcp_syncookies": "3.2.8",
}

collected_parameters := {row.parameter | some row in input.sysctl_parameters.analysis}

sysctl_violations contains msg if {
	count(input.sysctl_parameters.analysis) > 0
	some parameter, ctl in required_parameters
	not parameter in collected_parameters
	msg := sprintf("CIS %s: evidence missing — sysctl_parameters.analysis has no entry for %s", [ctl, parameter])
}

ipv6_violations contains "CIS 3.2.9: evidence missing — sysctl_parameters.analysis has no entry for net.ipv6.conf.all.accept_ra" if {
	count(input.sysctl_parameters.analysis) > 0
	input.ipv6.disabled == false
	not "net.ipv6.conf.all.accept_ra" in collected_parameters
}

# Evidence each control reads. A control that fails only when a bad value is present counts as passed when the
# value was never collected, so each control id below gets a finding of its own when a fact it reads is missing
# (a gated fact only where its gate fact is true). One rule per control and fact, so the paths read stay literal.
control_facts_violations contains "CIS 3.1.2: evidence missing — sysctl_parameters.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["sysctl_parameters", "analysis"], null))
}

control_facts_violations contains "CIS 3.2.1: evidence missing — sysctl_parameters.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["sysctl_parameters", "analysis"], null))
}

control_facts_violations contains "CIS 3.2.2: evidence missing — sysctl_parameters.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["sysctl_parameters", "analysis"], null))
}

control_facts_violations contains "CIS 3.2.3: evidence missing — sysctl_parameters.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["sysctl_parameters", "analysis"], null))
}

control_facts_violations contains "CIS 3.2.4: evidence missing — sysctl_parameters.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["sysctl_parameters", "analysis"], null))
}

control_facts_violations contains "CIS 3.2.5: evidence missing — sysctl_parameters.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["sysctl_parameters", "analysis"], null))
}

control_facts_violations contains "CIS 3.2.7: evidence missing — sysctl_parameters.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["sysctl_parameters", "analysis"], null))
}

control_facts_violations contains "CIS 3.2.8: evidence missing — sysctl_parameters.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["sysctl_parameters", "analysis"], null))
}

control_facts_violations contains "CIS 3.2.9: evidence missing — sysctl_parameters.analysis not collected" if {
	_unusable_rows(object.get(input_doc, ["sysctl_parameters", "analysis"], null))
}

control_facts_violations contains "CIS 3.5.1.1: evidence missing — firewall.type not collected" if {
	_unusable(object.get(input_doc, ["firewall", "type"], null))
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
	["CIS 3.x", ["sysctl_parameters", "analysis"], {"object"}, "entries"],
	["CIS 3.x", ["sysctl_parameters", "non_compliant_params"], {"object"}, "optional"],
	["CIS 3.3.2", ["wireless_interfaces", "interfaces"], {"string"}, "optional"],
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

sysctl_violations contains msg if {
	some msg in list_violations
	startswith(msg, "CIS 3.x: ")
}

network_interface_violations contains msg if {
	some msg in list_violations
	startswith(msg, "CIS 3.3.2: ")
}

report := {
	"compliant": compliant,
	"risk_level": risk_level,
	"total_violations": count(violations),
	"violations": violations,
	"sysctl_violations": count(sysctl_violations),
	"ip_forwarding_violations": count(ip_forwarding_violations),
	"ipv6_violations": count(ipv6_violations),
	"network_interface_violations": count(network_interface_violations),
	"firewall": {"type": object.get(input_doc, ["firewall", "type"], null), "active": object.get(input_doc, ["firewall", "active"], null)},
	"section": "3.1-3.3 Network Configuration",
	"benchmark": "DERIVED from CIS Ubuntu Linux 20.04 LTS Benchmark v3.0.0 (applied to Debian 11)",
}

# Library entrypoint name; `report` stays for existing callers.
compliance_report := report
