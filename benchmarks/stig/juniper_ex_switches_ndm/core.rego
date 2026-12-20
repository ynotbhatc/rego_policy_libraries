# METADATA
# title: "DISA STIG — Juniper EX Series Switches Network Device Management Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_juniper_ex_switches_ndm
#   source: disa
#   domains: [network]
#   coverage:
#     checks: 55
#     cited: 55
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.juniper_ex_switches_ndm.core

# DISA STIG — Juniper EX Series Switches Network Device Management Security Technical Implementation Guide
# V2R5 | Release: 5 Benchmark Date: 01 Jul 2026
# 55 rules — every rule in the catalog (13 CAT I): 33 machine-checked,
# 19 machine-checked plus an attestation, 3 attestation-only (DISA's check is a
# documentation, interview or procedure review). IDs/severities/titles verified against the
# DISA XCCDF catalog (tools/stig_generators/gen_juniper.py; regenerate, don't hand-edit).
# FAIL-CLOSED: a rule whose evidence is absent is Open with detail
# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until
# input.attest.<key> is true. Input contract (gen_juniper.py docstring):
#   Juniper input contract (one evaluation per device):
#     input.config                 : the Junos configuration tree as JSON — the object under "configuration" from
#                                    `show configuration | display inheritance no-comments | display json`
#                                    (junipernetworks.junos.junos_command, or junos_config/junos_facts with
#                                    config_format=json). display inheritance resolves apply-groups, so settings
#                                    that live in groups are seen; without it they are not (and the rule fails).
#                                    Named lists are arrays of {"name": ...}; presence flags are [null]; integers
#                                    may be numbers or decimal strings (converted, never defaulted). Elements
#                                    marked "@": {"inactive": true} (or "@<leaf>": {"inactive": true}) do not count.
#     input.collection_status.config : "ok" when the WHOLE tree was fetched (not one hierarchy)
#     input.declared.<key>         : site facts the configuration cannot reveal (named per rule in the module):
#                                    aaa_broker_assigns_authorization (bool), max_concurrent_management_sessions
#                                    (number documented in the SSP), ntp_fips_auth_unsupported (bool),
#                                    management_interfaces (list of interface names), and the per-STIG keys listed
#                                    in each module header
#     input.attest.<key>           : organizational attestations (see each rule)
#   EX NDM declared facts: aaa_broker_assigns_authorization, max_concurrent_management_sessions,
#   ntp_fips_auth_unsupported, management_interfaces
# FEATURE-ABSENT NOT_APPLICABLE (the library's reading; DISA's text for these rules states no N/A
# clause for the absent feature, though some carry DISA's DoDIN-backbone clause, which still decides
# first): a control is not evidenced by the absence of the feature it governs, so where the
# feature, protocol or role is absent the rule is Not_Applicable, not Not_a_Finding. This needs a
# whole-tree fetch (collection_status.config == "ok") of a real Junos tree and, where scope is
# declared, a present, correctly typed declaration; otherwise the rule stays Open. Rules:
#   JUEX-NM-000480 (SNMP)

import rego.v1

# ── shared helpers ─────────────────────────────────────────────────────────────────────────────
# evidence present: the value exists at the path (an explicit null counts as not collected)
_collected(path) if object.get(input, path, null) != null

# ── readability of input.config: one document-level gate. Every status below depends on it, so an unreadable
# configuration leaves no rule Not_a_Finding or Not_Applicable, absence rules and Not_Applicable clauses included.
# Unreadable: a null, or a boolean (outside the "@": {"inactive": ...} marker), where an object holds a value; a null,
# boolean or empty object inside a list ([null] as the whole list is Junos' valueless statement and stays readable);
# a name / vlan-id / native-vlan-id / list_name / key that is not a non-empty string or a number.
_config_readable if {
	is_object(input.config)
	count(_unreadable_paths) == 0
}

# a config that is present but is not an object (a string, a list) is itself unreadable; an absent or null config is
# "evidence missing" in every rule
_unreadable_paths contains "config" if {
	c := object.get(input, "config", null)
	c != null
	not is_object(c)
}

_unreadable_paths contains _cfg_path(p, k) if {
	is_object(input.config)
	walk(input.config, [p, x])
	not _in_attr(p)
	is_object(x)
	some k, v in x
	not startswith(k, "@")
	_unreadable_member(k, v)
}

_unreadable_paths contains _cfg_path(p, i) if {
	is_object(input.config)
	walk(input.config, [p, x])
	not _in_attr(p)
	is_array(x)
	some i, v in x
	_unreadable_element(x, v)
}

# Junos attribute objects: every key that starts with "@" ("@", "@name", "@host-name") and everything under it
# (protect, comment, active, inactive, "@key": [null, {"inactive": true}] for one value of a list) is not configuration
_in_attr(p) if {
	some s in p
	is_string(s)
	startswith(s, "@")
}

_unreadable_member(_, v) if v == null

_unreadable_member(k, v) if {
	is_boolean(v)
	not k in {"inactive", "active"}
}

_unreadable_member(k, v) if {
	k in {"name", "vlan-id", "native-vlan-id", "list_name"}
	not _ident_ok(v)
	not _named_list(k, v)
}

# `name` is also the keyword of a few named lists (routing-options transport-class name): a list of objects, each named
_named_list("name", v) if {
	is_array(v)
	count(v) > 0
	every e in v { _ident_ok(e.name) }
}

# What an attribute object says about activation decides whether the statement counts, so it must be readable: `inactive`
# a boolean, `active` true. The same holds for the per-value form ("@key": [null, {"inactive": true}]); the rules read a
# list of values whole, so under a key they read one switched-off value leaves the list unreadable for them.
_unreadable_paths contains _cfg_path(p, k) if {
	is_object(input.config)
	walk(input.config, [p, x])
	is_object(x)
	not _in_attr(p)
	some k, v in x
	startswith(k, "@")
	not _attribute_ok(k, v)
}

_attribute_ok(_, v) if _markers_ok(v)

_attribute_ok(k, v) if {
	is_array(v)
	every e in v { _value_marker_ok(k, e) }
}

_markers_ok(v) if {
	is_object(v)
	is_boolean(object.get(v, "inactive", false))
	every k, w in v { _marker_readable(k, w) }
}

# a marker can carry a module prefix ("junos-configuration-metadata:active"): `active` is true in any form, and a prefixed
# `inactive: true` is not the form the rules know, so it leaves the configuration unreadable
_marker_readable(k, _) if not regex.match(`(^|:)(active|inactive)$`, k)

_marker_readable(k, w) if {
	regex.match(`(^|:)active$`, k)
	w == true
}

_marker_readable("inactive", w) if is_boolean(w)

_marker_readable(k, w) if {
	endswith(k, ":inactive")
	w == false
}

_value_marker_ok(_, e) if e == null

_value_marker_ok(k, e) if {
	_markers_ok(e)
	not _switched_off_value(k, e)
}

_switched_off_value(k, e) if {
	e.inactive == true
	substring(k, 1, -1) in _value_list_keys
}

_unreadable_member("key", v) if {
	not is_array(v)
	not is_object(v)
	not _ident_ok(v)
}

_unreadable_member("key", v) if v == {}

_unreadable_member("key", v) if v == []

_unreadable_element(x, v) if {
	v == null
	count(x) != 1
}

_unreadable_element(_, v) if is_boolean(v)

_unreadable_element(_, v) if v == ""

_unreadable_element(_, v) if {
	is_object(v)
	not _cfg_has_value(v)
}

_unreadable_element(x, v) if {
	v != null
	not is_object(v)
	some w in x
	is_object(w)
}

_ident_ok(v) if {
	is_string(v)
	v != ""
}

# lists that hold VALUES (addresses, prefix lists, protocols, ports, policies, next hops, members, keys: the keys the
# rules read through the list helpers; computed from the module's own rules at generation): a null, a boolean, an empty
# string or an empty object in them is unreadable ([null] is a valueless statement only elsewhere), and an object in
# them needs a name (a string or a number, not empty; list_name where the rules read it) beside the "@" marker
_value_list_keys := {"authentication-order", "ciphers", "destination-address", "input-list", "key-exchange", "macs", "member", "protocol-version", "source-address", "trusted-key"}

_unreadable_paths contains _cfg_path(p, i) if {
	is_object(input.config)
	walk(input.config, [p, x])
	count(p) > 0
	not _in_attr(p)
	p[count(p) - 1] in _value_list_keys
	is_array(x)
	some i, v in x
	not _value_ok(v)
	not _flag_null(p, x, v)
}

# [null] as the whole value is Junos' valueless statement. Under a key the rules read as a list of values it is damage,
# except where the same word is also a statement of its own: `infinity` (spt-threshold infinity), the `interface` of
# source-nat (`source-nat interface;`) and a protocol under `protocols` (`protocols { rip; }`)
_flag_null_keys := {"infinity"}

_flag_null_parents := {"source-nat", "protocols", "family"}

_flag_null(p, x, v) if {
	v == null
	count(x) == 1
	p[count(p) - 1] in _flag_null_keys
}

_flag_null(p, x, v) if {
	v == null
	count(x) == 1
	_parent_key(p) in _flag_null_parents
}

_parent_key(p) := ks[count(ks) - 1] if {
	ks := [s | some s in array.slice(p, 0, count(p) - 1); is_string(s)]
	count(ks) > 0
}

_value_ok(v) if {
	is_string(v)
	v != ""
}

_value_ok(v) if is_number(v)

_value_ok(v) if {
	is_object(v)
	_ident_ok(object.get(v, "name", null))
}

_value_ok(v) if {
	is_object(v)
	not "name" in object.keys(v)
	_ident_ok(object.get(v, "list_name", null))
}

# route-filter and source-address-filter entries carry their prefix as "address"
_value_ok(v) if {
	is_object(v)
	not "name" in object.keys(v)
	_ident_ok(object.get(v, "address", null))
}

_ident_ok(v) if is_number(v)

# an object has a leaf that is not null
_cfg_has_value(v) if {
	walk(v, [_, y])
	not is_object(y)
	not is_array(y)
	y != null
}

_cfg_path(p, k) := concat(".", array.concat([sprintf("%v", [s]) | some s in p], [sprintf("%v", [k])]))

_cfg := input.config if is_object(input.config)

# the collector fetched the whole configuration tree (needed wherever absence is what passes)
# (and a real Junos tree: an empty tree reported as whole is not evidence that anything is absent)
_full if {
	input.collection_status.config == "ok"
	is_object(_cfg.system)
	count(object.keys(_cfg.system)) > 0
}

# evidence for a feature-absent Not_Applicable (the library's reading, see the module header): the whole
# tree was fetched and is a real Junos tree (an empty or partial tree never makes a rule Not_Applicable)
_na_evidence if _full

# ── Junos JSON configuration tree ───────────────────────────────────────────────────────────────
# _get(obj, path): the ACTIVE value at path (object steps). A step marked inactive in Junos JSON
# ("@": {"inactive": true} on a container, "@<leaf>": {"inactive": true} beside a leaf) is not
# configured, so the value is undefined.
_get(obj, path) := v if {
	v := object.get(obj, path, null)
	v != null
	every i in numbers.range(0, count(path) - 1) {
		not _inactive_step(obj, array.slice(path, 0, i), path[i])
	}
}

_inactive_step(obj, parent, key) if object.get(obj, array.concat(parent, [concat("", ["@", key]), "inactive"]), false) == true

_inactive_step(obj, parent, key) if object.get(obj, array.concat(parent, [key, "@", "inactive"]), false) == true

_at(path) := _get(_cfg, path)

# a Junos presence flag: [null] in display json (true / {} also accepted)
_flagval(v) if v == [null]

_flagval(v) if v == true

_flagval(v) if is_object(v)

_on(path) if _flagval(_at(path))

_on_in(obj, path) if _flagval(_get(obj, path))

_set(path) if _at(path)

# active entries of a named list (Junos lists of objects with "name"); [] when the list is absent,
# undefined when the value is not a list (wrong type fails closed)
# (a comprehension over an undefined list would silently be [], so the list is bound first: a value that
# is not a list, or a list holding a non-object, leaves the entries undefined)
_entries_in(obj, path) := r if {
	l := _raw_list(obj, path)
	every e in l {
		is_object(e)
	}
	r := [e | some e in l; not _entry_inactive(e)]
}

_entries(path) := _entries_in(_cfg, path)

_raw_list(obj, path) := v if {
	v := _get(obj, path)
	is_array(v)
}

_raw_list(obj, path) := [] if not _get(obj, path)

_entry_inactive(e) if object.get(e, ["@", "inactive"], false) == true

# a leaf-list of strings (one string accepted as a list of one)
_strs_in(obj, path) := v if {
	v := _get(obj, path)
	is_array(v)
	count(v) > 0
	every x in v {
		is_string(x)
	}
}

_strs_in(obj, path) := [v] if {
	v := _get(obj, path)
	is_string(v)
	v != ""
}

_strs(path) := _strs_in(_cfg, path)

_subset_of(path, allowed) if {
	vs := _strs(path)
	every x in vs {
		x in allowed
	}
}

# numbers: Junos JSON may give integers as numbers or decimal strings; anything else is undefined
_num(v) := v if is_number(v)

_num(v) := to_number(v) if {
	is_string(v)
	regex.match(`^[0-9]+$`, v)
}

_n(path) := _num(_at(path))

_n_in(obj, path) := _num(_get(obj, path))

_str(path) := v if {
	v := _at(path)
	is_string(v)
}

_str_in(obj, path) := v if {
	v := _get(obj, path)
	is_string(v)
}

_name(e) := sprintf("%v", [e.name])

# ── syslog ─────────────────────────────────────────────────────────────────────────────────────
_syslog_hosts := [h | some h in _entries(["system", "syslog", "host"]); not _name(h) in {"other-routing-engine", "scc-master"}]

_syslog_files := _entries(["system", "syslog", "file"])

_syslog_dests := array.concat(_syslog_hosts, _syslog_files)

# destination d records facility fac at severity info or more verbose (facility "any" covers all)
_logs(d, fac) if {
	some c in _entries_in(d, ["contents"])
	_name(c) in {fac, "any"}
	_sev_info(c)
}

_sev_info(c) if {
	some s in ["info", "any"]
	_on_in(c, [s])
}

# destination d records the audit facilities (any, or authorization + change-log + interactive-commands)
_audit_dest(d) if _logs_exact(d, "any")

_audit_dest(d) if {
	every f in ["authorization", "change-log", "interactive-commands"] {
		_logs(d, f)
	}
}

_logs_exact(d, fac) if {
	some c in _entries_in(d, ["contents"])
	_name(c) == fac
	_sev_info(c)
}

_some_dest_logs(fac) if {
	some d in _syslog_dests
	_logs(d, fac)
}

_logging_enabled if _some_dest_logs("any")

_audit_hosts := [h | some h in _syslog_hosts; _audit_dest(h)]

# ── login ──────────────────────────────────────────────────────────────────────────────────────
_builtin_classes := {"super-user", "operator", "read-only", "unauthorized"}

_classes := _entries(["system", "login", "class"])

_class_names := {_name(c) | some c in _classes}

_users := _entries(["system", "login", "user"])

# every account is assigned a login class (a configured class or a Junos predefined class)
_users_have_class if {
	is_object(_at(["system", "login"]))
	every u in _users {
		cl := _str_in(u, ["class"])
		cl in (_class_names | _builtin_classes)
	}
}

# every login class has an idle-timeout from 1 to <mx> minutes, and every account uses a configured class
# (predefined classes carry no idle-timeout)
_idle_timeout_le(mx) if {
	count(_classes) > 0
	every c in _classes {
		t := _n_in(c, ["idle-timeout"])
		is_number(t)
		t >= 1
		t <= mx
	}
	every u in _users {
		_str_in(u, ["class"]) in _class_names
	}
}

_local_users := [u | some u in _users; _get(u, ["authentication"])]

# the stored password hashes are not MD5-crypt ($1$) and no plain-text form is held
_no_md5_hashes if {
	every u in _users {
		not _md5_or_plain(object.get(u, "authentication", {}))
	}
	not _md5_or_plain(object.get(_cfg, ["system", "root-authentication"], {}))
}

_md5_or_plain(a) if startswith(a["encrypted-password"], "$1$")

_md5_or_plain(a) if a["plain-text-password-value"]

_md5_or_plain(a) if a["plain-text-password"]

# ── AAA ────────────────────────────────────────────────────────────────────────────────────────
_aaa_kinds := {"radius": "radius-server", "tacplus": "tacplus-server"}

_aaa_configured if {
	some k in object.keys(_aaa_kinds)
	count(_entries(["system", _aaa_kinds[k]])) > 0
}

# the authentication order puts an external server first and that server type is configured
_aaa_first if {
	order := _strs(["system", "authentication-order"])
	k := order[0]
	k in object.keys(_aaa_kinds)
	count(_entries(["system", _aaa_kinds[k]])) > 0
}

# ── SSH / SNMP / NTP ───────────────────────────────────────────────────────────────────────────
_ssh_v2_only if {
	vs := _strs(["system", "services", "ssh", "protocol-version"])
	every v in vs {
		v == "v2"
	}
}

_snmp_used if count(_entries(["snmp", "community"])) > 0

_snmp_used if count(_entries(["snmp", "v3", "usm", "local-engine", "user"])) > 0

_snmp_used if count(_entries(["snmp", "trap-group"])) > 0

_snmp_used if _set(["snmp", "v3", "usm", "remote-engine"])

# a community, trap-group or USM user list that is present but not a list of objects is wrongly typed: treat SNMP as
# used, so the SNMPv3 check (which then cannot read the list) fails closed instead of passing on absence
_snmp_used if {
	some p in [["snmp", "community"], ["snmp", "trap-group"], ["snmp", "v3", "usm", "local-engine", "user"]]
	_at(p)
	not _entries(p)
}

_sha_auth := {"authentication-sha", "authentication-sha224", "authentication-sha256", "authentication-sha384", "authentication-sha512"}

# no SNMPv1/v2c: no community, no trap-group (v1/v2c traps), and every v3 target-parameters uses the v3
# message-processing model at security-level authentication or privacy
_snmp_no_v1v2 if {
	count(_entries(["snmp", "community"])) == 0
	count(_entries(["snmp", "trap-group"])) == 0
	every tp in _entries(["snmp", "v3", "target-parameters"]) {
		_str_in(tp, ["parameters", "message-processing-model"]) == "v3"
		_str_in(tp, ["parameters", "security-level"]) in {"authentication", "privacy"}
	}
}

# SNMP, when used, is SNMPv3 only and every USM user authenticates with an HMAC-SHA family protocol
_snmp_v3_sha if {
	_snmp_no_v1v2
	users := _entries(["snmp", "v3", "usm", "local-engine", "user"])
	count(users) > 0
	every u in users {
		some k in _sha_auth
		_get(u, [k])
		not _get(u, ["authentication-md5"])
		not _get(u, ["authentication-none"])
	}
}

_snmp_ok_if_used if {
	_full
	not _snmp_used
}

_snmp_ok_if_used if _snmp_v3_sha

_ntp_servers := _entries(["system", "ntp", "server"])

_ntp_keys := _entries(["system", "ntp", "authentication-key"])

_ntp_trusted := {sprintf("%v", [k]) | some k in object.get(_cfg, ["system", "ntp", "trusted-key"], [])}

# every NTP server is authenticated with a trusted key of an allowed type
_ntp_authenticated(types) if {
	count(_ntp_servers) > 0
	every s in _ntp_servers {
		k := sprintf("%v", [_get(s, ["key"])])
		k in _ntp_trusted
		some key in _ntp_keys
		_name(key) == k
		_str_in(key, ["type"]) in types
	}
}

# ── interfaces / filters ───────────────────────────────────────────────────────────────────────
_ifaces := _entries(["interfaces", "interface"])

_units(i) := _entries_in(i, ["unit"])

# input filter names on a unit for a family (filter input X, or input-list [..])
_in_filters(u, fam) := {f |
	some f in _filter_refs(_get(u, ["family", fam, "filter"]))
}

_filter_refs(fl) := {x | some x in array.concat(_ref_one(fl), _strs_or_empty(fl, ["input-list"]))}

_strs_or_empty(obj, path) := v if v := _strs_in(obj, path)

else := []

_ref_one(fl) := [v] if {
	v := _get(fl, ["input", "filter-name"])
	is_string(v)
} else := [v] if {
	v := _get(fl, ["input"])
	is_string(v)
} else := []

_fw_filters(fam) := {_name(f) | some f in array.concat(_entries(["firewall", "family", fam, "filter"]), _fam_legacy(fam))}

_fam_legacy("inet") := _entries(["firewall", "filter"])

_fam_legacy(fam) := [] if fam != "inet"

# security zones: every zone (and zone interface) host-inbound-traffic system-services list is well typed
# (a wrongly typed zone list or service list is undefined here, so a rule that passes on a service's
# absence fails closed instead)
_zone_holders_typed(zs) if {
	every z in zs {
		ifs := _entries_in(z, ["interfaces"])
		every h in array.concat([z], ifs) {
			is_array(_entries_in(h, ["host-inbound-traffic", "system-services"]))
		}
	}
}

# holder h (a zone or zone interface) offers system service svc: by name, or through "all" without
# "svc except"
_holder_offers(h, svc) if {
	some s in _entries_in(h, ["host-inbound-traffic", "system-services"])
	_name(s) == svc
	not _get(s, ["except"])
}

_holder_offers(h, svc) if {
	some s in _entries_in(h, ["host-inbound-traffic", "system-services"])
	_name(s) == "all"
	not _svc_excepted(h, svc)
}

_svc_excepted(h, svc) if {
	some s in _entries_in(h, ["host-inbound-traffic", "system-services"])
	_name(s) == svc
	_get(s, ["except"])
}

# ── DoD Notice and Consent banner (system login message), compared on letters and digits only ──
# (literal "\n" escapes become spaces first, so formatting, punctuation and case do not matter)
_banner_norm(s) := regex.replace(lower(replace(s, "\\n", " ")), `[^a-z0-9]`, "")

_dod_banner := _banner_norm("You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. By using this IS (which includes any device attached to this IS), you consent to the following conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details.")

_banner_ok(path) if _banner_norm(_str(path)) == _dod_banner

_mgmt_names := {"fxp0", "me0", "em0", "vme", "lo0"} | {x | some x in object.get(input, ["declared", "management_interfaces"], [])}

_mgmt_units := [u | some i in _ifaces; _name(i) in _mgmt_names; some u in _units(i)]

_unit_filtered(u, fam) if {
	some fname in _in_filters(u, fam)
	fname in _fw_filters(fam)
}

_mgmt_filtered if {
	some u in _mgmt_units
	_unit_filtered(u, "inet")
	every v in _mgmt_units {
		_inet6_ok(v)
	}
}

_inet6_ok(u) if not _get(u, ["family", "inet6"])

_inet6_ok(u) if _unit_filtered(u, "inet6")
_syslog_has_year if _on(["system", "syslog", "time-format", "year"])

_syslog_has_year if {
	some d in _syslog_dests
	_set_in(d, ["structured-data"])
}

_set_in(obj, path) if _get(obj, path)

_ssh_root_login_denied if {
	is_object(_at(["system", "services", "ssh"]))
	not _at(["system", "services", "ssh", "root-login"])
}

_ssh_root_login_denied if _str(["system", "services", "ssh", "root-login"]) == "deny"

_no_world_readable_files if {
	every f in _syslog_files {
		not _get(f, ["archive", "world-readable"])
	}
}

# connection limit 1, or the organization-defined value documented in the SSP
_limit_ok(n) if n == 1

_limit_ok(n) if {
	is_number(n)
	n >= 1
	n == input.declared.max_concurrent_management_sessions
}

_netconf_session_limit_ok if {
	_full
	not _set(["system", "services", "netconf", "ssh"])
}

_netconf_session_limit_ok if _limit_ok(_n(["system", "services", "netconf", "ssh", "connection-limit"]))

# NETCONF over SSH, when configured, carries its own connection-limit and rate-limit (1..250)
_netconf_limits_ok if {
	_full
	not _set(["system", "services", "netconf", "ssh"])
}

_netconf_limits_ok if {
	every k in ["connection-limit", "rate-limit"] {
		v := _n(["system", "services", "netconf", "ssh", k])
		is_number(v)
		v >= 1
		v <= 250
	}
}

_health_monitor_ok if {
	r := _n(["snmp", "health-monitor", "rising-threshold"])
	f := _n(["snmp", "health-monitor", "falling-threshold"])
	f < r
}

# chassis disk-partition /var: free-space <n> percent at levels high and full, high >= full.
# The number is read from the free-space object's one numeric member beside the "percent" flag.
_free_pct(l) := n if {
	fs := _get(l, ["free-space"])
	_on_in(fs, ["percent"])
	ns := [x | some k in object.keys(fs); k != "percent"; x := _num(fs[k])]
	count(ns) == 1
	n := ns[0]
}

_var_partition_ok if {
	some p in _entries(["chassis", "disk-partition"])
	_name(p) == "/var"
	some hi in _entries_in(p, ["level"])
	_name(hi) == "high"
	some fu in _entries_in(p, ["level"])
	_name(fu) == "full"
	_free_pct(hi) >= _free_pct(fu)
	_free_pct(fu) >= 1
}

# JUEX-NM-000010 | V-253878 | CAT II | machine
# reads: system.services.ssh.connection-limit, system.services.netconf.ssh.connection-limit
missing_r_juex_nm_000010 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000010 := false

r_juex_nm_000010 if {
	count(missing_r_juex_nm_000010) == 0
	_limit_ok(_n(["system", "services", "ssh", "connection-limit"]))
	_netconf_session_limit_ok
}

status_r_juex_nm_000010 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000010

else := "Open"

detail_r_juex_nm_000010 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000010", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000010: Not_a_Finding" if r_juex_nm_000010

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000010", concat(", ", missing_r_juex_nm_000010)]) if count(missing_r_juex_nm_000010) > 0

else := "JUEX-NM-000010: check failed — ssh connection-limit (and netconf ssh connection-limit, when NETCONF over SSH is configured) must be 1 or declared.max_concurrent_management_sessions"

finding_r_juex_nm_000010 := {
	"vuln_id": "V-253878",
	"stig_id": "JUEX-NM-000010",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to limit the number of concurrent management sessions to 1 or an organization-defined value.",
	"check_type": "machine",
	"status": status_r_juex_nm_000010,
	"detail": detail_r_juex_nm_000010,
}

# JUEX-NM-000020 | V-253879 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juex_nm_000020 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000020 := false

r_juex_nm_000020 if {
	count(missing_r_juex_nm_000020) == 0
	_some_dest_logs("any")
}

r_juex_nm_000020 if {
	count(missing_r_juex_nm_000020) == 0
	_some_dest_logs("change-log")
	_some_dest_logs("interactive-commands")
}

status_r_juex_nm_000020 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000020

else := "Open"

detail_r_juex_nm_000020 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000020", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000020: Not_a_Finding" if r_juex_nm_000020

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000020", concat(", ", missing_r_juex_nm_000020)]) if count(missing_r_juex_nm_000020) > 0

else := "JUEX-NM-000020: check failed — syslog must record facility any, or change-log and interactive-commands, at info"

finding_r_juex_nm_000020 := {
	"vuln_id": "V-253879",
	"stig_id": "JUEX-NM-000020",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to automatically audit account creation.",
	"check_type": "machine",
	"status": status_r_juex_nm_000020,
	"detail": detail_r_juex_nm_000020,
}

# JUEX-NM-000060 | V-253883 | CAT I | machine+attestation
# reads: system.login.user[].class, system.login.class[]
missing_r_juex_nm_000060 := [concat(".", p) | some p in [["config"], ["declared", "aaa_broker_assigns_authorization"]]; not _collected(p)]

default r_juex_nm_000060 := false

r_juex_nm_000060 if {
	count(missing_r_juex_nm_000060) == 0
	_users_have_class
	input.attest.login_classes_grant_appropriate_privilege == true
	is_boolean(input.declared.aaa_broker_assigns_authorization)
}

default na_r_juex_nm_000060 := false

na_r_juex_nm_000060 if {
	_aaa_configured
	input.declared.aaa_broker_assigns_authorization == true
}

status_r_juex_nm_000060 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_nm_000060

else := "Not_a_Finding" if r_juex_nm_000060

else := "Open"

detail_r_juex_nm_000060 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000060", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000060: Not_Applicable — declared.aaa_broker_assigns_authorization is true (the AAA broker assigns authorization levels from centralized group membership)" if na_r_juex_nm_000060

else := "JUEX-NM-000060: Not_a_Finding" if r_juex_nm_000060

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000060", concat(", ", missing_r_juex_nm_000060)]) if count(missing_r_juex_nm_000060) > 0

else := "JUEX-NM-000060: check failed — every account in system login user must be assigned a login class; and input.attest.login_classes_grant_appropriate_privilege must be true (each login class grants the access level appropriate to its accounts)"

finding_r_juex_nm_000060 := {
	"vuln_id": "V-253883",
	"stig_id": "JUEX-NM-000060",
	"severity": "CAT I",
	"rule_title": "The Juniper EX switch must be configured to assign appropriate user roles or access levels to authenticated users.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000060,
	"detail": detail_r_juex_nm_000060,
}

# JUEX-NM-000070 | V-253884 | CAT II | machine+attestation
# reads: interfaces.interface[fxp0|me0|em0|vme|lo0|declared.management_interfaces].unit[].family.inet/inet6.filter.input(-list), firewall.family.<fam>.filter[]
missing_r_juex_nm_000070 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000070 := false

r_juex_nm_000070 if {
	count(missing_r_juex_nm_000070) == 0
	_mgmt_filtered
	input.attest.management_filter_permits_only_authorized_networks == true
}

status_r_juex_nm_000070 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000070

else := "Open"

detail_r_juex_nm_000070 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000070", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000070: Not_a_Finding" if r_juex_nm_000070

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000070", concat(", ", missing_r_juex_nm_000070)]) if count(missing_r_juex_nm_000070) > 0

else := "JUEX-NM-000070: check failed — an existing input firewall filter must be applied to the management (or lo0) interface for inet, and for inet6 where that interface carries inet6; and input.attest.management_filter_permits_only_authorized_networks must be true (the management filter terms admit only the authorized management networks and account for all management traffic)"

finding_r_juex_nm_000070 := {
	"vuln_id": "V-253884",
	"stig_id": "JUEX-NM-000070",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enforce approved authorizations for controlling the flow of management information within the network device based on information flow control policies.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000070,
	"detail": detail_r_juex_nm_000070,
}

# JUEX-NM-000080 | V-253885 | CAT II | machine
# reads: system.login.retry-options
missing_r_juex_nm_000080 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000080 := false

r_juex_nm_000080 if {
	count(missing_r_juex_nm_000080) == 0
	_n(["system", "login", "retry-options", "tries-before-disconnect"]) >= 1
	_n(["system", "login", "retry-options", "tries-before-disconnect"]) <= 3
	_n(["system", "login", "retry-options", "lockout-period"]) >= 15
}

status_r_juex_nm_000080 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000080

else := "Open"

detail_r_juex_nm_000080 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000080", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000080: Not_a_Finding" if r_juex_nm_000080

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000080", concat(", ", missing_r_juex_nm_000080)]) if count(missing_r_juex_nm_000080) > 0

else := "JUEX-NM-000080: check failed — retry-options tries-before-disconnect must be 3 or fewer (not 0) and lockout-period at least 15 minutes"

finding_r_juex_nm_000080 := {
	"vuln_id": "V-253885",
	"stig_id": "JUEX-NM-000080",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enforce the limit of three consecutive invalid logon attempts for any given user, after which time it must block any login attempt for that user for 15 minutes.",
	"check_type": "machine",
	"status": status_r_juex_nm_000080,
	"detail": detail_r_juex_nm_000080,
}

# JUEX-NM-000090 | V-253886 | CAT II | machine
# reads: system.login.message
missing_r_juex_nm_000090 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000090 := false

r_juex_nm_000090 if {
	count(missing_r_juex_nm_000090) == 0
	_banner_ok(["system", "login", "message"])
}

status_r_juex_nm_000090 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000090

else := "Open"

detail_r_juex_nm_000090 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000090", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000090: Not_a_Finding" if r_juex_nm_000090

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000090", concat(", ", missing_r_juex_nm_000090)]) if count(missing_r_juex_nm_000090) > 0

else := "JUEX-NM-000090: check failed — system login message must be the Standard Mandatory DoD Notice and Consent Banner"

finding_r_juex_nm_000090 := {
	"vuln_id": "V-253886",
	"stig_id": "JUEX-NM-000090",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to display the Standard Mandatory DOD Notice and Consent Banner before granting access to the device.",
	"check_type": "machine",
	"status": status_r_juex_nm_000090,
	"detail": detail_r_juex_nm_000090,
}

# JUEX-NM-000120 | V-253889 | CAT II | machine
# reads: system.syslog
missing_r_juex_nm_000120 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000120 := false

r_juex_nm_000120 if {
	count(missing_r_juex_nm_000120) == 0
	_logging_enabled
}

status_r_juex_nm_000120 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000120

else := "Open"

detail_r_juex_nm_000120 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000120", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000120: Not_a_Finding" if r_juex_nm_000120

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000120", concat(", ", missing_r_juex_nm_000120)]) if count(missing_r_juex_nm_000120) > 0

else := "JUEX-NM-000120: check failed — a syslog destination must record facility any at severity info (logging enabled)"

finding_r_juex_nm_000120 := {
	"vuln_id": "V-253889",
	"stig_id": "JUEX-NM-000120",
	"severity": "CAT II",
	"rule_title": "The Juniper device must be configured to produce audit log records containing sufficient information to establish what type of event occurred.",
	"check_type": "machine",
	"status": status_r_juex_nm_000120,
	"detail": detail_r_juex_nm_000120,
}

# JUEX-NM-000130 | V-253890 | CAT II | machine
# reads: system.syslog.time-format, system.syslog.host[].structured-data
missing_r_juex_nm_000130 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000130 := false

r_juex_nm_000130 if {
	count(missing_r_juex_nm_000130) == 0
	_logging_enabled
	_syslog_has_year
}

status_r_juex_nm_000130 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000130

else := "Open"

detail_r_juex_nm_000130 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000130", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000130: Not_a_Finding" if r_juex_nm_000130

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000130", concat(", ", missing_r_juex_nm_000130)]) if count(missing_r_juex_nm_000130) > 0

else := "JUEX-NM-000130: check failed — a syslog destination must record facility any at severity info (logging enabled); and time-format year (or structured-data on a destination)"

finding_r_juex_nm_000130 := {
	"vuln_id": "V-253890",
	"stig_id": "JUEX-NM-000130",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to produce audit records containing information to establish when (date and time) the events occurred.",
	"check_type": "machine",
	"status": status_r_juex_nm_000130,
	"detail": detail_r_juex_nm_000130,
}

# JUEX-NM-000140 | V-253891 | CAT II | machine
# reads: system.syslog
missing_r_juex_nm_000140 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000140 := false

r_juex_nm_000140 if {
	count(missing_r_juex_nm_000140) == 0
	_logging_enabled
}

status_r_juex_nm_000140 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000140

else := "Open"

detail_r_juex_nm_000140 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000140", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000140: Not_a_Finding" if r_juex_nm_000140

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000140", concat(", ", missing_r_juex_nm_000140)]) if count(missing_r_juex_nm_000140) > 0

else := "JUEX-NM-000140: check failed — a syslog destination must record facility any at severity info (logging enabled)"

finding_r_juex_nm_000140 := {
	"vuln_id": "V-253891",
	"stig_id": "JUEX-NM-000140",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to produce audit records containing information to establish where the events occurred.",
	"check_type": "machine",
	"status": status_r_juex_nm_000140,
	"detail": detail_r_juex_nm_000140,
}

# JUEX-NM-000150 | V-253892 | CAT II | machine
# reads: system.syslog
missing_r_juex_nm_000150 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000150 := false

r_juex_nm_000150 if {
	count(missing_r_juex_nm_000150) == 0
	_logging_enabled
}

status_r_juex_nm_000150 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000150

else := "Open"

detail_r_juex_nm_000150 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000150", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000150: Not_a_Finding" if r_juex_nm_000150

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000150", concat(", ", missing_r_juex_nm_000150)]) if count(missing_r_juex_nm_000150) > 0

else := "JUEX-NM-000150: check failed — a syslog destination must record facility any at severity info (logging enabled)"

finding_r_juex_nm_000150 := {
	"vuln_id": "V-253892",
	"stig_id": "JUEX-NM-000150",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to produce audit log records containing information to establish the source of events.",
	"check_type": "machine",
	"status": status_r_juex_nm_000150,
	"detail": detail_r_juex_nm_000150,
}

# JUEX-NM-000160 | V-253893 | CAT II | machine
# reads: system.syslog
missing_r_juex_nm_000160 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000160 := false

r_juex_nm_000160 if {
	count(missing_r_juex_nm_000160) == 0
	_logging_enabled
}

status_r_juex_nm_000160 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000160

else := "Open"

detail_r_juex_nm_000160 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000160", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000160: Not_a_Finding" if r_juex_nm_000160

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000160", concat(", ", missing_r_juex_nm_000160)]) if count(missing_r_juex_nm_000160) > 0

else := "JUEX-NM-000160: check failed — a syslog destination must record facility any at severity info (logging enabled)"

finding_r_juex_nm_000160 := {
	"vuln_id": "V-253893",
	"stig_id": "JUEX-NM-000160",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to produce audit records that contain information to establish the outcome of the event.",
	"check_type": "machine",
	"status": status_r_juex_nm_000160,
	"detail": detail_r_juex_nm_000160,
}

# JUEX-NM-000170 | V-253894 | CAT II | machine
# reads: system.syslog
missing_r_juex_nm_000170 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000170 := false

r_juex_nm_000170 if {
	count(missing_r_juex_nm_000170) == 0
	_logging_enabled
}

status_r_juex_nm_000170 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000170

else := "Open"

detail_r_juex_nm_000170 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000170", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000170: Not_a_Finding" if r_juex_nm_000170

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000170", concat(", ", missing_r_juex_nm_000170)]) if count(missing_r_juex_nm_000170) > 0

else := "JUEX-NM-000170: check failed — a syslog destination must record facility any at severity info (logging enabled)"

finding_r_juex_nm_000170 := {
	"vuln_id": "V-253894",
	"stig_id": "JUEX-NM-000170",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to generate audit records containing information that establishes the identity of any individual or process associated with the event.",
	"check_type": "machine",
	"status": status_r_juex_nm_000170,
	"detail": detail_r_juex_nm_000170,
}

# JUEX-NM-000190 | V-253896 | CAT II | machine+attestation
# reads: system.login.user[].class, system.login.class[]
missing_r_juex_nm_000190 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000190 := false

r_juex_nm_000190 if {
	count(missing_r_juex_nm_000190) == 0
	_users_have_class
	input.attest.audit_logs_protected_from_modification_by_class_permissions == true
}

status_r_juex_nm_000190 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000190

else := "Open"

detail_r_juex_nm_000190 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000190", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000190: Not_a_Finding" if r_juex_nm_000190

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000190", concat(", ", missing_r_juex_nm_000190)]) if count(missing_r_juex_nm_000190) > 0

else := "JUEX-NM-000190: check failed — every account in system login user must be assigned a login class; and input.attest.audit_logs_protected_from_modification_by_class_permissions must be true (login class permissions keep audit configuration and logs from unauthorized modification)"

finding_r_juex_nm_000190 := {
	"vuln_id": "V-253896",
	"stig_id": "JUEX-NM-000190",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to protect audit information from unauthorized modification.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000190,
	"detail": detail_r_juex_nm_000190,
}

# JUEX-NM-000200 | V-253897 | CAT II | machine+attestation
# reads: system.login.user[].class, system.login.class[]
missing_r_juex_nm_000200 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000200 := false

r_juex_nm_000200 if {
	count(missing_r_juex_nm_000200) == 0
	_users_have_class
	input.attest.audit_logs_protected_from_deletion_by_class_permissions == true
}

status_r_juex_nm_000200 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000200

else := "Open"

detail_r_juex_nm_000200 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000200", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000200: Not_a_Finding" if r_juex_nm_000200

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000200", concat(", ", missing_r_juex_nm_000200)]) if count(missing_r_juex_nm_000200) > 0

else := "JUEX-NM-000200: check failed — every account in system login user must be assigned a login class; and input.attest.audit_logs_protected_from_deletion_by_class_permissions must be true (login class permissions keep audit logs from unauthorized deletion)"

finding_r_juex_nm_000200 := {
	"vuln_id": "V-253897",
	"stig_id": "JUEX-NM-000200",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to protect audit information from unauthorized deletion.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000200,
	"detail": detail_r_juex_nm_000200,
}

# JUEX-NM-000210 | V-253898 | CAT II | machine+attestation
# reads: system.login.user[].class, system.login.class[]
missing_r_juex_nm_000210 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000210 := false

r_juex_nm_000210 if {
	count(missing_r_juex_nm_000210) == 0
	_users_have_class
	input.attest.audit_tools_restricted_by_class_permissions == true
}

status_r_juex_nm_000210 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000210

else := "Open"

detail_r_juex_nm_000210 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000210", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000210: Not_a_Finding" if r_juex_nm_000210

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000210", concat(", ", missing_r_juex_nm_000210)]) if count(missing_r_juex_nm_000210) > 0

else := "JUEX-NM-000210: check failed — every account in system login user must be assigned a login class; and input.attest.audit_tools_restricted_by_class_permissions must be true (login class permissions (and deny-commands) restrict show/clear log to authorized accounts)"

finding_r_juex_nm_000210 := {
	"vuln_id": "V-253898",
	"stig_id": "JUEX-NM-000210",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to protect audit tools from unauthorized access.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000210,
	"detail": detail_r_juex_nm_000210,
}

# JUEX-NM-000220 | V-253899 | CAT II | machine+attestation
# reads: system.login.user[].class, system.login.class[]
missing_r_juex_nm_000220 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000220 := false

r_juex_nm_000220 if {
	count(missing_r_juex_nm_000220) == 0
	_users_have_class
	input.attest.software_change_privilege_restricted_by_class == true
}

status_r_juex_nm_000220 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000220

else := "Open"

detail_r_juex_nm_000220 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000220", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000220: Not_a_Finding" if r_juex_nm_000220

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000220", concat(", ", missing_r_juex_nm_000220)]) if count(missing_r_juex_nm_000220) > 0

else := "JUEX-NM-000220: check failed — every account in system login user must be assigned a login class; and input.attest.software_change_privilege_restricted_by_class must be true (only authorized login classes hold maintenance / request system software)"

finding_r_juex_nm_000220 := {
	"vuln_id": "V-253899",
	"stig_id": "JUEX-NM-000220",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to limit privileges to change the software resident within software libraries.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000220,
	"detail": detail_r_juex_nm_000220,
}

# JUEX-NM-000230 | V-253900 | CAT I | machine+attestation
# reads: system.services.*
missing_r_juex_nm_000230 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_nm_000230 := false

r_juex_nm_000230 if {
	count(missing_r_juex_nm_000230) == 0
	_full
	not _set(["system", "services", "telnet"])
	not _set(["system", "services", "ftp"])
	not _set(["system", "services", "finger"])
	not _set(["system", "services", "rlogin"])
	not _set(["system", "services", "rsh"])
	not _set(["system", "services", "tftp-server"])
	not _set(["system", "services", "xnm-clear-text"])
	not _set(["system", "services", "web-management", "http"])
	input.attest.unnecessary_services_disabled == true
}

status_r_juex_nm_000230 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000230

else := "Open"

detail_r_juex_nm_000230 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000230", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000230: Not_a_Finding" if r_juex_nm_000230

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000230", concat(", ", missing_r_juex_nm_000230)]) if count(missing_r_juex_nm_000230) > 0

else := "JUEX-NM-000230: check failed — no nonsecure management service (telnet, ftp, finger, rlogin, rsh, tftp-server, xnm-clear-text, web-management http) may be enabled; and input.attest.unnecessary_services_disabled must be true (every enabled function, port, protocol and service is necessary)"

finding_r_juex_nm_000230 := {
	"vuln_id": "V-253900",
	"stig_id": "JUEX-NM-000230",
	"severity": "CAT I",
	"rule_title": "The Juniper EX switch must be configured to prohibit the use of all unnecessary and/or nonsecure functions, ports, protocols, and/or services.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000230,
	"detail": detail_r_juex_nm_000230,
}

# JUEX-NM-000240 | V-253901 | CAT II | machine+attestation
# reads: system.login.user[].authentication, system.authentication-order, system.services.ssh.root-login
missing_r_juex_nm_000240 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000240 := false

r_juex_nm_000240 if {
	count(missing_r_juex_nm_000240) == 0
	count(_local_users) == 1
	_aaa_first
	_ssh_root_login_denied
	input.attest.last_resort_and_root_credentials_sealed_in_safe == true
}

status_r_juex_nm_000240 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000240

else := "Open"

detail_r_juex_nm_000240 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000240", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000240: Not_a_Finding" if r_juex_nm_000240

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000240", concat(", ", missing_r_juex_nm_000240)]) if count(missing_r_juex_nm_000240) > 0

else := "JUEX-NM-000240: check failed — exactly one account with an authentication stanza (the account of last resort), external AAA first in authentication-order, and ssh root-login deny (or unset); and input.attest.last_resort_and_root_credentials_sealed_in_safe must be true (the root and last-resort account credentials are in sealed envelopes kept in a safe)"

finding_r_juex_nm_000240 := {
	"vuln_id": "V-253901",
	"stig_id": "JUEX-NM-000240",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured with only one local account to be used as the account of last resort in the event the authentication server is unavailable.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000240,
	"detail": detail_r_juex_nm_000240,
}

# JUEX-NM-000260 | V-253903 | CAT II | machine
# reads: system.services.ssh.protocol-version
missing_r_juex_nm_000260 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000260 := false

r_juex_nm_000260 if {
	count(missing_r_juex_nm_000260) == 0
	_ssh_v2_only
}

status_r_juex_nm_000260 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000260

else := "Open"

detail_r_juex_nm_000260 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000260", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000260: Not_a_Finding" if r_juex_nm_000260

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000260", concat(", ", missing_r_juex_nm_000260)]) if count(missing_r_juex_nm_000260) > 0

else := "JUEX-NM-000260: check failed — system services ssh protocol-version must be [v2] only"

finding_r_juex_nm_000260 := {
	"vuln_id": "V-253903",
	"stig_id": "JUEX-NM-000260",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to implement replay-resistant authentication mechanisms for network access to privileged accounts.",
	"check_type": "machine",
	"status": status_r_juex_nm_000260,
	"detail": detail_r_juex_nm_000260,
}

# JUEX-NM-000270 | V-253904 | CAT II | machine
# reads: system.login.password.minimum-length
missing_r_juex_nm_000270 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000270 := false

r_juex_nm_000270 if {
	count(missing_r_juex_nm_000270) == 0
	_n(["system", "login", "password", "minimum-length"]) >= 15
}

status_r_juex_nm_000270 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000270

else := "Open"

detail_r_juex_nm_000270 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000270", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000270: Not_a_Finding" if r_juex_nm_000270

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000270", concat(", ", missing_r_juex_nm_000270)]) if count(missing_r_juex_nm_000270) > 0

else := "JUEX-NM-000270: check failed — system login password minimum-length must be at least 15 (15-character minimum)"

finding_r_juex_nm_000270 := {
	"vuln_id": "V-253904",
	"stig_id": "JUEX-NM-000270",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enforce a minimum 15-character password length.",
	"check_type": "machine",
	"status": status_r_juex_nm_000270,
	"detail": detail_r_juex_nm_000270,
}

# JUEX-NM-000280 | V-253905 | CAT II | machine
# reads: system.login.password.minimum-upper-cases
missing_r_juex_nm_000280 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000280 := false

r_juex_nm_000280 if {
	count(missing_r_juex_nm_000280) == 0
	_n(["system", "login", "password", "minimum-upper-cases"]) >= 1
}

status_r_juex_nm_000280 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000280

else := "Open"

detail_r_juex_nm_000280 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000280", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000280: Not_a_Finding" if r_juex_nm_000280

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000280", concat(", ", missing_r_juex_nm_000280)]) if count(missing_r_juex_nm_000280) > 0

else := "JUEX-NM-000280: check failed — system login password minimum-upper-cases must be at least 1 (one uppercase)"

finding_r_juex_nm_000280 := {
	"vuln_id": "V-253905",
	"stig_id": "JUEX-NM-000280",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enforce password complexity by requiring that at least one uppercase character be used.",
	"check_type": "machine",
	"status": status_r_juex_nm_000280,
	"detail": detail_r_juex_nm_000280,
}

# JUEX-NM-000290 | V-253906 | CAT II | machine
# reads: system.login.password.minimum-lower-cases
missing_r_juex_nm_000290 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000290 := false

r_juex_nm_000290 if {
	count(missing_r_juex_nm_000290) == 0
	_n(["system", "login", "password", "minimum-lower-cases"]) >= 1
}

status_r_juex_nm_000290 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000290

else := "Open"

detail_r_juex_nm_000290 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000290", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000290: Not_a_Finding" if r_juex_nm_000290

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000290", concat(", ", missing_r_juex_nm_000290)]) if count(missing_r_juex_nm_000290) > 0

else := "JUEX-NM-000290: check failed — system login password minimum-lower-cases must be at least 1 (one lowercase)"

finding_r_juex_nm_000290 := {
	"vuln_id": "V-253906",
	"stig_id": "JUEX-NM-000290",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enforce password complexity by requiring that at least one lowercase character be used.",
	"check_type": "machine",
	"status": status_r_juex_nm_000290,
	"detail": detail_r_juex_nm_000290,
}

# JUEX-NM-000300 | V-253907 | CAT II | machine
# reads: system.login.password.minimum-numerics
missing_r_juex_nm_000300 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000300 := false

r_juex_nm_000300 if {
	count(missing_r_juex_nm_000300) == 0
	_n(["system", "login", "password", "minimum-numerics"]) >= 1
}

status_r_juex_nm_000300 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000300

else := "Open"

detail_r_juex_nm_000300 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000300", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000300: Not_a_Finding" if r_juex_nm_000300

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000300", concat(", ", missing_r_juex_nm_000300)]) if count(missing_r_juex_nm_000300) > 0

else := "JUEX-NM-000300: check failed — system login password minimum-numerics must be at least 1 (one numeric)"

finding_r_juex_nm_000300 := {
	"vuln_id": "V-253907",
	"stig_id": "JUEX-NM-000300",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enforce password complexity by requiring that at least one numeric character be used.",
	"check_type": "machine",
	"status": status_r_juex_nm_000300,
	"detail": detail_r_juex_nm_000300,
}

# JUEX-NM-000310 | V-253908 | CAT II | machine
# reads: system.login.password.minimum-punctuations
missing_r_juex_nm_000310 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000310 := false

r_juex_nm_000310 if {
	count(missing_r_juex_nm_000310) == 0
	_n(["system", "login", "password", "minimum-punctuations"]) >= 1
}

status_r_juex_nm_000310 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000310

else := "Open"

detail_r_juex_nm_000310 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000310", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000310: Not_a_Finding" if r_juex_nm_000310

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000310", concat(", ", missing_r_juex_nm_000310)]) if count(missing_r_juex_nm_000310) > 0

else := "JUEX-NM-000310: check failed — system login password minimum-punctuations must be at least 1 (one special character)"

finding_r_juex_nm_000310 := {
	"vuln_id": "V-253908",
	"stig_id": "JUEX-NM-000310",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enforce password complexity by requiring that at least one punctuation (special) character be used.",
	"check_type": "machine",
	"status": status_r_juex_nm_000310,
	"detail": detail_r_juex_nm_000310,
}

# JUEX-NM-000320 | V-253909 | CAT II | machine
# reads: system.login.password.minimum-character-changes
missing_r_juex_nm_000320 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000320 := false

r_juex_nm_000320 if {
	count(missing_r_juex_nm_000320) == 0
	_n(["system", "login", "password", "minimum-character-changes"]) >= 8
}

status_r_juex_nm_000320 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000320

else := "Open"

detail_r_juex_nm_000320 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000320", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000320: Not_a_Finding" if r_juex_nm_000320

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000320", concat(", ", missing_r_juex_nm_000320)]) if count(missing_r_juex_nm_000320) > 0

else := "JUEX-NM-000320: check failed — system login password minimum-character-changes must be at least 8 (eight changed positions; four remains a finding)"

finding_r_juex_nm_000320 := {
	"vuln_id": "V-253909",
	"stig_id": "JUEX-NM-000320",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to require that when a password is changed, the characters are changed in at least eight of the positions within the password.",
	"check_type": "machine",
	"status": status_r_juex_nm_000320,
	"detail": detail_r_juex_nm_000320,
}

# JUEX-NM-000330 | V-253910 | CAT I | machine
# reads: system.login.password.format, system.login.user[].authentication, system.root-authentication
missing_r_juex_nm_000330 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000330 := false

r_juex_nm_000330 if {
	count(missing_r_juex_nm_000330) == 0
	_str(["system", "login", "password", "format"]) in {"sha1", "sha256", "sha512"}
	_no_md5_hashes
}

status_r_juex_nm_000330 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000330

else := "Open"

detail_r_juex_nm_000330 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000330", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000330: Not_a_Finding" if r_juex_nm_000330

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000330", concat(", ", missing_r_juex_nm_000330)]) if count(missing_r_juex_nm_000330) > 0

else := "JUEX-NM-000330: check failed — system login password format must be set and not md5, and no stored hash may be MD5-crypt ($1$) or plain text"

finding_r_juex_nm_000330 := {
	"vuln_id": "V-253910",
	"stig_id": "JUEX-NM-000330",
	"severity": "CAT I",
	"rule_title": "The Juniper EX switch must be configured to only store cryptographic representations of passwords.",
	"check_type": "machine",
	"status": status_r_juex_nm_000330,
	"detail": detail_r_juex_nm_000330,
}

# JUEX-NM-000340 | V-253911 | CAT I | machine
missing_r_juex_nm_000340 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000340 := false

r_juex_nm_000340 if {
	count(missing_r_juex_nm_000340) == 0
	_str(["system", "login", "password", "format"]) in {"sha256", "sha512"}
	_ssh_v2_only
	_subset_of(["system", "services", "ssh", "ciphers"], {"aes256-ctr", "aes256-cbc"})
	_subset_of(["system", "services", "ssh", "macs"], {"hmac-sha2-512", "hmac-sha2-256"})
	_subset_of(["system", "services", "ssh", "key-exchange"], {"ecdh-sha2-nistp521", "ecdh-sha2-nistp384", "ecdh-sha2-nistp256"})
	_on(["system", "rng", "hmac-drbg"])
}

status_r_juex_nm_000340 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000340

else := "Open"

detail_r_juex_nm_000340 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000340", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000340: Not_a_Finding" if r_juex_nm_000340

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000340", concat(", ", missing_r_juex_nm_000340)]) if count(missing_r_juex_nm_000340) > 0

else := "JUEX-NM-000340: check failed — password format must be sha256 or sha512; system services ssh protocol-version must be [v2] only; ssh ciphers must be only aes256-ctr, aes256-cbc; ssh macs must be only hmac-sha2-512, hmac-sha2-256; ssh key-exchange must be only ecdh-sha2-nistp521, ecdh-sha2-nistp384, ecdh-sha2-nistp256; system rng hmac-drbg must be set"

finding_r_juex_nm_000340 := {
	"vuln_id": "V-253911",
	"stig_id": "JUEX-NM-000340",
	"severity": "CAT I",
	"rule_title": "The Juniper EX switch must be configured to use FIPS 140-2/140-3-validated algorithms for authentication to a cryptographic module.",
	"check_type": "machine",
	"status": status_r_juex_nm_000340,
	"detail": detail_r_juex_nm_000340,
}

# JUEX-NM-000360 | V-253913 | CAT I | machine
# reads: system.login.class[].idle-timeout, system.login.user[].class
missing_r_juex_nm_000360 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000360 := false

r_juex_nm_000360 if {
	count(missing_r_juex_nm_000360) == 0
	_idle_timeout_le(5)
}

status_r_juex_nm_000360 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000360

else := "Open"

detail_r_juex_nm_000360 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000360", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000360: Not_a_Finding" if r_juex_nm_000360

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000360", concat(", ", missing_r_juex_nm_000360)]) if count(missing_r_juex_nm_000360) > 0

else := "JUEX-NM-000360: check failed — every login class must set idle-timeout 1..5 minutes and every account must use a configured class"

finding_r_juex_nm_000360 := {
	"vuln_id": "V-253913",
	"stig_id": "JUEX-NM-000360",
	"severity": "CAT I",
	"rule_title": "The Juniper EX switch must be configured to end all network connections associated with a device management session at the end of the session, or the session must be terminated after five minutes of inactivity except to ",
	"check_type": "machine",
	"status": status_r_juex_nm_000360,
	"detail": detail_r_juex_nm_000360,
}

# JUEX-NM-000370 | V-253914 | CAT I | machine+attestation
# reads: system.syslog.archive, system.syslog.file[].archive
missing_r_juex_nm_000370 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000370 := false

r_juex_nm_000370 if {
	count(missing_r_juex_nm_000370) == 0
	_on(["system", "syslog", "archive", "no-world-readable"])
	_no_world_readable_files
	_users_have_class
	input.attest.file_access_restricted_by_class_permissions == true
}

status_r_juex_nm_000370 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000370

else := "Open"

detail_r_juex_nm_000370 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000370", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000370: Not_a_Finding" if r_juex_nm_000370

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000370", concat(", ", missing_r_juex_nm_000370)]) if count(missing_r_juex_nm_000370) > 0

else := "JUEX-NM-000370: check failed — system syslog archive no-world-readable must be set, no file archive may be world-readable, and every account must be assigned a login class; and input.attest.file_access_restricted_by_class_permissions must be true (login class permissions restrict configuration, system and audit files to authorized administrators)"

finding_r_juex_nm_000370 := {
	"vuln_id": "V-253914",
	"stig_id": "JUEX-NM-000370",
	"severity": "CAT I",
	"rule_title": "The Juniper device must be configured to only allow authorized administrators to view or change the device configuration, system files, and other files stored either in the device or on removable media (such as a flash d",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000370,
	"detail": detail_r_juex_nm_000370,
}

# JUEX-NM-000390 | V-253916 | CAT II | machine+attestation
# reads: system.login.user[].class, system.login.class[]
missing_r_juex_nm_000390 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000390 := false

r_juex_nm_000390 if {
	count(missing_r_juex_nm_000390) == 0
	_users_have_class
	input.attest.rbac_policy_enforced_by_login_classes == true
}

status_r_juex_nm_000390 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000390

else := "Open"

detail_r_juex_nm_000390 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000390", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000390: Not_a_Finding" if r_juex_nm_000390

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000390", concat(", ", missing_r_juex_nm_000390)]) if count(missing_r_juex_nm_000390) > 0

else := "JUEX-NM-000390: check failed — every account in system login user must be assigned a login class; and input.attest.rbac_policy_enforced_by_login_classes must be true (login classes implement the organization-defined role-based access control policy)"

finding_r_juex_nm_000390 := {
	"vuln_id": "V-253916",
	"stig_id": "JUEX-NM-000390",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enforce organization-defined role-based access control policies over defined subjects and objects.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000390,
	"detail": detail_r_juex_nm_000390,
}

# JUEX-NM-000410 | V-253918 | CAT II | machine
# reads: system.syslog.host[] (other-routing-engine / scc-master excluded)
missing_r_juex_nm_000410 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000410 := false

r_juex_nm_000410 if {
	count(missing_r_juex_nm_000410) == 0
	count(_audit_hosts) >= 1
}

status_r_juex_nm_000410 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000410

else := "Open"

detail_r_juex_nm_000410 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000410", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000410: Not_a_Finding" if r_juex_nm_000410

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000410", concat(", ", missing_r_juex_nm_000410)]) if count(missing_r_juex_nm_000410) > 0

else := "JUEX-NM-000410: check failed — at least one external syslog host must receive the audit facilities at info"

finding_r_juex_nm_000410 := {
	"vuln_id": "V-253918",
	"stig_id": "JUEX-NM-000410",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to allocate audit record storage capacity in accordance with organization-defined audit record storage requirements.",
	"check_type": "machine",
	"status": status_r_juex_nm_000410,
	"detail": detail_r_juex_nm_000410,
}

# JUEX-NM-000420 | V-253919 | CAT II | machine+attestation
# reads: snmp.health-monitor, chassis.disk-partition[/var].level[]
missing_r_juex_nm_000420 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000420 := false

r_juex_nm_000420 if {
	count(missing_r_juex_nm_000420) == 0
	_health_monitor_ok
	input.attest.audit_storage_alert_thresholds_appropriate == true
}

r_juex_nm_000420 if {
	count(missing_r_juex_nm_000420) == 0
	_var_partition_ok
	input.attest.audit_storage_alert_thresholds_appropriate == true
}

status_r_juex_nm_000420 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000420

else := "Open"

detail_r_juex_nm_000420 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000420", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000420: Not_a_Finding" if r_juex_nm_000420

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000420", concat(", ", missing_r_juex_nm_000420)]) if count(missing_r_juex_nm_000420) > 0

else := "JUEX-NM-000420: check failed — snmp health-monitor with falling-threshold below rising-threshold, or chassis disk-partition /var levels high and full with high free-space >= full free-space (percent); and input.attest.audit_storage_alert_thresholds_appropriate must be true (the alert thresholds suit the environment and alerts reach the administrators)"

finding_r_juex_nm_000420 := {
	"vuln_id": "V-253919",
	"stig_id": "JUEX-NM-000420",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to generate an immediate real-time alert of all audit failure events requiring real-time alerts.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000420,
	"detail": detail_r_juex_nm_000420,
}

# JUEX-NM-000430 | V-253920 | CAT II | machine
# reads: system.ntp.server[]
missing_r_juex_nm_000430 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000430 := false

r_juex_nm_000430 if {
	count(missing_r_juex_nm_000430) == 0
	count(_ntp_servers) >= 2
}

status_r_juex_nm_000430 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000430

else := "Open"

detail_r_juex_nm_000430 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000430", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000430: Not_a_Finding" if r_juex_nm_000430

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000430", concat(", ", missing_r_juex_nm_000430)]) if count(missing_r_juex_nm_000430) > 0

else := "JUEX-NM-000430: check failed — at least two NTP servers (primary and secondary) must be configured"

finding_r_juex_nm_000430 := {
	"vuln_id": "V-253920",
	"stig_id": "JUEX-NM-000430",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to synchronize internal information system clocks using redundant authoritative time sources.",
	"check_type": "machine",
	"status": status_r_juex_nm_000430,
	"detail": detail_r_juex_nm_000430,
}

# JUEX-NM-000440 | V-253921 | CAT II | machine
# reads: system.time-zone
missing_r_juex_nm_000440 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000440 := false

r_juex_nm_000440 if {
	count(missing_r_juex_nm_000440) == 0
	_str(["system", "time-zone"]) in {"UTC", "GMT"}
}

status_r_juex_nm_000440 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000440

else := "Open"

detail_r_juex_nm_000440 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000440", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000440: Not_a_Finding" if r_juex_nm_000440

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000440", concat(", ", missing_r_juex_nm_000440)]) if count(missing_r_juex_nm_000440) > 0

else := "JUEX-NM-000440: check failed — system time-zone must be UTC (or GMT)"

finding_r_juex_nm_000440 := {
	"vuln_id": "V-253921",
	"stig_id": "JUEX-NM-000440",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to record time stamps for audit records that can be mapped to Coordinated Universal Time (UTC) or Greenwich Mean Time (GMT).",
	"check_type": "machine",
	"status": status_r_juex_nm_000440,
	"detail": detail_r_juex_nm_000440,
}

# JUEX-NM-000450 | V-253922 | CAT II | machine+attestation
# reads: system.login.user[].class, system.login.class[]
missing_r_juex_nm_000450 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000450 := false

r_juex_nm_000450 if {
	count(missing_r_juex_nm_000450) == 0
	_users_have_class
	input.attest.software_install_restricted_by_class == true
}

status_r_juex_nm_000450 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000450

else := "Open"

detail_r_juex_nm_000450 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000450", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000450: Not_a_Finding" if r_juex_nm_000450

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000450", concat(", ", missing_r_juex_nm_000450)]) if count(missing_r_juex_nm_000450) > 0

else := "JUEX-NM-000450: check failed — every account in system login user must be assigned a login class; and input.attest.software_install_restricted_by_class must be true (only privileged login classes can install software (maintenance bit / deny-commands))"

finding_r_juex_nm_000450 := {
	"vuln_id": "V-253922",
	"stig_id": "JUEX-NM-000450",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to prohibit installation of software without explicit privileged status.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000450,
	"detail": detail_r_juex_nm_000450,
}

# JUEX-NM-000460 | V-253923 | CAT II | machine+attestation
# reads: system.login.user[].class, system.login.class[]
missing_r_juex_nm_000460 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000460 := false

r_juex_nm_000460 if {
	count(missing_r_juex_nm_000460) == 0
	_users_have_class
	input.attest.config_change_restricted_by_class == true
}

status_r_juex_nm_000460 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000460

else := "Open"

detail_r_juex_nm_000460 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000460", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000460: Not_a_Finding" if r_juex_nm_000460

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000460", concat(", ", missing_r_juex_nm_000460)]) if count(missing_r_juex_nm_000460) > 0

else := "JUEX-NM-000460: check failed — every account in system login user must be assigned a login class; and input.attest.config_change_restricted_by_class must be true (login class permissions restrict configuration changes to authorized administrators)"

finding_r_juex_nm_000460 := {
	"vuln_id": "V-253923",
	"stig_id": "JUEX-NM-000460",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enforce access restrictions associated with changes to device configuration.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000460,
	"detail": detail_r_juex_nm_000460,
}

# JUEX-NM-000480 | V-253925 | CAT I | machine
# reads: snmp.community, snmp.trap-group, snmp.v3.usm.local-engine.user[].authentication-*
missing_r_juex_nm_000480 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_nm_000480 := false

r_juex_nm_000480 if {
	count(missing_r_juex_nm_000480) == 0
	_full
	_snmp_v3_sha
}

default fna_r_juex_nm_000480 := false

fna_r_juex_nm_000480 if {
	_na_evidence
	not _snmp_used
}

status_r_juex_nm_000480 := "Open" if not _config_readable

else := "Not_Applicable" if fna_r_juex_nm_000480

else := "Not_a_Finding" if r_juex_nm_000480

else := "Open"

detail_r_juex_nm_000480 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000480", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000480: Not_Applicable — SNMP not configured: requirement not applicable" if fna_r_juex_nm_000480

else := "JUEX-NM-000480: Not_a_Finding" if r_juex_nm_000480

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000480", concat(", ", missing_r_juex_nm_000480)]) if count(missing_r_juex_nm_000480) > 0

else := "JUEX-NM-000480: check failed — SNMP must be SNMPv3 only with every USM user on authentication-sha/sha224/256/384/512"

finding_r_juex_nm_000480 := {
	"vuln_id": "V-253925",
	"stig_id": "JUEX-NM-000480",
	"severity": "CAT I",
	"rule_title": "The Juniper EX switch must be configured to authenticate SNMP messages using a FIPS-validated Keyed-Hash Message Authentication Code (HMAC).",
	"check_type": "machine",
	"status": status_r_juex_nm_000480,
	"detail": detail_r_juex_nm_000480,
}

# JUEX-NM-000490 | V-253926 | CAT III | machine+attestation
# reads: system.ntp.server[].key, system.ntp.authentication-key[].type, system.ntp.trusted-key
missing_r_juex_nm_000490 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000490 := false

r_juex_nm_000490 if {
	count(missing_r_juex_nm_000490) == 0
	_ntp_authenticated({"sha1", "sha256"})
	input.attest.ntp_servers_trusted_dod_sources == true
}

r_juex_nm_000490 if {
	count(missing_r_juex_nm_000490) == 0
	_ntp_authenticated({"md5"} | {"sha1", "sha256"})
	input.declared.ntp_fips_auth_unsupported == true
	input.attest.ntp_servers_trusted_dod_sources == true
}

status_r_juex_nm_000490 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000490

else := "Open"

detail_r_juex_nm_000490 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000490", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000490: Not_a_Finding" if r_juex_nm_000490

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000490", concat(", ", missing_r_juex_nm_000490)]) if count(missing_r_juex_nm_000490) > 0

else := "JUEX-NM-000490: check failed — every NTP server must use an authentication key of type sha1, sha256 that is a trusted-key (md5 only where declared.ntp_fips_auth_unsupported is true); and input.attest.ntp_servers_trusted_dod_sources must be true (the NTP servers are a trusted source or DoD-compliant enterprise/local servers)"

finding_r_juex_nm_000490 := {
	"vuln_id": "V-253926",
	"stig_id": "JUEX-NM-000490",
	"severity": "CAT III",
	"rule_title": "The Juniper EX switch must use an an NTP service that is hosted by a trusted source or a DOD-compliant enterprise or local NTP server.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000490,
	"detail": detail_r_juex_nm_000490,
}

# JUEX-NM-000510 | V-253928 | CAT I | machine
missing_r_juex_nm_000510 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_nm_000510 := false

r_juex_nm_000510 if {
	count(missing_r_juex_nm_000510) == 0
	_full
	_snmp_ok_if_used
	_ssh_v2_only
	_subset_of(["system", "services", "ssh", "ciphers"], {"aes256-ctr"})
	_subset_of(["system", "services", "ssh", "macs"], {"hmac-sha2-512", "hmac-sha2-256"})
	_subset_of(["system", "services", "ssh", "key-exchange"], {"ecdh-sha2-nistp521", "ecdh-sha2-nistp384", "ecdh-sha2-nistp256"})
}

status_r_juex_nm_000510 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000510

else := "Open"

detail_r_juex_nm_000510 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000510", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000510: Not_a_Finding" if r_juex_nm_000510

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000510", concat(", ", missing_r_juex_nm_000510)]) if count(missing_r_juex_nm_000510) > 0

else := "JUEX-NM-000510: check failed — SNMP, if used, must be SNMPv3 only with every USM user on authentication-sha/sha224/256/384/512; system services ssh protocol-version must be [v2] only; ssh ciphers must be only aes256-ctr; ssh macs must be only hmac-sha2-512, hmac-sha2-256; ssh key-exchange must be only ecdh-sha2-nistp521, ecdh-sha2-nistp384, ecdh-sha2-nistp256"

finding_r_juex_nm_000510 := {
	"vuln_id": "V-253928",
	"stig_id": "JUEX-NM-000510",
	"severity": "CAT I",
	"rule_title": "The Juniper EX switches must be configured to use FIPS-validated Keyed-Hash Message Authentication Code (HMAC) to protect the integrity of nonlocal maintenance and diagnostic communications.",
	"check_type": "machine",
	"status": status_r_juex_nm_000510,
	"detail": detail_r_juex_nm_000510,
}

# JUEX-NM-000520 | V-253929 | CAT I | machine
missing_r_juex_nm_000520 := [concat(".", p) | some p in [["config"], ["collection_status", "config"]]; not _collected(p)]

default r_juex_nm_000520 := false

r_juex_nm_000520 if {
	count(missing_r_juex_nm_000520) == 0
	_full
	_snmp_ok_if_used
	_ssh_v2_only
	_subset_of(["system", "services", "ssh", "ciphers"], {"aes256-ctr"})
	_subset_of(["system", "services", "ssh", "macs"], {"hmac-sha2-512", "hmac-sha2-256"})
	_subset_of(["system", "services", "ssh", "key-exchange"], {"ecdh-sha2-nistp521", "ecdh-sha2-nistp384", "ecdh-sha2-nistp256"})
}

status_r_juex_nm_000520 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000520

else := "Open"

detail_r_juex_nm_000520 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000520", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000520: Not_a_Finding" if r_juex_nm_000520

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000520", concat(", ", missing_r_juex_nm_000520)]) if count(missing_r_juex_nm_000520) > 0

else := "JUEX-NM-000520: check failed — SNMP, if used, must be SNMPv3 only with every USM user on authentication-sha/sha224/256/384/512; system services ssh protocol-version must be [v2] only; ssh ciphers must be only aes256-ctr; ssh macs must be only hmac-sha2-512, hmac-sha2-256; ssh key-exchange must be only ecdh-sha2-nistp521, ecdh-sha2-nistp384, ecdh-sha2-nistp256"

finding_r_juex_nm_000520 := {
	"vuln_id": "V-253929",
	"stig_id": "JUEX-NM-000520",
	"severity": "CAT I",
	"rule_title": "The Juniper EX switch must be configured to implement cryptographic mechanisms using a FIPS 140-2/140-3 approved algorithm to protect the confidentiality of remote maintenance sessions.",
	"check_type": "machine",
	"status": status_r_juex_nm_000520,
	"detail": detail_r_juex_nm_000520,
}

# JUEX-NM-000530 | V-253930 | CAT II | machine+attestation
# reads: system.services.ssh.connection-limit/rate-limit, system.services.netconf.ssh
missing_r_juex_nm_000530 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000530 := false

r_juex_nm_000530 if {
	count(missing_r_juex_nm_000530) == 0
	_n(["system", "services", "ssh", "connection-limit"]) >= 1
	_n(["system", "services", "ssh", "rate-limit"]) >= 1
	_n(["system", "services", "ssh", "connection-limit"]) <= 250
	_n(["system", "services", "ssh", "rate-limit"]) <= 250
	_netconf_limits_ok
	input.attest.management_plane_policers_applied == true
}

status_r_juex_nm_000530 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000530

else := "Open"

detail_r_juex_nm_000530 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000530", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000530: Not_a_Finding" if r_juex_nm_000530

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000530", concat(", ", missing_r_juex_nm_000530)]) if count(missing_r_juex_nm_000530) > 0

else := "JUEX-NM-000530: check failed — ssh (and netconf ssh, when configured) connection-limit and rate-limit must be set (1..250); and input.attest.management_plane_policers_applied must be true (policers and filters limit management traffic per the organization-defined safeguards)"

finding_r_juex_nm_000530 := {
	"vuln_id": "V-253930",
	"stig_id": "JUEX-NM-000530",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to protect against known types of denial-of-service (DoS) attacks by employing organization-defined security safeguards.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000530,
	"detail": detail_r_juex_nm_000530,
}

# JUEX-NM-000560 | V-253933 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juex_nm_000560 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000560 := false

r_juex_nm_000560 if {
	count(missing_r_juex_nm_000560) == 0
	_some_dest_logs("authorization")
}

status_r_juex_nm_000560 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000560

else := "Open"

detail_r_juex_nm_000560 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000560", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000560: Not_a_Finding" if r_juex_nm_000560

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000560", concat(", ", missing_r_juex_nm_000560)]) if count(missing_r_juex_nm_000560) > 0

else := "JUEX-NM-000560: check failed — a syslog destination must record facility authorization (or any) at info"

finding_r_juex_nm_000560 := {
	"vuln_id": "V-253933",
	"stig_id": "JUEX-NM-000560",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to generate audit records when successful/unsuccessful logon attempts occur.",
	"check_type": "machine",
	"status": status_r_juex_nm_000560,
	"detail": detail_r_juex_nm_000560,
}

# JUEX-NM-000570 | V-253934 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juex_nm_000570 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000570 := false

r_juex_nm_000570 if {
	count(missing_r_juex_nm_000570) == 0
	_some_dest_logs("authorization")
	_some_dest_logs("change-log")
	_some_dest_logs("interactive-commands")
}

status_r_juex_nm_000570 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000570

else := "Open"

detail_r_juex_nm_000570 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000570", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000570: Not_a_Finding" if r_juex_nm_000570

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000570", concat(", ", missing_r_juex_nm_000570)]) if count(missing_r_juex_nm_000570) > 0

else := "JUEX-NM-000570: check failed — syslog must record authorization, change-log and interactive-commands (or any) at info"

finding_r_juex_nm_000570 := {
	"vuln_id": "V-253934",
	"stig_id": "JUEX-NM-000570",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to generate audit records for privileged activities or other system-level access.",
	"check_type": "machine",
	"status": status_r_juex_nm_000570,
	"detail": detail_r_juex_nm_000570,
}

# JUEX-NM-000580 | V-253935 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juex_nm_000580 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000580 := false

r_juex_nm_000580 if {
	count(missing_r_juex_nm_000580) == 0
	_some_dest_logs("authorization")
}

status_r_juex_nm_000580 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000580

else := "Open"

detail_r_juex_nm_000580 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000580", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000580: Not_a_Finding" if r_juex_nm_000580

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000580", concat(", ", missing_r_juex_nm_000580)]) if count(missing_r_juex_nm_000580) > 0

else := "JUEX-NM-000580: check failed — a syslog destination must record facility authorization (or any) at info"

finding_r_juex_nm_000580 := {
	"vuln_id": "V-253935",
	"stig_id": "JUEX-NM-000580",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to generate audit records showing starting and ending time for administrator access to the system.",
	"check_type": "machine",
	"status": status_r_juex_nm_000580,
	"detail": detail_r_juex_nm_000580,
}

# JUEX-NM-000590 | V-253936 | CAT II | machine
# reads: system.syslog.host[]/file[].contents
missing_r_juex_nm_000590 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000590 := false

r_juex_nm_000590 if {
	count(missing_r_juex_nm_000590) == 0
	_some_dest_logs("authorization")
}

status_r_juex_nm_000590 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000590

else := "Open"

detail_r_juex_nm_000590 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000590", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000590: Not_a_Finding" if r_juex_nm_000590

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000590", concat(", ", missing_r_juex_nm_000590)]) if count(missing_r_juex_nm_000590) > 0

else := "JUEX-NM-000590: check failed — a syslog destination must record facility authorization (or any) at info"

finding_r_juex_nm_000590 := {
	"vuln_id": "V-253936",
	"stig_id": "JUEX-NM-000590",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to generate audit records when concurrent logons from different workstations occur.",
	"check_type": "machine",
	"status": status_r_juex_nm_000590,
	"detail": detail_r_juex_nm_000590,
}

# JUEX-NM-000600 | V-253937 | CAT II | machine
# reads: system.syslog.host[] (other-routing-engine / scc-master excluded)
missing_r_juex_nm_000600 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000600 := false

r_juex_nm_000600 if {
	count(missing_r_juex_nm_000600) == 0
	count(_audit_hosts) >= 1
}

status_r_juex_nm_000600 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000600

else := "Open"

detail_r_juex_nm_000600 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000600", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000600: Not_a_Finding" if r_juex_nm_000600

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000600", concat(", ", missing_r_juex_nm_000600)]) if count(missing_r_juex_nm_000600) > 0

else := "JUEX-NM-000600: check failed — an external syslog host must receive the audit facilities at info"

finding_r_juex_nm_000600 := {
	"vuln_id": "V-253937",
	"stig_id": "JUEX-NM-000600",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to off-load audit records onto a different system than the system being audited.",
	"check_type": "machine",
	"status": status_r_juex_nm_000600,
	"detail": detail_r_juex_nm_000600,
}

# JUEX-NM-000620 | V-253939 | CAT II | machine+attestation
# reads: system.syslog
missing_r_juex_nm_000620 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000620 := false

r_juex_nm_000620 if {
	count(missing_r_juex_nm_000620) == 0
	_logging_enabled
	input.attest.audit_events_cover_local_list == true
}

status_r_juex_nm_000620 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000620

else := "Open"

detail_r_juex_nm_000620 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000620", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000620: Not_a_Finding" if r_juex_nm_000620

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000620", concat(", ", missing_r_juex_nm_000620)]) if count(missing_r_juex_nm_000620) > 0

else := "JUEX-NM-000620: check failed — a syslog destination must record facility any at severity info (logging enabled); and input.attest.audit_events_cover_local_list must be true (the logged facilities/match conditions capture the locally developed list of auditable events)"

finding_r_juex_nm_000620 := {
	"vuln_id": "V-253939",
	"stig_id": "JUEX-NM-000620",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to generate log records for a locally developed list of auditable events.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000620,
	"detail": detail_r_juex_nm_000620,
}

# JUEX-NM-000630 | V-253940 | CAT II | machine+attestation
# reads: system.login.user[].class, system.login.class[]
missing_r_juex_nm_000630 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000630 := false

r_juex_nm_000630 if {
	count(missing_r_juex_nm_000630) == 0
	_users_have_class
	input.attest.component_change_restricted_by_class == true
	input.attest.maintenance_log_shows_only_admin_changes == true
}

status_r_juex_nm_000630 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000630

else := "Open"

detail_r_juex_nm_000630 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000630", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000630: Not_a_Finding" if r_juex_nm_000630

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000630", concat(", ", missing_r_juex_nm_000630)]) if count(missing_r_juex_nm_000630) > 0

else := "JUEX-NM-000630: check failed — every account in system login user must be assigned a login class; and input.attest.component_change_restricted_by_class must be true (only authorized administrators hold change/delete/update permissions); and input.attest.maintenance_log_shows_only_admin_changes must be true (the maintenance log shows changes made only by system administrators)"

finding_r_juex_nm_000630 := {
	"vuln_id": "V-253940",
	"stig_id": "JUEX-NM-000630",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to enforce access restrictions associated with changes to the system components.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000630,
	"detail": detail_r_juex_nm_000630,
}

# JUEX-NM-000640 | V-253941 | CAT I | machine
# reads: system.authentication-order, system.radius-server[], system.tacplus-server[]
missing_r_juex_nm_000640 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000640 := false

r_juex_nm_000640 if {
	count(missing_r_juex_nm_000640) == 0
	_aaa_first
}

status_r_juex_nm_000640 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000640

else := "Open"

detail_r_juex_nm_000640 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000640", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000640: Not_a_Finding" if r_juex_nm_000640

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000640", concat(", ", missing_r_juex_nm_000640)]) if count(missing_r_juex_nm_000640) > 0

else := "JUEX-NM-000640: check failed — a RADIUS or TACACS+ server must be configured and first in system authentication-order"

finding_r_juex_nm_000640 := {
	"vuln_id": "V-253941",
	"stig_id": "JUEX-NM-000640",
	"severity": "CAT I",
	"rule_title": "The Juniper EX switch must be configured to use an authentication server for the purpose of authenticating users prior to granting administrative access.",
	"check_type": "machine",
	"status": status_r_juex_nm_000640,
	"detail": detail_r_juex_nm_000640,
}

# JUEX-NM-000650 | V-253942 | CAT II | machine+attestation
# reads: system.archival.configuration, system.services.netconf.ssh
missing_r_juex_nm_000650 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000650 := false

r_juex_nm_000650 if {
	count(missing_r_juex_nm_000650) == 0
	_on(["system", "archival", "configuration", "transfer-on-commit"])
	count(_entries(["system", "archival", "configuration", "archive-sites"])) > 0
	input.attest.central_backup_retrieves_config_and_holds_install_packages == true
}

r_juex_nm_000650 if {
	count(missing_r_juex_nm_000650) == 0
	_set(["system", "services", "netconf", "ssh"])
	input.attest.central_backup_retrieves_config_and_holds_install_packages == true
}

status_r_juex_nm_000650 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000650

else := "Open"

detail_r_juex_nm_000650 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000650", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000650: Not_a_Finding" if r_juex_nm_000650

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000650", concat(", ", missing_r_juex_nm_000650)]) if count(missing_r_juex_nm_000650) > 0

else := "JUEX-NM-000650: check failed — configuration transferred on commit to an archive site, or NETCONF over SSH enabled for central retrieval; and input.attest.central_backup_retrieves_config_and_holds_install_packages must be true (the central backup system retrieves the configuration on change and holds the installation packages)"

finding_r_juex_nm_000650 := {
	"vuln_id": "V-253942",
	"stig_id": "JUEX-NM-000650",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to conduct backups of system level information contained in the information system when changes occur.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000650,
	"detail": detail_r_juex_nm_000650,
}

# JUEX-NM-000660 | V-253943 | CAT II | attestation
missing_r_juex_nm_000660 := []

default r_juex_nm_000660 := false

r_juex_nm_000660 if {
	count(missing_r_juex_nm_000660) == 0
	input.attest.pki_certificates_from_approved_ca == true
}

status_r_juex_nm_000660 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000660

else := "Open"

detail_r_juex_nm_000660 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000660", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000660: Not_a_Finding" if r_juex_nm_000660

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000660", concat(", ", missing_r_juex_nm_000660)]) if count(missing_r_juex_nm_000660) > 0

else := "JUEX-NM-000660: not attested — input.attest.pki_certificates_from_approved_ca must be true (show security pki local-certificate shows certificates signed by an approved CA)"

finding_r_juex_nm_000660 := {
	"vuln_id": "V-253943",
	"stig_id": "JUEX-NM-000660",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must be configured to obtain its public key certificates from an appropriate certificate policy through an approved service provider.",
	"check_type": "attestation",
	"status": status_r_juex_nm_000660,
	"detail": detail_r_juex_nm_000660,
}

# JUEX-NM-000670 | V-253944 | CAT I | machine
# reads: system.syslog.host[] (other-routing-engine / scc-master excluded)
missing_r_juex_nm_000670 := [concat(".", p) | some p in [["config"]]; not _collected(p)]

default r_juex_nm_000670 := false

r_juex_nm_000670 if {
	count(missing_r_juex_nm_000670) == 0
	count(_audit_hosts) >= 2
}

status_r_juex_nm_000670 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000670

else := "Open"

detail_r_juex_nm_000670 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000670", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000670: Not_a_Finding" if r_juex_nm_000670

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000670", concat(", ", missing_r_juex_nm_000670)]) if count(missing_r_juex_nm_000670) > 0

else := "JUEX-NM-000670: check failed — at least two external syslog hosts must receive the audit facilities at info"

finding_r_juex_nm_000670 := {
	"vuln_id": "V-253944",
	"stig_id": "JUEX-NM-000670",
	"severity": "CAT I",
	"rule_title": "The Juniper EX switch must be configured to send log data to at least two central log servers for the purpose of forwarding alerts to the administrators and the information system security officer (ISSO).",
	"check_type": "machine",
	"status": status_r_juex_nm_000670,
	"detail": detail_r_juex_nm_000670,
}

# JUEX-NM-000680 | V-253945 | CAT I | attestation
missing_r_juex_nm_000680 := []

default r_juex_nm_000680 := false

r_juex_nm_000680 if {
	count(missing_r_juex_nm_000680) == 0
	input.attest.junos_release_vendor_supported == true
}

status_r_juex_nm_000680 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000680

else := "Open"

detail_r_juex_nm_000680 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000680", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000680: Not_a_Finding" if r_juex_nm_000680

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000680", concat(", ", missing_r_juex_nm_000680)]) if count(missing_r_juex_nm_000680) > 0

else := "JUEX-NM-000680: not attested — input.attest.junos_release_vendor_supported must be true (show version reports a Junos release the vendor still supports)"

finding_r_juex_nm_000680 := {
	"vuln_id": "V-253945",
	"stig_id": "JUEX-NM-000680",
	"severity": "CAT I",
	"rule_title": "The Juniper EX switch must be configured with an operating system release that is currently supported by the vendor.",
	"check_type": "attestation",
	"status": status_r_juex_nm_000680,
	"detail": detail_r_juex_nm_000680,
}

# JUEX-NM-000910 | V-253946 | CAT II | attestation
missing_r_juex_nm_000910 := []

default r_juex_nm_000910 := false

r_juex_nm_000910 if {
	count(missing_r_juex_nm_000910) == 0
	input.attest.last_resort_credentials_changed_on_admin_departure == true
}

status_r_juex_nm_000910 := "Open" if not _config_readable

else := "Not_a_Finding" if r_juex_nm_000910

else := "Open"

detail_r_juex_nm_000910 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000910", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000910: Not_a_Finding" if r_juex_nm_000910

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000910", concat(", ", missing_r_juex_nm_000910)]) if count(missing_r_juex_nm_000910) > 0

else := "JUEX-NM-000910: not attested — input.attest.last_resort_credentials_changed_on_admin_departure must be true (the SSP requires, and practice shows, root/last-resort passwords changed when an administrator who knows them leaves)"

finding_r_juex_nm_000910 := {
	"vuln_id": "V-253946",
	"stig_id": "JUEX-NM-000910",
	"severity": "CAT II",
	"rule_title": "The Juniper EX switch must change credentials for account of last resort when administrators who know the credential leave the organization.",
	"check_type": "attestation",
	"status": status_r_juex_nm_000910,
	"detail": detail_r_juex_nm_000910,
}

# JUEX-NM-000930 | V-253947 | CAT I | machine+attestation
# reads: system.login.user[].class, system.login.class[]
missing_r_juex_nm_000930 := [concat(".", p) | some p in [["config"], ["declared", "aaa_broker_assigns_authorization"]]; not _collected(p)]

default r_juex_nm_000930 := false

r_juex_nm_000930 if {
	count(missing_r_juex_nm_000930) == 0
	_users_have_class
	input.attest.nonprivileged_classes_cannot_alter_safeguards == true
	is_boolean(input.declared.aaa_broker_assigns_authorization)
}

default na_r_juex_nm_000930 := false

na_r_juex_nm_000930 if {
	_aaa_configured
	input.declared.aaa_broker_assigns_authorization == true
}

status_r_juex_nm_000930 := "Open" if not _config_readable

else := "Not_Applicable" if na_r_juex_nm_000930

else := "Not_a_Finding" if r_juex_nm_000930

else := "Open"

detail_r_juex_nm_000930 := sprintf("%s: evidence invalid — %s in input.config cannot be read", ["JUEX-NM-000930", concat(", ", sort([x | some x in _unreadable_paths]))]) if {
	not _config_readable
	_collected(["config"])
}

else := "JUEX-NM-000930: Not_Applicable — declared.aaa_broker_assigns_authorization is true (the AAA broker assigns authorization levels from centralized group membership)" if na_r_juex_nm_000930

else := "JUEX-NM-000930: Not_a_Finding" if r_juex_nm_000930

else := sprintf("%s: evidence missing — %s not collected", ["JUEX-NM-000930", concat(", ", missing_r_juex_nm_000930)]) if count(missing_r_juex_nm_000930) > 0

else := "JUEX-NM-000930: check failed — every account in system login user must be assigned a login class; and input.attest.nonprivileged_classes_cannot_alter_safeguards must be true (nonprivileged login classes cannot disable, circumvent or alter security safeguards)"

finding_r_juex_nm_000930 := {
	"vuln_id": "V-253947",
	"stig_id": "JUEX-NM-000930",
	"severity": "CAT I",
	"rule_title": "The Juniper EX switch must prevent nonprivileged users from executing privileged functions to include disabling, circumventing, or altering implemented security safeguards/countermeasures.",
	"check_type": "machine+attestation",
	"status": status_r_juex_nm_000930,
	"detail": detail_r_juex_nm_000930,
}

findings := [
	finding_r_juex_nm_000010,
	finding_r_juex_nm_000020,
	finding_r_juex_nm_000060,
	finding_r_juex_nm_000070,
	finding_r_juex_nm_000080,
	finding_r_juex_nm_000090,
	finding_r_juex_nm_000120,
	finding_r_juex_nm_000130,
	finding_r_juex_nm_000140,
	finding_r_juex_nm_000150,
	finding_r_juex_nm_000160,
	finding_r_juex_nm_000170,
	finding_r_juex_nm_000190,
	finding_r_juex_nm_000200,
	finding_r_juex_nm_000210,
	finding_r_juex_nm_000220,
	finding_r_juex_nm_000230,
	finding_r_juex_nm_000240,
	finding_r_juex_nm_000260,
	finding_r_juex_nm_000270,
	finding_r_juex_nm_000280,
	finding_r_juex_nm_000290,
	finding_r_juex_nm_000300,
	finding_r_juex_nm_000310,
	finding_r_juex_nm_000320,
	finding_r_juex_nm_000330,
	finding_r_juex_nm_000340,
	finding_r_juex_nm_000360,
	finding_r_juex_nm_000370,
	finding_r_juex_nm_000390,
	finding_r_juex_nm_000410,
	finding_r_juex_nm_000420,
	finding_r_juex_nm_000430,
	finding_r_juex_nm_000440,
	finding_r_juex_nm_000450,
	finding_r_juex_nm_000460,
	finding_r_juex_nm_000480,
	finding_r_juex_nm_000490,
	finding_r_juex_nm_000510,
	finding_r_juex_nm_000520,
	finding_r_juex_nm_000530,
	finding_r_juex_nm_000560,
	finding_r_juex_nm_000570,
	finding_r_juex_nm_000580,
	finding_r_juex_nm_000590,
	finding_r_juex_nm_000600,
	finding_r_juex_nm_000620,
	finding_r_juex_nm_000630,
	finding_r_juex_nm_000640,
	finding_r_juex_nm_000650,
	finding_r_juex_nm_000660,
	finding_r_juex_nm_000670,
	finding_r_juex_nm_000680,
	finding_r_juex_nm_000910,
	finding_r_juex_nm_000930,
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
