# METADATA
# title: "DISA STIG — Microsoft IIS 10.0 Site Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_iis_10_site
#   source: disa
#   domains: [windows, web-server]
#   coverage:
#     checks: 44
#     cited: 44
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.iis_10_site.core

# DISA STIG — Microsoft IIS 10.0 Site Security Technical Implementation Guide
# V2R17 | Release: 17 Benchmark Date: 30 Sep 2026
# 44 rules — every rule in the catalog (2 CAT I): 33 machine-checked,
# 5 machine-checked plus an attestation, 6 attestation-only (DISA's check is a
# documentation review or human judgment); 35 carry the check's Not Applicable clause.
# IDs/severities/titles verified against the DISA XCCDF on 2026-12-05
# (tools/stig_generators/gen_windows_services.py; regenerate, don't hand-edit).
# FAIL-CLOSED: a rule whose evidence is absent is Open with detail
# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until
# input.attest.<key> is true; Not_Applicable only on an explicit fact. Input contract:
#   IIS 10.0 Site input contract (one evaluation per server, covering every site it hosts; WebAdministration via
#   ansible.windows.win_powershell, community.windows.win_iis_website / win_iis_webapppool):
#     input.iis.features             : installed Windows features (ansible.windows.win_feature_info / Get-WindowsFeature
#                                      | ? Installed).Name, e.g. "Web-Server", "Web-Asp-Net45", "Web-DAV-Publishing",
#                                      "Web-Dir-Browsing", "Print-Services", "Print-Internet"
#     input.iis.roles                : explicit facts the Not Applicable clauses read (bool each): wsus, exchange_only,
#                                      sharepoint, oos, scep_ndes, ado, splunk, public_facing, public_requires_auth,
#                                      ssl_offloaded (TLS terminated at a load balancer/proxy), behind_proxy,
#                                      hsts_at_proxy, hosts_application, approved_proxy, smtp_relay, ocsp_crl_only,
#                                      system_to_system_only, external_auth_cert_handling, web_farm_state_server,
#                                      sso_client_certs_not_processed_locally (SSO: client certificates not processed on IIS),
#                                      uses_cgi
#     input.registry[<key>][<value>] : ansible.windows.win_reg_stat values as in the Windows STIG modules; an absent key is
#                                      collected as {} (an absent key is never assumed)
#     input.collection_status.<query>: "ok" when a list query ran to completion
#     input.attest.<key>             : organizational attestations (see each rule)
#
#     input.iis.sites                : every site -> [{name, physical_path, app_pool, bindings [{protocol, ip, port, host}],
#                                      ssl_flags ("Ssl, SslNegotiateCert, SslRequireCert, Ssl128"), session_state {cookieless,
#                                      mode, timeout, compression_enabled}, log {as the server}, mime_map, handlers [{name, path}],
#                                      request_filtering {max_url, max_query_string, max_allowed_content_length,
#                                      max_allowed_content_length_explicit (bool, set at the site), allow_high_bit_characters,
#                                      allow_double_escaping, allow_unlisted, file_extensions [{extension, allowed}]},
#                                      directory_browse_enabled, http_errors_mode, compilation_debug,
#                                      asp_keep_session_id_secure, http_cookies_require_ssl, anonymous_auth {enabled, user_name},
#                                      log_dir_acl [{identity, access_type, rights}]}
#                                      An empty or absent site list is Open (DISA checks every hosted site).
#     input.iis.app_pools            : every application pool -> [{name, idle_timeout ("00:20:00"), request_limit,
#                                      recycling_conditions [..], recycling_log_events [..], rapid_fail_enabled,
#                                      rapid_fail_interval ("00:05:00")}]
#     input.iis.system_drive         : the OS drive ("C:")
#     input.local_groups[<group>]    : Get-LocalGroupMember names for the privileged groups IIST-SI-000221 lists, every one of
#                                      them, "Certificate Service DCOM Access" (any name that starts with "Certificate
#                                      Service") included; [] for a group without members, or one the server does not have
#     input.iis.designations         : script_blacklist (ISSO-approved denied extensions, ".exe"), web_admin_groups

import rego.v1

# ── shared helpers ─────────────────────────────────────────────────────────────────────────────
# evidence present: the value exists at the path (an explicit null counts as not collected)
_collected(path) if {
	v := object.get(input, path, null)
	v != null
	_entries_filled(v)
	_not_hollow(v)
}

# a non-empty object holds at least one value that is not null
_not_hollow(v) if not is_object(v)

_not_hollow(v) if count(v) == 0

_not_hollow(v) if {
	is_object(v)
	walk(v, [_, x])
	not is_object(x)
	not is_array(x)
	x != null
}

# a list holds no entry without a value: an entry whose every leaf is null (or that is empty) is a slot that was never filled
_entries_filled(v) if not _has_empty_entry(v)

_has_empty_entry(v) if {
	walk(v, [p, x])
	count(p) > 0
	is_number(p[count(p) - 1])
	not _has_leaf(x)
}

_has_leaf(x) if {
	walk(x, [_, y])
	not is_object(y)
	not is_array(y)
	y != null
}

_nonempty(s) if {
	is_string(s)
	trim_space(s) != ""
}

# a number, or a string of decimal digits converted explicitly; anything else is undefined (fails)
_num(v) := v if is_number(v)

_num(v) := to_number(v) if {
	is_string(v)
	regex.match(`^[0-9]+$`, trim_space(v))
}

# the name an object is reported under in a detail
_name(x) := x.name if _nonempty(x.name)

_name(x) := sprintf("%v", [x]) if not _nonempty(x.name)

# comma separated flags ("File, ETW") as a trimmed set
_csv(s) := {trim_space(p) | some p in split(s, ","); trim_space(p) != ""} if is_string(s)

# rights strings ("ReadAndExecute, Synchronize") as a trimmed set
_rights(s) := _csv(s)

# account name without its domain or computer prefix, lower case ("CONTOSO\\Schema Admins" -> "schema admins")
_short(n) := lower(trim_space(p[count(p) - 1])) if {
	is_string(n)
	p := split(n, "\\")
}

# TimeSpan "hh:mm:ss" (or "d.hh:mm:ss") in minutes; undefined when it does not parse
_timespan_min(s) := m if {
	is_string(s)
	regex.match(`^[0-9]+\.[0-9]{1,2}:[0-9]{2}:[0-9]{2}$`, trim_space(s))
	parts := split(trim_space(s), ":")
	dh := split(parts[0], ".")
	m := ((((to_number(dh[0]) * 24) + to_number(dh[1])) * 60) + to_number(parts[1])) + (to_number(parts[2]) / 60)
}

_timespan_min(s) := m if {
	is_string(s)
	regex.match(`^[0-9]{1,2}:[0-9]{2}:[0-9]{2}$`, trim_space(s))
	parts := split(trim_space(s), ":")
	m := ((to_number(parts[0]) * 60) + to_number(parts[1])) + (to_number(parts[2]) / 60)
}

# ── IIS helpers ────────────────────────────────────────────────────────────────────────────────
_feature(n) if n in {f | some f in input.iis.features}

_features_collected if {
	is_array(input.iis.features)
	count(input.iis.features) > 0
	every f in input.iis.features { is_string(f) }
}

_aspnet_absent if {
	_features_collected
	not _feature("Web-Asp-Net45")
	not _feature("Web-Asp-Net")
}

_role(r) if input.iis.roles[r] == true

# W3C logging with both a log file and ETW events
_log_both(l) if {
	t := _csv(l.log_target_w3c)
	"File" in t
	"ETW" in t
}

_has_custom(l, st, sn) if {
	some c in l.custom_fields
	lower(c.source_type) == lower(st)
	lower(c.source_name) == lower(sn)
}

_log_outcome_ok(l) if {
	l.log_format == "W3C"
	_has_custom(l, "RequestHeader", "Connection")
	_has_custom(l, "RequestHeader", "Warning")
}

_log_identity_ok(l) if {
	l.log_format == "W3C"
	every f in {"UserAgent", "UserName", "Referer"} {
		f in _csv(l.log_ext_file_flags)
	}
	_has_custom(l, "RequestHeader", "Authorization")
	_has_custom(l, "ResponseHeader", "Content-Type")
}

_shell_ext := {".exe", ".dll", ".com", ".bat", ".csh"}

_mime_ok(m) if {
	is_array(m)
	count([e | some e in m; lower(e.file_extension) in _shell_ext]) == 0
}

_error_mode_ok(m) if m in {"DetailedLocalOnly", "Custom"}

# a rollover schedule: Hourly, Daily, Weekly or Monthly ("Do not create new log files" is not a schedule)
_rollover(l) if l.period in {"Hourly", "Daily", "Weekly", "Monthly"}

_session_minutes_ok(t) if {
	m := _timespan_min(t)
	m > 0
	m <= 15
}

_read_rights := {
	"Read", "ReadAndExecute", "ReadData", "ListDirectory", "ReadAttributes", "ReadExtendedAttributes",
	"ReadPermissions", "Synchronize", "ExecuteFile", "Traverse", "-1610612736", "-2147483648",
}

_rights_read(a) if {
	every r in _rights(a.rights) {
		r in _read_rights
	}
}

_has_flag(s, f) if f in _csv(s)

# anonymous access: disabled, or no specific user, or that user is in none of the privileged local groups
_anon_ok(x) if x.anonymous_auth.enabled == false

_anon_ok(x) if {
	x.anonymous_auth.enabled == true
	x.anonymous_auth.user_name == ""
}

_anon_ok(x) if {
	x.anonymous_auth.enabled == true
	_nonempty(x.anonymous_auth.user_name)
	is_object(input.local_groups)
	every g, members in input.local_groups {
		not _priv_member(g, members, x.anonymous_auth.user_name)
	}
}

_priv_group(g) if g in {
	"Administrators", "Backup Operators", "Distributed COM Users", "Event Log Readers",
	"Network Configuration Operators", "Performance Log Users", "Performance Monitor Users", "Power Users",
	"Print Operators", "Remote Desktop Users", "Replicator",
}

# "Certificate Services (of any designation)" in the check; Windows Server has "Certificate Service DCOM Access"
_certificate_group(g) if startswith(lower(g), "certificate service")

_priv_group(g) if _certificate_group(g)

_certificate_group_collected if {
	some g, members in input.local_groups
	_certificate_group(g)
	members != null
}

_priv_member(g, members, user) if {
	_priv_group(g)
	some m in members
	_short(m) == _short(user)
}

# bindings: every http/https binding names a host and a specific IP address
_bindings_ok(x) if {
	count(x.bindings) > 0
	every b in x.bindings {
		_binding_ok(b)
	}
}

_binding_ok(b) if not lower(b.protocol) in {"http", "https"}

_binding_ok(b) if {
	lower(b.protocol) in {"http", "https"}
	_nonempty(b.host)
	_nonempty(b.ip)
	not b.ip in {"*", "0.0.0.0", "[::]"}
}

_blacklist := {lower(e) | some e in input.iis.designations.script_blacklist}

_handler_ext(h) := lower(trim_prefix(h.path, "*")) if startswith(h.path, "*.")

_handlers_ok(x) if {
	is_array(input.iis.designations.script_blacklist)
	every h in x.handlers {
		not _handler_blocked(h)
	}
}

_handler_blocked(h) if {
	e := _handler_ext(h)
	e in _blacklist
}

_denied(x, e) if {
	some f in x.request_filtering.file_extensions
	lower(f.extension) == e
	f.allowed == false
}

_filter_ok(x) if {
	is_array(input.iis.designations.script_blacklist)
	every e in _blacklist {
		_denied(x, e)
	}
}

_drive(p) := upper(substring(p, 0, 2)) if {
	is_string(p)
	count(p) >= 2
	substring(p, 1, 1) == ":"
}

_pool_counts := {p: n | some s in input.iis.sites; p := s.app_pool; n := count([t | some t in input.iis.sites; t.app_pool == p])}

_log_dir_ok(x) if {
	count(x.log_dir_acl) > 0
	every a in x.log_dir_acl {
		_log_dir_ace_ok(a)
	}
}

_log_dir_ace_ok(a) if a.access_type == "Deny"

_log_dir_ace_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) in ({"system", "administrators"} | {lower(g) | some g in input.iis.designations.web_admin_groups})
}

# IIST-SI-000202 | V-218736 | CAT II | machine
missing_r_iist_si_000202 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "system_to_system_only"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000202 := [concat(".", p) | some p in [["iis", "roles", "system_to_system_only"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000202 if {
	count([p | some p in [["iis", "roles", "system_to_system_only"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000202) == 0
}

default r_iist_si_000202 := false

_ok_r_iist_si_000202(x) if {
	x.session_state.cookieless == "UseCookies"
}

bad_r_iist_si_000202 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000202(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000202 := []

r_iist_si_000202 if {
	count(missing_r_iist_si_000202) == 0
	count(untyped_r_iist_si_000202) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000202) == 0
}

default na_r_iist_si_000202 := false

na_r_iist_si_000202 if {
	selectors_ok_r_iist_si_000202
	_aspnet_absent
}

na_r_iist_si_000202 if {
	selectors_ok_r_iist_si_000202
	_role("system_to_system_only")
}

status_r_iist_si_000202 := "Not_Applicable" if na_r_iist_si_000202

status_r_iist_si_000202 := "Not_a_Finding" if {
	not na_r_iist_si_000202
	r_iist_si_000202
}

status_r_iist_si_000202 := "Open" if {
	not na_r_iist_si_000202
	not r_iist_si_000202
}

detail_r_iist_si_000202 := "IIST-SI-000202: Not_Applicable — ASP.NET is not installed, or the site is used only for restricted system-to-system maintenance" if na_r_iist_si_000202

detail_r_iist_si_000202 := "IIST-SI-000202: Not_a_Finding" if {
	not na_r_iist_si_000202
	r_iist_si_000202
}

detail_r_iist_si_000202 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000202", concat(", ", missing_r_iist_si_000202)]) if {
	not na_r_iist_si_000202
	count(missing_r_iist_si_000202) > 0
}

detail_r_iist_si_000202 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000202", concat(", ", untyped_r_iist_si_000202)]) if {
	not na_r_iist_si_000202
	count(missing_r_iist_si_000202) == 0
	count(untyped_r_iist_si_000202) > 0
}

detail_r_iist_si_000202 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000202", "sessionState cookieless must be \"UseCookies\" on every site", concat(", ", bad_r_iist_si_000202)]) if {
	not na_r_iist_si_000202
	count(missing_r_iist_si_000202) == 0
	count(untyped_r_iist_si_000202) == 0
	not r_iist_si_000202
	count(bad_r_iist_si_000202) > 0
}

detail_r_iist_si_000202 := "IIST-SI-000202: check failed — sessionState cookieless must be \"UseCookies\" on every site" if {
	not na_r_iist_si_000202
	count(missing_r_iist_si_000202) == 0
	count(untyped_r_iist_si_000202) == 0
	not r_iist_si_000202
	count(bad_r_iist_si_000202) == 0
}

finding_r_iist_si_000202 := {
	"vuln_id": "V-218736",
	"stig_id": "IIST-SI-000202",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 website session state cookie settings must be configured to Use Cookies mode.",
	"check_type": "machine",
	"status": status_r_iist_si_000202,
	"detail": detail_r_iist_si_000202,
}

# IIST-SI-000203 | V-218737 | CAT II | machine
missing_r_iist_si_000203 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "public_facing"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "oos"], ["iis", "roles", "ssl_offloaded"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000203 := [concat(".", p) | some p in [["iis", "roles", "public_facing"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "oos"], ["iis", "roles", "ssl_offloaded"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000203 if {
	count([p | some p in [["iis", "roles", "public_facing"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "oos"], ["iis", "roles", "ssl_offloaded"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000203) == 0
}

default r_iist_si_000203 := false

_ok_r_iist_si_000203(x) if {
	_has_flag(x.ssl_flags, "Ssl")
}

bad_r_iist_si_000203 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000203(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000203 := []

r_iist_si_000203 if {
	count(missing_r_iist_si_000203) == 0
	count(untyped_r_iist_si_000203) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000203) == 0
}

default na_r_iist_si_000203 := false

na_r_iist_si_000203 if {
	selectors_ok_r_iist_si_000203
	_role("public_facing")
}

na_r_iist_si_000203 if {
	selectors_ok_r_iist_si_000203
	_role("sharepoint")
}

na_r_iist_si_000203 if {
	selectors_ok_r_iist_si_000203
	_role("wsus")
}

na_r_iist_si_000203 if {
	selectors_ok_r_iist_si_000203
	_role("oos")
}

na_r_iist_si_000203 if {
	selectors_ok_r_iist_si_000203
	_role("ssl_offloaded")
}

status_r_iist_si_000203 := "Not_Applicable" if na_r_iist_si_000203

status_r_iist_si_000203 := "Not_a_Finding" if {
	not na_r_iist_si_000203
	r_iist_si_000203
}

status_r_iist_si_000203 := "Open" if {
	not na_r_iist_si_000203
	not r_iist_si_000203
}

detail_r_iist_si_000203 := "IIST-SI-000203: Not_Applicable — public server, SharePoint, WSUS, OOS, or TLS terminated at a load balancer / proxy" if na_r_iist_si_000203

detail_r_iist_si_000203 := "IIST-SI-000203: Not_a_Finding" if {
	not na_r_iist_si_000203
	r_iist_si_000203
}

detail_r_iist_si_000203 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000203", concat(", ", missing_r_iist_si_000203)]) if {
	not na_r_iist_si_000203
	count(missing_r_iist_si_000203) > 0
}

detail_r_iist_si_000203 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000203", concat(", ", untyped_r_iist_si_000203)]) if {
	not na_r_iist_si_000203
	count(missing_r_iist_si_000203) == 0
	count(untyped_r_iist_si_000203) > 0
}

detail_r_iist_si_000203 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000203", "\"Require SSL\" must be selected on every site", concat(", ", bad_r_iist_si_000203)]) if {
	not na_r_iist_si_000203
	count(missing_r_iist_si_000203) == 0
	count(untyped_r_iist_si_000203) == 0
	not r_iist_si_000203
	count(bad_r_iist_si_000203) > 0
}

detail_r_iist_si_000203 := "IIST-SI-000203: check failed — \"Require SSL\" must be selected on every site" if {
	not na_r_iist_si_000203
	count(missing_r_iist_si_000203) == 0
	count(untyped_r_iist_si_000203) == 0
	not r_iist_si_000203
	count(bad_r_iist_si_000203) == 0
}

finding_r_iist_si_000203 := {
	"vuln_id": "V-218737",
	"stig_id": "IIST-SI-000203",
	"severity": "CAT II",
	"rule_title": "A private IIS 10.0 website must only accept Secure Socket Layer (SSL) connections.",
	"check_type": "machine",
	"status": status_r_iist_si_000203,
	"detail": detail_r_iist_si_000203,
}

# IIST-SI-000204 | V-218738 | CAT II | machine
missing_r_iist_si_000204 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "public_facing"], ["iis", "roles", "public_requires_auth"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "scep_ndes"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000204 := [concat(".", p) | some p in [["iis", "roles", "public_facing"], ["iis", "roles", "public_requires_auth"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "scep_ndes"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000204 if {
	count([p | some p in [["iis", "roles", "public_facing"], ["iis", "roles", "public_requires_auth"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "scep_ndes"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000204) == 0
}

default r_iist_si_000204 := false

_ok_r_iist_si_000204(x) if {
	_has_flag(x.ssl_flags, "Ssl")
}

bad_r_iist_si_000204 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000204(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000204 := []

r_iist_si_000204 if {
	count(missing_r_iist_si_000204) == 0
	count(untyped_r_iist_si_000204) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000204) == 0
}

default na_r_iist_si_000204 := false

na_r_iist_si_000204 if {
	selectors_ok_r_iist_si_000204
	input.iis.roles.public_facing == false
}

na_r_iist_si_000204 if {
	selectors_ok_r_iist_si_000204
	input.iis.roles.public_requires_auth == false
}

na_r_iist_si_000204 if {
	selectors_ok_r_iist_si_000204
	_role("sharepoint")
}

na_r_iist_si_000204 if {
	selectors_ok_r_iist_si_000204
	_role("wsus")
}

na_r_iist_si_000204 if {
	selectors_ok_r_iist_si_000204
	_role("scep_ndes")
}

na_r_iist_si_000204 if {
	selectors_ok_r_iist_si_000204
	_role("oos")
}

status_r_iist_si_000204 := "Not_Applicable" if na_r_iist_si_000204

status_r_iist_si_000204 := "Not_a_Finding" if {
	not na_r_iist_si_000204
	r_iist_si_000204
}

status_r_iist_si_000204 := "Open" if {
	not na_r_iist_si_000204
	not r_iist_si_000204
}

detail_r_iist_si_000204 := "IIST-SI-000204: Not_Applicable — private server, public server not requiring authentication, SharePoint, WSUS, SCEP/NDES or OOS" if na_r_iist_si_000204

detail_r_iist_si_000204 := "IIST-SI-000204: Not_a_Finding" if {
	not na_r_iist_si_000204
	r_iist_si_000204
}

detail_r_iist_si_000204 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000204", concat(", ", missing_r_iist_si_000204)]) if {
	not na_r_iist_si_000204
	count(missing_r_iist_si_000204) > 0
}

detail_r_iist_si_000204 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000204", concat(", ", untyped_r_iist_si_000204)]) if {
	not na_r_iist_si_000204
	count(missing_r_iist_si_000204) == 0
	count(untyped_r_iist_si_000204) > 0
}

detail_r_iist_si_000204 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000204", "\"Require SSL\" must be selected on every site", concat(", ", bad_r_iist_si_000204)]) if {
	not na_r_iist_si_000204
	count(missing_r_iist_si_000204) == 0
	count(untyped_r_iist_si_000204) == 0
	not r_iist_si_000204
	count(bad_r_iist_si_000204) > 0
}

detail_r_iist_si_000204 := "IIST-SI-000204: check failed — \"Require SSL\" must be selected on every site" if {
	not na_r_iist_si_000204
	count(missing_r_iist_si_000204) == 0
	count(untyped_r_iist_si_000204) == 0
	not r_iist_si_000204
	count(bad_r_iist_si_000204) == 0
}

finding_r_iist_si_000204 := {
	"vuln_id": "V-218738",
	"stig_id": "IIST-SI-000204",
	"severity": "CAT II",
	"rule_title": "A public IIS 10.0 website must only accept Secure Socket Layer (SSL) connections when authentication is required.",
	"check_type": "machine",
	"status": status_r_iist_si_000204,
	"detail": detail_r_iist_si_000204,
}

# IIST-SI-000206 | V-218739 | CAT II | machine
missing_r_iist_si_000206 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "wsus"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000206 := [concat(".", p) | some p in [["iis", "roles", "wsus"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000206 if {
	count([p | some p in [["iis", "roles", "wsus"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000206) == 0
}

default r_iist_si_000206 := false

_ok_r_iist_si_000206(x) if {
	_log_both(x.log)
}

bad_r_iist_si_000206 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000206(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000206 := []

r_iist_si_000206 if {
	count(missing_r_iist_si_000206) == 0
	count(untyped_r_iist_si_000206) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000206) == 0
}

default na_r_iist_si_000206 := false

na_r_iist_si_000206 if {
	selectors_ok_r_iist_si_000206
	_role("wsus")
}

status_r_iist_si_000206 := "Not_Applicable" if na_r_iist_si_000206

status_r_iist_si_000206 := "Not_a_Finding" if {
	not na_r_iist_si_000206
	r_iist_si_000206
}

status_r_iist_si_000206 := "Open" if {
	not na_r_iist_si_000206
	not r_iist_si_000206
}

detail_r_iist_si_000206 := "IIST-SI-000206: Not_Applicable — the server hosts WSUS" if na_r_iist_si_000206

detail_r_iist_si_000206 := "IIST-SI-000206: Not_a_Finding" if {
	not na_r_iist_si_000206
	r_iist_si_000206
}

detail_r_iist_si_000206 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000206", concat(", ", missing_r_iist_si_000206)]) if {
	not na_r_iist_si_000206
	count(missing_r_iist_si_000206) > 0
}

detail_r_iist_si_000206 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000206", concat(", ", untyped_r_iist_si_000206)]) if {
	not na_r_iist_si_000206
	count(missing_r_iist_si_000206) == 0
	count(untyped_r_iist_si_000206) > 0
}

detail_r_iist_si_000206 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000206", "\"Both log file and ETW event\" must be selected on every site", concat(", ", bad_r_iist_si_000206)]) if {
	not na_r_iist_si_000206
	count(missing_r_iist_si_000206) == 0
	count(untyped_r_iist_si_000206) == 0
	not r_iist_si_000206
	count(bad_r_iist_si_000206) > 0
}

detail_r_iist_si_000206 := "IIST-SI-000206: check failed — \"Both log file and ETW event\" must be selected on every site" if {
	not na_r_iist_si_000206
	count(missing_r_iist_si_000206) == 0
	count(untyped_r_iist_si_000206) == 0
	not r_iist_si_000206
	count(bad_r_iist_si_000206) == 0
}

finding_r_iist_si_000206 := {
	"vuln_id": "V-218739",
	"stig_id": "IIST-SI-000206",
	"severity": "CAT II",
	"rule_title": "Both the log file and Event Tracing for Windows (ETW) for each IIS 10.0 website must be enabled.",
	"check_type": "machine",
	"status": status_r_iist_si_000206,
	"detail": detail_r_iist_si_000206,
}

# IIST-SI-000208 | V-218740 | CAT II | machine+attestation
missing_r_iist_si_000208 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "behind_proxy"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000208 := [concat(".", p) | some p in [["iis", "roles", "behind_proxy"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000208 if {
	count([p | some p in [["iis", "roles", "behind_proxy"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000208) == 0
}

default r_iist_si_000208 := false

_ok_r_iist_si_000208(x) if {
	_has_custom(x.log, "RequestHeader", "X-Forwarded-For")
}

_ok_r_iist_si_000208(_) if {
	input.attest.proxy_logs_show_client_ip == true
}

bad_r_iist_si_000208 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000208(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000208 := []

r_iist_si_000208 if {
	count(missing_r_iist_si_000208) == 0
	count(untyped_r_iist_si_000208) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000208) == 0
}

default na_r_iist_si_000208 := false

na_r_iist_si_000208 if {
	selectors_ok_r_iist_si_000208
	input.iis.roles.behind_proxy == false
}

status_r_iist_si_000208 := "Not_Applicable" if na_r_iist_si_000208

status_r_iist_si_000208 := "Not_a_Finding" if {
	not na_r_iist_si_000208
	r_iist_si_000208
}

status_r_iist_si_000208 := "Open" if {
	not na_r_iist_si_000208
	not r_iist_si_000208
}

detail_r_iist_si_000208 := "IIST-SI-000208: Not_Applicable — the site is not behind a load balancer or proxy" if na_r_iist_si_000208

detail_r_iist_si_000208 := "IIST-SI-000208: Not_a_Finding" if {
	not na_r_iist_si_000208
	r_iist_si_000208
}

detail_r_iist_si_000208 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000208", concat(", ", missing_r_iist_si_000208)]) if {
	not na_r_iist_si_000208
	count(missing_r_iist_si_000208) > 0
}

detail_r_iist_si_000208 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000208", concat(", ", untyped_r_iist_si_000208)]) if {
	not na_r_iist_si_000208
	count(missing_r_iist_si_000208) == 0
	count(untyped_r_iist_si_000208) > 0
}

detail_r_iist_si_000208 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000208", "every site behind a proxy must log the client IP via X-Forwarded-For (or input.attest.proxy_logs_show_client_ip: log entries show the client IP, not the proxy's)", concat(", ", bad_r_iist_si_000208)]) if {
	not na_r_iist_si_000208
	count(missing_r_iist_si_000208) == 0
	count(untyped_r_iist_si_000208) == 0
	not r_iist_si_000208
	count(bad_r_iist_si_000208) > 0
}

detail_r_iist_si_000208 := "IIST-SI-000208: check failed — every site behind a proxy must log the client IP via X-Forwarded-For (or input.attest.proxy_logs_show_client_ip: log entries show the client IP, not the proxy's)" if {
	not na_r_iist_si_000208
	count(missing_r_iist_si_000208) == 0
	count(untyped_r_iist_si_000208) == 0
	not r_iist_si_000208
	count(bad_r_iist_si_000208) == 0
}

finding_r_iist_si_000208 := {
	"vuln_id": "V-218740",
	"stig_id": "IIST-SI-000208",
	"severity": "CAT II",
	"rule_title": "An IIS 10.0 website behind a load balancer or proxy server must produce log records containing the source client IP, and destination information.",
	"check_type": "machine+attestation",
	"status": status_r_iist_si_000208,
	"detail": detail_r_iist_si_000208,
}

# IIST-SI-000209 | V-218741 | CAT II | machine
missing_r_iist_si_000209 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "wsus"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000209 := [concat(".", p) | some p in [["iis", "roles", "wsus"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000209 if {
	count([p | some p in [["iis", "roles", "wsus"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000209) == 0
}

default r_iist_si_000209 := false

_ok_r_iist_si_000209(x) if {
	_log_outcome_ok(x.log)
}

bad_r_iist_si_000209 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000209(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000209 := []

r_iist_si_000209 if {
	count(missing_r_iist_si_000209) == 0
	count(untyped_r_iist_si_000209) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000209) == 0
}

default na_r_iist_si_000209 := false

na_r_iist_si_000209 if {
	selectors_ok_r_iist_si_000209
	_role("wsus")
}

status_r_iist_si_000209 := "Not_Applicable" if na_r_iist_si_000209

status_r_iist_si_000209 := "Not_a_Finding" if {
	not na_r_iist_si_000209
	r_iist_si_000209
}

status_r_iist_si_000209 := "Open" if {
	not na_r_iist_si_000209
	not r_iist_si_000209
}

detail_r_iist_si_000209 := "IIST-SI-000209: Not_Applicable — the server hosts WSUS" if na_r_iist_si_000209

detail_r_iist_si_000209 := "IIST-SI-000209: Not_a_Finding" if {
	not na_r_iist_si_000209
	r_iist_si_000209
}

detail_r_iist_si_000209 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000209", concat(", ", missing_r_iist_si_000209)]) if {
	not na_r_iist_si_000209
	count(missing_r_iist_si_000209) > 0
}

detail_r_iist_si_000209 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000209", concat(", ", untyped_r_iist_si_000209)]) if {
	not na_r_iist_si_000209
	count(missing_r_iist_si_000209) == 0
	count(untyped_r_iist_si_000209) > 0
}

detail_r_iist_si_000209 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000209", "W3C format with custom fields Request Header Connection and Warning on every site", concat(", ", bad_r_iist_si_000209)]) if {
	not na_r_iist_si_000209
	count(missing_r_iist_si_000209) == 0
	count(untyped_r_iist_si_000209) == 0
	not r_iist_si_000209
	count(bad_r_iist_si_000209) > 0
}

detail_r_iist_si_000209 := "IIST-SI-000209: check failed — W3C format with custom fields Request Header Connection and Warning on every site" if {
	not na_r_iist_si_000209
	count(missing_r_iist_si_000209) == 0
	count(untyped_r_iist_si_000209) == 0
	not r_iist_si_000209
	count(bad_r_iist_si_000209) == 0
}

finding_r_iist_si_000209 := {
	"vuln_id": "V-218741",
	"stig_id": "IIST-SI-000209",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 website must produce log records that contain sufficient information to establish the outcome (success or failure) of IIS 10.0 website events.",
	"check_type": "machine",
	"status": status_r_iist_si_000209,
	"detail": detail_r_iist_si_000209,
}

# IIST-SI-000210 | V-218742 | CAT II | machine
missing_r_iist_si_000210 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "wsus"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000210 := [concat(".", p) | some p in [["iis", "roles", "wsus"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000210 if {
	count([p | some p in [["iis", "roles", "wsus"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000210) == 0
}

default r_iist_si_000210 := false

_ok_r_iist_si_000210(x) if {
	_log_identity_ok(x.log)
}

bad_r_iist_si_000210 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000210(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000210 := []

r_iist_si_000210 if {
	count(missing_r_iist_si_000210) == 0
	count(untyped_r_iist_si_000210) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000210) == 0
}

default na_r_iist_si_000210 := false

na_r_iist_si_000210 if {
	selectors_ok_r_iist_si_000210
	_role("wsus")
}

status_r_iist_si_000210 := "Not_Applicable" if na_r_iist_si_000210

status_r_iist_si_000210 := "Not_a_Finding" if {
	not na_r_iist_si_000210
	r_iist_si_000210
}

status_r_iist_si_000210 := "Open" if {
	not na_r_iist_si_000210
	not r_iist_si_000210
}

detail_r_iist_si_000210 := "IIST-SI-000210: Not_Applicable — the server hosts WSUS" if na_r_iist_si_000210

detail_r_iist_si_000210 := "IIST-SI-000210: Not_a_Finding" if {
	not na_r_iist_si_000210
	r_iist_si_000210
}

detail_r_iist_si_000210 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000210", concat(", ", missing_r_iist_si_000210)]) if {
	not na_r_iist_si_000210
	count(missing_r_iist_si_000210) > 0
}

detail_r_iist_si_000210 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000210", concat(", ", untyped_r_iist_si_000210)]) if {
	not na_r_iist_si_000210
	count(missing_r_iist_si_000210) == 0
	count(untyped_r_iist_si_000210) > 0
}

detail_r_iist_si_000210 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000210", "W3C format with User Agent, User Name, Referrer and custom fields Authorization, Content-Type on every site", concat(", ", bad_r_iist_si_000210)]) if {
	not na_r_iist_si_000210
	count(missing_r_iist_si_000210) == 0
	count(untyped_r_iist_si_000210) == 0
	not r_iist_si_000210
	count(bad_r_iist_si_000210) > 0
}

detail_r_iist_si_000210 := "IIST-SI-000210: check failed — W3C format with User Agent, User Name, Referrer and custom fields Authorization, Content-Type on every site" if {
	not na_r_iist_si_000210
	count(missing_r_iist_si_000210) == 0
	count(untyped_r_iist_si_000210) == 0
	not r_iist_si_000210
	count(bad_r_iist_si_000210) == 0
}

finding_r_iist_si_000210 := {
	"vuln_id": "V-218742",
	"stig_id": "IIST-SI-000210",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 website must produce log records containing sufficient information to establish the identity of any user/subject or process associated with an event.",
	"check_type": "machine",
	"status": status_r_iist_si_000210,
	"detail": detail_r_iist_si_000210,
}

# IIST-SI-000214 | V-218743 | CAT II | machine
missing_r_iist_si_000214 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "wsus"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000214 := [concat(".", p) | some p in [["iis", "roles", "wsus"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000214 if {
	count([p | some p in [["iis", "roles", "wsus"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000214) == 0
}

default r_iist_si_000214 := false

_ok_r_iist_si_000214(x) if {
	_mime_ok(x.mime_map)
}

bad_r_iist_si_000214 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000214(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000214 := []

r_iist_si_000214 if {
	count(missing_r_iist_si_000214) == 0
	count(untyped_r_iist_si_000214) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000214) == 0
}

default na_r_iist_si_000214 := false

na_r_iist_si_000214 if {
	selectors_ok_r_iist_si_000214
	_role("wsus")
}

status_r_iist_si_000214 := "Not_Applicable" if na_r_iist_si_000214

status_r_iist_si_000214 := "Not_a_Finding" if {
	not na_r_iist_si_000214
	r_iist_si_000214
}

status_r_iist_si_000214 := "Open" if {
	not na_r_iist_si_000214
	not r_iist_si_000214
}

detail_r_iist_si_000214 := "IIST-SI-000214: Not_Applicable — the server hosts WSUS" if na_r_iist_si_000214

detail_r_iist_si_000214 := "IIST-SI-000214: Not_a_Finding" if {
	not na_r_iist_si_000214
	r_iist_si_000214
}

detail_r_iist_si_000214 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000214", concat(", ", missing_r_iist_si_000214)]) if {
	not na_r_iist_si_000214
	count(missing_r_iist_si_000214) > 0
}

detail_r_iist_si_000214 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000214", concat(", ", untyped_r_iist_si_000214)]) if {
	not na_r_iist_si_000214
	count(missing_r_iist_si_000214) == 0
	count(untyped_r_iist_si_000214) > 0
}

detail_r_iist_si_000214 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000214", "no MIME map for .exe, .dll, .com, .bat or .csh on any site", concat(", ", bad_r_iist_si_000214)]) if {
	not na_r_iist_si_000214
	count(missing_r_iist_si_000214) == 0
	count(untyped_r_iist_si_000214) == 0
	not r_iist_si_000214
	count(bad_r_iist_si_000214) > 0
}

detail_r_iist_si_000214 := "IIST-SI-000214: check failed — no MIME map for .exe, .dll, .com, .bat or .csh on any site" if {
	not na_r_iist_si_000214
	count(missing_r_iist_si_000214) == 0
	count(untyped_r_iist_si_000214) == 0
	not r_iist_si_000214
	count(bad_r_iist_si_000214) == 0
}

finding_r_iist_si_000214 := {
	"vuln_id": "V-218743",
	"stig_id": "IIST-SI-000214",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 website must have Multipurpose Internet Mail Extensions (MIME) that invoke OS shell programs disabled.",
	"check_type": "machine",
	"status": status_r_iist_si_000214,
	"detail": detail_r_iist_si_000214,
}

# IIST-SI-000215 | V-218744 | CAT II | machine
missing_r_iist_si_000215 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "designations", "script_blacklist"], ["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000215 := [concat(".", p) | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000215 if {
	count([p | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000215) == 0
}

default r_iist_si_000215 := false

_ok_r_iist_si_000215(x) if {
	_handlers_ok(x)
}

bad_r_iist_si_000215 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000215(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000215 := []

r_iist_si_000215 if {
	count(missing_r_iist_si_000215) == 0
	count(untyped_r_iist_si_000215) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000215) == 0
}

default na_r_iist_si_000215 := false

na_r_iist_si_000215 if {
	selectors_ok_r_iist_si_000215
	_role("sharepoint")
}

na_r_iist_si_000215 if {
	selectors_ok_r_iist_si_000215
	_role("oos")
}

status_r_iist_si_000215 := "Not_Applicable" if na_r_iist_si_000215

status_r_iist_si_000215 := "Not_a_Finding" if {
	not na_r_iist_si_000215
	r_iist_si_000215
}

status_r_iist_si_000215 := "Open" if {
	not na_r_iist_si_000215
	not r_iist_si_000215
}

detail_r_iist_si_000215 := "IIST-SI-000215: Not_Applicable — SharePoint or OOS" if na_r_iist_si_000215

detail_r_iist_si_000215 := "IIST-SI-000215: Not_a_Finding" if {
	not na_r_iist_si_000215
	r_iist_si_000215
}

detail_r_iist_si_000215 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000215", concat(", ", missing_r_iist_si_000215)]) if {
	not na_r_iist_si_000215
	count(missing_r_iist_si_000215) > 0
}

detail_r_iist_si_000215 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000215", concat(", ", untyped_r_iist_si_000215)]) if {
	not na_r_iist_si_000215
	count(missing_r_iist_si_000215) == 0
	count(untyped_r_iist_si_000215) > 0
}

detail_r_iist_si_000215 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000215", "no handler mapping may enable a script extension on the ISSO-approved blacklist", concat(", ", bad_r_iist_si_000215)]) if {
	not na_r_iist_si_000215
	count(missing_r_iist_si_000215) == 0
	count(untyped_r_iist_si_000215) == 0
	not r_iist_si_000215
	count(bad_r_iist_si_000215) > 0
}

detail_r_iist_si_000215 := "IIST-SI-000215: check failed — no handler mapping may enable a script extension on the ISSO-approved blacklist" if {
	not na_r_iist_si_000215
	count(missing_r_iist_si_000215) == 0
	count(untyped_r_iist_si_000215) == 0
	not r_iist_si_000215
	count(bad_r_iist_si_000215) == 0
}

finding_r_iist_si_000215 := {
	"vuln_id": "V-218744",
	"stig_id": "IIST-SI-000215",
	"severity": "CAT II",
	"rule_title": "Mappings to unused and vulnerable scripts on the IIS 10.0 website must be removed.",
	"check_type": "machine",
	"status": status_r_iist_si_000215,
	"detail": detail_r_iist_si_000215,
}

# IIST-SI-000216 | V-218745 | CAT II | machine
missing_r_iist_si_000216 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "designations", "script_blacklist"], ["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000216 := [concat(".", p) | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000216 if {
	count([p | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000216) == 0
}

default r_iist_si_000216 := false

_ok_r_iist_si_000216(x) if {
	_filter_ok(x)
}

bad_r_iist_si_000216 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000216(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000216 := []

r_iist_si_000216 if {
	count(missing_r_iist_si_000216) == 0
	count(untyped_r_iist_si_000216) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000216) == 0
}

default na_r_iist_si_000216 := false

na_r_iist_si_000216 if {
	selectors_ok_r_iist_si_000216
	_role("sharepoint")
}

na_r_iist_si_000216 if {
	selectors_ok_r_iist_si_000216
	_role("oos")
}

status_r_iist_si_000216 := "Not_Applicable" if na_r_iist_si_000216

status_r_iist_si_000216 := "Not_a_Finding" if {
	not na_r_iist_si_000216
	r_iist_si_000216
}

status_r_iist_si_000216 := "Open" if {
	not na_r_iist_si_000216
	not r_iist_si_000216
}

detail_r_iist_si_000216 := "IIST-SI-000216: Not_Applicable — SharePoint or OOS" if na_r_iist_si_000216

detail_r_iist_si_000216 := "IIST-SI-000216: Not_a_Finding" if {
	not na_r_iist_si_000216
	r_iist_si_000216
}

detail_r_iist_si_000216 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000216", concat(", ", missing_r_iist_si_000216)]) if {
	not na_r_iist_si_000216
	count(missing_r_iist_si_000216) > 0
}

detail_r_iist_si_000216 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000216", concat(", ", untyped_r_iist_si_000216)]) if {
	not na_r_iist_si_000216
	count(missing_r_iist_si_000216) == 0
	count(untyped_r_iist_si_000216) > 0
}

detail_r_iist_si_000216 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000216", "Request Filtering must deny every extension on the ISSO-approved blacklist on every site", concat(", ", bad_r_iist_si_000216)]) if {
	not na_r_iist_si_000216
	count(missing_r_iist_si_000216) == 0
	count(untyped_r_iist_si_000216) == 0
	not r_iist_si_000216
	count(bad_r_iist_si_000216) > 0
}

detail_r_iist_si_000216 := "IIST-SI-000216: check failed — Request Filtering must deny every extension on the ISSO-approved blacklist on every site" if {
	not na_r_iist_si_000216
	count(missing_r_iist_si_000216) == 0
	count(untyped_r_iist_si_000216) == 0
	not r_iist_si_000216
	count(bad_r_iist_si_000216) == 0
}

finding_r_iist_si_000216 := {
	"vuln_id": "V-218745",
	"stig_id": "IIST-SI-000216",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 website must have resource mappings set to disable the serving of certain file types.",
	"check_type": "machine",
	"status": status_r_iist_si_000216,
	"detail": detail_r_iist_si_000216,
}

# IIST-SI-000219 | V-218748 | CAT II | machine
missing_r_iist_si_000219 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "exchange_only"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000219 := [concat(".", p) | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "exchange_only"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000219 if {
	count([p | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "exchange_only"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000219) == 0
}

default r_iist_si_000219 := false

_ok_r_iist_si_000219(x) if {
	_bindings_ok(x)
}

_ok_r_iist_si_000219(_) if {
	_role("ssl_offloaded")
}

bad_r_iist_si_000219 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000219(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000219 := []

r_iist_si_000219 if {
	count(missing_r_iist_si_000219) == 0
	count(untyped_r_iist_si_000219) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000219) == 0
}

default na_r_iist_si_000219 := false

na_r_iist_si_000219 if {
	selectors_ok_r_iist_si_000219
	_role("sharepoint")
}

na_r_iist_si_000219 if {
	selectors_ok_r_iist_si_000219
	_role("wsus")
}

na_r_iist_si_000219 if {
	selectors_ok_r_iist_si_000219
	_role("exchange_only")
}

na_r_iist_si_000219 if {
	selectors_ok_r_iist_si_000219
	_role("oos")
}

status_r_iist_si_000219 := "Not_Applicable" if na_r_iist_si_000219

status_r_iist_si_000219 := "Not_a_Finding" if {
	not na_r_iist_si_000219
	r_iist_si_000219
}

status_r_iist_si_000219 := "Open" if {
	not na_r_iist_si_000219
	not r_iist_si_000219
}

detail_r_iist_si_000219 := "IIST-SI-000219: Not_Applicable — SharePoint, WSUS, Exchange only or OOS" if na_r_iist_si_000219

detail_r_iist_si_000219 := "IIST-SI-000219: Not_a_Finding" if {
	not na_r_iist_si_000219
	r_iist_si_000219
}

detail_r_iist_si_000219 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000219", concat(", ", missing_r_iist_si_000219)]) if {
	not na_r_iist_si_000219
	count(missing_r_iist_si_000219) > 0
}

detail_r_iist_si_000219 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000219", concat(", ", untyped_r_iist_si_000219)]) if {
	not na_r_iist_si_000219
	count(missing_r_iist_si_000219) == 0
	count(untyped_r_iist_si_000219) > 0
}

detail_r_iist_si_000219 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000219", "every http/https binding of every site must have a host name and a specific IP address", concat(", ", bad_r_iist_si_000219)]) if {
	not na_r_iist_si_000219
	count(missing_r_iist_si_000219) == 0
	count(untyped_r_iist_si_000219) == 0
	not r_iist_si_000219
	count(bad_r_iist_si_000219) > 0
}

detail_r_iist_si_000219 := "IIST-SI-000219: check failed — every http/https binding of every site must have a host name and a specific IP address" if {
	not na_r_iist_si_000219
	count(missing_r_iist_si_000219) == 0
	count(untyped_r_iist_si_000219) == 0
	not r_iist_si_000219
	count(bad_r_iist_si_000219) == 0
}

finding_r_iist_si_000219 := {
	"vuln_id": "V-218748",
	"stig_id": "IIST-SI-000219",
	"severity": "CAT II",
	"rule_title": "Each IIS 10.0 website must be assigned a default host header.",
	"check_type": "machine",
	"status": status_r_iist_si_000219,
	"detail": detail_r_iist_si_000219,
}

# IIST-SI-000220 | V-218749 | CAT II | machine
missing_r_iist_si_000220 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "external_auth_cert_handling"], ["iis", "roles", "public_facing"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "ssl_offloaded"], ["iis", "roles", "scep_ndes"], ["iis", "roles", "ocsp_crl_only"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000220 := [concat(".", p) | some p in [["iis", "roles", "external_auth_cert_handling"], ["iis", "roles", "public_facing"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "ssl_offloaded"], ["iis", "roles", "scep_ndes"], ["iis", "roles", "ocsp_crl_only"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000220 if {
	count([p | some p in [["iis", "roles", "external_auth_cert_handling"], ["iis", "roles", "public_facing"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "ssl_offloaded"], ["iis", "roles", "scep_ndes"], ["iis", "roles", "ocsp_crl_only"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000220) == 0
}

default r_iist_si_000220 := false

_ok_r_iist_si_000220(x) if {
	_has_flag(x.ssl_flags, "SslRequireCert")
}

bad_r_iist_si_000220 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000220(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000220 := []

r_iist_si_000220 if {
	count(missing_r_iist_si_000220) == 0
	count(untyped_r_iist_si_000220) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000220) == 0
}

default na_r_iist_si_000220 := false

na_r_iist_si_000220 if {
	selectors_ok_r_iist_si_000220
	_role("external_auth_cert_handling")
}

na_r_iist_si_000220 if {
	selectors_ok_r_iist_si_000220
	_role("public_facing")
}

na_r_iist_si_000220 if {
	selectors_ok_r_iist_si_000220
	_role("sharepoint")
}

na_r_iist_si_000220 if {
	selectors_ok_r_iist_si_000220
	_role("wsus")
}

na_r_iist_si_000220 if {
	selectors_ok_r_iist_si_000220
	_role("ssl_offloaded")
}

na_r_iist_si_000220 if {
	selectors_ok_r_iist_si_000220
	_role("scep_ndes")
}

na_r_iist_si_000220 if {
	selectors_ok_r_iist_si_000220
	_role("ocsp_crl_only")
}

na_r_iist_si_000220 if {
	selectors_ok_r_iist_si_000220
	_role("oos")
}

status_r_iist_si_000220 := "Not_Applicable" if na_r_iist_si_000220

status_r_iist_si_000220 := "Not_a_Finding" if {
	not na_r_iist_si_000220
	r_iist_si_000220
}

status_r_iist_si_000220 := "Open" if {
	not na_r_iist_si_000220
	not r_iist_si_000220
}

detail_r_iist_si_000220 := "IIST-SI-000220: Not_Applicable — certificate handling offloaded, public server, SharePoint, WSUS, SCEP/NDES, OCSP only or OOS" if na_r_iist_si_000220

detail_r_iist_si_000220 := "IIST-SI-000220: Not_a_Finding" if {
	not na_r_iist_si_000220
	r_iist_si_000220
}

detail_r_iist_si_000220 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000220", concat(", ", missing_r_iist_si_000220)]) if {
	not na_r_iist_si_000220
	count(missing_r_iist_si_000220) > 0
}

detail_r_iist_si_000220 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000220", concat(", ", untyped_r_iist_si_000220)]) if {
	not na_r_iist_si_000220
	count(missing_r_iist_si_000220) == 0
	count(untyped_r_iist_si_000220) > 0
}

detail_r_iist_si_000220 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000220", "\"Client Certificates Required\" must be selected on every site", concat(", ", bad_r_iist_si_000220)]) if {
	not na_r_iist_si_000220
	count(missing_r_iist_si_000220) == 0
	count(untyped_r_iist_si_000220) == 0
	not r_iist_si_000220
	count(bad_r_iist_si_000220) > 0
}

detail_r_iist_si_000220 := "IIST-SI-000220: check failed — \"Client Certificates Required\" must be selected on every site" if {
	not na_r_iist_si_000220
	count(missing_r_iist_si_000220) == 0
	count(untyped_r_iist_si_000220) == 0
	not r_iist_si_000220
	count(bad_r_iist_si_000220) == 0
}

finding_r_iist_si_000220 := {
	"vuln_id": "V-218749",
	"stig_id": "IIST-SI-000220",
	"severity": "CAT II",
	"rule_title": "A private IIS 10.0 website authentication mechanism must use client certificates to transmit session identifier to assure integrity.",
	"check_type": "machine",
	"status": status_r_iist_si_000220,
	"detail": detail_r_iist_si_000220,
}

# IIST-SI-000221 | V-218750 | CAT I | machine
missing_r_iist_si_000221 := array.concat([concat(".", p) | some p in [["iis", "sites"], ["local_groups"], ["local_groups", "Administrators"], ["local_groups", "Backup Operators"], ["local_groups", "Distributed COM Users"], ["local_groups", "Event Log Readers"], ["local_groups", "Network Configuration Operators"], ["local_groups", "Performance Log Users"], ["local_groups", "Performance Monitor Users"], ["local_groups", "Power Users"], ["local_groups", "Print Operators"], ["local_groups", "Remote Desktop Users"], ["local_groups", "Replicator"]]; not _collected(p)], ["local_groups (a group whose name starts with Certificate Service)" | not _certificate_group_collected])

default r_iist_si_000221 := false

_ok_r_iist_si_000221(x) if {
	_anon_ok(x)
}

bad_r_iist_si_000221 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000221(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000221 := []

r_iist_si_000221 if {
	count(missing_r_iist_si_000221) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000221) == 0
}

default na_r_iist_si_000221 := false

status_r_iist_si_000221 := "Not_Applicable" if na_r_iist_si_000221

status_r_iist_si_000221 := "Not_a_Finding" if {
	not na_r_iist_si_000221
	r_iist_si_000221
}

status_r_iist_si_000221 := "Open" if {
	not na_r_iist_si_000221
	not r_iist_si_000221
}

detail_r_iist_si_000221 := "IIST-SI-000221: Not_Applicable — " if na_r_iist_si_000221

detail_r_iist_si_000221 := "IIST-SI-000221: Not_a_Finding" if {
	not na_r_iist_si_000221
	r_iist_si_000221
}

detail_r_iist_si_000221 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000221", concat(", ", missing_r_iist_si_000221)]) if {
	not na_r_iist_si_000221
	count(missing_r_iist_si_000221) > 0
}

detail_r_iist_si_000221 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000221", "the anonymous access account of every site must not be a member of a privileged local group", concat(", ", bad_r_iist_si_000221)]) if {
	not na_r_iist_si_000221
	count(missing_r_iist_si_000221) == 0
	not r_iist_si_000221
	count(bad_r_iist_si_000221) > 0
}

detail_r_iist_si_000221 := "IIST-SI-000221: check failed — the anonymous access account of every site must not be a member of a privileged local group" if {
	not na_r_iist_si_000221
	count(missing_r_iist_si_000221) == 0
	not r_iist_si_000221
	count(bad_r_iist_si_000221) == 0
}

finding_r_iist_si_000221 := {
	"vuln_id": "V-218750",
	"stig_id": "IIST-SI-000221",
	"severity": "CAT I",
	"rule_title": "Anonymous IIS 10.0 website access accounts must be restricted.",
	"check_type": "machine",
	"status": status_r_iist_si_000221,
	"detail": detail_r_iist_si_000221,
}

# IIST-SI-000223 | V-218751 | CAT II | machine
missing_r_iist_si_000223 := [concat(".", p) | some p in [["iis", "sites"]]; not _collected(p)]

default r_iist_si_000223 := false

_ok_r_iist_si_000223(x) if {
	x.session_state.mode == "InProc"
}

_ok_r_iist_si_000223(_) if {
	_role("web_farm_state_server")
}

bad_r_iist_si_000223 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000223(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000223 := []

r_iist_si_000223 if {
	count(missing_r_iist_si_000223) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000223) == 0
}

default na_r_iist_si_000223 := false

na_r_iist_si_000223 if {
	_aspnet_absent
}

status_r_iist_si_000223 := "Not_Applicable" if na_r_iist_si_000223

status_r_iist_si_000223 := "Not_a_Finding" if {
	not na_r_iist_si_000223
	r_iist_si_000223
}

status_r_iist_si_000223 := "Open" if {
	not na_r_iist_si_000223
	not r_iist_si_000223
}

detail_r_iist_si_000223 := "IIST-SI-000223: Not_Applicable — ASP.NET is not installed" if na_r_iist_si_000223

detail_r_iist_si_000223 := "IIST-SI-000223: Not_a_Finding" if {
	not na_r_iist_si_000223
	r_iist_si_000223
}

detail_r_iist_si_000223 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000223", concat(", ", missing_r_iist_si_000223)]) if {
	not na_r_iist_si_000223
	count(missing_r_iist_si_000223) > 0
}

detail_r_iist_si_000223 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000223", "sessionState mode must be \"InProc\" (or Web Farm session state tracking)", concat(", ", bad_r_iist_si_000223)]) if {
	not na_r_iist_si_000223
	count(missing_r_iist_si_000223) == 0
	not r_iist_si_000223
	count(bad_r_iist_si_000223) > 0
}

detail_r_iist_si_000223 := "IIST-SI-000223: check failed — sessionState mode must be \"InProc\" (or Web Farm session state tracking)" if {
	not na_r_iist_si_000223
	count(missing_r_iist_si_000223) == 0
	not r_iist_si_000223
	count(bad_r_iist_si_000223) == 0
}

finding_r_iist_si_000223 := {
	"vuln_id": "V-218751",
	"stig_id": "IIST-SI-000223",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 website must generate unique session identifiers that cannot be reliably reproduced.",
	"check_type": "machine",
	"status": status_r_iist_si_000223,
	"detail": detail_r_iist_si_000223,
}

# IIST-SI-000224 | V-218752 | CAT II | machine
missing_r_iist_si_000224 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "system_drive"], ["iis", "roles", "wsus"], ["iis", "roles", "exchange_only"], ["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000224 := [concat(".", p) | some p in [["iis", "roles", "wsus"], ["iis", "roles", "exchange_only"], ["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000224 if {
	count([p | some p in [["iis", "roles", "wsus"], ["iis", "roles", "exchange_only"], ["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000224) == 0
}

default r_iist_si_000224 := false

_ok_r_iist_si_000224(x) if {
	_drive(x.physical_path) != upper(input.iis.system_drive)
}

bad_r_iist_si_000224 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000224(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000224 := []

r_iist_si_000224 if {
	count(missing_r_iist_si_000224) == 0
	count(untyped_r_iist_si_000224) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000224) == 0
}

default na_r_iist_si_000224 := false

na_r_iist_si_000224 if {
	selectors_ok_r_iist_si_000224
	_role("wsus")
}

na_r_iist_si_000224 if {
	selectors_ok_r_iist_si_000224
	_role("exchange_only")
}

na_r_iist_si_000224 if {
	selectors_ok_r_iist_si_000224
	_role("sharepoint")
}

na_r_iist_si_000224 if {
	selectors_ok_r_iist_si_000224
	_role("oos")
}

status_r_iist_si_000224 := "Not_Applicable" if na_r_iist_si_000224

status_r_iist_si_000224 := "Not_a_Finding" if {
	not na_r_iist_si_000224
	r_iist_si_000224
}

status_r_iist_si_000224 := "Open" if {
	not na_r_iist_si_000224
	not r_iist_si_000224
}

detail_r_iist_si_000224 := "IIST-SI-000224: Not_Applicable — WSUS, Exchange only, SharePoint Web Services or OOS" if na_r_iist_si_000224

detail_r_iist_si_000224 := "IIST-SI-000224: Not_a_Finding" if {
	not na_r_iist_si_000224
	r_iist_si_000224
}

detail_r_iist_si_000224 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000224", concat(", ", missing_r_iist_si_000224)]) if {
	not na_r_iist_si_000224
	count(missing_r_iist_si_000224) > 0
}

detail_r_iist_si_000224 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000224", concat(", ", untyped_r_iist_si_000224)]) if {
	not na_r_iist_si_000224
	count(missing_r_iist_si_000224) == 0
	count(untyped_r_iist_si_000224) > 0
}

detail_r_iist_si_000224 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000224", "no site's physical path may be on the OS partition", concat(", ", bad_r_iist_si_000224)]) if {
	not na_r_iist_si_000224
	count(missing_r_iist_si_000224) == 0
	count(untyped_r_iist_si_000224) == 0
	not r_iist_si_000224
	count(bad_r_iist_si_000224) > 0
}

detail_r_iist_si_000224 := "IIST-SI-000224: check failed — no site's physical path may be on the OS partition" if {
	not na_r_iist_si_000224
	count(missing_r_iist_si_000224) == 0
	count(untyped_r_iist_si_000224) == 0
	not r_iist_si_000224
	count(bad_r_iist_si_000224) == 0
}

finding_r_iist_si_000224 := {
	"vuln_id": "V-218752",
	"stig_id": "IIST-SI-000224",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 website document directory must be in a separate partition from the IIS 10.0 websites system files.",
	"check_type": "machine",
	"status": status_r_iist_si_000224,
	"detail": detail_r_iist_si_000224,
}

# IIST-SI-000225 | V-218753 | CAT II | machine
missing_r_iist_si_000225 := [concat(".", p) | some p in [["iis", "sites"]]; not _collected(p)]

default r_iist_si_000225 := false

_ok_r_iist_si_000225(x) if {
	_num(x.request_filtering.max_url) <= 4096
}

bad_r_iist_si_000225 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000225(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000225 := []

r_iist_si_000225 if {
	count(missing_r_iist_si_000225) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000225) == 0
}

default na_r_iist_si_000225 := false

status_r_iist_si_000225 := "Not_Applicable" if na_r_iist_si_000225

status_r_iist_si_000225 := "Not_a_Finding" if {
	not na_r_iist_si_000225
	r_iist_si_000225
}

status_r_iist_si_000225 := "Open" if {
	not na_r_iist_si_000225
	not r_iist_si_000225
}

detail_r_iist_si_000225 := "IIST-SI-000225: Not_Applicable — " if na_r_iist_si_000225

detail_r_iist_si_000225 := "IIST-SI-000225: Not_a_Finding" if {
	not na_r_iist_si_000225
	r_iist_si_000225
}

detail_r_iist_si_000225 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000225", concat(", ", missing_r_iist_si_000225)]) if {
	not na_r_iist_si_000225
	count(missing_r_iist_si_000225) > 0
}

detail_r_iist_si_000225 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000225", "maxUrl must be 4096 or less on every site", concat(", ", bad_r_iist_si_000225)]) if {
	not na_r_iist_si_000225
	count(missing_r_iist_si_000225) == 0
	not r_iist_si_000225
	count(bad_r_iist_si_000225) > 0
}

detail_r_iist_si_000225 := "IIST-SI-000225: check failed — maxUrl must be 4096 or less on every site" if {
	not na_r_iist_si_000225
	count(missing_r_iist_si_000225) == 0
	not r_iist_si_000225
	count(bad_r_iist_si_000225) == 0
}

finding_r_iist_si_000225 := {
	"vuln_id": "V-218753",
	"stig_id": "IIST-SI-000225",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 website must be configured to limit the maxURL.",
	"check_type": "machine",
	"status": status_r_iist_si_000225,
	"detail": detail_r_iist_si_000225,
}

# IIST-SI-000226 | V-218754 | CAT II | machine+attestation
missing_r_iist_si_000226 := [concat(".", p) | some p in [["iis", "sites"]]; not _collected(p)]

default r_iist_si_000226 := false

_ok_r_iist_si_000226(x) if {
	x.request_filtering.max_allowed_content_length_explicit == true
	_num(x.request_filtering.max_allowed_content_length) >= 0
	_num(x.request_filtering.max_allowed_content_length) <= 2147483647
}

_ok_r_iist_si_000226(_) if {
	input.attest.max_content_length_documented == true
}

bad_r_iist_si_000226 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000226(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000226 := []

r_iist_si_000226 if {
	count(missing_r_iist_si_000226) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000226) == 0
}

default na_r_iist_si_000226 := false

status_r_iist_si_000226 := "Not_Applicable" if na_r_iist_si_000226

status_r_iist_si_000226 := "Not_a_Finding" if {
	not na_r_iist_si_000226
	r_iist_si_000226
}

status_r_iist_si_000226 := "Open" if {
	not na_r_iist_si_000226
	not r_iist_si_000226
}

detail_r_iist_si_000226 := "IIST-SI-000226: Not_Applicable — " if na_r_iist_si_000226

detail_r_iist_si_000226 := "IIST-SI-000226: Not_a_Finding" if {
	not na_r_iist_si_000226
	r_iist_si_000226
}

detail_r_iist_si_000226 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000226", concat(", ", missing_r_iist_si_000226)]) if {
	not na_r_iist_si_000226
	count(missing_r_iist_si_000226) > 0
}

detail_r_iist_si_000226 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000226", "maxAllowedContentLength must be explicitly set to 2147483647 or less on every site (or input.attest.max_content_length_documented: the configured length is documented and approved by the ISSO)", concat(", ", bad_r_iist_si_000226)]) if {
	not na_r_iist_si_000226
	count(missing_r_iist_si_000226) == 0
	not r_iist_si_000226
	count(bad_r_iist_si_000226) > 0
}

detail_r_iist_si_000226 := "IIST-SI-000226: check failed — maxAllowedContentLength must be explicitly set to 2147483647 or less on every site (or input.attest.max_content_length_documented: the configured length is documented and approved by the ISSO)" if {
	not na_r_iist_si_000226
	count(missing_r_iist_si_000226) == 0
	not r_iist_si_000226
	count(bad_r_iist_si_000226) == 0
}

finding_r_iist_si_000226 := {
	"vuln_id": "V-218754",
	"stig_id": "IIST-SI-000226",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 website must be configured to limit the size of web requests.",
	"check_type": "machine+attestation",
	"status": status_r_iist_si_000226,
	"detail": detail_r_iist_si_000226,
}

# IIST-SI-000227 | V-218755 | CAT II | machine
missing_r_iist_si_000227 := [concat(".", p) | some p in [["iis", "sites"]]; not _collected(p)]

default r_iist_si_000227 := false

_ok_r_iist_si_000227(x) if {
	_num(x.request_filtering.max_query_string) <= 2048
}

bad_r_iist_si_000227 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000227(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000227 := []

r_iist_si_000227 if {
	count(missing_r_iist_si_000227) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000227) == 0
}

default na_r_iist_si_000227 := false

status_r_iist_si_000227 := "Not_Applicable" if na_r_iist_si_000227

status_r_iist_si_000227 := "Not_a_Finding" if {
	not na_r_iist_si_000227
	r_iist_si_000227
}

status_r_iist_si_000227 := "Open" if {
	not na_r_iist_si_000227
	not r_iist_si_000227
}

detail_r_iist_si_000227 := "IIST-SI-000227: Not_Applicable — " if na_r_iist_si_000227

detail_r_iist_si_000227 := "IIST-SI-000227: Not_a_Finding" if {
	not na_r_iist_si_000227
	r_iist_si_000227
}

detail_r_iist_si_000227 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000227", concat(", ", missing_r_iist_si_000227)]) if {
	not na_r_iist_si_000227
	count(missing_r_iist_si_000227) > 0
}

detail_r_iist_si_000227 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000227", "Maximum Query String must be 2048 or less on every site", concat(", ", bad_r_iist_si_000227)]) if {
	not na_r_iist_si_000227
	count(missing_r_iist_si_000227) == 0
	not r_iist_si_000227
	count(bad_r_iist_si_000227) > 0
}

detail_r_iist_si_000227 := "IIST-SI-000227: check failed — Maximum Query String must be 2048 or less on every site" if {
	not na_r_iist_si_000227
	count(missing_r_iist_si_000227) == 0
	not r_iist_si_000227
	count(bad_r_iist_si_000227) == 0
}

finding_r_iist_si_000227 := {
	"vuln_id": "V-218755",
	"stig_id": "IIST-SI-000227",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 websites Maximum Query String limit must be configured.",
	"check_type": "machine",
	"status": status_r_iist_si_000227,
	"detail": detail_r_iist_si_000227,
}

# IIST-SI-000228 | V-218756 | CAT II | machine
missing_r_iist_si_000228 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "sharepoint"], ["iis", "roles", "exchange_only"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000228 := [concat(".", p) | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "exchange_only"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000228 if {
	count([p | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "exchange_only"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000228) == 0
}

default r_iist_si_000228 := false

_ok_r_iist_si_000228(x) if {
	x.request_filtering.allow_high_bit_characters == false
}

bad_r_iist_si_000228 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000228(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000228 := []

r_iist_si_000228 if {
	count(missing_r_iist_si_000228) == 0
	count(untyped_r_iist_si_000228) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000228) == 0
}

default na_r_iist_si_000228 := false

na_r_iist_si_000228 if {
	selectors_ok_r_iist_si_000228
	_role("sharepoint")
}

na_r_iist_si_000228 if {
	selectors_ok_r_iist_si_000228
	_role("exchange_only")
}

status_r_iist_si_000228 := "Not_Applicable" if na_r_iist_si_000228

status_r_iist_si_000228 := "Not_a_Finding" if {
	not na_r_iist_si_000228
	r_iist_si_000228
}

status_r_iist_si_000228 := "Open" if {
	not na_r_iist_si_000228
	not r_iist_si_000228
}

detail_r_iist_si_000228 := "IIST-SI-000228: Not_Applicable — SharePoint or Exchange only" if na_r_iist_si_000228

detail_r_iist_si_000228 := "IIST-SI-000228: Not_a_Finding" if {
	not na_r_iist_si_000228
	r_iist_si_000228
}

detail_r_iist_si_000228 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000228", concat(", ", missing_r_iist_si_000228)]) if {
	not na_r_iist_si_000228
	count(missing_r_iist_si_000228) > 0
}

detail_r_iist_si_000228 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000228", concat(", ", untyped_r_iist_si_000228)]) if {
	not na_r_iist_si_000228
	count(missing_r_iist_si_000228) == 0
	count(untyped_r_iist_si_000228) > 0
}

detail_r_iist_si_000228 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000228", "\"Allow high-bit characters\" must not be checked", concat(", ", bad_r_iist_si_000228)]) if {
	not na_r_iist_si_000228
	count(missing_r_iist_si_000228) == 0
	count(untyped_r_iist_si_000228) == 0
	not r_iist_si_000228
	count(bad_r_iist_si_000228) > 0
}

detail_r_iist_si_000228 := "IIST-SI-000228: check failed — \"Allow high-bit characters\" must not be checked" if {
	not na_r_iist_si_000228
	count(missing_r_iist_si_000228) == 0
	count(untyped_r_iist_si_000228) == 0
	not r_iist_si_000228
	count(bad_r_iist_si_000228) == 0
}

finding_r_iist_si_000228 := {
	"vuln_id": "V-218756",
	"stig_id": "IIST-SI-000228",
	"severity": "CAT II",
	"rule_title": "Non-ASCII characters in URLs must be prohibited by any IIS 10.0 website.",
	"check_type": "machine",
	"status": status_r_iist_si_000228,
	"detail": detail_r_iist_si_000228,
}

# IIST-SI-000229 | V-218757 | CAT II | machine
missing_r_iist_si_000229 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000229 := [concat(".", p) | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000229 if {
	count([p | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000229) == 0
}

default r_iist_si_000229 := false

_ok_r_iist_si_000229(x) if {
	x.request_filtering.allow_double_escaping == false
}

bad_r_iist_si_000229 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000229(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000229 := []

r_iist_si_000229 if {
	count(missing_r_iist_si_000229) == 0
	count(untyped_r_iist_si_000229) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000229) == 0
}

default na_r_iist_si_000229 := false

na_r_iist_si_000229 if {
	selectors_ok_r_iist_si_000229
	_role("sharepoint")
}

na_r_iist_si_000229 if {
	selectors_ok_r_iist_si_000229
	_role("oos")
}

status_r_iist_si_000229 := "Not_Applicable" if na_r_iist_si_000229

status_r_iist_si_000229 := "Not_a_Finding" if {
	not na_r_iist_si_000229
	r_iist_si_000229
}

status_r_iist_si_000229 := "Open" if {
	not na_r_iist_si_000229
	not r_iist_si_000229
}

detail_r_iist_si_000229 := "IIST-SI-000229: Not_Applicable — SharePoint or OOS" if na_r_iist_si_000229

detail_r_iist_si_000229 := "IIST-SI-000229: Not_a_Finding" if {
	not na_r_iist_si_000229
	r_iist_si_000229
}

detail_r_iist_si_000229 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000229", concat(", ", missing_r_iist_si_000229)]) if {
	not na_r_iist_si_000229
	count(missing_r_iist_si_000229) > 0
}

detail_r_iist_si_000229 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000229", concat(", ", untyped_r_iist_si_000229)]) if {
	not na_r_iist_si_000229
	count(missing_r_iist_si_000229) == 0
	count(untyped_r_iist_si_000229) > 0
}

detail_r_iist_si_000229 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000229", "\"Allow double escaping\" must not be checked", concat(", ", bad_r_iist_si_000229)]) if {
	not na_r_iist_si_000229
	count(missing_r_iist_si_000229) == 0
	count(untyped_r_iist_si_000229) == 0
	not r_iist_si_000229
	count(bad_r_iist_si_000229) > 0
}

detail_r_iist_si_000229 := "IIST-SI-000229: check failed — \"Allow double escaping\" must not be checked" if {
	not na_r_iist_si_000229
	count(missing_r_iist_si_000229) == 0
	count(untyped_r_iist_si_000229) == 0
	not r_iist_si_000229
	count(bad_r_iist_si_000229) == 0
}

finding_r_iist_si_000229 := {
	"vuln_id": "V-218757",
	"stig_id": "IIST-SI-000229",
	"severity": "CAT II",
	"rule_title": "Double encoded URL requests must be prohibited by any IIS 10.0 website.",
	"check_type": "machine",
	"status": status_r_iist_si_000229,
	"detail": detail_r_iist_si_000229,
}

# IIST-SI-000230 | V-218758 | CAT II | machine
missing_r_iist_si_000230 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "sharepoint"], ["iis", "roles", "scep_ndes"], ["iis", "roles", "ado"], ["iis", "roles", "oos"], ["iis", "roles", "exchange_only"], ["iis", "roles", "splunk"], ["iis", "roles", "wsus"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000230 := [concat(".", p) | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "scep_ndes"], ["iis", "roles", "ado"], ["iis", "roles", "oos"], ["iis", "roles", "exchange_only"], ["iis", "roles", "splunk"], ["iis", "roles", "wsus"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000230 if {
	count([p | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "scep_ndes"], ["iis", "roles", "ado"], ["iis", "roles", "oos"], ["iis", "roles", "exchange_only"], ["iis", "roles", "splunk"], ["iis", "roles", "wsus"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000230) == 0
}

default r_iist_si_000230 := false

_ok_r_iist_si_000230(x) if {
	x.request_filtering.allow_unlisted == false
}

bad_r_iist_si_000230 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000230(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000230 := []

r_iist_si_000230 if {
	count(missing_r_iist_si_000230) == 0
	count(untyped_r_iist_si_000230) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000230) == 0
}

default na_r_iist_si_000230 := false

na_r_iist_si_000230 if {
	selectors_ok_r_iist_si_000230
	_role("sharepoint")
}

na_r_iist_si_000230 if {
	selectors_ok_r_iist_si_000230
	_role("scep_ndes")
}

na_r_iist_si_000230 if {
	selectors_ok_r_iist_si_000230
	_role("ado")
}

na_r_iist_si_000230 if {
	selectors_ok_r_iist_si_000230
	_role("oos")
}

na_r_iist_si_000230 if {
	selectors_ok_r_iist_si_000230
	_role("exchange_only")
}

na_r_iist_si_000230 if {
	selectors_ok_r_iist_si_000230
	_role("splunk")
}

na_r_iist_si_000230 if {
	selectors_ok_r_iist_si_000230
	_role("wsus")
}

status_r_iist_si_000230 := "Not_Applicable" if na_r_iist_si_000230

status_r_iist_si_000230 := "Not_a_Finding" if {
	not na_r_iist_si_000230
	r_iist_si_000230
}

status_r_iist_si_000230 := "Open" if {
	not na_r_iist_si_000230
	not r_iist_si_000230
}

detail_r_iist_si_000230 := "IIST-SI-000230: Not_Applicable — SharePoint, NDES, Azure DevOps, OOS, Exchange only, Splunk or WSUS" if na_r_iist_si_000230

detail_r_iist_si_000230 := "IIST-SI-000230: Not_a_Finding" if {
	not na_r_iist_si_000230
	r_iist_si_000230
}

detail_r_iist_si_000230 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000230", concat(", ", missing_r_iist_si_000230)]) if {
	not na_r_iist_si_000230
	count(missing_r_iist_si_000230) > 0
}

detail_r_iist_si_000230 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000230", concat(", ", untyped_r_iist_si_000230)]) if {
	not na_r_iist_si_000230
	count(missing_r_iist_si_000230) == 0
	count(untyped_r_iist_si_000230) > 0
}

detail_r_iist_si_000230 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000230", "\"Allow unlisted file name extensions\" must not be checked", concat(", ", bad_r_iist_si_000230)]) if {
	not na_r_iist_si_000230
	count(missing_r_iist_si_000230) == 0
	count(untyped_r_iist_si_000230) == 0
	not r_iist_si_000230
	count(bad_r_iist_si_000230) > 0
}

detail_r_iist_si_000230 := "IIST-SI-000230: check failed — \"Allow unlisted file name extensions\" must not be checked" if {
	not na_r_iist_si_000230
	count(missing_r_iist_si_000230) == 0
	count(untyped_r_iist_si_000230) == 0
	not r_iist_si_000230
	count(bad_r_iist_si_000230) == 0
}

finding_r_iist_si_000230 := {
	"vuln_id": "V-218758",
	"stig_id": "IIST-SI-000230",
	"severity": "CAT II",
	"rule_title": "Unlisted file extensions in URL requests must be filtered by any IIS 10.0 website.",
	"check_type": "machine",
	"status": status_r_iist_si_000230,
	"detail": detail_r_iist_si_000230,
}

# IIST-SI-000231 | V-218759 | CAT II | machine
missing_r_iist_si_000231 := [concat(".", p) | some p in [["iis", "sites"]]; not _collected(p)]

default r_iist_si_000231 := false

_ok_r_iist_si_000231(x) if {
	x.directory_browse_enabled == false
}

bad_r_iist_si_000231 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000231(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000231 := []

r_iist_si_000231 if {
	count(missing_r_iist_si_000231) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000231) == 0
}

default na_r_iist_si_000231 := false

na_r_iist_si_000231 if {
	_features_collected
	not _feature("Web-Dir-Browsing")
}

status_r_iist_si_000231 := "Not_Applicable" if na_r_iist_si_000231

status_r_iist_si_000231 := "Not_a_Finding" if {
	not na_r_iist_si_000231
	r_iist_si_000231
}

status_r_iist_si_000231 := "Open" if {
	not na_r_iist_si_000231
	not r_iist_si_000231
}

detail_r_iist_si_000231 := "IIST-SI-000231: Not_Applicable — Directory Browsing is not installed" if na_r_iist_si_000231

detail_r_iist_si_000231 := "IIST-SI-000231: Not_a_Finding" if {
	not na_r_iist_si_000231
	r_iist_si_000231
}

detail_r_iist_si_000231 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000231", concat(", ", missing_r_iist_si_000231)]) if {
	not na_r_iist_si_000231
	count(missing_r_iist_si_000231) > 0
}

detail_r_iist_si_000231 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000231", "\"Directory Browsing\" must be disabled on every site", concat(", ", bad_r_iist_si_000231)]) if {
	not na_r_iist_si_000231
	count(missing_r_iist_si_000231) == 0
	not r_iist_si_000231
	count(bad_r_iist_si_000231) > 0
}

detail_r_iist_si_000231 := "IIST-SI-000231: check failed — \"Directory Browsing\" must be disabled on every site" if {
	not na_r_iist_si_000231
	count(missing_r_iist_si_000231) == 0
	not r_iist_si_000231
	count(bad_r_iist_si_000231) == 0
}

finding_r_iist_si_000231 := {
	"vuln_id": "V-218759",
	"stig_id": "IIST-SI-000231",
	"severity": "CAT II",
	"rule_title": "Directory Browsing on the IIS 10.0 website must be disabled.",
	"check_type": "machine",
	"status": status_r_iist_si_000231,
	"detail": detail_r_iist_si_000231,
}

# IIST-SI-000233 | V-218760 | CAT II | machine
missing_r_iist_si_000233 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "wsus"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000233 := [concat(".", p) | some p in [["iis", "roles", "wsus"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000233 if {
	count([p | some p in [["iis", "roles", "wsus"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000233) == 0
}

default r_iist_si_000233 := false

_ok_r_iist_si_000233(x) if {
	_error_mode_ok(x.http_errors_mode)
}

bad_r_iist_si_000233 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000233(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000233 := []

r_iist_si_000233 if {
	count(missing_r_iist_si_000233) == 0
	count(untyped_r_iist_si_000233) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000233) == 0
}

default na_r_iist_si_000233 := false

na_r_iist_si_000233 if {
	selectors_ok_r_iist_si_000233
	_role("wsus")
}

status_r_iist_si_000233 := "Not_Applicable" if na_r_iist_si_000233

status_r_iist_si_000233 := "Not_a_Finding" if {
	not na_r_iist_si_000233
	r_iist_si_000233
}

status_r_iist_si_000233 := "Open" if {
	not na_r_iist_si_000233
	not r_iist_si_000233
}

detail_r_iist_si_000233 := "IIST-SI-000233: Not_Applicable — the server hosts WSUS" if na_r_iist_si_000233

detail_r_iist_si_000233 := "IIST-SI-000233: Not_a_Finding" if {
	not na_r_iist_si_000233
	r_iist_si_000233
}

detail_r_iist_si_000233 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000233", concat(", ", missing_r_iist_si_000233)]) if {
	not na_r_iist_si_000233
	count(missing_r_iist_si_000233) > 0
}

detail_r_iist_si_000233 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000233", concat(", ", untyped_r_iist_si_000233)]) if {
	not na_r_iist_si_000233
	count(missing_r_iist_si_000233) == 0
	count(untyped_r_iist_si_000233) > 0
}

detail_r_iist_si_000233 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000233", "every site's error pages must be \"Detailed errors for local requests and custom error pages for remote requests\" or \"Custom error pages\"", concat(", ", bad_r_iist_si_000233)]) if {
	not na_r_iist_si_000233
	count(missing_r_iist_si_000233) == 0
	count(untyped_r_iist_si_000233) == 0
	not r_iist_si_000233
	count(bad_r_iist_si_000233) > 0
}

detail_r_iist_si_000233 := "IIST-SI-000233: check failed — every site's error pages must be \"Detailed errors for local requests and custom error pages for remote requests\" or \"Custom error pages\"" if {
	not na_r_iist_si_000233
	count(missing_r_iist_si_000233) == 0
	count(untyped_r_iist_si_000233) == 0
	not r_iist_si_000233
	count(bad_r_iist_si_000233) == 0
}

finding_r_iist_si_000233 := {
	"vuln_id": "V-218760",
	"stig_id": "IIST-SI-000233",
	"severity": "CAT II",
	"rule_title": "Warning and error messages displayed to clients must be modified to minimize the identity of the IIS 10.0 website, patches, loaded modules, and directory paths.",
	"check_type": "machine",
	"status": status_r_iist_si_000233,
	"detail": detail_r_iist_si_000233,
}

# IIST-SI-000234 | V-218761 | CAT II | machine
missing_r_iist_si_000234 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000234 := [concat(".", p) | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000234 if {
	count([p | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000234) == 0
}

default r_iist_si_000234 := false

_ok_r_iist_si_000234(x) if {
	x.compilation_debug == false
}

bad_r_iist_si_000234 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000234(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000234 := []

r_iist_si_000234 if {
	count(missing_r_iist_si_000234) == 0
	count(untyped_r_iist_si_000234) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000234) == 0
}

default na_r_iist_si_000234 := false

na_r_iist_si_000234 if {
	selectors_ok_r_iist_si_000234
	_role("sharepoint")
}

na_r_iist_si_000234 if {
	selectors_ok_r_iist_si_000234
	_aspnet_absent
}

na_r_iist_si_000234 if {
	selectors_ok_r_iist_si_000234
	_role("oos")
}

status_r_iist_si_000234 := "Not_Applicable" if na_r_iist_si_000234

status_r_iist_si_000234 := "Not_a_Finding" if {
	not na_r_iist_si_000234
	r_iist_si_000234
}

status_r_iist_si_000234 := "Open" if {
	not na_r_iist_si_000234
	not r_iist_si_000234
}

detail_r_iist_si_000234 := "IIST-SI-000234: Not_Applicable — SharePoint, .NET not installed, or OOS" if na_r_iist_si_000234

detail_r_iist_si_000234 := "IIST-SI-000234: Not_a_Finding" if {
	not na_r_iist_si_000234
	r_iist_si_000234
}

detail_r_iist_si_000234 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000234", concat(", ", missing_r_iist_si_000234)]) if {
	not na_r_iist_si_000234
	count(missing_r_iist_si_000234) > 0
}

detail_r_iist_si_000234 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000234", concat(", ", untyped_r_iist_si_000234)]) if {
	not na_r_iist_si_000234
	count(missing_r_iist_si_000234) == 0
	count(untyped_r_iist_si_000234) > 0
}

detail_r_iist_si_000234 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000234", ".NET Compilation \"Debug\" must be False on every site", concat(", ", bad_r_iist_si_000234)]) if {
	not na_r_iist_si_000234
	count(missing_r_iist_si_000234) == 0
	count(untyped_r_iist_si_000234) == 0
	not r_iist_si_000234
	count(bad_r_iist_si_000234) > 0
}

detail_r_iist_si_000234 := "IIST-SI-000234: check failed — .NET Compilation \"Debug\" must be False on every site" if {
	not na_r_iist_si_000234
	count(missing_r_iist_si_000234) == 0
	count(untyped_r_iist_si_000234) == 0
	not r_iist_si_000234
	count(bad_r_iist_si_000234) == 0
}

finding_r_iist_si_000234 := {
	"vuln_id": "V-218761",
	"stig_id": "IIST-SI-000234",
	"severity": "CAT II",
	"rule_title": "Debugging and trace information used to diagnose the IIS 10.0 website must be disabled.",
	"check_type": "machine",
	"status": status_r_iist_si_000234,
	"detail": detail_r_iist_si_000234,
}

# IIST-SI-000235 | V-218762 | CAT II | machine
missing_r_iist_si_000235 := [concat(".", p) | some p in [["iis", "app_pools"], ["iis", "roles", "exchange_only"], ["iis", "roles", "wsus"], ["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000235 := [concat(".", p) | some p in [["iis", "roles", "exchange_only"], ["iis", "roles", "wsus"], ["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000235 if {
	count([p | some p in [["iis", "roles", "exchange_only"], ["iis", "roles", "wsus"], ["iis", "roles", "sharepoint"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000235) == 0
}

default r_iist_si_000235 := false

_ok_r_iist_si_000235(x) if {
	m := _timespan_min(x.idle_timeout)
	m > 0
}

bad_r_iist_si_000235 := [_name(x) | some x in input.iis.app_pools; not _ok_r_iist_si_000235(x)] if is_array(input.iis.app_pools)

default bad_r_iist_si_000235 := []

r_iist_si_000235 if {
	count(missing_r_iist_si_000235) == 0
	count(untyped_r_iist_si_000235) == 0
	is_array(input.iis.app_pools)
	count(input.iis.app_pools) > 0
	count(bad_r_iist_si_000235) == 0
}

default na_r_iist_si_000235 := false

na_r_iist_si_000235 if {
	selectors_ok_r_iist_si_000235
	_role("exchange_only")
}

na_r_iist_si_000235 if {
	selectors_ok_r_iist_si_000235
	_role("wsus")
}

na_r_iist_si_000235 if {
	selectors_ok_r_iist_si_000235
	_role("sharepoint")
}

na_r_iist_si_000235 if {
	selectors_ok_r_iist_si_000235
	_role("oos")
}

status_r_iist_si_000235 := "Not_Applicable" if na_r_iist_si_000235

status_r_iist_si_000235 := "Not_a_Finding" if {
	not na_r_iist_si_000235
	r_iist_si_000235
}

status_r_iist_si_000235 := "Open" if {
	not na_r_iist_si_000235
	not r_iist_si_000235
}

detail_r_iist_si_000235 := "IIST-SI-000235: Not_Applicable — Exchange, WSUS or SharePoint only, or OOS" if na_r_iist_si_000235

detail_r_iist_si_000235 := "IIST-SI-000235: Not_a_Finding" if {
	not na_r_iist_si_000235
	r_iist_si_000235
}

detail_r_iist_si_000235 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000235", concat(", ", missing_r_iist_si_000235)]) if {
	not na_r_iist_si_000235
	count(missing_r_iist_si_000235) > 0
}

detail_r_iist_si_000235 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000235", concat(", ", untyped_r_iist_si_000235)]) if {
	not na_r_iist_si_000235
	count(missing_r_iist_si_000235) == 0
	count(untyped_r_iist_si_000235) > 0
}

detail_r_iist_si_000235 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000235", "every application pool \"Idle Time-out\" must not be 0", concat(", ", bad_r_iist_si_000235)]) if {
	not na_r_iist_si_000235
	count(missing_r_iist_si_000235) == 0
	count(untyped_r_iist_si_000235) == 0
	not r_iist_si_000235
	count(bad_r_iist_si_000235) > 0
}

detail_r_iist_si_000235 := "IIST-SI-000235: check failed — every application pool \"Idle Time-out\" must not be 0" if {
	not na_r_iist_si_000235
	count(missing_r_iist_si_000235) == 0
	count(untyped_r_iist_si_000235) == 0
	not r_iist_si_000235
	count(bad_r_iist_si_000235) == 0
}

finding_r_iist_si_000235 := {
	"vuln_id": "V-218762",
	"stig_id": "IIST-SI-000235",
	"severity": "CAT II",
	"rule_title": "The Idle Time-out monitor for each IIS 10.0 website must be enabled.",
	"check_type": "machine",
	"status": status_r_iist_si_000235,
	"detail": detail_r_iist_si_000235,
}

# IIST-SI-000236 | V-218763 | CAT II | machine
missing_r_iist_si_000236 := [concat(".", p) | some p in [["iis", "sites"]]; not _collected(p)]

default r_iist_si_000236 := false

_ok_r_iist_si_000236(x) if {
	_session_minutes_ok(x.session_state.timeout)
}

bad_r_iist_si_000236 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000236(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000236 := []

r_iist_si_000236 if {
	count(missing_r_iist_si_000236) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000236) == 0
}

default na_r_iist_si_000236 := false

status_r_iist_si_000236 := "Not_Applicable" if na_r_iist_si_000236

status_r_iist_si_000236 := "Not_a_Finding" if {
	not na_r_iist_si_000236
	r_iist_si_000236
}

status_r_iist_si_000236 := "Open" if {
	not na_r_iist_si_000236
	not r_iist_si_000236
}

detail_r_iist_si_000236 := "IIST-SI-000236: Not_Applicable — " if na_r_iist_si_000236

detail_r_iist_si_000236 := "IIST-SI-000236: Not_a_Finding" if {
	not na_r_iist_si_000236
	r_iist_si_000236
}

detail_r_iist_si_000236 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000236", concat(", ", missing_r_iist_si_000236)]) if {
	not na_r_iist_si_000236
	count(missing_r_iist_si_000236) > 0
}

detail_r_iist_si_000236 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000236", "sessionState \"timeout\" must be 00:15:00 or less on every site", concat(", ", bad_r_iist_si_000236)]) if {
	not na_r_iist_si_000236
	count(missing_r_iist_si_000236) == 0
	not r_iist_si_000236
	count(bad_r_iist_si_000236) > 0
}

detail_r_iist_si_000236 := "IIST-SI-000236: check failed — sessionState \"timeout\" must be 00:15:00 or less on every site" if {
	not na_r_iist_si_000236
	count(missing_r_iist_si_000236) == 0
	not r_iist_si_000236
	count(bad_r_iist_si_000236) == 0
}

finding_r_iist_si_000236 := {
	"vuln_id": "V-218763",
	"stig_id": "IIST-SI-000236",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 websites connectionTimeout setting must be explicitly configured to disconnect an idle session.",
	"check_type": "machine",
	"status": status_r_iist_si_000236,
	"detail": detail_r_iist_si_000236,
}

# IIST-SI-000237 | V-218764 | CAT II | attestation
missing_r_iist_si_000237 := []

default r_iist_si_000237 := false

r_iist_si_000237 if {
	count(missing_r_iist_si_000237) == 0
	input.attest.site_shutdown_procedure_documented == true
}

default na_r_iist_si_000237 := false

status_r_iist_si_000237 := "Not_Applicable" if na_r_iist_si_000237

status_r_iist_si_000237 := "Not_a_Finding" if {
	not na_r_iist_si_000237
	r_iist_si_000237
}

status_r_iist_si_000237 := "Open" if {
	not na_r_iist_si_000237
	not r_iist_si_000237
}

detail_r_iist_si_000237 := "IIST-SI-000237: Not_Applicable — " if na_r_iist_si_000237

detail_r_iist_si_000237 := "IIST-SI-000237: Not_a_Finding" if {
	not na_r_iist_si_000237
	r_iist_si_000237
}

detail_r_iist_si_000237 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000237", concat(", ", missing_r_iist_si_000237)]) if {
	not na_r_iist_si_000237
	count(missing_r_iist_si_000237) > 0
}

detail_r_iist_si_000237 := "IIST-SI-000237: not attested — input.attest.site_shutdown_procedure_documented must be true (documented procedures with at least the listed steps stop a website, all sites or the server)" if {
	not na_r_iist_si_000237
	count(missing_r_iist_si_000237) == 0
	not r_iist_si_000237
}

finding_r_iist_si_000237 := {
	"vuln_id": "V-218764",
	"stig_id": "IIST-SI-000237",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 website must provide the capability to immediately disconnect or disable remote access to the hosted applications.",
	"check_type": "attestation",
	"status": status_r_iist_si_000237,
	"detail": detail_r_iist_si_000237,
}

# IIST-SI-000238 | V-218765 | CAT II | machine
missing_r_iist_si_000238 := [concat(".", p) | some p in [["iis", "sites"]]; not _collected(p)]

default r_iist_si_000238 := false

_ok_r_iist_si_000238(x) if {
	_rollover(x.log)
}

_ok_r_iist_si_000238(_) if {
	input.attest.site_log_path_capacity_sufficient == true
}

bad_r_iist_si_000238 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000238(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000238 := []

r_iist_si_000238 if {
	count(missing_r_iist_si_000238) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000238) == 0
}

default na_r_iist_si_000238 := false

status_r_iist_si_000238 := "Not_Applicable" if na_r_iist_si_000238

status_r_iist_si_000238 := "Not_a_Finding" if {
	not na_r_iist_si_000238
	r_iist_si_000238
}

status_r_iist_si_000238 := "Open" if {
	not na_r_iist_si_000238
	not r_iist_si_000238
}

detail_r_iist_si_000238 := "IIST-SI-000238: Not_Applicable — " if na_r_iist_si_000238

detail_r_iist_si_000238 := "IIST-SI-000238: Not_a_Finding" if {
	not na_r_iist_si_000238
	r_iist_si_000238
}

detail_r_iist_si_000238 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000238", concat(", ", missing_r_iist_si_000238)]) if {
	not na_r_iist_si_000238
	count(missing_r_iist_si_000238) > 0
}

detail_r_iist_si_000238 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000238", "every site's log files roll over on a schedule (or input.attest.site_log_path_capacity_sufficient)", concat(", ", bad_r_iist_si_000238)]) if {
	not na_r_iist_si_000238
	count(missing_r_iist_si_000238) == 0
	not r_iist_si_000238
	count(bad_r_iist_si_000238) > 0
}

detail_r_iist_si_000238 := "IIST-SI-000238: check failed — every site's log files roll over on a schedule (or input.attest.site_log_path_capacity_sufficient)" if {
	not na_r_iist_si_000238
	count(missing_r_iist_si_000238) == 0
	not r_iist_si_000238
	count(bad_r_iist_si_000238) == 0
}

finding_r_iist_si_000238 := {
	"vuln_id": "V-218765",
	"stig_id": "IIST-SI-000238",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 website must use a logging mechanism configured to allocate log record storage capacity large enough to accommodate the logging requirements of the IIS 10.0 website.",
	"check_type": "machine",
	"status": status_r_iist_si_000238,
	"detail": detail_r_iist_si_000238,
}

# IIST-SI-000239 | V-218766 | CAT II | attestation
missing_r_iist_si_000239 := [concat(".", p) | some p in [["iis", "roles", "ocsp_crl_only"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000239 := [concat(".", p) | some p in [["iis", "roles", "ocsp_crl_only"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000239 if {
	count([p | some p in [["iis", "roles", "ocsp_crl_only"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000239) == 0
}

default r_iist_si_000239 := false

r_iist_si_000239 if {
	count(missing_r_iist_si_000239) == 0
	count(untyped_r_iist_si_000239) == 0
	input.attest.site_ports_ppsm_registered == true
}

default na_r_iist_si_000239 := false

na_r_iist_si_000239 if {
	selectors_ok_r_iist_si_000239
	_role("ocsp_crl_only")
}

status_r_iist_si_000239 := "Not_Applicable" if na_r_iist_si_000239

status_r_iist_si_000239 := "Not_a_Finding" if {
	not na_r_iist_si_000239
	r_iist_si_000239
}

status_r_iist_si_000239 := "Open" if {
	not na_r_iist_si_000239
	not r_iist_si_000239
}

detail_r_iist_si_000239 := "IIST-SI-000239: Not_Applicable — the server provides OCSP only" if na_r_iist_si_000239

detail_r_iist_si_000239 := "IIST-SI-000239: Not_a_Finding" if {
	not na_r_iist_si_000239
	r_iist_si_000239
}

detail_r_iist_si_000239 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000239", concat(", ", missing_r_iist_si_000239)]) if {
	not na_r_iist_si_000239
	count(missing_r_iist_si_000239) > 0
}

detail_r_iist_si_000239 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000239", concat(", ", untyped_r_iist_si_000239)]) if {
	not na_r_iist_si_000239
	count(missing_r_iist_si_000239) == 0
	count(untyped_r_iist_si_000239) > 0
}

detail_r_iist_si_000239 := "IIST-SI-000239: not attested — input.attest.site_ports_ppsm_registered must be true (every site binding uses only ports and protocols registered and approved in the DoW PPSM)" if {
	not na_r_iist_si_000239
	count(missing_r_iist_si_000239) == 0
	count(untyped_r_iist_si_000239) == 0
	not r_iist_si_000239
}

finding_r_iist_si_000239 := {
	"vuln_id": "V-218766",
	"stig_id": "IIST-SI-000239",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 websites must use ports, protocols, and services according to Ports, Protocols, and Services Management (PPSM) guidelines.",
	"check_type": "attestation",
	"status": status_r_iist_si_000239,
	"detail": detail_r_iist_si_000239,
}

# IIST-SI-000241 | V-218767 | CAT II | machine+attestation
missing_r_iist_si_000241 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "wsus"], ["iis", "roles", "ocsp_crl_only"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000241 := [concat(".", p) | some p in [["iis", "roles", "wsus"], ["iis", "roles", "ocsp_crl_only"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000241 if {
	count([p | some p in [["iis", "roles", "wsus"], ["iis", "roles", "ocsp_crl_only"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000241) == 0
}

default r_iist_si_000241 := false

_ok_r_iist_si_000241(x) if {
	some b in x.bindings
	lower(b.protocol) == "https"
}

_ok_r_iist_si_000241(_) if {
	_role("ssl_offloaded")
}

bad_r_iist_si_000241 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000241(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000241 := []

r_iist_si_000241 if {
	count(missing_r_iist_si_000241) == 0
	count(untyped_r_iist_si_000241) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000241) == 0
	input.attest.site_certificates_dow_pki == true
}

default na_r_iist_si_000241 := false

na_r_iist_si_000241 if {
	selectors_ok_r_iist_si_000241
	_role("wsus")
}

na_r_iist_si_000241 if {
	selectors_ok_r_iist_si_000241
	_role("ocsp_crl_only")
}

status_r_iist_si_000241 := "Not_Applicable" if na_r_iist_si_000241

status_r_iist_si_000241 := "Not_a_Finding" if {
	not na_r_iist_si_000241
	r_iist_si_000241
}

status_r_iist_si_000241 := "Open" if {
	not na_r_iist_si_000241
	not r_iist_si_000241
}

detail_r_iist_si_000241 := "IIST-SI-000241: Not_Applicable — WSUS or OCSP only" if na_r_iist_si_000241

detail_r_iist_si_000241 := "IIST-SI-000241: Not_a_Finding" if {
	not na_r_iist_si_000241
	r_iist_si_000241
}

detail_r_iist_si_000241 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000241", concat(", ", missing_r_iist_si_000241)]) if {
	not na_r_iist_si_000241
	count(missing_r_iist_si_000241) > 0
}

detail_r_iist_si_000241 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000241", concat(", ", untyped_r_iist_si_000241)]) if {
	not na_r_iist_si_000241
	count(missing_r_iist_si_000241) == 0
	count(untyped_r_iist_si_000241) > 0
}

detail_r_iist_si_000241 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000241", "every site must have an HTTPS binding (unless it talks only to a restricted load balancer / proxy); and input.attest.site_certificates_dow_pki must be true (every site certificate chains to the DoW PKI Root CA, a DoW-approved ECA or external partner)", concat(", ", bad_r_iist_si_000241)]) if {
	not na_r_iist_si_000241
	count(missing_r_iist_si_000241) == 0
	count(untyped_r_iist_si_000241) == 0
	not r_iist_si_000241
	count(bad_r_iist_si_000241) > 0
}

detail_r_iist_si_000241 := "IIST-SI-000241: check failed — every site must have an HTTPS binding (unless it talks only to a restricted load balancer / proxy); and input.attest.site_certificates_dow_pki must be true (every site certificate chains to the DoW PKI Root CA, a DoW-approved ECA or external partner)" if {
	not na_r_iist_si_000241
	count(missing_r_iist_si_000241) == 0
	count(untyped_r_iist_si_000241) == 0
	not r_iist_si_000241
	count(bad_r_iist_si_000241) == 0
}

finding_r_iist_si_000241 := {
	"vuln_id": "V-218767",
	"stig_id": "IIST-SI-000241",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 website must only accept client certificates issued by DoW PKI or DoW-approved PKI Certification Authorities (CAs).",
	"check_type": "machine+attestation",
	"status": status_r_iist_si_000241,
	"detail": detail_r_iist_si_000241,
}

# IIST-SI-000242 | V-218768 | CAT I | machine
missing_r_iist_si_000242 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "ssl_offloaded"], ["iis", "roles", "public_facing"], ["iis", "roles", "wsus"], ["iis", "roles", "sharepoint"], ["iis", "roles", "scep_ndes"], ["iis", "roles", "ocsp_crl_only"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000242 := [concat(".", p) | some p in [["iis", "roles", "ssl_offloaded"], ["iis", "roles", "public_facing"], ["iis", "roles", "wsus"], ["iis", "roles", "sharepoint"], ["iis", "roles", "scep_ndes"], ["iis", "roles", "ocsp_crl_only"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000242 if {
	count([p | some p in [["iis", "roles", "ssl_offloaded"], ["iis", "roles", "public_facing"], ["iis", "roles", "wsus"], ["iis", "roles", "sharepoint"], ["iis", "roles", "scep_ndes"], ["iis", "roles", "ocsp_crl_only"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000242) == 0
}

default r_iist_si_000242 := false

_ok_r_iist_si_000242(x) if {
	_has_flag(x.ssl_flags, "Ssl")
	_has_flag(x.ssl_flags, "SslRequireCert")
	_has_flag(x.ssl_flags, "Ssl128")
}

_ok_r_iist_si_000242(x) if {
	_has_flag(x.ssl_flags, "Ssl")
	_has_flag(x.ssl_flags, "Ssl128")
	_role("sso_client_certs_not_processed_locally")
}

bad_r_iist_si_000242 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000242(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000242 := []

r_iist_si_000242 if {
	count(missing_r_iist_si_000242) == 0
	count(untyped_r_iist_si_000242) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000242) == 0
}

default na_r_iist_si_000242 := false

na_r_iist_si_000242 if {
	selectors_ok_r_iist_si_000242
	_role("ssl_offloaded")
}

na_r_iist_si_000242 if {
	selectors_ok_r_iist_si_000242
	_role("public_facing")
}

na_r_iist_si_000242 if {
	selectors_ok_r_iist_si_000242
	_role("wsus")
}

na_r_iist_si_000242 if {
	selectors_ok_r_iist_si_000242
	_role("sharepoint")
}

na_r_iist_si_000242 if {
	selectors_ok_r_iist_si_000242
	_role("scep_ndes")
}

na_r_iist_si_000242 if {
	selectors_ok_r_iist_si_000242
	_role("ocsp_crl_only")
}

na_r_iist_si_000242 if {
	selectors_ok_r_iist_si_000242
	_role("oos")
}

status_r_iist_si_000242 := "Not_Applicable" if na_r_iist_si_000242

status_r_iist_si_000242 := "Not_a_Finding" if {
	not na_r_iist_si_000242
	r_iist_si_000242
}

status_r_iist_si_000242 := "Open" if {
	not na_r_iist_si_000242
	not r_iist_si_000242
}

detail_r_iist_si_000242 := "IIST-SI-000242: Not_Applicable — TLS at a load balancer / proxy, public facing, WSUS, SharePoint, SCEP/NDES, OCSP/CRL only or OOS" if na_r_iist_si_000242

detail_r_iist_si_000242 := "IIST-SI-000242: Not_a_Finding" if {
	not na_r_iist_si_000242
	r_iist_si_000242
}

detail_r_iist_si_000242 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000242", concat(", ", missing_r_iist_si_000242)]) if {
	not na_r_iist_si_000242
	count(missing_r_iist_si_000242) > 0
}

detail_r_iist_si_000242 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000242", concat(", ", untyped_r_iist_si_000242)]) if {
	not na_r_iist_si_000242
	count(missing_r_iist_si_000242) == 0
	count(untyped_r_iist_si_000242) > 0
}

detail_r_iist_si_000242 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000242", "sslFlags must include Ssl, SslRequireCert (\"Client Certificates Required\") and Ssl128 on every site", concat(", ", bad_r_iist_si_000242)]) if {
	not na_r_iist_si_000242
	count(missing_r_iist_si_000242) == 0
	count(untyped_r_iist_si_000242) == 0
	not r_iist_si_000242
	count(bad_r_iist_si_000242) > 0
}

detail_r_iist_si_000242 := "IIST-SI-000242: check failed — sslFlags must include Ssl, SslRequireCert (\"Client Certificates Required\") and Ssl128 on every site" if {
	not na_r_iist_si_000242
	count(missing_r_iist_si_000242) == 0
	count(untyped_r_iist_si_000242) == 0
	not r_iist_si_000242
	count(bad_r_iist_si_000242) == 0
}

finding_r_iist_si_000242 := {
	"vuln_id": "V-218768",
	"stig_id": "IIST-SI-000242",
	"severity": "CAT I",
	"rule_title": "The IIS 10.0 private website must employ cryptographic mechanisms (TLS) and require client certificates.",
	"check_type": "machine",
	"status": status_r_iist_si_000242,
	"detail": detail_r_iist_si_000242,
}

# IIST-SI-000244 | V-218769 | CAT II | machine
missing_r_iist_si_000244 := [concat(".", p) | some p in [["iis", "sites"]]; not _collected(p)]

default r_iist_si_000244 := false

_ok_r_iist_si_000244(x) if {
	x.asp_keep_session_id_secure == true
}

bad_r_iist_si_000244 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000244(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000244 := []

r_iist_si_000244 if {
	count(missing_r_iist_si_000244) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000244) == 0
}

default na_r_iist_si_000244 := false

status_r_iist_si_000244 := "Not_Applicable" if na_r_iist_si_000244

status_r_iist_si_000244 := "Not_a_Finding" if {
	not na_r_iist_si_000244
	r_iist_si_000244
}

status_r_iist_si_000244 := "Open" if {
	not na_r_iist_si_000244
	not r_iist_si_000244
}

detail_r_iist_si_000244 := "IIST-SI-000244: Not_Applicable — " if na_r_iist_si_000244

detail_r_iist_si_000244 := "IIST-SI-000244: Not_a_Finding" if {
	not na_r_iist_si_000244
	r_iist_si_000244
}

detail_r_iist_si_000244 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000244", concat(", ", missing_r_iist_si_000244)]) if {
	not na_r_iist_si_000244
	count(missing_r_iist_si_000244) > 0
}

detail_r_iist_si_000244 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000244", "system.webServer/asp session keepSessionIdSecure must be True on every site", concat(", ", bad_r_iist_si_000244)]) if {
	not na_r_iist_si_000244
	count(missing_r_iist_si_000244) == 0
	not r_iist_si_000244
	count(bad_r_iist_si_000244) > 0
}

detail_r_iist_si_000244 := "IIST-SI-000244: check failed — system.webServer/asp session keepSessionIdSecure must be True on every site" if {
	not na_r_iist_si_000244
	count(missing_r_iist_si_000244) == 0
	not r_iist_si_000244
	count(bad_r_iist_si_000244) == 0
}

finding_r_iist_si_000244 := {
	"vuln_id": "V-218769",
	"stig_id": "IIST-SI-000244",
	"severity": "CAT II",
	"rule_title": "IIS 10.0 website session IDs must be sent to the client using TLS.",
	"check_type": "machine",
	"status": status_r_iist_si_000244,
	"detail": detail_r_iist_si_000244,
}

# IIST-SI-000246 | V-218770 | CAT II | machine
missing_r_iist_si_000246 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "public_facing"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "ocsp_crl_only"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000246 := [concat(".", p) | some p in [["iis", "roles", "public_facing"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "ocsp_crl_only"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000246 if {
	count([p | some p in [["iis", "roles", "public_facing"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "ocsp_crl_only"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000246) == 0
}

default r_iist_si_000246 := false

_ok_r_iist_si_000246(x) if {
	x.http_cookies_require_ssl == true
	x.session_state.compression_enabled == false
}

bad_r_iist_si_000246 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000246(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000246 := []

r_iist_si_000246 if {
	count(missing_r_iist_si_000246) == 0
	count(untyped_r_iist_si_000246) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000246) == 0
}

default na_r_iist_si_000246 := false

na_r_iist_si_000246 if {
	selectors_ok_r_iist_si_000246
	_role("public_facing")
}

na_r_iist_si_000246 if {
	selectors_ok_r_iist_si_000246
	_role("sharepoint")
}

na_r_iist_si_000246 if {
	selectors_ok_r_iist_si_000246
	_role("wsus")
}

na_r_iist_si_000246 if {
	selectors_ok_r_iist_si_000246
	_role("ocsp_crl_only")
}

na_r_iist_si_000246 if {
	selectors_ok_r_iist_si_000246
	_role("oos")
}

status_r_iist_si_000246 := "Not_Applicable" if na_r_iist_si_000246

status_r_iist_si_000246 := "Not_a_Finding" if {
	not na_r_iist_si_000246
	r_iist_si_000246
}

status_r_iist_si_000246 := "Open" if {
	not na_r_iist_si_000246
	not r_iist_si_000246
}

detail_r_iist_si_000246 := "IIST-SI-000246: Not_Applicable — public server, SharePoint, WSUS, OCSP only or OOS" if na_r_iist_si_000246

detail_r_iist_si_000246 := "IIST-SI-000246: Not_a_Finding" if {
	not na_r_iist_si_000246
	r_iist_si_000246
}

detail_r_iist_si_000246 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000246", concat(", ", missing_r_iist_si_000246)]) if {
	not na_r_iist_si_000246
	count(missing_r_iist_si_000246) > 0
}

detail_r_iist_si_000246 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000246", concat(", ", untyped_r_iist_si_000246)]) if {
	not na_r_iist_si_000246
	count(missing_r_iist_si_000246) == 0
	count(untyped_r_iist_si_000246) > 0
}

detail_r_iist_si_000246 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000246", "httpCookies requireSSL True and sessionState compressionEnabled False on every site", concat(", ", bad_r_iist_si_000246)]) if {
	not na_r_iist_si_000246
	count(missing_r_iist_si_000246) == 0
	count(untyped_r_iist_si_000246) == 0
	not r_iist_si_000246
	count(bad_r_iist_si_000246) > 0
}

detail_r_iist_si_000246 := "IIST-SI-000246: check failed — httpCookies requireSSL True and sessionState compressionEnabled False on every site" if {
	not na_r_iist_si_000246
	count(missing_r_iist_si_000246) == 0
	count(untyped_r_iist_si_000246) == 0
	not r_iist_si_000246
	count(bad_r_iist_si_000246) == 0
}

finding_r_iist_si_000246 := {
	"vuln_id": "V-218770",
	"stig_id": "IIST-SI-000246",
	"severity": "CAT II",
	"rule_title": "Cookies exchanged between the IIS 10.0 website and the client must have cookie properties set to prohibit client-side scripts from reading the cookie data.",
	"check_type": "machine",
	"status": status_r_iist_si_000246,
	"detail": detail_r_iist_si_000246,
}

# IIST-SI-000251 | V-218771 | CAT II | machine
missing_r_iist_si_000251 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "roles", "sharepoint"], ["iis", "roles", "exchange_only"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000251 := [concat(".", p) | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "exchange_only"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000251 if {
	count([p | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "exchange_only"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000251) == 0
}

default r_iist_si_000251 := false

_ok_r_iist_si_000251(x) if {
	_nonempty(x.app_pool)
	_pool_counts[x.app_pool] == 1
}

bad_r_iist_si_000251 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000251(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000251 := []

r_iist_si_000251 if {
	count(missing_r_iist_si_000251) == 0
	count(untyped_r_iist_si_000251) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000251) == 0
}

default na_r_iist_si_000251 := false

na_r_iist_si_000251 if {
	selectors_ok_r_iist_si_000251
	_role("sharepoint")
}

na_r_iist_si_000251 if {
	selectors_ok_r_iist_si_000251
	_role("exchange_only")
}

na_r_iist_si_000251 if {
	selectors_ok_r_iist_si_000251
	_role("oos")
}

status_r_iist_si_000251 := "Not_Applicable" if na_r_iist_si_000251

status_r_iist_si_000251 := "Not_a_Finding" if {
	not na_r_iist_si_000251
	r_iist_si_000251
}

status_r_iist_si_000251 := "Open" if {
	not na_r_iist_si_000251
	not r_iist_si_000251
}

detail_r_iist_si_000251 := "IIST-SI-000251: Not_Applicable — SharePoint, Exchange only or OOS" if na_r_iist_si_000251

detail_r_iist_si_000251 := "IIST-SI-000251: Not_a_Finding" if {
	not na_r_iist_si_000251
	r_iist_si_000251
}

detail_r_iist_si_000251 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000251", concat(", ", missing_r_iist_si_000251)]) if {
	not na_r_iist_si_000251
	count(missing_r_iist_si_000251) > 0
}

detail_r_iist_si_000251 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000251", concat(", ", untyped_r_iist_si_000251)]) if {
	not na_r_iist_si_000251
	count(missing_r_iist_si_000251) == 0
	count(untyped_r_iist_si_000251) > 0
}

detail_r_iist_si_000251 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000251", "no application pool may be used by more than one site", concat(", ", bad_r_iist_si_000251)]) if {
	not na_r_iist_si_000251
	count(missing_r_iist_si_000251) == 0
	count(untyped_r_iist_si_000251) == 0
	not r_iist_si_000251
	count(bad_r_iist_si_000251) > 0
}

detail_r_iist_si_000251 := "IIST-SI-000251: check failed — no application pool may be used by more than one site" if {
	not na_r_iist_si_000251
	count(missing_r_iist_si_000251) == 0
	count(untyped_r_iist_si_000251) == 0
	not r_iist_si_000251
	count(bad_r_iist_si_000251) == 0
}

finding_r_iist_si_000251 := {
	"vuln_id": "V-218771",
	"stig_id": "IIST-SI-000251",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 website must have a unique application pool.",
	"check_type": "machine",
	"status": status_r_iist_si_000251,
	"detail": detail_r_iist_si_000251,
}

# IIST-SI-000252 | V-218772 | CAT II | machine+attestation
missing_r_iist_si_000252 := [concat(".", p) | some p in [["iis", "app_pools"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "exchange_only"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000252 := [concat(".", p) | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "exchange_only"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000252 if {
	count([p | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "exchange_only"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000252) == 0
}

default r_iist_si_000252 := false

_ok_r_iist_si_000252(x) if {
	_num(x.request_limit) != 0
}

_ok_r_iist_si_000252(_) if {
	input.attest.request_limit_zero_approved == true
}

bad_r_iist_si_000252 := [_name(x) | some x in input.iis.app_pools; not _ok_r_iist_si_000252(x)] if is_array(input.iis.app_pools)

default bad_r_iist_si_000252 := []

r_iist_si_000252 if {
	count(missing_r_iist_si_000252) == 0
	count(untyped_r_iist_si_000252) == 0
	is_array(input.iis.app_pools)
	count(input.iis.app_pools) > 0
	count(bad_r_iist_si_000252) == 0
}

default na_r_iist_si_000252 := false

na_r_iist_si_000252 if {
	selectors_ok_r_iist_si_000252
	_role("sharepoint")
}

na_r_iist_si_000252 if {
	selectors_ok_r_iist_si_000252
	_role("wsus")
}

na_r_iist_si_000252 if {
	selectors_ok_r_iist_si_000252
	_role("exchange_only")
}

na_r_iist_si_000252 if {
	selectors_ok_r_iist_si_000252
	_role("oos")
}

status_r_iist_si_000252 := "Not_Applicable" if na_r_iist_si_000252

status_r_iist_si_000252 := "Not_a_Finding" if {
	not na_r_iist_si_000252
	r_iist_si_000252
}

status_r_iist_si_000252 := "Open" if {
	not na_r_iist_si_000252
	not r_iist_si_000252
}

detail_r_iist_si_000252 := "IIST-SI-000252: Not_Applicable — SharePoint, WSUS, Exchange only or OOS" if na_r_iist_si_000252

detail_r_iist_si_000252 := "IIST-SI-000252: Not_a_Finding" if {
	not na_r_iist_si_000252
	r_iist_si_000252
}

detail_r_iist_si_000252 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000252", concat(", ", missing_r_iist_si_000252)]) if {
	not na_r_iist_si_000252
	count(missing_r_iist_si_000252) > 0
}

detail_r_iist_si_000252 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000252", concat(", ", untyped_r_iist_si_000252)]) if {
	not na_r_iist_si_000252
	count(missing_r_iist_si_000252) == 0
	count(untyped_r_iist_si_000252) > 0
}

detail_r_iist_si_000252 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000252", "every application pool \"Request Limit\" must be other than 0 (or input.attest.request_limit_zero_approved: a Request Limit of 0 is required, documented and approved by the ISSO)", concat(", ", bad_r_iist_si_000252)]) if {
	not na_r_iist_si_000252
	count(missing_r_iist_si_000252) == 0
	count(untyped_r_iist_si_000252) == 0
	not r_iist_si_000252
	count(bad_r_iist_si_000252) > 0
}

detail_r_iist_si_000252 := "IIST-SI-000252: check failed — every application pool \"Request Limit\" must be other than 0 (or input.attest.request_limit_zero_approved: a Request Limit of 0 is required, documented and approved by the ISSO)" if {
	not na_r_iist_si_000252
	count(missing_r_iist_si_000252) == 0
	count(untyped_r_iist_si_000252) == 0
	not r_iist_si_000252
	count(bad_r_iist_si_000252) == 0
}

finding_r_iist_si_000252 := {
	"vuln_id": "V-218772",
	"stig_id": "IIST-SI-000252",
	"severity": "CAT II",
	"rule_title": "The maximum number of requests an application pool can process for each IIS 10.0 website must be explicitly set.",
	"check_type": "machine+attestation",
	"status": status_r_iist_si_000252,
	"detail": detail_r_iist_si_000252,
}

# IIST-SI-000255 | V-218775 | CAT II | machine
missing_r_iist_si_000255 := [concat(".", p) | some p in [["iis", "app_pools"], ["iis", "roles", "sharepoint"], ["iis", "roles", "exchange_only"], ["iis", "roles", "wsus"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000255 := [concat(".", p) | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "exchange_only"], ["iis", "roles", "wsus"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000255 if {
	count([p | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "exchange_only"], ["iis", "roles", "wsus"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000255) == 0
}

default r_iist_si_000255 := false

_ok_r_iist_si_000255(x) if {
	count(x.recycling_conditions) > 0
	count(x.recycling_log_events) > 0
}

bad_r_iist_si_000255 := [_name(x) | some x in input.iis.app_pools; not _ok_r_iist_si_000255(x)] if is_array(input.iis.app_pools)

default bad_r_iist_si_000255 := []

r_iist_si_000255 if {
	count(missing_r_iist_si_000255) == 0
	count(untyped_r_iist_si_000255) == 0
	is_array(input.iis.app_pools)
	count(input.iis.app_pools) > 0
	count(bad_r_iist_si_000255) == 0
}

default na_r_iist_si_000255 := false

na_r_iist_si_000255 if {
	selectors_ok_r_iist_si_000255
	_role("sharepoint")
}

na_r_iist_si_000255 if {
	selectors_ok_r_iist_si_000255
	_role("exchange_only")
}

na_r_iist_si_000255 if {
	selectors_ok_r_iist_si_000255
	_role("wsus")
}

na_r_iist_si_000255 if {
	selectors_ok_r_iist_si_000255
	_role("oos")
}

status_r_iist_si_000255 := "Not_Applicable" if na_r_iist_si_000255

status_r_iist_si_000255 := "Not_a_Finding" if {
	not na_r_iist_si_000255
	r_iist_si_000255
}

status_r_iist_si_000255 := "Open" if {
	not na_r_iist_si_000255
	not r_iist_si_000255
}

detail_r_iist_si_000255 := "IIST-SI-000255: Not_Applicable — SharePoint, Exchange only, WSUS or OOS" if na_r_iist_si_000255

detail_r_iist_si_000255 := "IIST-SI-000255: Not_a_Finding" if {
	not na_r_iist_si_000255
	r_iist_si_000255
}

detail_r_iist_si_000255 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000255", concat(", ", missing_r_iist_si_000255)]) if {
	not na_r_iist_si_000255
	count(missing_r_iist_si_000255) > 0
}

detail_r_iist_si_000255 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000255", concat(", ", untyped_r_iist_si_000255)]) if {
	not na_r_iist_si_000255
	count(missing_r_iist_si_000255) == 0
	count(untyped_r_iist_si_000255) > 0
}

detail_r_iist_si_000255 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000255", "every application pool must have at least one recycling condition and recycling events logged", concat(", ", bad_r_iist_si_000255)]) if {
	not na_r_iist_si_000255
	count(missing_r_iist_si_000255) == 0
	count(untyped_r_iist_si_000255) == 0
	not r_iist_si_000255
	count(bad_r_iist_si_000255) > 0
}

detail_r_iist_si_000255 := "IIST-SI-000255: check failed — every application pool must have at least one recycling condition and recycling events logged" if {
	not na_r_iist_si_000255
	count(missing_r_iist_si_000255) == 0
	count(untyped_r_iist_si_000255) == 0
	not r_iist_si_000255
	count(bad_r_iist_si_000255) == 0
}

finding_r_iist_si_000255 := {
	"vuln_id": "V-218775",
	"stig_id": "IIST-SI-000255",
	"severity": "CAT II",
	"rule_title": "The application pool for each IIS 10.0 website must have a recycle time explicitly set.",
	"check_type": "machine",
	"status": status_r_iist_si_000255,
	"detail": detail_r_iist_si_000255,
}

# IIST-SI-000258 | V-218777 | CAT II | machine
missing_r_iist_si_000258 := [concat(".", p) | some p in [["iis", "app_pools"], ["iis", "roles", "sharepoint"], ["iis", "roles", "exchange_only"], ["iis", "roles", "oos"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000258 := [concat(".", p) | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "exchange_only"], ["iis", "roles", "oos"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000258 if {
	count([p | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "exchange_only"], ["iis", "roles", "oos"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000258) == 0
}

default r_iist_si_000258 := false

_ok_r_iist_si_000258(x) if {
	x.rapid_fail_enabled == true
}

bad_r_iist_si_000258 := [_name(x) | some x in input.iis.app_pools; not _ok_r_iist_si_000258(x)] if is_array(input.iis.app_pools)

default bad_r_iist_si_000258 := []

r_iist_si_000258 if {
	count(missing_r_iist_si_000258) == 0
	count(untyped_r_iist_si_000258) == 0
	is_array(input.iis.app_pools)
	count(input.iis.app_pools) > 0
	count(bad_r_iist_si_000258) == 0
}

default na_r_iist_si_000258 := false

na_r_iist_si_000258 if {
	selectors_ok_r_iist_si_000258
	_role("sharepoint")
}

na_r_iist_si_000258 if {
	selectors_ok_r_iist_si_000258
	_role("exchange_only")
}

na_r_iist_si_000258 if {
	selectors_ok_r_iist_si_000258
	_role("oos")
}

status_r_iist_si_000258 := "Not_Applicable" if na_r_iist_si_000258

status_r_iist_si_000258 := "Not_a_Finding" if {
	not na_r_iist_si_000258
	r_iist_si_000258
}

status_r_iist_si_000258 := "Open" if {
	not na_r_iist_si_000258
	not r_iist_si_000258
}

detail_r_iist_si_000258 := "IIST-SI-000258: Not_Applicable — SharePoint, Exchange only or OOS" if na_r_iist_si_000258

detail_r_iist_si_000258 := "IIST-SI-000258: Not_a_Finding" if {
	not na_r_iist_si_000258
	r_iist_si_000258
}

detail_r_iist_si_000258 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000258", concat(", ", missing_r_iist_si_000258)]) if {
	not na_r_iist_si_000258
	count(missing_r_iist_si_000258) > 0
}

detail_r_iist_si_000258 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000258", concat(", ", untyped_r_iist_si_000258)]) if {
	not na_r_iist_si_000258
	count(missing_r_iist_si_000258) == 0
	count(untyped_r_iist_si_000258) > 0
}

detail_r_iist_si_000258 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000258", "every application pool \"Rapid Fail Protection: Enabled\" must be True", concat(", ", bad_r_iist_si_000258)]) if {
	not na_r_iist_si_000258
	count(missing_r_iist_si_000258) == 0
	count(untyped_r_iist_si_000258) == 0
	not r_iist_si_000258
	count(bad_r_iist_si_000258) > 0
}

detail_r_iist_si_000258 := "IIST-SI-000258: check failed — every application pool \"Rapid Fail Protection: Enabled\" must be True" if {
	not na_r_iist_si_000258
	count(missing_r_iist_si_000258) == 0
	count(untyped_r_iist_si_000258) == 0
	not r_iist_si_000258
	count(bad_r_iist_si_000258) == 0
}

finding_r_iist_si_000258 := {
	"vuln_id": "V-218777",
	"stig_id": "IIST-SI-000258",
	"severity": "CAT II",
	"rule_title": "The application pools rapid fail protection for each IIS 10.0 website must be enabled.",
	"check_type": "machine",
	"status": status_r_iist_si_000258,
	"detail": detail_r_iist_si_000258,
}

# IIST-SI-000259 | V-218778 | CAT II | machine
missing_r_iist_si_000259 := [concat(".", p) | some p in [["iis", "app_pools"], ["iis", "roles", "sharepoint"], ["iis", "roles", "oos"], ["iis", "roles", "exchange_only"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000259 := [concat(".", p) | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "oos"], ["iis", "roles", "exchange_only"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000259 if {
	count([p | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "oos"], ["iis", "roles", "exchange_only"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000259) == 0
}

default r_iist_si_000259 := false

_ok_r_iist_si_000259(x) if {
	m := _timespan_min(x.rapid_fail_interval)
	m > 0
	m <= 5
}

bad_r_iist_si_000259 := [_name(x) | some x in input.iis.app_pools; not _ok_r_iist_si_000259(x)] if is_array(input.iis.app_pools)

default bad_r_iist_si_000259 := []

r_iist_si_000259 if {
	count(missing_r_iist_si_000259) == 0
	count(untyped_r_iist_si_000259) == 0
	is_array(input.iis.app_pools)
	count(input.iis.app_pools) > 0
	count(bad_r_iist_si_000259) == 0
}

default na_r_iist_si_000259 := false

na_r_iist_si_000259 if {
	selectors_ok_r_iist_si_000259
	_role("sharepoint")
}

na_r_iist_si_000259 if {
	selectors_ok_r_iist_si_000259
	_role("oos")
}

na_r_iist_si_000259 if {
	selectors_ok_r_iist_si_000259
	_role("exchange_only")
}

status_r_iist_si_000259 := "Not_Applicable" if na_r_iist_si_000259

status_r_iist_si_000259 := "Not_a_Finding" if {
	not na_r_iist_si_000259
	r_iist_si_000259
}

status_r_iist_si_000259 := "Open" if {
	not na_r_iist_si_000259
	not r_iist_si_000259
}

detail_r_iist_si_000259 := "IIST-SI-000259: Not_Applicable — SharePoint, OOS or Exchange only" if na_r_iist_si_000259

detail_r_iist_si_000259 := "IIST-SI-000259: Not_a_Finding" if {
	not na_r_iist_si_000259
	r_iist_si_000259
}

detail_r_iist_si_000259 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000259", concat(", ", missing_r_iist_si_000259)]) if {
	not na_r_iist_si_000259
	count(missing_r_iist_si_000259) > 0
}

detail_r_iist_si_000259 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000259", concat(", ", untyped_r_iist_si_000259)]) if {
	not na_r_iist_si_000259
	count(missing_r_iist_si_000259) == 0
	count(untyped_r_iist_si_000259) > 0
}

detail_r_iist_si_000259 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000259", "every application pool \"Failure Interval\" must be 5 minutes or less", concat(", ", bad_r_iist_si_000259)]) if {
	not na_r_iist_si_000259
	count(missing_r_iist_si_000259) == 0
	count(untyped_r_iist_si_000259) == 0
	not r_iist_si_000259
	count(bad_r_iist_si_000259) > 0
}

detail_r_iist_si_000259 := "IIST-SI-000259: check failed — every application pool \"Failure Interval\" must be 5 minutes or less" if {
	not na_r_iist_si_000259
	count(missing_r_iist_si_000259) == 0
	count(untyped_r_iist_si_000259) == 0
	not r_iist_si_000259
	count(bad_r_iist_si_000259) == 0
}

finding_r_iist_si_000259 := {
	"vuln_id": "V-218778",
	"stig_id": "IIST-SI-000259",
	"severity": "CAT II",
	"rule_title": "The application pools rapid fail protection settings for each IIS 10.0 website must be managed.",
	"check_type": "machine",
	"status": status_r_iist_si_000259,
	"detail": detail_r_iist_si_000259,
}

# IIST-SI-000261 | V-218779 | CAT II | attestation
missing_r_iist_si_000261 := [concat(".", p) | some p in [["iis", "roles", "uses_cgi"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000261 := [concat(".", p) | some p in [["iis", "roles", "uses_cgi"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000261 if {
	count([p | some p in [["iis", "roles", "uses_cgi"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000261) == 0
}

default r_iist_si_000261 := false

r_iist_si_000261 if {
	count(missing_r_iist_si_000261) == 0
	count(untyped_r_iist_si_000261) == 0
	input.attest.cgi_scripts_in_designated_folders == true
}

default na_r_iist_si_000261 := false

na_r_iist_si_000261 if {
	selectors_ok_r_iist_si_000261
	input.iis.roles.uses_cgi == false
}

status_r_iist_si_000261 := "Not_Applicable" if na_r_iist_si_000261

status_r_iist_si_000261 := "Not_a_Finding" if {
	not na_r_iist_si_000261
	r_iist_si_000261
}

status_r_iist_si_000261 := "Open" if {
	not na_r_iist_si_000261
	not r_iist_si_000261
}

detail_r_iist_si_000261 := "IIST-SI-000261: Not_Applicable — the website does not use CGI" if na_r_iist_si_000261

detail_r_iist_si_000261 := "IIST-SI-000261: Not_a_Finding" if {
	not na_r_iist_si_000261
	r_iist_si_000261
}

detail_r_iist_si_000261 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000261", concat(", ", missing_r_iist_si_000261)]) if {
	not na_r_iist_si_000261
	count(missing_r_iist_si_000261) > 0
}

detail_r_iist_si_000261 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000261", concat(", ", untyped_r_iist_si_000261)]) if {
	not na_r_iist_si_000261
	count(missing_r_iist_si_000261) == 0
	count(untyped_r_iist_si_000261) > 0
}

detail_r_iist_si_000261 := "IIST-SI-000261: not attested — input.attest.cgi_scripts_in_designated_folders must be true (interactive scripts are segregated from web content in unique designated folders)" if {
	not na_r_iist_si_000261
	count(missing_r_iist_si_000261) == 0
	count(untyped_r_iist_si_000261) == 0
	not r_iist_si_000261
}

finding_r_iist_si_000261 := {
	"vuln_id": "V-218779",
	"stig_id": "IIST-SI-000261",
	"severity": "CAT II",
	"rule_title": "Interactive scripts on the IIS 10.0 web server must be located in unique and designated folders.",
	"check_type": "attestation",
	"status": status_r_iist_si_000261,
	"detail": detail_r_iist_si_000261,
}

# IIST-SI-000262 | V-218780 | CAT II | attestation
missing_r_iist_si_000262 := [concat(".", p) | some p in [["iis", "roles", "uses_cgi"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000262 := [concat(".", p) | some p in [["iis", "roles", "uses_cgi"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000262 if {
	count([p | some p in [["iis", "roles", "uses_cgi"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000262) == 0
}

default r_iist_si_000262 := false

r_iist_si_000262 if {
	count(missing_r_iist_si_000262) == 0
	count(untyped_r_iist_si_000262) == 0
	input.attest.cgi_scripts_restrictive_acl == true
}

default na_r_iist_si_000262 := false

na_r_iist_si_000262 if {
	selectors_ok_r_iist_si_000262
	input.iis.roles.uses_cgi == false
}

status_r_iist_si_000262 := "Not_Applicable" if na_r_iist_si_000262

status_r_iist_si_000262 := "Not_a_Finding" if {
	not na_r_iist_si_000262
	r_iist_si_000262
}

status_r_iist_si_000262 := "Open" if {
	not na_r_iist_si_000262
	not r_iist_si_000262
}

detail_r_iist_si_000262 := "IIST-SI-000262: Not_Applicable — the website does not use CGI" if na_r_iist_si_000262

detail_r_iist_si_000262 := "IIST-SI-000262: Not_a_Finding" if {
	not na_r_iist_si_000262
	r_iist_si_000262
}

detail_r_iist_si_000262 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000262", concat(", ", missing_r_iist_si_000262)]) if {
	not na_r_iist_si_000262
	count(missing_r_iist_si_000262) > 0
}

detail_r_iist_si_000262 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000262", concat(", ", untyped_r_iist_si_000262)]) if {
	not na_r_iist_si_000262
	count(missing_r_iist_si_000262) == 0
	count(untyped_r_iist_si_000262) > 0
}

detail_r_iist_si_000262 := "IIST-SI-000262: not attested — input.attest.cgi_scripts_restrictive_acl must be true (CGI script permissions are no less restrictive than the list in the check)" if {
	not na_r_iist_si_000262
	count(missing_r_iist_si_000262) == 0
	count(untyped_r_iist_si_000262) == 0
	not r_iist_si_000262
}

finding_r_iist_si_000262 := {
	"vuln_id": "V-218780",
	"stig_id": "IIST-SI-000262",
	"severity": "CAT II",
	"rule_title": "Interactive scripts on the IIS 10.0 web server must have restrictive access controls.",
	"check_type": "attestation",
	"status": status_r_iist_si_000262,
	"detail": detail_r_iist_si_000262,
}

# IIST-SI-000263 | V-218781 | CAT II | attestation
missing_r_iist_si_000263 := [concat(".", p) | some p in [["iis", "roles", "uses_cgi"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000263 := [concat(".", p) | some p in [["iis", "roles", "uses_cgi"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000263 if {
	count([p | some p in [["iis", "roles", "uses_cgi"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000263) == 0
}

default r_iist_si_000263 := false

r_iist_si_000263 if {
	count(missing_r_iist_si_000263) == 0
	count(untyped_r_iist_si_000263) == 0
	input.attest.no_backup_scripts == true
}

default na_r_iist_si_000263 := false

na_r_iist_si_000263 if {
	selectors_ok_r_iist_si_000263
	input.iis.roles.uses_cgi == false
}

status_r_iist_si_000263 := "Not_Applicable" if na_r_iist_si_000263

status_r_iist_si_000263 := "Not_a_Finding" if {
	not na_r_iist_si_000263
	r_iist_si_000263
}

status_r_iist_si_000263 := "Open" if {
	not na_r_iist_si_000263
	not r_iist_si_000263
}

detail_r_iist_si_000263 := "IIST-SI-000263: Not_Applicable — the website does not use CGI" if na_r_iist_si_000263

detail_r_iist_si_000263 := "IIST-SI-000263: Not_a_Finding" if {
	not na_r_iist_si_000263
	r_iist_si_000263
}

detail_r_iist_si_000263 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000263", concat(", ", missing_r_iist_si_000263)]) if {
	not na_r_iist_si_000263
	count(missing_r_iist_si_000263) > 0
}

detail_r_iist_si_000263 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000263", concat(", ", untyped_r_iist_si_000263)]) if {
	not na_r_iist_si_000263
	count(missing_r_iist_si_000263) == 0
	count(untyped_r_iist_si_000263) > 0
}

detail_r_iist_si_000263 := "IIST-SI-000263: not attested — input.attest.no_backup_scripts must be true (no *.bak, *.old, *.temp, *.tmp, *.backup or copy-of files are in the site content)" if {
	not na_r_iist_si_000263
	count(missing_r_iist_si_000263) == 0
	count(untyped_r_iist_si_000263) == 0
	not r_iist_si_000263
}

finding_r_iist_si_000263 := {
	"vuln_id": "V-218781",
	"stig_id": "IIST-SI-000263",
	"severity": "CAT II",
	"rule_title": "Backup interactive scripts on the IIS 10.0 server must be removed.",
	"check_type": "attestation",
	"status": status_r_iist_si_000263,
	"detail": detail_r_iist_si_000263,
}

# IIST-SI-000264 | V-218782 | CAT II | attestation
missing_r_iist_si_000264 := [concat(".", p) | some p in [["iis", "roles", "public_facing"], ["iis", "roles", "wsus"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000264 := [concat(".", p) | some p in [["iis", "roles", "public_facing"], ["iis", "roles", "wsus"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000264 if {
	count([p | some p in [["iis", "roles", "public_facing"], ["iis", "roles", "wsus"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000264) == 0
}

default r_iist_si_000264 := false

r_iist_si_000264 if {
	count(missing_r_iist_si_000264) == 0
	count(untyped_r_iist_si_000264) == 0
	input.attest.dow_banner_displayed == true
}

default na_r_iist_si_000264 := false

na_r_iist_si_000264 if {
	selectors_ok_r_iist_si_000264
	_role("public_facing")
}

na_r_iist_si_000264 if {
	selectors_ok_r_iist_si_000264
	_role("wsus")
}

status_r_iist_si_000264 := "Not_Applicable" if na_r_iist_si_000264

status_r_iist_si_000264 := "Not_a_Finding" if {
	not na_r_iist_si_000264
	r_iist_si_000264
}

status_r_iist_si_000264 := "Open" if {
	not na_r_iist_si_000264
	not r_iist_si_000264
}

detail_r_iist_si_000264 := "IIST-SI-000264: Not_Applicable — not a private DoW website, or WSUS" if na_r_iist_si_000264

detail_r_iist_si_000264 := "IIST-SI-000264: Not_a_Finding" if {
	not na_r_iist_si_000264
	r_iist_si_000264
}

detail_r_iist_si_000264 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000264", concat(", ", missing_r_iist_si_000264)]) if {
	not na_r_iist_si_000264
	count(missing_r_iist_si_000264) > 0
}

detail_r_iist_si_000264 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000264", concat(", ", untyped_r_iist_si_000264)]) if {
	not na_r_iist_si_000264
	count(missing_r_iist_si_000264) == 0
	count(untyped_r_iist_si_000264) > 0
}

detail_r_iist_si_000264 := "IIST-SI-000264: not attested — input.attest.dow_banner_displayed must be true (the access-controlled private website displays the DoW banner (or the short form) before entry)" if {
	not na_r_iist_si_000264
	count(missing_r_iist_si_000264) == 0
	count(untyped_r_iist_si_000264) == 0
	not r_iist_si_000264
}

finding_r_iist_si_000264 := {
	"vuln_id": "V-218782",
	"stig_id": "IIST-SI-000264",
	"severity": "CAT II",
	"rule_title": "The required DoW banner page must be displayed to authenticated users accessing a DoW private website.",
	"check_type": "attestation",
	"status": status_r_iist_si_000264,
	"detail": detail_r_iist_si_000264,
}

# IIST-SI-000270 | V-278953 | CAT II | machine+attestation
missing_r_iist_si_000270 := [concat(".", p) | some p in [["registry", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters", "DisableServerHeader"], ["iis", "roles", "wsus"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_si_000270 := [concat(".", p) | some p in [["iis", "roles", "wsus"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_si_000270 if {
	count([p | some p in [["iis", "roles", "wsus"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_si_000270) == 0
}

default r_iist_si_000270 := false

r_iist_si_000270 if {
	count(missing_r_iist_si_000270) == 0
	count(untyped_r_iist_si_000270) == 0
	_num(input.registry["HKLM\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters"].DisableServerHeader) in {1, 2}
}

r_iist_si_000270 if {
	count(missing_r_iist_si_000270) == 0
	count(untyped_r_iist_si_000270) == 0
	input.attest.server_header_removed_other_means == true
}

default na_r_iist_si_000270 := false

na_r_iist_si_000270 if {
	selectors_ok_r_iist_si_000270
	_role("wsus")
}

status_r_iist_si_000270 := "Not_Applicable" if na_r_iist_si_000270

status_r_iist_si_000270 := "Not_a_Finding" if {
	not na_r_iist_si_000270
	r_iist_si_000270
}

status_r_iist_si_000270 := "Open" if {
	not na_r_iist_si_000270
	not r_iist_si_000270
}

detail_r_iist_si_000270 := "IIST-SI-000270: Not_Applicable — the server hosts WSUS" if na_r_iist_si_000270

detail_r_iist_si_000270 := "IIST-SI-000270: Not_a_Finding" if {
	not na_r_iist_si_000270
	r_iist_si_000270
}

detail_r_iist_si_000270 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000270", concat(", ", missing_r_iist_si_000270)]) if {
	not na_r_iist_si_000270
	count(missing_r_iist_si_000270) > 0
}

detail_r_iist_si_000270 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SI-000270", concat(", ", untyped_r_iist_si_000270)]) if {
	not na_r_iist_si_000270
	count(missing_r_iist_si_000270) == 0
	count(untyped_r_iist_si_000270) > 0
}

detail_r_iist_si_000270 := "IIST-SI-000270: check failed — HTTP\\Parameters DisableServerHeader must be 1 or 2 (or input.attest.server_header_removed_other_means: the SA shows the Server version is removed by other means (e.g. an outbound rewrite rule))" if {
	not na_r_iist_si_000270
	count(missing_r_iist_si_000270) == 0
	count(untyped_r_iist_si_000270) == 0
	not r_iist_si_000270
}

finding_r_iist_si_000270 := {
	"vuln_id": "V-278953",
	"stig_id": "IIST-SI-000270",
	"severity": "CAT II",
	"rule_title": "HTTPAPI Server version must be removed from the HTTP Response Header information.",
	"check_type": "machine+attestation",
	"status": status_r_iist_si_000270,
	"detail": detail_r_iist_si_000270,
}

# IIST-SI-000275 | V-283673 | CAT II | machine
missing_r_iist_si_000275 := [concat(".", p) | some p in [["iis", "sites"], ["iis", "designations", "web_admin_groups"]]; not _collected(p)]

default r_iist_si_000275 := false

_ok_r_iist_si_000275(x) if {
	_log_dir_ok(x)
}

bad_r_iist_si_000275 := [_name(x) | some x in input.iis.sites; not _ok_r_iist_si_000275(x)] if is_array(input.iis.sites)

default bad_r_iist_si_000275 := []

r_iist_si_000275 if {
	count(missing_r_iist_si_000275) == 0
	is_array(input.iis.sites)
	count(input.iis.sites) > 0
	count(bad_r_iist_si_000275) == 0
}

default na_r_iist_si_000275 := false

status_r_iist_si_000275 := "Not_Applicable" if na_r_iist_si_000275

status_r_iist_si_000275 := "Not_a_Finding" if {
	not na_r_iist_si_000275
	r_iist_si_000275
}

status_r_iist_si_000275 := "Open" if {
	not na_r_iist_si_000275
	not r_iist_si_000275
}

detail_r_iist_si_000275 := "IIST-SI-000275: Not_Applicable — " if na_r_iist_si_000275

detail_r_iist_si_000275 := "IIST-SI-000275: Not_a_Finding" if {
	not na_r_iist_si_000275
	r_iist_si_000275
}

detail_r_iist_si_000275 := sprintf("%s: evidence missing — %s not collected", ["IIST-SI-000275", concat(", ", missing_r_iist_si_000275)]) if {
	not na_r_iist_si_000275
	count(missing_r_iist_si_000275) > 0
}

detail_r_iist_si_000275 := sprintf("%s: check failed — %s; failing: %s", ["IIST-SI-000275", "every site's log directory may grant access only to SYSTEM, Administrators and approved web administrator groups", concat(", ", bad_r_iist_si_000275)]) if {
	not na_r_iist_si_000275
	count(missing_r_iist_si_000275) == 0
	not r_iist_si_000275
	count(bad_r_iist_si_000275) > 0
}

detail_r_iist_si_000275 := "IIST-SI-000275: check failed — every site's log directory may grant access only to SYSTEM, Administrators and approved web administrator groups" if {
	not na_r_iist_si_000275
	count(missing_r_iist_si_000275) == 0
	not r_iist_si_000275
	count(bad_r_iist_si_000275) == 0
}

finding_r_iist_si_000275 := {
	"vuln_id": "V-283673",
	"stig_id": "IIST-SI-000275",
	"severity": "CAT II",
	"rule_title": "The log information from the IIS 10.0 website must be protected from unauthorized modification or deletion.",
	"check_type": "machine",
	"status": status_r_iist_si_000275,
	"detail": detail_r_iist_si_000275,
}

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "iis.app_pools[]" if {
	some v1 in input.iis.app_pools
	not type_name(v1) in {"object"}
}

_unreadable contains "iis.app_pools[].name" if {
	some v1 in input.iis.app_pools
	v := v1.name
	not type_name(v) in {"string"}
}

_unreadable contains "iis.app_pools[].name" if {
	some v1 in input.iis.app_pools
	not "name" in object.keys(v1)
}

_unreadable contains "iis.app_pools[].recycling_conditions" if {
	some v1 in input.iis.app_pools
	v := v1.recycling_conditions
	not type_name(v) in {"array"}
}

_unreadable contains "iis.app_pools[].recycling_conditions[]" if {
	some v1 in input.iis.app_pools
	some v2 in v1.recycling_conditions
	not type_name(v2) in {"string"}
}

_unreadable contains "iis.app_pools[].recycling_conditions[]" if {
	some v1 in input.iis.app_pools
	some v2 in v1.recycling_conditions
	trim_space(v2) == ""
}

_unreadable contains "iis.app_pools[].recycling_conditions[]" if {
	some v1 in input.iis.app_pools
	count(v1.recycling_conditions) > 0
	every x in v1.recycling_conditions {
		is_string(x)
		trim_space(x) == ""
	}
}

_unreadable contains "iis.app_pools[].recycling_log_events" if {
	some v1 in input.iis.app_pools
	v := v1.recycling_log_events
	not type_name(v) in {"array"}
}

_unreadable contains "iis.app_pools[].recycling_log_events[]" if {
	some v1 in input.iis.app_pools
	some v2 in v1.recycling_log_events
	not type_name(v2) in {"string"}
}

_unreadable contains "iis.app_pools[].recycling_log_events[]" if {
	some v1 in input.iis.app_pools
	some v2 in v1.recycling_log_events
	trim_space(v2) == ""
}

_unreadable contains "iis.app_pools[].recycling_log_events[]" if {
	some v1 in input.iis.app_pools
	count(v1.recycling_log_events) > 0
	every x in v1.recycling_log_events {
		is_string(x)
		trim_space(x) == ""
	}
}

_unreadable contains "iis.designations.script_blacklist[]" if {
	some v1 in input.iis.designations.script_blacklist
	not type_name(v1) in {"string"}
}

_unreadable contains "iis.designations.script_blacklist[]" if {
	some v1 in input.iis.designations.script_blacklist
	trim_space(v1) == ""
}

_unreadable contains "iis.designations.web_admin_groups" if {
	v := input.iis.designations.web_admin_groups
	not type_name(v) in {"array"}
}

_unreadable contains "iis.designations.web_admin_groups[]" if {
	some v1 in input.iis.designations.web_admin_groups
	not type_name(v1) in {"string"}
}

_unreadable contains "iis.designations.web_admin_groups[]" if {
	some v1 in input.iis.designations.web_admin_groups
	trim_space(v1) == ""
}

_unreadable contains "iis.features" if {
	v := input.iis.features
	not type_name(v) in {"array"}
}

_unreadable contains "iis.features[]" if {
	some v1 in input.iis.features
	not type_name(v1) in {"string"}
}

_unreadable contains "iis.features[]" if {
	some v1 in input.iis.features
	trim_space(v1) == ""
}

_unreadable contains "iis.roles" if {
	v := input.iis.roles
	not type_name(v) in {"object"}
}

_unreadable contains "iis.roles.ssl_offloaded" if {
	v := input.iis.roles.ssl_offloaded
	not type_name(v) in {"boolean"}
}

_unreadable contains "iis.roles.web_farm_state_server" if {
	v := input.iis.roles.web_farm_state_server
	not type_name(v) in {"boolean"}
}

_unreadable contains "iis.sites" if {
	v := input.iis.sites
	not type_name(v) in {"array"}
}

_unreadable contains "iis.sites[]" if {
	some v1 in input.iis.sites
	not type_name(v1) in {"object"}
}

_unreadable contains "iis.sites[].bindings" if {
	some v1 in input.iis.sites
	v := v1.bindings
	not type_name(v) in {"array"}
}

_unreadable contains "iis.sites[].bindings[]" if {
	some v1 in input.iis.sites
	some v2 in v1.bindings
	not type_name(v2) in {"object"}
}

_unreadable contains "iis.sites[].handlers" if {
	some v1 in input.iis.sites
	v := v1.handlers
	not type_name(v) in {"array"}
}

_unreadable contains "iis.sites[].handlers[]" if {
	some v1 in input.iis.sites
	some v2 in v1.handlers
	not type_name(v2) in {"object"}
}

_unreadable contains "iis.sites[].handlers[].path" if {
	some v1 in input.iis.sites
	some v2 in v1.handlers
	v := v2.path
	not type_name(v) in {"string"}
}

_unreadable contains "iis.sites[].handlers[].path" if {
	some v1 in input.iis.sites
	some v2 in v1.handlers
	trim_space(v2.path) == ""
}

_unreadable contains "iis.sites[].handlers[].path" if {
	some v1 in input.iis.sites
	some v2 in v1.handlers
	not "path" in object.keys(v2)
}

_unreadable contains "iis.sites[].http_cookies_require_ssl" if {
	some v1 in input.iis.sites
	v := v1.http_cookies_require_ssl
	not type_name(v) in {"boolean"}
}

_unreadable contains "iis.sites[].http_cookies_require_ssl" if {
	some v1 in input.iis.sites
	not "http_cookies_require_ssl" in object.keys(v1)
}

_unreadable contains "iis.sites[].log" if {
	some v1 in input.iis.sites
	v := v1.log
	not type_name(v) in {"object"}
}

_unreadable contains "iis.sites[].log" if {
	some v1 in input.iis.sites
	not "log" in object.keys(v1)
}

_unreadable contains "iis.sites[].log.custom_fields" if {
	some v1 in input.iis.sites
	v := v1.log.custom_fields
	not type_name(v) in {"array"}
}

_unreadable contains "iis.sites[].log.custom_fields[]" if {
	some v1 in input.iis.sites
	some v2 in v1.log.custom_fields
	not type_name(v2) in {"object"}
}

_unreadable contains "iis.sites[].log.custom_fields[].source_name" if {
	some v1 in input.iis.sites
	some v2 in v1.log.custom_fields
	v := v2.source_name
	not type_name(v) in {"string"}
}

_unreadable contains "iis.sites[].log.custom_fields[].source_name" if {
	some v1 in input.iis.sites
	some v2 in v1.log.custom_fields
	not "source_name" in object.keys(v2)
}

_unreadable contains "iis.sites[].log.custom_fields[].source_type" if {
	some v1 in input.iis.sites
	some v2 in v1.log.custom_fields
	v := v2.source_type
	not type_name(v) in {"string"}
}

_unreadable contains "iis.sites[].log.custom_fields[].source_type" if {
	some v1 in input.iis.sites
	some v2 in v1.log.custom_fields
	not "source_type" in object.keys(v2)
}

_unreadable contains "iis.sites[].log_dir_acl" if {
	some v1 in input.iis.sites
	v := v1.log_dir_acl
	not type_name(v) in {"array"}
}

_unreadable contains "iis.sites[].mime_map[]" if {
	some v1 in input.iis.sites
	some v2 in v1.mime_map
	not type_name(v2) in {"object"}
}

_unreadable contains "iis.sites[].mime_map[].file_extension" if {
	some v1 in input.iis.sites
	some v2 in v1.mime_map
	v := v2.file_extension
	not type_name(v) in {"string"}
}

_unreadable contains "iis.sites[].mime_map[].file_extension" if {
	some v1 in input.iis.sites
	some v2 in v1.mime_map
	trim_space(v2.file_extension) == ""
}

_unreadable contains "iis.sites[].mime_map[].file_extension" if {
	some v1 in input.iis.sites
	some v2 in v1.mime_map
	not "file_extension" in object.keys(v2)
}

_unreadable contains "iis.sites[].name" if {
	some v1 in input.iis.sites
	v := v1.name
	not type_name(v) in {"string"}
}

_unreadable contains "iis.sites[].name" if {
	some v1 in input.iis.sites
	not "name" in object.keys(v1)
}

_unreadable contains "iis.sites[].request_filtering.file_extensions[]" if {
	some v1 in input.iis.sites
	some v2 in v1.request_filtering.file_extensions
	not type_name(v2) in {"object"}
}

_unreadable contains "iis.sites[].session_state" if {
	some v1 in input.iis.sites
	v := v1.session_state
	not type_name(v) in {"object"}
}

_unreadable contains "iis.sites[].session_state" if {
	some v1 in input.iis.sites
	not "session_state" in object.keys(v1)
}

_unreadable contains "iis.sites[].session_state.compression_enabled" if {
	some v1 in input.iis.sites
	v := v1.session_state.compression_enabled
	not type_name(v) in {"boolean"}
}

_unreadable contains "iis.sites[].session_state.compression_enabled" if {
	some v1 in input.iis.sites
	not "compression_enabled" in object.keys(v1.session_state)
}

_unreadable contains "iis.sites[].ssl_flags" if {
	some v1 in input.iis.sites
	v := v1.ssl_flags
	not type_name(v) in {"string"}
}

_unreadable contains "iis.sites[].ssl_flags" if {
	some v1 in input.iis.sites
	not "ssl_flags" in object.keys(v1)
}

_unreadable contains "local_groups.Administrators" if {
	v := input.local_groups.Administrators
	not type_name(v) in {"array"}
}

_unreadable contains "local_groups.Administrators[]" if {
	some v1 in input.local_groups.Administrators
	not type_name(v1) in {"string"}
}

_unreadable contains "local_groups.Administrators[]" if {
	some v1 in input.local_groups.Administrators
	trim_space(v1) == ""
}

_unreadable contains "local_groups.Administrators[]" if {
	count(input.local_groups.Administrators) > 0
	every x in input.local_groups.Administrators {
		is_string(x)
		trim_space(x) == ""
	}
}

_unreadable contains "local_groups.Replicator" if {
	v := input.local_groups.Replicator
	not type_name(v) in {"array"}
}

_unreadable contains "local_groups.Replicator[]" if {
	some v1 in input.local_groups.Replicator
	not type_name(v1) in {"string"}
}

_unreadable contains "local_groups.Replicator[]" if {
	some v1 in input.local_groups.Replicator
	trim_space(v1) == ""
}

_unreadable contains "local_groups[\"Backup Operators\"]" if {
	v := input.local_groups["Backup Operators"]
	not type_name(v) in {"array"}
}

_unreadable contains "local_groups[\"Backup Operators\"][]" if {
	some v1 in input.local_groups["Backup Operators"]
	not type_name(v1) in {"string"}
}

_unreadable contains "local_groups[\"Backup Operators\"][]" if {
	some v1 in input.local_groups["Backup Operators"]
	trim_space(v1) == ""
}

_unreadable contains "local_groups[\"Distributed COM Users\"]" if {
	v := input.local_groups["Distributed COM Users"]
	not type_name(v) in {"array"}
}

_unreadable contains "local_groups[\"Distributed COM Users\"][]" if {
	some v1 in input.local_groups["Distributed COM Users"]
	not type_name(v1) in {"string"}
}

_unreadable contains "local_groups[\"Distributed COM Users\"][]" if {
	some v1 in input.local_groups["Distributed COM Users"]
	trim_space(v1) == ""
}

_unreadable contains "local_groups[\"Event Log Readers\"]" if {
	v := input.local_groups["Event Log Readers"]
	not type_name(v) in {"array"}
}

_unreadable contains "local_groups[\"Event Log Readers\"][]" if {
	some v1 in input.local_groups["Event Log Readers"]
	not type_name(v1) in {"string"}
}

_unreadable contains "local_groups[\"Event Log Readers\"][]" if {
	some v1 in input.local_groups["Event Log Readers"]
	trim_space(v1) == ""
}

_unreadable contains "local_groups[\"Network Configuration Operators\"]" if {
	v := input.local_groups["Network Configuration Operators"]
	not type_name(v) in {"array"}
}

_unreadable contains "local_groups[\"Network Configuration Operators\"][]" if {
	some v1 in input.local_groups["Network Configuration Operators"]
	not type_name(v1) in {"string"}
}

_unreadable contains "local_groups[\"Network Configuration Operators\"][]" if {
	some v1 in input.local_groups["Network Configuration Operators"]
	trim_space(v1) == ""
}

_unreadable contains "local_groups[\"Performance Log Users\"]" if {
	v := input.local_groups["Performance Log Users"]
	not type_name(v) in {"array"}
}

_unreadable contains "local_groups[\"Performance Log Users\"][]" if {
	some v1 in input.local_groups["Performance Log Users"]
	not type_name(v1) in {"string"}
}

_unreadable contains "local_groups[\"Performance Log Users\"][]" if {
	some v1 in input.local_groups["Performance Log Users"]
	trim_space(v1) == ""
}

_unreadable contains "local_groups[\"Performance Monitor Users\"]" if {
	v := input.local_groups["Performance Monitor Users"]
	not type_name(v) in {"array"}
}

_unreadable contains "local_groups[\"Performance Monitor Users\"][]" if {
	some v1 in input.local_groups["Performance Monitor Users"]
	not type_name(v1) in {"string"}
}

_unreadable contains "local_groups[\"Performance Monitor Users\"][]" if {
	some v1 in input.local_groups["Performance Monitor Users"]
	trim_space(v1) == ""
}

_unreadable contains "local_groups[\"Power Users\"]" if {
	v := input.local_groups["Power Users"]
	not type_name(v) in {"array"}
}

_unreadable contains "local_groups[\"Power Users\"][]" if {
	some v1 in input.local_groups["Power Users"]
	not type_name(v1) in {"string"}
}

_unreadable contains "local_groups[\"Power Users\"][]" if {
	some v1 in input.local_groups["Power Users"]
	trim_space(v1) == ""
}

_unreadable contains "local_groups[\"Print Operators\"]" if {
	v := input.local_groups["Print Operators"]
	not type_name(v) in {"array"}
}

_unreadable contains "local_groups[\"Print Operators\"][]" if {
	some v1 in input.local_groups["Print Operators"]
	not type_name(v1) in {"string"}
}

_unreadable contains "local_groups[\"Print Operators\"][]" if {
	some v1 in input.local_groups["Print Operators"]
	trim_space(v1) == ""
}

_unreadable contains "local_groups[\"Remote Desktop Users\"]" if {
	v := input.local_groups["Remote Desktop Users"]
	not type_name(v) in {"array"}
}

_unreadable contains "local_groups[\"Remote Desktop Users\"][]" if {
	some v1 in input.local_groups["Remote Desktop Users"]
	not type_name(v1) in {"string"}
}

_unreadable contains "local_groups[\"Remote Desktop Users\"][]" if {
	some v1 in input.local_groups["Remote Desktop Users"]
	trim_space(v1) == ""
}

_unreadable contains "local_groups[]" if {
	some v1 in input.local_groups
	not type_name(v1) in {"array"}
}

_unreadable contains "local_groups[][]" if {
	some v1 in input.local_groups
	some v2 in v1
	not type_name(v2) in {"string"}
}

_unreadable contains "local_groups[][]" if {
	some v1 in input.local_groups
	some v2 in v1
	trim_space(v2) == ""
}

_unreadable contains "local_groups[][]" if {
	some v1 in input.local_groups
	count(v1) > 0
	every x in v1 {
		is_string(x)
		trim_space(x) == ""
	}
}

# the rules that read each of those places
_readers := {
	"iis.app_pools": {"IIST-SI-000235", "IIST-SI-000252", "IIST-SI-000255", "IIST-SI-000258", "IIST-SI-000259"},
	"iis.app_pools[]": {"IIST-SI-000235", "IIST-SI-000252", "IIST-SI-000255", "IIST-SI-000258", "IIST-SI-000259"},
	"iis.app_pools[].name": {"IIST-SI-000235", "IIST-SI-000252", "IIST-SI-000255", "IIST-SI-000258", "IIST-SI-000259"},
	"iis.app_pools[].recycling_conditions": {"IIST-SI-000255"},
	"iis.app_pools[].recycling_conditions[]": {"IIST-SI-000255"},
	"iis.app_pools[].recycling_log_events": {"IIST-SI-000255"},
	"iis.app_pools[].recycling_log_events[]": {"IIST-SI-000255"},
	"iis.designations.script_blacklist": {"IIST-SI-000215", "IIST-SI-000216"},
	"iis.designations.script_blacklist[]": {"IIST-SI-000215", "IIST-SI-000216"},
	"iis.designations.web_admin_groups": {"IIST-SI-000275"},
	"iis.designations.web_admin_groups[]": {"IIST-SI-000275"},
	"iis.features": {"IIST-SI-000202", "IIST-SI-000223", "IIST-SI-000231", "IIST-SI-000234"},
	"iis.features[]": {"IIST-SI-000202", "IIST-SI-000223", "IIST-SI-000231", "IIST-SI-000234"},
	"iis.roles": {"IIST-SI-000202", "IIST-SI-000203", "IIST-SI-000204", "IIST-SI-000206", "IIST-SI-000208", "IIST-SI-000209", "IIST-SI-000210", "IIST-SI-000214", "IIST-SI-000215", "IIST-SI-000216", "IIST-SI-000219", "IIST-SI-000220", "IIST-SI-000223", "IIST-SI-000224", "IIST-SI-000228", "IIST-SI-000229", "IIST-SI-000230", "IIST-SI-000233", "IIST-SI-000234", "IIST-SI-000235", "IIST-SI-000239", "IIST-SI-000241", "IIST-SI-000242", "IIST-SI-000246", "IIST-SI-000251", "IIST-SI-000252", "IIST-SI-000255", "IIST-SI-000258", "IIST-SI-000259", "IIST-SI-000261", "IIST-SI-000262", "IIST-SI-000263", "IIST-SI-000264", "IIST-SI-000270"},
	"iis.roles.ssl_offloaded": {"IIST-SI-000203", "IIST-SI-000219", "IIST-SI-000220", "IIST-SI-000241", "IIST-SI-000242"},
	"iis.roles.web_farm_state_server": {"IIST-SI-000223"},
	"iis.sites": {"IIST-SI-000202", "IIST-SI-000203", "IIST-SI-000204", "IIST-SI-000206", "IIST-SI-000208", "IIST-SI-000209", "IIST-SI-000210", "IIST-SI-000214", "IIST-SI-000215", "IIST-SI-000216", "IIST-SI-000219", "IIST-SI-000220", "IIST-SI-000221", "IIST-SI-000223", "IIST-SI-000224", "IIST-SI-000225", "IIST-SI-000226", "IIST-SI-000227", "IIST-SI-000228", "IIST-SI-000229", "IIST-SI-000230", "IIST-SI-000231", "IIST-SI-000233", "IIST-SI-000234", "IIST-SI-000236", "IIST-SI-000238", "IIST-SI-000241", "IIST-SI-000242", "IIST-SI-000244", "IIST-SI-000246", "IIST-SI-000251", "IIST-SI-000275"},
	"iis.sites[]": {"IIST-SI-000202", "IIST-SI-000203", "IIST-SI-000204", "IIST-SI-000206", "IIST-SI-000208", "IIST-SI-000209", "IIST-SI-000210", "IIST-SI-000214", "IIST-SI-000215", "IIST-SI-000216", "IIST-SI-000219", "IIST-SI-000220", "IIST-SI-000221", "IIST-SI-000223", "IIST-SI-000224", "IIST-SI-000225", "IIST-SI-000226", "IIST-SI-000227", "IIST-SI-000228", "IIST-SI-000229", "IIST-SI-000230", "IIST-SI-000231", "IIST-SI-000233", "IIST-SI-000234", "IIST-SI-000236", "IIST-SI-000238", "IIST-SI-000241", "IIST-SI-000242", "IIST-SI-000244", "IIST-SI-000246", "IIST-SI-000251", "IIST-SI-000275"},
	"iis.sites[].bindings": {"IIST-SI-000219", "IIST-SI-000241"},
	"iis.sites[].bindings[]": {"IIST-SI-000219", "IIST-SI-000241"},
	"iis.sites[].handlers": {"IIST-SI-000215"},
	"iis.sites[].handlers[]": {"IIST-SI-000215"},
	"iis.sites[].handlers[].path": {"IIST-SI-000215"},
	"iis.sites[].http_cookies_require_ssl": {"IIST-SI-000246"},
	"iis.sites[].log": {"IIST-SI-000206", "IIST-SI-000208", "IIST-SI-000209", "IIST-SI-000210", "IIST-SI-000238"},
	"iis.sites[].log.custom_fields": {"IIST-SI-000208", "IIST-SI-000209", "IIST-SI-000210"},
	"iis.sites[].log.custom_fields[]": {"IIST-SI-000208", "IIST-SI-000209", "IIST-SI-000210"},
	"iis.sites[].log.custom_fields[].source_name": {"IIST-SI-000208", "IIST-SI-000209", "IIST-SI-000210"},
	"iis.sites[].log.custom_fields[].source_type": {"IIST-SI-000208", "IIST-SI-000209", "IIST-SI-000210"},
	"iis.sites[].log_dir_acl": {"IIST-SI-000275"},
	"iis.sites[].mime_map": {"IIST-SI-000214"},
	"iis.sites[].mime_map[]": {"IIST-SI-000214"},
	"iis.sites[].mime_map[].file_extension": {"IIST-SI-000214"},
	"iis.sites[].name": {"IIST-SI-000202", "IIST-SI-000203", "IIST-SI-000204", "IIST-SI-000206", "IIST-SI-000208", "IIST-SI-000209", "IIST-SI-000210", "IIST-SI-000214", "IIST-SI-000215", "IIST-SI-000216", "IIST-SI-000219", "IIST-SI-000220", "IIST-SI-000221", "IIST-SI-000223", "IIST-SI-000224", "IIST-SI-000225", "IIST-SI-000226", "IIST-SI-000227", "IIST-SI-000228", "IIST-SI-000229", "IIST-SI-000230", "IIST-SI-000231", "IIST-SI-000233", "IIST-SI-000234", "IIST-SI-000236", "IIST-SI-000238", "IIST-SI-000241", "IIST-SI-000242", "IIST-SI-000244", "IIST-SI-000246", "IIST-SI-000251", "IIST-SI-000275"},
	"iis.sites[].request_filtering.file_extensions[]": {"IIST-SI-000216"},
	"iis.sites[].session_state": {"IIST-SI-000202", "IIST-SI-000223", "IIST-SI-000236", "IIST-SI-000246"},
	"iis.sites[].session_state.compression_enabled": {"IIST-SI-000246"},
	"iis.sites[].ssl_flags": {"IIST-SI-000203", "IIST-SI-000204", "IIST-SI-000220", "IIST-SI-000242"},
	"local_groups.Administrators": {"IIST-SI-000221"},
	"local_groups.Administrators[]": {"IIST-SI-000221"},
	"local_groups.Replicator": {"IIST-SI-000221"},
	"local_groups.Replicator[]": {"IIST-SI-000221"},
	"local_groups[\"Backup Operators\"]": {"IIST-SI-000221"},
	"local_groups[\"Backup Operators\"][]": {"IIST-SI-000221"},
	"local_groups[\"Distributed COM Users\"]": {"IIST-SI-000221"},
	"local_groups[\"Distributed COM Users\"][]": {"IIST-SI-000221"},
	"local_groups[\"Event Log Readers\"]": {"IIST-SI-000221"},
	"local_groups[\"Event Log Readers\"][]": {"IIST-SI-000221"},
	"local_groups[\"Network Configuration Operators\"]": {"IIST-SI-000221"},
	"local_groups[\"Network Configuration Operators\"][]": {"IIST-SI-000221"},
	"local_groups[\"Performance Log Users\"]": {"IIST-SI-000221"},
	"local_groups[\"Performance Log Users\"][]": {"IIST-SI-000221"},
	"local_groups[\"Performance Monitor Users\"]": {"IIST-SI-000221"},
	"local_groups[\"Performance Monitor Users\"][]": {"IIST-SI-000221"},
	"local_groups[\"Power Users\"]": {"IIST-SI-000221"},
	"local_groups[\"Power Users\"][]": {"IIST-SI-000221"},
	"local_groups[\"Print Operators\"]": {"IIST-SI-000221"},
	"local_groups[\"Print Operators\"][]": {"IIST-SI-000221"},
	"local_groups[\"Remote Desktop Users\"]": {"IIST-SI-000221"},
	"local_groups[\"Remote Desktop Users\"][]": {"IIST-SI-000221"},
	"local_groups[]": {"IIST-SI-000221"},
	"local_groups[][]": {"IIST-SI-000221"},
}

_judged(f) := object.union(f, {
	"status": "Open",
	"detail": sprintf("%s: evidence invalid — %s cannot be read", [f.stig_id, concat(", ", facts)]),
}) if {
	f.status in {"Not_a_Finding", "Not_Applicable"}
	facts := [u | some u in _unreadable; f.stig_id in _readers[u]]
	count(facts) > 0
}

else := f

# ── end of the evidence guard ──

findings := [_judged(f) |
	some f in [
		finding_r_iist_si_000202,
		finding_r_iist_si_000203,
		finding_r_iist_si_000204,
		finding_r_iist_si_000206,
		finding_r_iist_si_000208,
		finding_r_iist_si_000209,
		finding_r_iist_si_000210,
		finding_r_iist_si_000214,
		finding_r_iist_si_000215,
		finding_r_iist_si_000216,
		finding_r_iist_si_000219,
		finding_r_iist_si_000220,
		finding_r_iist_si_000221,
		finding_r_iist_si_000223,
		finding_r_iist_si_000224,
		finding_r_iist_si_000225,
		finding_r_iist_si_000226,
		finding_r_iist_si_000227,
		finding_r_iist_si_000228,
		finding_r_iist_si_000229,
		finding_r_iist_si_000230,
		finding_r_iist_si_000231,
		finding_r_iist_si_000233,
		finding_r_iist_si_000234,
		finding_r_iist_si_000235,
		finding_r_iist_si_000236,
		finding_r_iist_si_000237,
		finding_r_iist_si_000238,
		finding_r_iist_si_000239,
		finding_r_iist_si_000241,
		finding_r_iist_si_000242,
		finding_r_iist_si_000244,
		finding_r_iist_si_000246,
		finding_r_iist_si_000251,
		finding_r_iist_si_000252,
		finding_r_iist_si_000255,
		finding_r_iist_si_000258,
		finding_r_iist_si_000259,
		finding_r_iist_si_000261,
		finding_r_iist_si_000262,
		finding_r_iist_si_000263,
		finding_r_iist_si_000264,
		finding_r_iist_si_000270,
		finding_r_iist_si_000275,
	]
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
