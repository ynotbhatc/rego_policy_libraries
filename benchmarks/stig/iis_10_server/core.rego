# METADATA
# title: "DISA STIG — Microsoft IIS 10.0 Server Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_iis_10_server
#   source: disa
#   domains: [windows, web-server]
#   coverage:
#     checks: 40
#     cited: 40
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.iis_10_server.core

# DISA STIG — Microsoft IIS 10.0 Server Security Technical Implementation Guide
# V3R8 | Release: 8 Benchmark Date: 30 Sep 2026
# 40 rules — every rule in the catalog (4 CAT I): 25 machine-checked,
# 4 machine-checked plus an attestation, 11 attestation-only (DISA's check is a
# documentation review or human judgment); 19 carry the check's Not Applicable clause.
# IDs/severities/titles verified against the DISA XCCDF on 2026-12-05
# (tools/stig_generators/gen_windows_services.py; regenerate, don't hand-edit).
# FAIL-CLOSED: a rule whose evidence is absent is Open with detail
# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until
# input.attest.<key> is true; Not_Applicable only on an explicit fact. Input contract:
#   IIS 10.0 Server input contract (one evaluation per server; WebAdministration / IISAdministration PowerShell via
#   ansible.windows.win_powershell, community.windows.win_iis_* where they apply):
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
#     input.iis.server.log           : system.applicationHost/sites siteDefaults/logFile: {log_target_w3c ("File, ETW"),
#                                      log_format ("W3C"), log_ext_file_flags ("Date, Time, ..., UserAgent, UserName, Referer"),
#                                      custom_fields [{source_type ("RequestHeader"|"ResponseHeader"|...), source_name}],
#                                      period ("Daily"|"Hourly"|"Weekly"|"Monthly"|"MaxSize")}
#     input.iis.server.mime_map      : system.webServer/staticContent mimeMap -> [{file_extension, mime_type}]
#     input.iis.server.proxy         : Application Request Routing {installed (bool), enabled (bool, system.webServer/proxy enabled)}
#     input.iis.server.session_state : system.web/sessionState {cookieless, timeout ("00:20:00")}
#     input.iis.server.machine_key   : system.web/machineKey {validation, decryption}
#     input.iis.server.directory_browse_enabled : system.webServer/directoryBrowse enabled
#     input.iis.server.http_errors_mode : system.webServer/httpErrors errorMode ("DetailedLocalOnly"|"Custom"|"Detailed")
#     input.iis.server.asp_keep_session_id_secure : system.webServer/asp session keepSessionIdSecure
#     input.iis.server.isapi_cgi     : system.webServer/security/isapiCgiRestriction {not_listed_isapis_allowed, not_listed_cgis_allowed}
#     input.iis.server.authorization_rules : system.web/authorization rules -> [{access_type ("Allow"|"Deny"), users, roles, verbs}]
#     input.iis.server.site_defaults : system.applicationHost/sites siteDefaults {max_connections, hsts {enabled,
#                                      include_sub_domains, max_age, redirect_http_to_https}}
#     input.iis.server.hsts_supported: bool, the Windows Server version supports native HSTS
#     input.iis.server.custom_headers: system.webServer/httpProtocol customHeaders names
#     input.iis.wmsvc                : Web Management Service {installed, remote_enabled, ip_restrictions [{address, allowed}],
#                                      deny_unlisted (bool, access for unspecified clients is Deny)}
#     input.iis.files.sample_content : files found under inetpub\iissamples, inetpub\scripts, inetpub\AdminScripts and the
#                                      Program Files (x86)\Common Files\System\msadc folders (paths)
#     input.iis.files.java_files     : .java / .jpp files found on the system (paths)
#     input.iis.files.printers_dir_exists : %windir%\web\printers exists
#     input.iis.files.inetpub_acl / input.iis.files.inetmgr_acl : Get-Acl .Access -> [{identity, access_type, rights}]
#     input.iis.installed_programs   : Programs and Features display names
#     input.iis.designations         : web_manager_groups, inetmgr_readers (documented users), approved_programs
#                                      (ISSO-signed additional software)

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

_reg(k, n) := input.registry[k][n]

_tls_on(p) if {
	_num(_reg(concat("", [`HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`, p, `\Server`]), "DisabledByDefault")) == 0
	_num(_reg(concat("", [`HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`, p, `\Server`]), "Enabled")) == 1
}

_tls_off(p) if {
	_num(_reg(concat("", [`HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`, p, `\Server`]), "DisabledByDefault")) == 1
	_num(_reg(concat("", [`HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`, p, `\Server`]), "Enabled")) == 0
}

# SSL 3.0: an absent key (collected as {}) is not a finding; a present key must hold the disabling values
_ssl3_ok if {
	k := input.registry["HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 3.0\\Server"]
	is_object(k)
	count(k) == 0
}

_ssl3_ok if _tls_off("SSL 3.0")

_full_inetpub := {"system", "administrators", "trustedinstaller", "creator owner"}

_read_inetpub := {"all application packages", "all restricted application packages", "users"}

_inetpub_ok(a) if a.access_type == "Deny"

_inetpub_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) in _full_inetpub
}

_inetpub_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) in _read_inetpub
	_rights_read(a)
}

_inetmgr_full := {"trustedinstaller", "creator owner"} | {lower(g) | some g in input.iis.designations.web_manager_groups}

_inetmgr_read := {"administrators", "all application packages", "all restricted application packages", "system", "users"} | {_short(u) | some u in input.iis.designations.inetmgr_readers}

_inetmgr_ok(a) if a.access_type == "Deny"

_inetmgr_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) in _inetmgr_full
}

_inetmgr_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) in _inetmgr_read
	_rights_read(a)
}

_allowed_program_prefixes := [
	"Administration Pack for IIS", "IIS Search Engine Optimization Toolkit", "Microsoft .NET Framework",
	"Microsoft Web Platform Installer", "Virtual Machine Additions",
]

_program_ok(p) if {
	some pre in _allowed_program_prefixes
	startswith(p, pre)
}

_program_ok(p) if p in {a | some a in input.iis.designations.approved_programs}

_auth_rules_ok(rs) if {
	is_array(rs)
	count(rs) == 2
	some a in rs
	a.access_type == "Allow"
	a.users == "*"
	some d in rs
	d.access_type == "Deny"
	d.users == "?"
}

# IIST-SV-000103 | V-218786 | CAT II | machine
missing_r_iist_sv_000103 := [concat(".", p) | some p in [["iis", "server", "log"], ["iis", "roles", "wsus"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000103 := [concat(".", p) | some p in [["iis", "roles", "wsus"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000103 if {
	count([p | some p in [["iis", "roles", "wsus"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000103) == 0
}

default r_iist_sv_000103 := false

r_iist_sv_000103 if {
	count(missing_r_iist_sv_000103) == 0
	count(untyped_r_iist_sv_000103) == 0
	_log_both(input.iis.server.log)
}

default na_r_iist_sv_000103 := false

na_r_iist_sv_000103 if {
	selectors_ok_r_iist_sv_000103
	_role("wsus")
}

status_r_iist_sv_000103 := "Not_Applicable" if na_r_iist_sv_000103

status_r_iist_sv_000103 := "Not_a_Finding" if {
	not na_r_iist_sv_000103
	r_iist_sv_000103
}

status_r_iist_sv_000103 := "Open" if {
	not na_r_iist_sv_000103
	not r_iist_sv_000103
}

detail_r_iist_sv_000103 := "IIST-SV-000103: Not_Applicable — the server hosts WSUS" if na_r_iist_sv_000103

detail_r_iist_sv_000103 := "IIST-SV-000103: Not_a_Finding" if {
	not na_r_iist_sv_000103
	r_iist_sv_000103
}

detail_r_iist_sv_000103 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000103", concat(", ", missing_r_iist_sv_000103)]) if {
	not na_r_iist_sv_000103
	count(missing_r_iist_sv_000103) > 0
}

detail_r_iist_sv_000103 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000103", concat(", ", untyped_r_iist_sv_000103)]) if {
	not na_r_iist_sv_000103
	count(missing_r_iist_sv_000103) == 0
	count(untyped_r_iist_sv_000103) > 0
}

detail_r_iist_sv_000103 := "IIST-SV-000103: check failed — \"Both log file and ETW event\" must be selected" if {
	not na_r_iist_sv_000103
	count(missing_r_iist_sv_000103) == 0
	count(untyped_r_iist_sv_000103) == 0
	not r_iist_sv_000103
}

finding_r_iist_sv_000103 := {
	"vuln_id": "V-218786",
	"stig_id": "IIST-SV-000103",
	"severity": "CAT II",
	"rule_title": "Both the log file and Event Tracing for Windows (ETW) for the IIS 10.0 web server must be enabled.",
	"check_type": "machine",
	"status": status_r_iist_sv_000103,
	"detail": detail_r_iist_sv_000103,
}

# IIST-SV-000110 | V-218788 | CAT II | machine
missing_r_iist_sv_000110 := [concat(".", p) | some p in [["iis", "server", "log"], ["iis", "roles", "wsus"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000110 := [concat(".", p) | some p in [["iis", "roles", "wsus"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000110 if {
	count([p | some p in [["iis", "roles", "wsus"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000110) == 0
}

default r_iist_sv_000110 := false

r_iist_sv_000110 if {
	count(missing_r_iist_sv_000110) == 0
	count(untyped_r_iist_sv_000110) == 0
	_log_outcome_ok(input.iis.server.log)
}

default na_r_iist_sv_000110 := false

na_r_iist_sv_000110 if {
	selectors_ok_r_iist_sv_000110
	_role("wsus")
}

status_r_iist_sv_000110 := "Not_Applicable" if na_r_iist_sv_000110

status_r_iist_sv_000110 := "Not_a_Finding" if {
	not na_r_iist_sv_000110
	r_iist_sv_000110
}

status_r_iist_sv_000110 := "Open" if {
	not na_r_iist_sv_000110
	not r_iist_sv_000110
}

detail_r_iist_sv_000110 := "IIST-SV-000110: Not_Applicable — the server hosts WSUS" if na_r_iist_sv_000110

detail_r_iist_sv_000110 := "IIST-SV-000110: Not_a_Finding" if {
	not na_r_iist_sv_000110
	r_iist_sv_000110
}

detail_r_iist_sv_000110 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000110", concat(", ", missing_r_iist_sv_000110)]) if {
	not na_r_iist_sv_000110
	count(missing_r_iist_sv_000110) > 0
}

detail_r_iist_sv_000110 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000110", concat(", ", untyped_r_iist_sv_000110)]) if {
	not na_r_iist_sv_000110
	count(missing_r_iist_sv_000110) == 0
	count(untyped_r_iist_sv_000110) > 0
}

detail_r_iist_sv_000110 := "IIST-SV-000110: check failed — W3C format with custom fields Request Header Connection and Warning" if {
	not na_r_iist_sv_000110
	count(missing_r_iist_sv_000110) == 0
	count(untyped_r_iist_sv_000110) == 0
	not r_iist_sv_000110
}

finding_r_iist_sv_000110 := {
	"vuln_id": "V-218788",
	"stig_id": "IIST-SV-000110",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must produce log records that contain sufficient information to establish the outcome (success or failure) of IIS 10.0 web server events.",
	"check_type": "machine",
	"status": status_r_iist_sv_000110,
	"detail": detail_r_iist_sv_000110,
}

# IIST-SV-000111 | V-218789 | CAT II | machine
missing_r_iist_sv_000111 := [concat(".", p) | some p in [["iis", "server", "log"], ["iis", "roles", "wsus"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000111 := [concat(".", p) | some p in [["iis", "roles", "wsus"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000111 if {
	count([p | some p in [["iis", "roles", "wsus"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000111) == 0
}

default r_iist_sv_000111 := false

r_iist_sv_000111 if {
	count(missing_r_iist_sv_000111) == 0
	count(untyped_r_iist_sv_000111) == 0
	_log_identity_ok(input.iis.server.log)
}

default na_r_iist_sv_000111 := false

na_r_iist_sv_000111 if {
	selectors_ok_r_iist_sv_000111
	_role("wsus")
}

status_r_iist_sv_000111 := "Not_Applicable" if na_r_iist_sv_000111

status_r_iist_sv_000111 := "Not_a_Finding" if {
	not na_r_iist_sv_000111
	r_iist_sv_000111
}

status_r_iist_sv_000111 := "Open" if {
	not na_r_iist_sv_000111
	not r_iist_sv_000111
}

detail_r_iist_sv_000111 := "IIST-SV-000111: Not_Applicable — the server hosts WSUS" if na_r_iist_sv_000111

detail_r_iist_sv_000111 := "IIST-SV-000111: Not_a_Finding" if {
	not na_r_iist_sv_000111
	r_iist_sv_000111
}

detail_r_iist_sv_000111 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000111", concat(", ", missing_r_iist_sv_000111)]) if {
	not na_r_iist_sv_000111
	count(missing_r_iist_sv_000111) > 0
}

detail_r_iist_sv_000111 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000111", concat(", ", untyped_r_iist_sv_000111)]) if {
	not na_r_iist_sv_000111
	count(missing_r_iist_sv_000111) == 0
	count(untyped_r_iist_sv_000111) > 0
}

detail_r_iist_sv_000111 := "IIST-SV-000111: check failed — W3C format with User Agent, User Name, Referrer and custom fields Request Header Authorization, Response Header Content-Type" if {
	not na_r_iist_sv_000111
	count(missing_r_iist_sv_000111) == 0
	count(untyped_r_iist_sv_000111) == 0
	not r_iist_sv_000111
}

finding_r_iist_sv_000111 := {
	"vuln_id": "V-218789",
	"stig_id": "IIST-SV-000111",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must produce log records containing sufficient information to establish the identity of any user/subject or process associated with an event.",
	"check_type": "machine",
	"status": status_r_iist_sv_000111,
	"detail": detail_r_iist_sv_000111,
}

# IIST-SV-000116 | V-218791 | CAT II | attestation
missing_r_iist_sv_000116 := []

default r_iist_sv_000116 := false

r_iist_sv_000116 if {
	count(missing_r_iist_sv_000116) == 0
	input.attest.iis_logs_backed_up_separately == true
}

default na_r_iist_sv_000116 := false

status_r_iist_sv_000116 := "Not_Applicable" if na_r_iist_sv_000116

status_r_iist_sv_000116 := "Not_a_Finding" if {
	not na_r_iist_sv_000116
	r_iist_sv_000116
}

status_r_iist_sv_000116 := "Open" if {
	not na_r_iist_sv_000116
	not r_iist_sv_000116
}

detail_r_iist_sv_000116 := "IIST-SV-000116: Not_Applicable — " if na_r_iist_sv_000116

detail_r_iist_sv_000116 := "IIST-SV-000116: Not_a_Finding" if {
	not na_r_iist_sv_000116
	r_iist_sv_000116
}

detail_r_iist_sv_000116 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000116", concat(", ", missing_r_iist_sv_000116)]) if {
	not na_r_iist_sv_000116
	count(missing_r_iist_sv_000116) > 0
}

detail_r_iist_sv_000116 := "IIST-SV-000116: not attested — input.attest.iis_logs_backed_up_separately must be true (every web server and site log path is in the system backup, on another system or separate media)" if {
	not na_r_iist_sv_000116
	count(missing_r_iist_sv_000116) == 0
	not r_iist_sv_000116
}

finding_r_iist_sv_000116 := {
	"vuln_id": "V-218791",
	"stig_id": "IIST-SV-000116",
	"severity": "CAT II",
	"rule_title": "The log data and records from the IIS 10.0 web server must be backed up onto a different system or media.",
	"check_type": "attestation",
	"status": status_r_iist_sv_000116,
	"detail": detail_r_iist_sv_000116,
}

# IIST-SV-000117 | V-218792 | CAT II | attestation
missing_r_iist_sv_000117 := [concat(".", p) | some p in [["iis", "roles", "hosts_application"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000117 := [concat(".", p) | some p in [["iis", "roles", "hosts_application"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000117 if {
	count([p | some p in [["iis", "roles", "hosts_application"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000117) == 0
}

default r_iist_sv_000117 := false

r_iist_sv_000117 if {
	count(missing_r_iist_sv_000117) == 0
	count(untyped_r_iist_sv_000117) == 0
	input.attest.app_user_management_outside_iis == true
}

default na_r_iist_sv_000117 := false

na_r_iist_sv_000117 if {
	selectors_ok_r_iist_sv_000117
	input.iis.roles.hosts_application == false
}

status_r_iist_sv_000117 := "Not_Applicable" if na_r_iist_sv_000117

status_r_iist_sv_000117 := "Not_a_Finding" if {
	not na_r_iist_sv_000117
	r_iist_sv_000117
}

status_r_iist_sv_000117 := "Open" if {
	not na_r_iist_sv_000117
	not r_iist_sv_000117
}

detail_r_iist_sv_000117 := "IIST-SV-000117: Not_Applicable — the server hosts no application" if na_r_iist_sv_000117

detail_r_iist_sv_000117 := "IIST-SV-000117: Not_a_Finding" if {
	not na_r_iist_sv_000117
	r_iist_sv_000117
}

detail_r_iist_sv_000117 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000117", concat(", ", missing_r_iist_sv_000117)]) if {
	not na_r_iist_sv_000117
	count(missing_r_iist_sv_000117) > 0
}

detail_r_iist_sv_000117 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000117", concat(", ", untyped_r_iist_sv_000117)]) if {
	not na_r_iist_sv_000117
	count(missing_r_iist_sv_000117) == 0
	count(untyped_r_iist_sv_000117) > 0
}

detail_r_iist_sv_000117 := "IIST-SV-000117: not attested — input.attest.app_user_management_outside_iis must be true (hosted application user management is done outside IIS, with supporting documentation)" if {
	not na_r_iist_sv_000117
	count(missing_r_iist_sv_000117) == 0
	count(untyped_r_iist_sv_000117) == 0
	not r_iist_sv_000117
}

finding_r_iist_sv_000117 := {
	"vuln_id": "V-218792",
	"stig_id": "IIST-SV-000117",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must not perform user management for hosted applications.",
	"check_type": "attestation",
	"status": status_r_iist_sv_000117,
	"detail": detail_r_iist_sv_000117,
}

# IIST-SV-000118 | V-218793 | CAT II | attestation
missing_r_iist_sv_000118 := []

default r_iist_sv_000118 := false

r_iist_sv_000118 if {
	count(missing_r_iist_sv_000118) == 0
	input.attest.only_required_programs_installed == true
}

default na_r_iist_sv_000118 := false

status_r_iist_sv_000118 := "Not_Applicable" if na_r_iist_sv_000118

status_r_iist_sv_000118 := "Not_a_Finding" if {
	not na_r_iist_sv_000118
	r_iist_sv_000118
}

status_r_iist_sv_000118 := "Open" if {
	not na_r_iist_sv_000118
	not r_iist_sv_000118
}

detail_r_iist_sv_000118 := "IIST-SV-000118: Not_Applicable — " if na_r_iist_sv_000118

detail_r_iist_sv_000118 := "IIST-SV-000118: Not_a_Finding" if {
	not na_r_iist_sv_000118
	r_iist_sv_000118
}

detail_r_iist_sv_000118 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000118", concat(", ", missing_r_iist_sv_000118)]) if {
	not na_r_iist_sv_000118
	count(missing_r_iist_sv_000118) > 0
}

detail_r_iist_sv_000118 := "IIST-SV-000118: not attested — input.attest.only_required_programs_installed must be true (no program other than those required for IIS web services (or ISSO-documented) is installed)" if {
	not na_r_iist_sv_000118
	count(missing_r_iist_sv_000118) == 0
	not r_iist_sv_000118
}

finding_r_iist_sv_000118 := {
	"vuln_id": "V-218793",
	"stig_id": "IIST-SV-000118",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must only contain functions necessary for operation.",
	"check_type": "attestation",
	"status": status_r_iist_sv_000118,
	"detail": detail_r_iist_sv_000118,
}

# IIST-SV-000119 | V-218794 | CAT II | machine
missing_r_iist_sv_000119 := [concat(".", p) | some p in [["iis", "server", "proxy", "installed"], ["iis", "roles", "approved_proxy"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000119 := [concat(".", p) | some p in [["iis", "roles", "approved_proxy"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000119 if {
	count([p | some p in [["iis", "roles", "approved_proxy"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000119) == 0
}

default r_iist_sv_000119 := false

r_iist_sv_000119 if {
	count(missing_r_iist_sv_000119) == 0
	count(untyped_r_iist_sv_000119) == 0
	input.iis.server.proxy.installed == false
}

r_iist_sv_000119 if {
	count(missing_r_iist_sv_000119) == 0
	count(untyped_r_iist_sv_000119) == 0
	input.iis.server.proxy.installed == true
	input.iis.server.proxy.enabled == false
}

default na_r_iist_sv_000119 := false

na_r_iist_sv_000119 if {
	selectors_ok_r_iist_sv_000119
	_role("approved_proxy")
}

status_r_iist_sv_000119 := "Not_Applicable" if na_r_iist_sv_000119

status_r_iist_sv_000119 := "Not_a_Finding" if {
	not na_r_iist_sv_000119
	r_iist_sv_000119
}

status_r_iist_sv_000119 := "Open" if {
	not na_r_iist_sv_000119
	not r_iist_sv_000119
}

detail_r_iist_sv_000119 := "IIST-SV-000119: Not_Applicable — the server is approved to be a proxy server" if na_r_iist_sv_000119

detail_r_iist_sv_000119 := "IIST-SV-000119: Not_a_Finding" if {
	not na_r_iist_sv_000119
	r_iist_sv_000119
}

detail_r_iist_sv_000119 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000119", concat(", ", missing_r_iist_sv_000119)]) if {
	not na_r_iist_sv_000119
	count(missing_r_iist_sv_000119) > 0
}

detail_r_iist_sv_000119 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000119", concat(", ", untyped_r_iist_sv_000119)]) if {
	not na_r_iist_sv_000119
	count(missing_r_iist_sv_000119) == 0
	count(untyped_r_iist_sv_000119) > 0
}

detail_r_iist_sv_000119 := "IIST-SV-000119: check failed — Application Request Routing \"Enable proxy\" must not be selected" if {
	not na_r_iist_sv_000119
	count(missing_r_iist_sv_000119) == 0
	count(untyped_r_iist_sv_000119) == 0
	not r_iist_sv_000119
}

finding_r_iist_sv_000119 := {
	"vuln_id": "V-218794",
	"stig_id": "IIST-SV-000119",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must not be both a website server and a proxy server.",
	"check_type": "machine",
	"status": status_r_iist_sv_000119,
	"detail": detail_r_iist_sv_000119,
}

# IIST-SV-000120 | V-218795 | CAT I | machine+attestation
missing_r_iist_sv_000120 := [concat(".", p) | some p in [["iis", "files", "sample_content"], ["collection_status", "sample_content"]]; not _collected(p)]

default r_iist_sv_000120 := false

r_iist_sv_000120 if {
	count(missing_r_iist_sv_000120) == 0
	is_array(input.iis.files.sample_content)
	input.collection_status.sample_content == "ok"
	count(input.iis.files.sample_content) == 0
	input.attest.no_sample_code_in_inetpub_msadc == true
}

default na_r_iist_sv_000120 := false

status_r_iist_sv_000120 := "Not_Applicable" if na_r_iist_sv_000120

status_r_iist_sv_000120 := "Not_a_Finding" if {
	not na_r_iist_sv_000120
	r_iist_sv_000120
}

status_r_iist_sv_000120 := "Open" if {
	not na_r_iist_sv_000120
	not r_iist_sv_000120
}

detail_r_iist_sv_000120 := "IIST-SV-000120: Not_Applicable — " if na_r_iist_sv_000120

detail_r_iist_sv_000120 := "IIST-SV-000120: Not_a_Finding" if {
	not na_r_iist_sv_000120
	r_iist_sv_000120
}

detail_r_iist_sv_000120 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000120", concat(", ", missing_r_iist_sv_000120)]) if {
	not na_r_iist_sv_000120
	count(missing_r_iist_sv_000120) > 0
}

detail_r_iist_sv_000120 := "IIST-SV-000120: check failed — no sample code under the known IIS sample folders; and input.attest.no_sample_code_in_inetpub_msadc must be true (inetpub and the msadc folders hold no executable sample code, example application or tutorial not used by a production site)" if {
	not na_r_iist_sv_000120
	count(missing_r_iist_sv_000120) == 0
	not r_iist_sv_000120
}

finding_r_iist_sv_000120 := {
	"vuln_id": "V-218795",
	"stig_id": "IIST-SV-000120",
	"severity": "CAT I",
	"rule_title": "All IIS 10.0 web server sample code, example applications, and tutorials must be removed from a production IIS 10.0 server.",
	"check_type": "machine+attestation",
	"status": status_r_iist_sv_000120,
	"detail": detail_r_iist_sv_000120,
}

# IIST-SV-000121 | V-218796 | CAT II | attestation
missing_r_iist_sv_000121 := []

default r_iist_sv_000121 := false

r_iist_sv_000121 if {
	count(missing_r_iist_sv_000121) == 0
	input.attest.no_accounts_from_uninstalled_features == true
}

default na_r_iist_sv_000121 := false

status_r_iist_sv_000121 := "Not_Applicable" if na_r_iist_sv_000121

status_r_iist_sv_000121 := "Not_a_Finding" if {
	not na_r_iist_sv_000121
	r_iist_sv_000121
}

status_r_iist_sv_000121 := "Open" if {
	not na_r_iist_sv_000121
	not r_iist_sv_000121
}

detail_r_iist_sv_000121 := "IIST-SV-000121: Not_Applicable — " if na_r_iist_sv_000121

detail_r_iist_sv_000121 := "IIST-SV-000121: Not_a_Finding" if {
	not na_r_iist_sv_000121
	r_iist_sv_000121
}

detail_r_iist_sv_000121 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000121", concat(", ", missing_r_iist_sv_000121)]) if {
	not na_r_iist_sv_000121
	count(missing_r_iist_sv_000121) > 0
}

detail_r_iist_sv_000121 := "IIST-SV-000121: not attested — input.attest.no_accounts_from_uninstalled_features must be true (no local account created by an uninstalled or unused feature remains)" if {
	not na_r_iist_sv_000121
	count(missing_r_iist_sv_000121) == 0
	not r_iist_sv_000121
}

finding_r_iist_sv_000121 := {
	"vuln_id": "V-218796",
	"stig_id": "IIST-SV-000121",
	"severity": "CAT II",
	"rule_title": "The accounts created by uninstalled features (i.e., tools, utilities, specific, etc.) must be deleted from the IIS 10.0 server.",
	"check_type": "attestation",
	"status": status_r_iist_sv_000121,
	"detail": detail_r_iist_sv_000121,
}

# IIST-SV-000123 | V-218797 | CAT II | attestation
missing_r_iist_sv_000123 := []

default r_iist_sv_000123 := false

r_iist_sv_000123 if {
	count(missing_r_iist_sv_000123) == 0
	input.attest.unneeded_features_removed_reviewed == true
}

default na_r_iist_sv_000123 := false

status_r_iist_sv_000123 := "Not_Applicable" if na_r_iist_sv_000123

status_r_iist_sv_000123 := "Not_a_Finding" if {
	not na_r_iist_sv_000123
	r_iist_sv_000123
}

status_r_iist_sv_000123 := "Open" if {
	not na_r_iist_sv_000123
	not r_iist_sv_000123
}

detail_r_iist_sv_000123 := "IIST-SV-000123: Not_Applicable — " if na_r_iist_sv_000123

detail_r_iist_sv_000123 := "IIST-SV-000123: Not_a_Finding" if {
	not na_r_iist_sv_000123
	r_iist_sv_000123
}

detail_r_iist_sv_000123 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000123", concat(", ", missing_r_iist_sv_000123)]) if {
	not na_r_iist_sv_000123
	count(missing_r_iist_sv_000123) > 0
}

detail_r_iist_sv_000123 := "IIST-SV-000123: not attested — input.attest.unneeded_features_removed_reviewed must be true (IIS and OS features, utilities, plug-ins and modules are reviewed and only those necessary remain)" if {
	not na_r_iist_sv_000123
	count(missing_r_iist_sv_000123) == 0
	not r_iist_sv_000123
}

finding_r_iist_sv_000123 := {
	"vuln_id": "V-218797",
	"stig_id": "IIST-SV-000123",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must be reviewed on a regular basis to remove any Operating System features, utility programs, plug-ins, and modules not necessary for operation.",
	"check_type": "attestation",
	"status": status_r_iist_sv_000123,
	"detail": detail_r_iist_sv_000123,
}

# IIST-SV-000124 | V-218798 | CAT II | machine
missing_r_iist_sv_000124 := [concat(".", p) | some p in [["iis", "server", "mime_map"], ["iis", "roles", "wsus"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000124 := [concat(".", p) | some p in [["iis", "roles", "wsus"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000124 if {
	count([p | some p in [["iis", "roles", "wsus"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000124) == 0
}

default r_iist_sv_000124 := false

r_iist_sv_000124 if {
	count(missing_r_iist_sv_000124) == 0
	count(untyped_r_iist_sv_000124) == 0
	_mime_ok(input.iis.server.mime_map)
}

default na_r_iist_sv_000124 := false

na_r_iist_sv_000124 if {
	selectors_ok_r_iist_sv_000124
	_role("wsus")
}

status_r_iist_sv_000124 := "Not_Applicable" if na_r_iist_sv_000124

status_r_iist_sv_000124 := "Not_a_Finding" if {
	not na_r_iist_sv_000124
	r_iist_sv_000124
}

status_r_iist_sv_000124 := "Open" if {
	not na_r_iist_sv_000124
	not r_iist_sv_000124
}

detail_r_iist_sv_000124 := "IIST-SV-000124: Not_Applicable — the server hosts WSUS" if na_r_iist_sv_000124

detail_r_iist_sv_000124 := "IIST-SV-000124: Not_a_Finding" if {
	not na_r_iist_sv_000124
	r_iist_sv_000124
}

detail_r_iist_sv_000124 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000124", concat(", ", missing_r_iist_sv_000124)]) if {
	not na_r_iist_sv_000124
	count(missing_r_iist_sv_000124) > 0
}

detail_r_iist_sv_000124 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000124", concat(", ", untyped_r_iist_sv_000124)]) if {
	not na_r_iist_sv_000124
	count(missing_r_iist_sv_000124) == 0
	count(untyped_r_iist_sv_000124) > 0
}

detail_r_iist_sv_000124 := "IIST-SV-000124: check failed — no MIME map for .exe, .dll, .com, .bat or .csh" if {
	not na_r_iist_sv_000124
	count(missing_r_iist_sv_000124) == 0
	count(untyped_r_iist_sv_000124) == 0
	not r_iist_sv_000124
}

finding_r_iist_sv_000124 := {
	"vuln_id": "V-218798",
	"stig_id": "IIST-SV-000124",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must have Multipurpose Internet Mail Extensions (MIME) that invoke OS shell programs disabled.",
	"check_type": "machine",
	"status": status_r_iist_sv_000124,
	"detail": detail_r_iist_sv_000124,
}

# IIST-SV-000125 | V-218799 | CAT II | machine
missing_r_iist_sv_000125 := [concat(".", p) | some p in [["iis", "features"]]; not _collected(p)]

default r_iist_sv_000125 := false

r_iist_sv_000125 if {
	count(missing_r_iist_sv_000125) == 0
	_features_collected
	not _feature("Web-DAV-Publishing")
}

default na_r_iist_sv_000125 := false

status_r_iist_sv_000125 := "Not_Applicable" if na_r_iist_sv_000125

status_r_iist_sv_000125 := "Not_a_Finding" if {
	not na_r_iist_sv_000125
	r_iist_sv_000125
}

status_r_iist_sv_000125 := "Open" if {
	not na_r_iist_sv_000125
	not r_iist_sv_000125
}

detail_r_iist_sv_000125 := "IIST-SV-000125: Not_Applicable — " if na_r_iist_sv_000125

detail_r_iist_sv_000125 := "IIST-SV-000125: Not_a_Finding" if {
	not na_r_iist_sv_000125
	r_iist_sv_000125
}

detail_r_iist_sv_000125 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000125", concat(", ", missing_r_iist_sv_000125)]) if {
	not na_r_iist_sv_000125
	count(missing_r_iist_sv_000125) > 0
}

detail_r_iist_sv_000125 := "IIST-SV-000125: check failed — WebDAV Publishing must not be installed" if {
	not na_r_iist_sv_000125
	count(missing_r_iist_sv_000125) == 0
	not r_iist_sv_000125
}

finding_r_iist_sv_000125 := {
	"vuln_id": "V-218799",
	"stig_id": "IIST-SV-000125",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must have Web Distributed Authoring and Versioning (WebDAV) disabled.",
	"check_type": "machine",
	"status": status_r_iist_sv_000125,
	"detail": detail_r_iist_sv_000125,
}

# IIST-SV-000130 | V-218801 | CAT II | machine
missing_r_iist_sv_000130 := [concat(".", p) | some p in [["iis", "files", "java_files"], ["collection_status", "java_files"]]; not _collected(p)]

default r_iist_sv_000130 := false

r_iist_sv_000130 if {
	count(missing_r_iist_sv_000130) == 0
	is_array(input.iis.files.java_files)
	input.collection_status.java_files == "ok"
	count(input.iis.files.java_files) == 0
}

default na_r_iist_sv_000130 := false

status_r_iist_sv_000130 := "Not_Applicable" if na_r_iist_sv_000130

status_r_iist_sv_000130 := "Not_a_Finding" if {
	not na_r_iist_sv_000130
	r_iist_sv_000130
}

status_r_iist_sv_000130 := "Open" if {
	not na_r_iist_sv_000130
	not r_iist_sv_000130
}

detail_r_iist_sv_000130 := "IIST-SV-000130: Not_Applicable — " if na_r_iist_sv_000130

detail_r_iist_sv_000130 := "IIST-SV-000130: Not_a_Finding" if {
	not na_r_iist_sv_000130
	r_iist_sv_000130
}

detail_r_iist_sv_000130 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000130", concat(", ", missing_r_iist_sv_000130)]) if {
	not na_r_iist_sv_000130
	count(missing_r_iist_sv_000130) > 0
}

detail_r_iist_sv_000130 := "IIST-SV-000130: check failed — no .java or .jpp file on the system" if {
	not na_r_iist_sv_000130
	count(missing_r_iist_sv_000130) == 0
	not r_iist_sv_000130
}

finding_r_iist_sv_000130 := {
	"vuln_id": "V-218801",
	"stig_id": "IIST-SV-000130",
	"severity": "CAT II",
	"rule_title": "Java software installed on a production IIS 10.0 web server must be limited to .class files and the Java Virtual Machine.",
	"check_type": "machine",
	"status": status_r_iist_sv_000130,
	"detail": detail_r_iist_sv_000130,
}

# IIST-SV-000131 | V-218802 | CAT I | attestation
missing_r_iist_sv_000131 := [concat(".", p) | some p in [["iis", "roles", "exchange_only"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000131 := [concat(".", p) | some p in [["iis", "roles", "exchange_only"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000131 if {
	count([p | some p in [["iis", "roles", "exchange_only"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000131) == 0
}

default r_iist_sv_000131 := false

r_iist_sv_000131 if {
	count(missing_r_iist_sv_000131) == 0
	count(untyped_r_iist_sv_000131) == 0
	input.attest.privileged_and_shell_access_documented == true
}

default na_r_iist_sv_000131 := false

na_r_iist_sv_000131 if {
	selectors_ok_r_iist_sv_000131
	_role("exchange_only")
}

status_r_iist_sv_000131 := "Not_Applicable" if na_r_iist_sv_000131

status_r_iist_sv_000131 := "Not_a_Finding" if {
	not na_r_iist_sv_000131
	r_iist_sv_000131
}

status_r_iist_sv_000131 := "Open" if {
	not na_r_iist_sv_000131
	not r_iist_sv_000131
}

detail_r_iist_sv_000131 := "IIST-SV-000131: Not_Applicable — IIS supports only Microsoft Exchange" if na_r_iist_sv_000131

detail_r_iist_sv_000131 := "IIST-SV-000131: Not_a_Finding" if {
	not na_r_iist_sv_000131
	r_iist_sv_000131
}

detail_r_iist_sv_000131 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000131", concat(", ", missing_r_iist_sv_000131)]) if {
	not na_r_iist_sv_000131
	count(missing_r_iist_sv_000131) > 0
}

detail_r_iist_sv_000131 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000131", concat(", ", untyped_r_iist_sv_000131)]) if {
	not na_r_iist_sv_000131
	count(missing_r_iist_sv_000131) == 0
	count(untyped_r_iist_sv_000131) > 0
}

detail_r_iist_sv_000131 := "IIST-SV-000131: not attested — input.attest.privileged_and_shell_access_documented must be true (every privileged account and every non-administrator shell / OS function access is mission essential and documented)" if {
	not na_r_iist_sv_000131
	count(missing_r_iist_sv_000131) == 0
	count(untyped_r_iist_sv_000131) == 0
	not r_iist_sv_000131
}

finding_r_iist_sv_000131 := {
	"vuln_id": "V-218802",
	"stig_id": "IIST-SV-000131",
	"severity": "CAT I",
	"rule_title": "IIS 10.0 Web server accounts accessing the directory tree, the shell, or other operating system functions and utilities must only be administrative accounts.",
	"check_type": "attestation",
	"status": status_r_iist_sv_000131,
	"detail": detail_r_iist_sv_000131,
}

# IIST-SV-000132 | V-218803 | CAT II | attestation
missing_r_iist_sv_000132 := [concat(".", p) | some p in [["iis", "roles", "hosts_application"], ["iis", "roles", "exchange_only"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000132 := [concat(".", p) | some p in [["iis", "roles", "hosts_application"], ["iis", "roles", "exchange_only"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000132 if {
	count([p | some p in [["iis", "roles", "hosts_application"], ["iis", "roles", "exchange_only"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000132) == 0
}

default r_iist_sv_000132 := false

r_iist_sv_000132 if {
	count(missing_r_iist_sv_000132) == 0
	count(untyped_r_iist_sv_000132) == 0
	input.attest.app_management_separated == true
}

default na_r_iist_sv_000132 := false

na_r_iist_sv_000132 if {
	selectors_ok_r_iist_sv_000132
	input.iis.roles.hosts_application == false
}

na_r_iist_sv_000132 if {
	selectors_ok_r_iist_sv_000132
	_role("exchange_only")
}

status_r_iist_sv_000132 := "Not_Applicable" if na_r_iist_sv_000132

status_r_iist_sv_000132 := "Not_a_Finding" if {
	not na_r_iist_sv_000132
	r_iist_sv_000132
}

status_r_iist_sv_000132 := "Open" if {
	not na_r_iist_sv_000132
	not r_iist_sv_000132
}

detail_r_iist_sv_000132 := "IIST-SV-000132: Not_Applicable — no hosted application, or Exchange" if na_r_iist_sv_000132

detail_r_iist_sv_000132 := "IIST-SV-000132: Not_a_Finding" if {
	not na_r_iist_sv_000132
	r_iist_sv_000132
}

detail_r_iist_sv_000132 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000132", concat(", ", missing_r_iist_sv_000132)]) if {
	not na_r_iist_sv_000132
	count(missing_r_iist_sv_000132) > 0
}

detail_r_iist_sv_000132 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000132", concat(", ", untyped_r_iist_sv_000132)]) if {
	not na_r_iist_sv_000132
	count(missing_r_iist_sv_000132) == 0
	count(untyped_r_iist_sv_000132) > 0
}

detail_r_iist_sv_000132 := "IIST-SV-000132: not attested — input.attest.app_management_separated must be true (application management is separated from web server management functions and authentication)" if {
	not na_r_iist_sv_000132
	count(missing_r_iist_sv_000132) == 0
	count(untyped_r_iist_sv_000132) == 0
	not r_iist_sv_000132
}

finding_r_iist_sv_000132 := {
	"vuln_id": "V-218803",
	"stig_id": "IIST-SV-000132",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must separate the hosted applications from hosted web server management functionality.",
	"check_type": "attestation",
	"status": status_r_iist_sv_000132,
	"detail": detail_r_iist_sv_000132,
}

# IIST-SV-000134 | V-218804 | CAT II | machine
missing_r_iist_sv_000134 := [concat(".", p) | some p in [["iis", "server", "session_state", "cookieless"], ["iis", "roles", "system_to_system_only"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000134 := [concat(".", p) | some p in [["iis", "roles", "system_to_system_only"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000134 if {
	count([p | some p in [["iis", "roles", "system_to_system_only"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000134) == 0
}

default r_iist_sv_000134 := false

r_iist_sv_000134 if {
	count(missing_r_iist_sv_000134) == 0
	count(untyped_r_iist_sv_000134) == 0
	input.iis.server.session_state.cookieless == "UseCookies"
}

default na_r_iist_sv_000134 := false

na_r_iist_sv_000134 if {
	selectors_ok_r_iist_sv_000134
	_aspnet_absent
}

na_r_iist_sv_000134 if {
	selectors_ok_r_iist_sv_000134
	_role("system_to_system_only")
}

status_r_iist_sv_000134 := "Not_Applicable" if na_r_iist_sv_000134

status_r_iist_sv_000134 := "Not_a_Finding" if {
	not na_r_iist_sv_000134
	r_iist_sv_000134
}

status_r_iist_sv_000134 := "Open" if {
	not na_r_iist_sv_000134
	not r_iist_sv_000134
}

detail_r_iist_sv_000134 := "IIST-SV-000134: Not_Applicable — ASP.NET is not installed, or the server is used only for restricted system-to-system maintenance" if na_r_iist_sv_000134

detail_r_iist_sv_000134 := "IIST-SV-000134: Not_a_Finding" if {
	not na_r_iist_sv_000134
	r_iist_sv_000134
}

detail_r_iist_sv_000134 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000134", concat(", ", missing_r_iist_sv_000134)]) if {
	not na_r_iist_sv_000134
	count(missing_r_iist_sv_000134) > 0
}

detail_r_iist_sv_000134 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000134", concat(", ", untyped_r_iist_sv_000134)]) if {
	not na_r_iist_sv_000134
	count(missing_r_iist_sv_000134) == 0
	count(untyped_r_iist_sv_000134) > 0
}

detail_r_iist_sv_000134 := "IIST-SV-000134: check failed — sessionState cookieless must be \"UseCookies\"" if {
	not na_r_iist_sv_000134
	count(missing_r_iist_sv_000134) == 0
	count(untyped_r_iist_sv_000134) == 0
	not r_iist_sv_000134
}

finding_r_iist_sv_000134 := {
	"vuln_id": "V-218804",
	"stig_id": "IIST-SV-000134",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must use cookies to track session state.",
	"check_type": "machine",
	"status": status_r_iist_sv_000134,
	"detail": detail_r_iist_sv_000134,
}

# IIST-SV-000135 | V-218805 | CAT II | machine
missing_r_iist_sv_000135 := [concat(".", p) | some p in [["iis", "server", "session_state", "cookieless"], ["iis", "server", "session_state", "timeout"], ["iis", "roles", "system_to_system_only"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000135 := [concat(".", p) | some p in [["iis", "roles", "system_to_system_only"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000135 if {
	count([p | some p in [["iis", "roles", "system_to_system_only"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000135) == 0
}

default r_iist_sv_000135 := false

r_iist_sv_000135 if {
	count(missing_r_iist_sv_000135) == 0
	count(untyped_r_iist_sv_000135) == 0
	input.iis.server.session_state.cookieless == "UseCookies"
	_session_minutes_ok(input.iis.server.session_state.timeout)
}

default na_r_iist_sv_000135 := false

na_r_iist_sv_000135 if {
	selectors_ok_r_iist_sv_000135
	_aspnet_absent
}

na_r_iist_sv_000135 if {
	selectors_ok_r_iist_sv_000135
	_role("system_to_system_only")
}

status_r_iist_sv_000135 := "Not_Applicable" if na_r_iist_sv_000135

status_r_iist_sv_000135 := "Not_a_Finding" if {
	not na_r_iist_sv_000135
	r_iist_sv_000135
}

status_r_iist_sv_000135 := "Open" if {
	not na_r_iist_sv_000135
	not r_iist_sv_000135
}

detail_r_iist_sv_000135 := "IIST-SV-000135: Not_Applicable — ASP.NET is not installed, or the server is used only for restricted system-to-system maintenance" if na_r_iist_sv_000135

detail_r_iist_sv_000135 := "IIST-SV-000135: Not_a_Finding" if {
	not na_r_iist_sv_000135
	r_iist_sv_000135
}

detail_r_iist_sv_000135 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000135", concat(", ", missing_r_iist_sv_000135)]) if {
	not na_r_iist_sv_000135
	count(missing_r_iist_sv_000135) > 0
}

detail_r_iist_sv_000135 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000135", concat(", ", untyped_r_iist_sv_000135)]) if {
	not na_r_iist_sv_000135
	count(missing_r_iist_sv_000135) == 0
	count(untyped_r_iist_sv_000135) > 0
}

detail_r_iist_sv_000135 := "IIST-SV-000135: check failed — sessionState cookieless \"UseCookies\" and Time-out 15 minutes or less" if {
	not na_r_iist_sv_000135
	count(missing_r_iist_sv_000135) == 0
	count(untyped_r_iist_sv_000135) == 0
	not r_iist_sv_000135
}

finding_r_iist_sv_000135 := {
	"vuln_id": "V-218805",
	"stig_id": "IIST-SV-000135",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must accept only system-generated session identifiers.",
	"check_type": "machine",
	"status": status_r_iist_sv_000135,
	"detail": detail_r_iist_sv_000135,
}

# IIST-SV-000136 | V-218806 | CAT II | attestation
missing_r_iist_sv_000136 := []

default r_iist_sv_000136 := false

r_iist_sv_000136 if {
	count(missing_r_iist_sv_000136) == 0
	input.attest.iis_disaster_recovery_documented == true
}

default na_r_iist_sv_000136 := false

status_r_iist_sv_000136 := "Not_Applicable" if na_r_iist_sv_000136

status_r_iist_sv_000136 := "Not_a_Finding" if {
	not na_r_iist_sv_000136
	r_iist_sv_000136
}

status_r_iist_sv_000136 := "Open" if {
	not na_r_iist_sv_000136
	not r_iist_sv_000136
}

detail_r_iist_sv_000136 := "IIST-SV-000136: Not_Applicable — " if na_r_iist_sv_000136

detail_r_iist_sv_000136 := "IIST-SV-000136: Not_a_Finding" if {
	not na_r_iist_sv_000136
	r_iist_sv_000136
}

detail_r_iist_sv_000136 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000136", concat(", ", missing_r_iist_sv_000136)]) if {
	not na_r_iist_sv_000136
	count(missing_r_iist_sv_000136) > 0
}

detail_r_iist_sv_000136 := "IIST-SV-000136: not attested — input.attest.iis_disaster_recovery_documented must be true (documented, tested disaster recovery / rollback methods exist for the web server)" if {
	not na_r_iist_sv_000136
	count(missing_r_iist_sv_000136) == 0
	not r_iist_sv_000136
}

finding_r_iist_sv_000136 := {
	"vuln_id": "V-218806",
	"stig_id": "IIST-SV-000136",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must augment re-creation to a stable and known baseline.",
	"check_type": "attestation",
	"status": status_r_iist_sv_000136,
	"detail": detail_r_iist_sv_000136,
}

# IIST-SV-000137 | V-218807 | CAT II | machine
missing_r_iist_sv_000137 := [concat(".", p) | some p in [["iis", "server", "machine_key", "validation"], ["iis", "server", "machine_key", "decryption"], ["iis", "roles", "exchange_only"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000137 := [concat(".", p) | some p in [["iis", "roles", "exchange_only"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000137 if {
	count([p | some p in [["iis", "roles", "exchange_only"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000137) == 0
}

default r_iist_sv_000137 := false

r_iist_sv_000137 if {
	count(missing_r_iist_sv_000137) == 0
	count(untyped_r_iist_sv_000137) == 0
	input.iis.server.machine_key.validation in {"HMACSHA256", "HMACSHA384", "HMACSHA512"}
	input.iis.server.machine_key.decryption == "Auto"
}

default na_r_iist_sv_000137 := false

na_r_iist_sv_000137 if {
	selectors_ok_r_iist_sv_000137
	_aspnet_absent
}

na_r_iist_sv_000137 if {
	selectors_ok_r_iist_sv_000137
	_role("exchange_only")
}

status_r_iist_sv_000137 := "Not_Applicable" if na_r_iist_sv_000137

status_r_iist_sv_000137 := "Not_a_Finding" if {
	not na_r_iist_sv_000137
	r_iist_sv_000137
}

status_r_iist_sv_000137 := "Open" if {
	not na_r_iist_sv_000137
	not r_iist_sv_000137
}

detail_r_iist_sv_000137 := "IIST-SV-000137: Not_Applicable — ASP.NET/.NET is not installed, or the server hosts Exchange" if na_r_iist_sv_000137

detail_r_iist_sv_000137 := "IIST-SV-000137: Not_a_Finding" if {
	not na_r_iist_sv_000137
	r_iist_sv_000137
}

detail_r_iist_sv_000137 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000137", concat(", ", missing_r_iist_sv_000137)]) if {
	not na_r_iist_sv_000137
	count(missing_r_iist_sv_000137) > 0
}

detail_r_iist_sv_000137 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000137", concat(", ", untyped_r_iist_sv_000137)]) if {
	not na_r_iist_sv_000137
	count(missing_r_iist_sv_000137) == 0
	count(untyped_r_iist_sv_000137) > 0
}

detail_r_iist_sv_000137 := "IIST-SV-000137: check failed — Machine Key validation HMACSHA256 or stronger and encryption \"Auto\"" if {
	not na_r_iist_sv_000137
	count(missing_r_iist_sv_000137) == 0
	count(untyped_r_iist_sv_000137) == 0
	not r_iist_sv_000137
}

finding_r_iist_sv_000137 := {
	"vuln_id": "V-218807",
	"stig_id": "IIST-SV-000137",
	"severity": "CAT II",
	"rule_title": "The production IIS 10.0 web server must utilize SHA2 encryption for the Machine Key.",
	"check_type": "machine",
	"status": status_r_iist_sv_000137,
	"detail": detail_r_iist_sv_000137,
}

# IIST-SV-000138 | V-218808 | CAT II | machine
missing_r_iist_sv_000138 := [concat(".", p) | some p in [["iis", "server", "directory_browse_enabled"]]; not _collected(p)]

default r_iist_sv_000138 := false

r_iist_sv_000138 if {
	count(missing_r_iist_sv_000138) == 0
	input.iis.server.directory_browse_enabled == false
}

default na_r_iist_sv_000138 := false

status_r_iist_sv_000138 := "Not_Applicable" if na_r_iist_sv_000138

status_r_iist_sv_000138 := "Not_a_Finding" if {
	not na_r_iist_sv_000138
	r_iist_sv_000138
}

status_r_iist_sv_000138 := "Open" if {
	not na_r_iist_sv_000138
	not r_iist_sv_000138
}

detail_r_iist_sv_000138 := "IIST-SV-000138: Not_Applicable — " if na_r_iist_sv_000138

detail_r_iist_sv_000138 := "IIST-SV-000138: Not_a_Finding" if {
	not na_r_iist_sv_000138
	r_iist_sv_000138
}

detail_r_iist_sv_000138 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000138", concat(", ", missing_r_iist_sv_000138)]) if {
	not na_r_iist_sv_000138
	count(missing_r_iist_sv_000138) > 0
}

detail_r_iist_sv_000138 := "IIST-SV-000138: check failed — Directory Browsing must be disabled" if {
	not na_r_iist_sv_000138
	count(missing_r_iist_sv_000138) == 0
	not r_iist_sv_000138
}

finding_r_iist_sv_000138 := {
	"vuln_id": "V-218808",
	"stig_id": "IIST-SV-000138",
	"severity": "CAT II",
	"rule_title": "Directory Browsing on the IIS 10.0 web server must be disabled.",
	"check_type": "machine",
	"status": status_r_iist_sv_000138,
	"detail": detail_r_iist_sv_000138,
}

# IIST-SV-000140 | V-218810 | CAT II | machine
missing_r_iist_sv_000140 := [concat(".", p) | some p in [["iis", "server", "http_errors_mode"], ["iis", "roles", "wsus"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000140 := [concat(".", p) | some p in [["iis", "roles", "wsus"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000140 if {
	count([p | some p in [["iis", "roles", "wsus"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000140) == 0
}

default r_iist_sv_000140 := false

r_iist_sv_000140 if {
	count(missing_r_iist_sv_000140) == 0
	count(untyped_r_iist_sv_000140) == 0
	_error_mode_ok(input.iis.server.http_errors_mode)
}

default na_r_iist_sv_000140 := false

na_r_iist_sv_000140 if {
	selectors_ok_r_iist_sv_000140
	_role("wsus")
}

status_r_iist_sv_000140 := "Not_Applicable" if na_r_iist_sv_000140

status_r_iist_sv_000140 := "Not_a_Finding" if {
	not na_r_iist_sv_000140
	r_iist_sv_000140
}

status_r_iist_sv_000140 := "Open" if {
	not na_r_iist_sv_000140
	not r_iist_sv_000140
}

detail_r_iist_sv_000140 := "IIST-SV-000140: Not_Applicable — the server hosts WSUS" if na_r_iist_sv_000140

detail_r_iist_sv_000140 := "IIST-SV-000140: Not_a_Finding" if {
	not na_r_iist_sv_000140
	r_iist_sv_000140
}

detail_r_iist_sv_000140 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000140", concat(", ", missing_r_iist_sv_000140)]) if {
	not na_r_iist_sv_000140
	count(missing_r_iist_sv_000140) > 0
}

detail_r_iist_sv_000140 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000140", concat(", ", untyped_r_iist_sv_000140)]) if {
	not na_r_iist_sv_000140
	count(missing_r_iist_sv_000140) == 0
	count(untyped_r_iist_sv_000140) > 0
}

detail_r_iist_sv_000140 := "IIST-SV-000140: check failed — Error Pages must be \"Detailed errors for local requests and custom error pages for remote requests\" or \"Custom error pages\"" if {
	not na_r_iist_sv_000140
	count(missing_r_iist_sv_000140) == 0
	count(untyped_r_iist_sv_000140) == 0
	not r_iist_sv_000140
}

finding_r_iist_sv_000140 := {
	"vuln_id": "V-218810",
	"stig_id": "IIST-SV-000140",
	"severity": "CAT II",
	"rule_title": "Warning and error messages displayed to clients must be modified to minimize the identity of the IIS 10.0 web server, patches, loaded modules, and directory paths.",
	"check_type": "machine",
	"status": status_r_iist_sv_000140,
	"detail": detail_r_iist_sv_000140,
}

# IIST-SV-000142 | V-218812 | CAT II | machine+attestation
missing_r_iist_sv_000142 := [concat(".", p) | some p in [["iis", "wmsvc", "ip_restrictions"], ["iis", "wmsvc", "deny_unlisted"], ["iis", "wmsvc", "installed"], ["iis", "wmsvc", "remote_enabled"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000142 := [concat(".", p) | some p in [["iis", "wmsvc", "installed"], ["iis", "wmsvc", "remote_enabled"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000142 if {
	count([p | some p in [["iis", "wmsvc", "installed"], ["iis", "wmsvc", "remote_enabled"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000142) == 0
}

default r_iist_sv_000142 := false

r_iist_sv_000142 if {
	count(missing_r_iist_sv_000142) == 0
	count(untyped_r_iist_sv_000142) == 0
	input.iis.wmsvc.deny_unlisted == true
	count(input.iis.wmsvc.ip_restrictions) > 0
	input.attest.wmsvc_allowed_ranges_secure == true
}

default na_r_iist_sv_000142 := false

na_r_iist_sv_000142 if {
	selectors_ok_r_iist_sv_000142
	input.iis.wmsvc.installed == false
}

na_r_iist_sv_000142 if {
	selectors_ok_r_iist_sv_000142
	input.iis.wmsvc.remote_enabled == false
}

status_r_iist_sv_000142 := "Not_Applicable" if na_r_iist_sv_000142

status_r_iist_sv_000142 := "Not_a_Finding" if {
	not na_r_iist_sv_000142
	r_iist_sv_000142
}

status_r_iist_sv_000142 := "Open" if {
	not na_r_iist_sv_000142
	not r_iist_sv_000142
}

detail_r_iist_sv_000142 := "IIST-SV-000142: Not_Applicable — the Web Management Service is not installed or remote connections are not enabled" if na_r_iist_sv_000142

detail_r_iist_sv_000142 := "IIST-SV-000142: Not_a_Finding" if {
	not na_r_iist_sv_000142
	r_iist_sv_000142
}

detail_r_iist_sv_000142 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000142", concat(", ", missing_r_iist_sv_000142)]) if {
	not na_r_iist_sv_000142
	count(missing_r_iist_sv_000142) > 0
}

detail_r_iist_sv_000142 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000142", concat(", ", untyped_r_iist_sv_000142)]) if {
	not na_r_iist_sv_000142
	count(missing_r_iist_sv_000142) == 0
	count(untyped_r_iist_sv_000142) > 0
}

detail_r_iist_sv_000142 := "IIST-SV-000142: check failed — Management Service IP Address Restrictions must be configured and deny unlisted clients; and input.attest.wmsvc_allowed_ranges_secure must be true (every Allow range is a known, secure range)" if {
	not na_r_iist_sv_000142
	count(missing_r_iist_sv_000142) == 0
	count(untyped_r_iist_sv_000142) == 0
	not r_iist_sv_000142
}

finding_r_iist_sv_000142 := {
	"vuln_id": "V-218812",
	"stig_id": "IIST-SV-000142",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must restrict inbound connections from non-secure zones.",
	"check_type": "machine+attestation",
	"status": status_r_iist_sv_000142,
	"detail": detail_r_iist_sv_000142,
}

# IIST-SV-000143 | V-218813 | CAT II | attestation
missing_r_iist_sv_000143 := []

default r_iist_sv_000143 := false

r_iist_sv_000143 if {
	count(missing_r_iist_sv_000143) == 0
	input.attest.site_shutdown_procedure_documented == true
}

default na_r_iist_sv_000143 := false

status_r_iist_sv_000143 := "Not_Applicable" if na_r_iist_sv_000143

status_r_iist_sv_000143 := "Not_a_Finding" if {
	not na_r_iist_sv_000143
	r_iist_sv_000143
}

status_r_iist_sv_000143 := "Open" if {
	not na_r_iist_sv_000143
	not r_iist_sv_000143
}

detail_r_iist_sv_000143 := "IIST-SV-000143: Not_Applicable — " if na_r_iist_sv_000143

detail_r_iist_sv_000143 := "IIST-SV-000143: Not_a_Finding" if {
	not na_r_iist_sv_000143
	r_iist_sv_000143
}

detail_r_iist_sv_000143 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000143", concat(", ", missing_r_iist_sv_000143)]) if {
	not na_r_iist_sv_000143
	count(missing_r_iist_sv_000143) > 0
}

detail_r_iist_sv_000143 := "IIST-SV-000143: not attested — input.attest.site_shutdown_procedure_documented must be true (documented procedures stop a site, all sites, or the server in the event of an attack)" if {
	not na_r_iist_sv_000143
	count(missing_r_iist_sv_000143) == 0
	not r_iist_sv_000143
}

finding_r_iist_sv_000143 := {
	"vuln_id": "V-218813",
	"stig_id": "IIST-SV-000143",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must provide the capability to immediately disconnect or disable remote access to the hosted applications.",
	"check_type": "attestation",
	"status": status_r_iist_sv_000143,
	"detail": detail_r_iist_sv_000143,
}

# IIST-SV-000144 | V-218814 | CAT II | machine
missing_r_iist_sv_000144 := [concat(".", p) | some p in [["iis", "files", "inetpub_acl"]]; not _collected(p)]

default r_iist_sv_000144 := false

r_iist_sv_000144 if {
	count(missing_r_iist_sv_000144) == 0
	count(input.iis.files.inetpub_acl) > 0
	every a in input.iis.files.inetpub_acl {
		_inetpub_ok(a)
	}
}

default na_r_iist_sv_000144 := false

status_r_iist_sv_000144 := "Not_Applicable" if na_r_iist_sv_000144

status_r_iist_sv_000144 := "Not_a_Finding" if {
	not na_r_iist_sv_000144
	r_iist_sv_000144
}

status_r_iist_sv_000144 := "Open" if {
	not na_r_iist_sv_000144
	not r_iist_sv_000144
}

detail_r_iist_sv_000144 := "IIST-SV-000144: Not_Applicable — " if na_r_iist_sv_000144

detail_r_iist_sv_000144 := "IIST-SV-000144: Not_a_Finding" if {
	not na_r_iist_sv_000144
	r_iist_sv_000144
}

detail_r_iist_sv_000144 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000144", concat(", ", missing_r_iist_sv_000144)]) if {
	not na_r_iist_sv_000144
	count(missing_r_iist_sv_000144) > 0
}

detail_r_iist_sv_000144 := "IIST-SV-000144: check failed — inetpub permissions must be no less restrictive than SYSTEM/Administrators/TrustedInstaller Full, application packages and Users read and execute, CREATOR OWNER Full" if {
	not na_r_iist_sv_000144
	count(missing_r_iist_sv_000144) == 0
	not r_iist_sv_000144
}

finding_r_iist_sv_000144 := {
	"vuln_id": "V-218814",
	"stig_id": "IIST-SV-000144",
	"severity": "CAT II",
	"rule_title": "IIS 10.0 web server system files must conform to minimum file permission requirements.",
	"check_type": "machine",
	"status": status_r_iist_sv_000144,
	"detail": detail_r_iist_sv_000144,
}

# IIST-SV-000145 | V-218815 | CAT II | machine+attestation
missing_r_iist_sv_000145 := [concat(".", p) | some p in [["iis", "server", "log", "period"]]; not _collected(p)]

default r_iist_sv_000145 := false

r_iist_sv_000145 if {
	count(missing_r_iist_sv_000145) == 0
	_rollover(input.iis.server.log)
}

r_iist_sv_000145 if {
	count(missing_r_iist_sv_000145) == 0
	input.attest.iis_log_path_capacity_sufficient == true
}

default na_r_iist_sv_000145 := false

status_r_iist_sv_000145 := "Not_Applicable" if na_r_iist_sv_000145

status_r_iist_sv_000145 := "Not_a_Finding" if {
	not na_r_iist_sv_000145
	r_iist_sv_000145
}

status_r_iist_sv_000145 := "Open" if {
	not na_r_iist_sv_000145
	not r_iist_sv_000145
}

detail_r_iist_sv_000145 := "IIST-SV-000145: Not_Applicable — " if na_r_iist_sv_000145

detail_r_iist_sv_000145 := "IIST-SV-000145: Not_a_Finding" if {
	not na_r_iist_sv_000145
	r_iist_sv_000145
}

detail_r_iist_sv_000145 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000145", concat(", ", missing_r_iist_sv_000145)]) if {
	not na_r_iist_sv_000145
	count(missing_r_iist_sv_000145) > 0
}

detail_r_iist_sv_000145 := "IIST-SV-000145: check failed — log files roll over on a schedule (Hourly, Daily, Weekly or Monthly) (or input.attest.iis_log_path_capacity_sufficient: the log path device has sufficient space to maintain all log files)" if {
	not na_r_iist_sv_000145
	count(missing_r_iist_sv_000145) == 0
	not r_iist_sv_000145
}

finding_r_iist_sv_000145 := {
	"vuln_id": "V-218815",
	"stig_id": "IIST-SV-000145",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must use a logging mechanism configured to allocate log record storage capacity large enough to accommodate the logging requirements of the IIS 10.0 web server.",
	"check_type": "machine+attestation",
	"status": status_r_iist_sv_000145,
	"detail": detail_r_iist_sv_000145,
}

# IIST-SV-000147 | V-218816 | CAT II | machine
missing_r_iist_sv_000147 := [concat(".", p) | some p in [["iis", "files", "inetmgr_acl"], ["iis", "designations", "web_manager_groups"], ["iis", "designations", "inetmgr_readers"]]; not _collected(p)]

default r_iist_sv_000147 := false

r_iist_sv_000147 if {
	count(missing_r_iist_sv_000147) == 0
	count(input.iis.files.inetmgr_acl) > 0
	every a in input.iis.files.inetmgr_acl {
		_inetmgr_ok(a)
	}
}

default na_r_iist_sv_000147 := false

status_r_iist_sv_000147 := "Not_Applicable" if na_r_iist_sv_000147

status_r_iist_sv_000147 := "Not_a_Finding" if {
	not na_r_iist_sv_000147
	r_iist_sv_000147
}

status_r_iist_sv_000147 := "Open" if {
	not na_r_iist_sv_000147
	not r_iist_sv_000147
}

detail_r_iist_sv_000147 := "IIST-SV-000147: Not_Applicable — " if na_r_iist_sv_000147

detail_r_iist_sv_000147 := "IIST-SV-000147: Not_a_Finding" if {
	not na_r_iist_sv_000147
	r_iist_sv_000147
}

detail_r_iist_sv_000147 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000147", concat(", ", missing_r_iist_sv_000147)]) if {
	not na_r_iist_sv_000147
	count(missing_r_iist_sv_000147) > 0
}

detail_r_iist_sv_000147 := "IIST-SV-000147: check failed — InetMgr.exe: Full control only TrustedInstaller, Web Managers and CREATOR OWNER; read/execute only non-web-manager Administrators, application packages, SYSTEM, Users and documented users" if {
	not na_r_iist_sv_000147
	count(missing_r_iist_sv_000147) == 0
	not r_iist_sv_000147
}

finding_r_iist_sv_000147 := {
	"vuln_id": "V-218816",
	"stig_id": "IIST-SV-000147",
	"severity": "CAT II",
	"rule_title": "Access to web administration tools must be restricted to the web manager and the web managers designees.",
	"check_type": "machine",
	"status": status_r_iist_sv_000147,
	"detail": detail_r_iist_sv_000147,
}

# IIST-SV-000148 | V-218817 | CAT II | machine
missing_r_iist_sv_000148 := [concat(".", p) | some p in [["iis", "installed_programs"], ["iis", "designations", "approved_programs"], ["collection_status", "installed_programs"]]; not _collected(p)]

default r_iist_sv_000148 := false

r_iist_sv_000148 if {
	count(missing_r_iist_sv_000148) == 0
	is_array(input.iis.installed_programs)
	input.collection_status.installed_programs == "ok"
	every p in input.iis.installed_programs {
		_program_ok(p)
	}
}

default na_r_iist_sv_000148 := false

status_r_iist_sv_000148 := "Not_Applicable" if na_r_iist_sv_000148

status_r_iist_sv_000148 := "Not_a_Finding" if {
	not na_r_iist_sv_000148
	r_iist_sv_000148
}

status_r_iist_sv_000148 := "Open" if {
	not na_r_iist_sv_000148
	not r_iist_sv_000148
}

detail_r_iist_sv_000148 := "IIST-SV-000148: Not_Applicable — " if na_r_iist_sv_000148

detail_r_iist_sv_000148 := "IIST-SV-000148: Not_a_Finding" if {
	not na_r_iist_sv_000148
	r_iist_sv_000148
}

detail_r_iist_sv_000148 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000148", concat(", ", missing_r_iist_sv_000148)]) if {
	not na_r_iist_sv_000148
	count(missing_r_iist_sv_000148) > 0
}

detail_r_iist_sv_000148 := "IIST-SV-000148: check failed — only the programs the check lists, or ISSO-signed additional software, may be installed" if {
	not na_r_iist_sv_000148
	count(missing_r_iist_sv_000148) == 0
	not r_iist_sv_000148
}

finding_r_iist_sv_000148 := {
	"vuln_id": "V-218817",
	"stig_id": "IIST-SV-000148",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must not be running on a system providing any other role.",
	"check_type": "machine",
	"status": status_r_iist_sv_000148,
	"detail": detail_r_iist_sv_000148,
}

# IIST-SV-000149 | V-218818 | CAT II | machine
missing_r_iist_sv_000149 := [concat(".", p) | some p in [["iis", "files", "printers_dir_exists"], ["iis", "features"]]; not _collected(p)]

default r_iist_sv_000149 := false

r_iist_sv_000149 if {
	count(missing_r_iist_sv_000149) == 0
	input.iis.files.printers_dir_exists == false
	_features_collected
	not _feature("Print-Internet")
}

default na_r_iist_sv_000149 := false

na_r_iist_sv_000149 if {
	_features_collected
	not _feature("Print-Services")
	not _feature("Print-Internet")
}

status_r_iist_sv_000149 := "Not_Applicable" if na_r_iist_sv_000149

status_r_iist_sv_000149 := "Not_a_Finding" if {
	not na_r_iist_sv_000149
	r_iist_sv_000149
}

status_r_iist_sv_000149 := "Open" if {
	not na_r_iist_sv_000149
	not r_iist_sv_000149
}

detail_r_iist_sv_000149 := "IIST-SV-000149: Not_Applicable — the Print Services and Internet Printing roles are not installed" if na_r_iist_sv_000149

detail_r_iist_sv_000149 := "IIST-SV-000149: Not_a_Finding" if {
	not na_r_iist_sv_000149
	r_iist_sv_000149
}

detail_r_iist_sv_000149 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000149", concat(", ", missing_r_iist_sv_000149)]) if {
	not na_r_iist_sv_000149
	count(missing_r_iist_sv_000149) > 0
}

detail_r_iist_sv_000149 := "IIST-SV-000149: check failed — %windir%\\web\\printers must not exist and Internet Printing must not be enabled" if {
	not na_r_iist_sv_000149
	count(missing_r_iist_sv_000149) == 0
	not r_iist_sv_000149
}

finding_r_iist_sv_000149 := {
	"vuln_id": "V-218818",
	"stig_id": "IIST-SV-000149",
	"severity": "CAT II",
	"rule_title": "The Internet Printing Protocol (IPP) must be disabled on the IIS 10.0 web server.",
	"check_type": "machine",
	"status": status_r_iist_sv_000149,
	"detail": detail_r_iist_sv_000149,
}

# IIST-SV-000151 | V-218819 | CAT II | machine
missing_r_iist_sv_000151 := [concat(".", p) | some p in [["registry", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters"], ["iis", "roles", "hosts_application"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000151 := [concat(".", p) | some p in [["iis", "roles", "hosts_application"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000151 if {
	count([p | some p in [["iis", "roles", "hosts_application"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000151) == 0
}

default r_iist_sv_000151 := false

r_iist_sv_000151 if {
	count(missing_r_iist_sv_000151) == 0
	count(untyped_r_iist_sv_000151) == 0
	_num(_reg(`HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`, "URIEnableCache")) >= 0
	_num(_reg(`HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`, "UriMaxUriBytes")) >= 0
	_num(_reg(`HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`, "UriScavengerPeriod")) >= 0
}

default na_r_iist_sv_000151 := false

na_r_iist_sv_000151 if {
	selectors_ok_r_iist_sv_000151
	input.iis.roles.hosts_application == false
}

status_r_iist_sv_000151 := "Not_Applicable" if na_r_iist_sv_000151

status_r_iist_sv_000151 := "Not_a_Finding" if {
	not na_r_iist_sv_000151
	r_iist_sv_000151
}

status_r_iist_sv_000151 := "Open" if {
	not na_r_iist_sv_000151
	not r_iist_sv_000151
}

detail_r_iist_sv_000151 := "IIST-SV-000151: Not_Applicable — the server hosts no application" if na_r_iist_sv_000151

detail_r_iist_sv_000151 := "IIST-SV-000151: Not_a_Finding" if {
	not na_r_iist_sv_000151
	r_iist_sv_000151
}

detail_r_iist_sv_000151 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000151", concat(", ", missing_r_iist_sv_000151)]) if {
	not na_r_iist_sv_000151
	count(missing_r_iist_sv_000151) > 0
}

detail_r_iist_sv_000151 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000151", concat(", ", untyped_r_iist_sv_000151)]) if {
	not na_r_iist_sv_000151
	count(missing_r_iist_sv_000151) == 0
	count(untyped_r_iist_sv_000151) > 0
}

detail_r_iist_sv_000151 := "IIST-SV-000151: check failed — URIEnableCache, UriMaxUriBytes and UriScavengerPeriod must be explicitly configured (REG_DWORD) under HTTP\\Parameters" if {
	not na_r_iist_sv_000151
	count(missing_r_iist_sv_000151) == 0
	count(untyped_r_iist_sv_000151) == 0
	not r_iist_sv_000151
}

finding_r_iist_sv_000151 := {
	"vuln_id": "V-218819",
	"stig_id": "IIST-SV-000151",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must be tuned to handle the operational requirements of the hosted application.",
	"check_type": "machine",
	"status": status_r_iist_sv_000151,
	"detail": detail_r_iist_sv_000151,
}

# IIST-SV-000152 | V-218820 | CAT II | machine
missing_r_iist_sv_000152 := [concat(".", p) | some p in [["iis", "server", "asp_keep_session_id_secure"]]; not _collected(p)]

default r_iist_sv_000152 := false

r_iist_sv_000152 if {
	count(missing_r_iist_sv_000152) == 0
	input.iis.server.asp_keep_session_id_secure == true
}

default na_r_iist_sv_000152 := false

status_r_iist_sv_000152 := "Not_Applicable" if na_r_iist_sv_000152

status_r_iist_sv_000152 := "Not_a_Finding" if {
	not na_r_iist_sv_000152
	r_iist_sv_000152
}

status_r_iist_sv_000152 := "Open" if {
	not na_r_iist_sv_000152
	not r_iist_sv_000152
}

detail_r_iist_sv_000152 := "IIST-SV-000152: Not_Applicable — " if na_r_iist_sv_000152

detail_r_iist_sv_000152 := "IIST-SV-000152: Not_a_Finding" if {
	not na_r_iist_sv_000152
	r_iist_sv_000152
}

detail_r_iist_sv_000152 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000152", concat(", ", missing_r_iist_sv_000152)]) if {
	not na_r_iist_sv_000152
	count(missing_r_iist_sv_000152) > 0
}

detail_r_iist_sv_000152 := "IIST-SV-000152: check failed — system.webServer/asp session keepSessionIdSecure must be True" if {
	not na_r_iist_sv_000152
	count(missing_r_iist_sv_000152) == 0
	not r_iist_sv_000152
}

finding_r_iist_sv_000152 := {
	"vuln_id": "V-218820",
	"stig_id": "IIST-SV-000152",
	"severity": "CAT II",
	"rule_title": "IIS 10.0 web server session IDs must be sent to the client using TLS.",
	"check_type": "machine",
	"status": status_r_iist_sv_000152,
	"detail": detail_r_iist_sv_000152,
}

# IIST-SV-000153 | V-218821 | CAT I | machine
missing_r_iist_sv_000153 := [concat(".", p) | some p in [["registry", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Server"], ["registry", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server"], ["registry", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.1\\Server"], ["registry", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 3.0\\Server"]]; not _collected(p)]

default r_iist_sv_000153 := false

r_iist_sv_000153 if {
	count(missing_r_iist_sv_000153) == 0
	_tls_on("TLS 1.2")
	_tls_off("TLS 1.0")
	_tls_off("TLS 1.1")
	_ssl3_ok
}

default na_r_iist_sv_000153 := false

status_r_iist_sv_000153 := "Not_Applicable" if na_r_iist_sv_000153

status_r_iist_sv_000153 := "Not_a_Finding" if {
	not na_r_iist_sv_000153
	r_iist_sv_000153
}

status_r_iist_sv_000153 := "Open" if {
	not na_r_iist_sv_000153
	not r_iist_sv_000153
}

detail_r_iist_sv_000153 := "IIST-SV-000153: Not_Applicable — " if na_r_iist_sv_000153

detail_r_iist_sv_000153 := "IIST-SV-000153: Not_a_Finding" if {
	not na_r_iist_sv_000153
	r_iist_sv_000153
}

detail_r_iist_sv_000153 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000153", concat(", ", missing_r_iist_sv_000153)]) if {
	not na_r_iist_sv_000153
	count(missing_r_iist_sv_000153) > 0
}

detail_r_iist_sv_000153 := "IIST-SV-000153: check failed — SCHANNEL TLS 1.2 Server DisabledByDefault 0 / Enabled 1; TLS 1.0 and 1.1 Server DisabledByDefault 1 / Enabled 0; SSL 3.0 Server absent or DisabledByDefault 1 / Enabled 0" if {
	not na_r_iist_sv_000153
	count(missing_r_iist_sv_000153) == 0
	not r_iist_sv_000153
}

finding_r_iist_sv_000153 := {
	"vuln_id": "V-218821",
	"stig_id": "IIST-SV-000153",
	"severity": "CAT I",
	"rule_title": "An IIS 10.0 web server must maintain the confidentiality of controlled information during transmission through the use of an approved Transport Layer Security (TLS) version.",
	"check_type": "machine",
	"status": status_r_iist_sv_000153,
	"detail": detail_r_iist_sv_000153,
}

# IIST-SV-000154 | V-218822 | CAT II | machine+attestation
missing_r_iist_sv_000154 := [concat(".", p) | some p in [["registry", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Server"], ["registry", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server"], ["registry", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.1\\Server"]]; not _collected(p)]

default r_iist_sv_000154 := false

r_iist_sv_000154 if {
	count(missing_r_iist_sv_000154) == 0
	_tls_on("TLS 1.2")
	_tls_off("TLS 1.0")
	_tls_off("TLS 1.1")
	input.attest.no_non_fips_algorithms == true
}

default na_r_iist_sv_000154 := false

status_r_iist_sv_000154 := "Not_Applicable" if na_r_iist_sv_000154

status_r_iist_sv_000154 := "Not_a_Finding" if {
	not na_r_iist_sv_000154
	r_iist_sv_000154
}

status_r_iist_sv_000154 := "Open" if {
	not na_r_iist_sv_000154
	not r_iist_sv_000154
}

detail_r_iist_sv_000154 := "IIST-SV-000154: Not_Applicable — " if na_r_iist_sv_000154

detail_r_iist_sv_000154 := "IIST-SV-000154: Not_a_Finding" if {
	not na_r_iist_sv_000154
	r_iist_sv_000154
}

detail_r_iist_sv_000154 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000154", concat(", ", missing_r_iist_sv_000154)]) if {
	not na_r_iist_sv_000154
	count(missing_r_iist_sv_000154) > 0
}

detail_r_iist_sv_000154 := "IIST-SV-000154: check failed — only TLS 1.2 or higher is enabled; and input.attest.no_non_fips_algorithms must be true (the documentation and deployed configuration enable no non-FIPS-approved algorithm)" if {
	not na_r_iist_sv_000154
	count(missing_r_iist_sv_000154) == 0
	not r_iist_sv_000154
}

finding_r_iist_sv_000154 := {
	"vuln_id": "V-218822",
	"stig_id": "IIST-SV-000154",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must maintain the confidentiality of controlled information during transmission through the use of an approved Transport Layer Security (TLS) version.",
	"check_type": "machine+attestation",
	"status": status_r_iist_sv_000154,
	"detail": detail_r_iist_sv_000154,
}

# IIST-SV-000156 | V-218823 | CAT I | attestation
missing_r_iist_sv_000156 := []

default r_iist_sv_000156 := false

r_iist_sv_000156 if {
	count(missing_r_iist_sv_000156) == 0
	input.attest.iis_account_default_passwords_changed == true
}

default na_r_iist_sv_000156 := false

status_r_iist_sv_000156 := "Not_Applicable" if na_r_iist_sv_000156

status_r_iist_sv_000156 := "Not_a_Finding" if {
	not na_r_iist_sv_000156
	r_iist_sv_000156
}

status_r_iist_sv_000156 := "Open" if {
	not na_r_iist_sv_000156
	not r_iist_sv_000156
}

detail_r_iist_sv_000156 := "IIST-SV-000156: Not_Applicable — " if na_r_iist_sv_000156

detail_r_iist_sv_000156 := "IIST-SV-000156: Not_a_Finding" if {
	not na_r_iist_sv_000156
	r_iist_sv_000156
}

detail_r_iist_sv_000156 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000156", concat(", ", missing_r_iist_sv_000156)]) if {
	not na_r_iist_sv_000156
	count(missing_r_iist_sv_000156) > 0
}

detail_r_iist_sv_000156 := "IIST-SV-000156: not attested — input.attest.iis_account_default_passwords_changed must be true (every local account used by IIS has its default password changed)" if {
	not na_r_iist_sv_000156
	count(missing_r_iist_sv_000156) == 0
	not r_iist_sv_000156
}

finding_r_iist_sv_000156 := {
	"vuln_id": "V-218823",
	"stig_id": "IIST-SV-000156",
	"severity": "CAT I",
	"rule_title": "All accounts installed with the IIS 10.0 web server software and tools must have passwords assigned and default passwords changed.",
	"check_type": "attestation",
	"status": status_r_iist_sv_000156,
	"detail": detail_r_iist_sv_000156,
}

# IIST-SV-000158 | V-218824 | CAT II | machine
missing_r_iist_sv_000158 := [concat(".", p) | some p in [["iis", "server", "isapi_cgi", "not_listed_isapis_allowed"], ["iis", "server", "isapi_cgi", "not_listed_cgis_allowed"]]; not _collected(p)]

default r_iist_sv_000158 := false

r_iist_sv_000158 if {
	count(missing_r_iist_sv_000158) == 0
	input.iis.server.isapi_cgi.not_listed_isapis_allowed == false
	input.iis.server.isapi_cgi.not_listed_cgis_allowed == false
}

default na_r_iist_sv_000158 := false

status_r_iist_sv_000158 := "Not_Applicable" if na_r_iist_sv_000158

status_r_iist_sv_000158 := "Not_a_Finding" if {
	not na_r_iist_sv_000158
	r_iist_sv_000158
}

status_r_iist_sv_000158 := "Open" if {
	not na_r_iist_sv_000158
	not r_iist_sv_000158
}

detail_r_iist_sv_000158 := "IIST-SV-000158: Not_Applicable — " if na_r_iist_sv_000158

detail_r_iist_sv_000158 := "IIST-SV-000158: Not_a_Finding" if {
	not na_r_iist_sv_000158
	r_iist_sv_000158
}

detail_r_iist_sv_000158 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000158", concat(", ", missing_r_iist_sv_000158)]) if {
	not na_r_iist_sv_000158
	count(missing_r_iist_sv_000158) > 0
}

detail_r_iist_sv_000158 := "IIST-SV-000158: check failed — \"Allow unspecified CGI modules\" and \"Allow unspecified ISAPI modules\" must not be checked" if {
	not na_r_iist_sv_000158
	count(missing_r_iist_sv_000158) == 0
	not r_iist_sv_000158
}

finding_r_iist_sv_000158 := {
	"vuln_id": "V-218824",
	"stig_id": "IIST-SV-000158",
	"severity": "CAT II",
	"rule_title": "Unspecified file extensions on a production IIS 10.0 web server must be removed.",
	"check_type": "machine",
	"status": status_r_iist_sv_000158,
	"detail": detail_r_iist_sv_000158,
}

# IIST-SV-000159 | V-218825 | CAT II | machine
missing_r_iist_sv_000159 := [concat(".", p) | some p in [["iis", "server", "authorization_rules"], ["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "exchange_only"], ["iis", "roles", "public_facing"], ["iis", "roles", "behind_proxy"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000159 := [concat(".", p) | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "exchange_only"], ["iis", "roles", "public_facing"], ["iis", "roles", "behind_proxy"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000159 if {
	count([p | some p in [["iis", "roles", "sharepoint"], ["iis", "roles", "wsus"], ["iis", "roles", "exchange_only"], ["iis", "roles", "public_facing"], ["iis", "roles", "behind_proxy"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000159) == 0
}

default r_iist_sv_000159 := false

r_iist_sv_000159 if {
	count(missing_r_iist_sv_000159) == 0
	count(untyped_r_iist_sv_000159) == 0
	_auth_rules_ok(input.iis.server.authorization_rules)
}

default na_r_iist_sv_000159 := false

na_r_iist_sv_000159 if {
	selectors_ok_r_iist_sv_000159
	_aspnet_absent
}

na_r_iist_sv_000159 if {
	selectors_ok_r_iist_sv_000159
	_role("sharepoint")
}

na_r_iist_sv_000159 if {
	selectors_ok_r_iist_sv_000159
	_role("wsus")
}

na_r_iist_sv_000159 if {
	selectors_ok_r_iist_sv_000159
	_role("exchange_only")
}

na_r_iist_sv_000159 if {
	selectors_ok_r_iist_sv_000159
	_role("public_facing")
}

na_r_iist_sv_000159 if {
	selectors_ok_r_iist_sv_000159
	_role("behind_proxy")
}

status_r_iist_sv_000159 := "Not_Applicable" if na_r_iist_sv_000159

status_r_iist_sv_000159 := "Not_a_Finding" if {
	not na_r_iist_sv_000159
	r_iist_sv_000159
}

status_r_iist_sv_000159 := "Open" if {
	not na_r_iist_sv_000159
	not r_iist_sv_000159
}

detail_r_iist_sv_000159 := "IIST-SV-000159: Not_Applicable — ASP.NET not installed, or SharePoint, WSUS, Exchange, public facing, or behind a load balancer / proxy" if na_r_iist_sv_000159

detail_r_iist_sv_000159 := "IIST-SV-000159: Not_a_Finding" if {
	not na_r_iist_sv_000159
	r_iist_sv_000159
}

detail_r_iist_sv_000159 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000159", concat(", ", missing_r_iist_sv_000159)]) if {
	not na_r_iist_sv_000159
	count(missing_r_iist_sv_000159) > 0
}

detail_r_iist_sv_000159 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000159", concat(", ", untyped_r_iist_sv_000159)]) if {
	not na_r_iist_sv_000159
	count(missing_r_iist_sv_000159) == 0
	count(untyped_r_iist_sv_000159) > 0
}

detail_r_iist_sv_000159 := "IIST-SV-000159: check failed — .NET Authorization Rules must be exactly \"All Users\" Allow and \"Anonymous Users\" Deny" if {
	not na_r_iist_sv_000159
	count(missing_r_iist_sv_000159) == 0
	count(untyped_r_iist_sv_000159) == 0
	not r_iist_sv_000159
}

finding_r_iist_sv_000159 := {
	"vuln_id": "V-218825",
	"stig_id": "IIST-SV-000159",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 web server must have a global authorization rule configured to restrict access.",
	"check_type": "machine",
	"status": status_r_iist_sv_000159,
	"detail": detail_r_iist_sv_000159,
}

# IIST-SV-000160 | V-228572 | CAT II | attestation
missing_r_iist_sv_000160 := [concat(".", p) | some p in [["iis", "roles", "smtp_relay"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000160 := [concat(".", p) | some p in [["iis", "roles", "smtp_relay"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000160 if {
	count([p | some p in [["iis", "roles", "smtp_relay"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000160) == 0
}

default r_iist_sv_000160 := false

r_iist_sv_000160 if {
	count(missing_r_iist_sv_000160) == 0
	count(untyped_r_iist_sv_000160) == 0
	input.attest.smtp_relay_tls_and_ip_restricted == true
}

default na_r_iist_sv_000160 := false

na_r_iist_sv_000160 if {
	selectors_ok_r_iist_sv_000160
	input.iis.roles.smtp_relay == false
}

status_r_iist_sv_000160 := "Not_Applicable" if na_r_iist_sv_000160

status_r_iist_sv_000160 := "Not_a_Finding" if {
	not na_r_iist_sv_000160
	r_iist_sv_000160
}

status_r_iist_sv_000160 := "Open" if {
	not na_r_iist_sv_000160
	not r_iist_sv_000160
}

detail_r_iist_sv_000160 := "IIST-SV-000160: Not_Applicable — the server runs no SMTP relay service" if na_r_iist_sv_000160

detail_r_iist_sv_000160 := "IIST-SV-000160: Not_a_Finding" if {
	not na_r_iist_sv_000160
	r_iist_sv_000160
}

detail_r_iist_sv_000160 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000160", concat(", ", missing_r_iist_sv_000160)]) if {
	not na_r_iist_sv_000160
	count(missing_r_iist_sv_000160) > 0
}

detail_r_iist_sv_000160 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000160", concat(", ", untyped_r_iist_sv_000160)]) if {
	not na_r_iist_sv_000160
	count(missing_r_iist_sv_000160) == 0
	count(untyped_r_iist_sv_000160) > 0
}

detail_r_iist_sv_000160 := "IIST-SV-000160: not attested — input.attest.smtp_relay_tls_and_ip_restricted must be true (the SMTP relay uses TLS and allows only a specific IP address from the relay's network)" if {
	not na_r_iist_sv_000160
	count(missing_r_iist_sv_000160) == 0
	count(untyped_r_iist_sv_000160) == 0
	not r_iist_sv_000160
}

finding_r_iist_sv_000160 := {
	"vuln_id": "V-228572",
	"stig_id": "IIST-SV-000160",
	"severity": "CAT II",
	"rule_title": "An IIS Server must be configured to be a SMTP relay must require authentication.",
	"check_type": "attestation",
	"status": status_r_iist_sv_000160,
	"detail": detail_r_iist_sv_000160,
}

# IIST-SV-000200 | V-218826 | CAT II | machine
missing_r_iist_sv_000200 := [concat(".", p) | some p in [["iis", "server", "site_defaults", "max_connections"]]; not _collected(p)]

default r_iist_sv_000200 := false

r_iist_sv_000200 if {
	count(missing_r_iist_sv_000200) == 0
	_num(input.iis.server.site_defaults.max_connections) > 0
}

default na_r_iist_sv_000200 := false

status_r_iist_sv_000200 := "Not_Applicable" if na_r_iist_sv_000200

status_r_iist_sv_000200 := "Not_a_Finding" if {
	not na_r_iist_sv_000200
	r_iist_sv_000200
}

status_r_iist_sv_000200 := "Open" if {
	not na_r_iist_sv_000200
	not r_iist_sv_000200
}

detail_r_iist_sv_000200 := "IIST-SV-000200: Not_Applicable — " if na_r_iist_sv_000200

detail_r_iist_sv_000200 := "IIST-SV-000200: Not_a_Finding" if {
	not na_r_iist_sv_000200
	r_iist_sv_000200
}

detail_r_iist_sv_000200 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000200", concat(", ", missing_r_iist_sv_000200)]) if {
	not na_r_iist_sv_000200
	count(missing_r_iist_sv_000200) > 0
}

detail_r_iist_sv_000200 := "IIST-SV-000200: check failed — siteDefaults limits maxConnections must be greater than zero" if {
	not na_r_iist_sv_000200
	count(missing_r_iist_sv_000200) == 0
	not r_iist_sv_000200
}

finding_r_iist_sv_000200 := {
	"vuln_id": "V-218826",
	"stig_id": "IIST-SV-000200",
	"severity": "CAT II",
	"rule_title": "The IIS 10.0 websites MaxConnections setting must be configured to limit the number of allowed simultaneous session requests.",
	"check_type": "machine",
	"status": status_r_iist_sv_000200,
	"detail": detail_r_iist_sv_000200,
}

# IIST-SV-000205 | V-218827 | CAT III | machine
missing_r_iist_sv_000205 := [concat(".", p) | some p in [["iis", "server", "hsts_supported"], ["iis", "roles", "wsus"], ["iis", "roles", "ocsp_crl_only"], ["iis", "roles", "hsts_at_proxy"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_iist_sv_000205 := [concat(".", p) | some p in [["iis", "roles", "wsus"], ["iis", "roles", "ocsp_crl_only"], ["iis", "roles", "hsts_at_proxy"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_iist_sv_000205 if {
	count([p | some p in [["iis", "roles", "wsus"], ["iis", "roles", "ocsp_crl_only"], ["iis", "roles", "hsts_at_proxy"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_iist_sv_000205) == 0
}

default r_iist_sv_000205 := false

r_iist_sv_000205 if {
	count(missing_r_iist_sv_000205) == 0
	count(untyped_r_iist_sv_000205) == 0
	h := input.iis.server.site_defaults.hsts
	h.enabled == true
	h.include_sub_domains == true
	_num(h.max_age) > 0
	h.redirect_http_to_https == true
}

r_iist_sv_000205 if {
	count(missing_r_iist_sv_000205) == 0
	count(untyped_r_iist_sv_000205) == 0
	input.iis.server.hsts_supported == false
}

default na_r_iist_sv_000205 := false

na_r_iist_sv_000205 if {
	selectors_ok_r_iist_sv_000205
	_role("wsus")
}

na_r_iist_sv_000205 if {
	selectors_ok_r_iist_sv_000205
	_role("ocsp_crl_only")
}

na_r_iist_sv_000205 if {
	selectors_ok_r_iist_sv_000205
	_role("hsts_at_proxy")
}

status_r_iist_sv_000205 := "Not_Applicable" if na_r_iist_sv_000205

status_r_iist_sv_000205 := "Not_a_Finding" if {
	not na_r_iist_sv_000205
	r_iist_sv_000205
}

status_r_iist_sv_000205 := "Open" if {
	not na_r_iist_sv_000205
	not r_iist_sv_000205
}

detail_r_iist_sv_000205 := "IIST-SV-000205: Not_Applicable — WSUS, OCSP/CRL only, or HSTS handled at the load balancer / proxy" if na_r_iist_sv_000205

detail_r_iist_sv_000205 := "IIST-SV-000205: Not_a_Finding" if {
	not na_r_iist_sv_000205
	r_iist_sv_000205
}

detail_r_iist_sv_000205 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000205", concat(", ", missing_r_iist_sv_000205)]) if {
	not na_r_iist_sv_000205
	count(missing_r_iist_sv_000205) > 0
}

detail_r_iist_sv_000205 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["IIST-SV-000205", concat(", ", untyped_r_iist_sv_000205)]) if {
	not na_r_iist_sv_000205
	count(missing_r_iist_sv_000205) == 0
	count(untyped_r_iist_sv_000205) > 0
}

detail_r_iist_sv_000205 := "IIST-SV-000205: check failed — siteDefaults HSTS enabled, includeSubDomains, max-age > 0 and redirectHttpToHttps all True (or the OS does not support HSTS)" if {
	not na_r_iist_sv_000205
	count(missing_r_iist_sv_000205) == 0
	count(untyped_r_iist_sv_000205) == 0
	not r_iist_sv_000205
}

finding_r_iist_sv_000205 := {
	"vuln_id": "V-218827",
	"stig_id": "IIST-SV-000205",
	"severity": "CAT III",
	"rule_title": "The IIS 10.0 web server must enable HTTP Strict Transport Security (HSTS).",
	"check_type": "machine",
	"status": status_r_iist_sv_000205,
	"detail": detail_r_iist_sv_000205,
}

# IIST-SV-000215 | V-241789 | CAT III | machine
missing_r_iist_sv_000215 := [concat(".", p) | some p in [["iis", "server", "custom_headers"]]; not _collected(p)]

default r_iist_sv_000215 := false

r_iist_sv_000215 if {
	count(missing_r_iist_sv_000215) == 0
	is_array(input.iis.server.custom_headers)
	count([h | some h in input.iis.server.custom_headers; lower(h) == "x-powered-by"]) == 0
}

default na_r_iist_sv_000215 := false

na_r_iist_sv_000215 if {
	_aspnet_absent
}

status_r_iist_sv_000215 := "Not_Applicable" if na_r_iist_sv_000215

status_r_iist_sv_000215 := "Not_a_Finding" if {
	not na_r_iist_sv_000215
	r_iist_sv_000215
}

status_r_iist_sv_000215 := "Open" if {
	not na_r_iist_sv_000215
	not r_iist_sv_000215
}

detail_r_iist_sv_000215 := "IIST-SV-000215: Not_Applicable — ASP.NET is not installed" if na_r_iist_sv_000215

detail_r_iist_sv_000215 := "IIST-SV-000215: Not_a_Finding" if {
	not na_r_iist_sv_000215
	r_iist_sv_000215
}

detail_r_iist_sv_000215 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000215", concat(", ", missing_r_iist_sv_000215)]) if {
	not na_r_iist_sv_000215
	count(missing_r_iist_sv_000215) > 0
}

detail_r_iist_sv_000215 := "IIST-SV-000215: check failed — the X-Powered-By HTTP response header must be removed" if {
	not na_r_iist_sv_000215
	count(missing_r_iist_sv_000215) == 0
	not r_iist_sv_000215
}

finding_r_iist_sv_000215 := {
	"vuln_id": "V-241789",
	"stig_id": "IIST-SV-000215",
	"severity": "CAT III",
	"rule_title": "ASP.NET version must be removed from the HTTP Response Header information.",
	"check_type": "machine",
	"status": status_r_iist_sv_000215,
	"detail": detail_r_iist_sv_000215,
}

# IIST-SV-000220 | V-268325 | CAT II | machine
missing_r_iist_sv_000220 := [concat(".", p) | some p in [["registry", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters", "DisableRequestSmuggling"]]; not _collected(p)]

default r_iist_sv_000220 := false

r_iist_sv_000220 if {
	count(missing_r_iist_sv_000220) == 0
	_num(_reg(`HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`, "DisableRequestSmuggling")) == 1
}

default na_r_iist_sv_000220 := false

status_r_iist_sv_000220 := "Not_Applicable" if na_r_iist_sv_000220

status_r_iist_sv_000220 := "Not_a_Finding" if {
	not na_r_iist_sv_000220
	r_iist_sv_000220
}

status_r_iist_sv_000220 := "Open" if {
	not na_r_iist_sv_000220
	not r_iist_sv_000220
}

detail_r_iist_sv_000220 := "IIST-SV-000220: Not_Applicable — " if na_r_iist_sv_000220

detail_r_iist_sv_000220 := "IIST-SV-000220: Not_a_Finding" if {
	not na_r_iist_sv_000220
	r_iist_sv_000220
}

detail_r_iist_sv_000220 := sprintf("%s: evidence missing — %s not collected", ["IIST-SV-000220", concat(", ", missing_r_iist_sv_000220)]) if {
	not na_r_iist_sv_000220
	count(missing_r_iist_sv_000220) > 0
}

detail_r_iist_sv_000220 := "IIST-SV-000220: check failed — HTTP\\Parameters DisableRequestSmuggling must be 1" if {
	not na_r_iist_sv_000220
	count(missing_r_iist_sv_000220) == 0
	not r_iist_sv_000220
}

finding_r_iist_sv_000220 := {
	"vuln_id": "V-268325",
	"stig_id": "IIST-SV-000220",
	"severity": "CAT II",
	"rule_title": "The Request Smuggling filter must be enabled.",
	"check_type": "machine",
	"status": status_r_iist_sv_000220,
	"detail": detail_r_iist_sv_000220,
}

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "iis.designations.approved_programs" if {
	v := input.iis.designations.approved_programs
	not type_name(v) in {"array"}
}

_unreadable contains "iis.designations.approved_programs[]" if {
	some v1 in input.iis.designations.approved_programs
	not type_name(v1) in {"string"}
}

_unreadable contains "iis.designations.approved_programs[]" if {
	some v1 in input.iis.designations.approved_programs
	trim_space(v1) == ""
}

_unreadable contains "iis.designations.inetmgr_readers" if {
	v := input.iis.designations.inetmgr_readers
	not type_name(v) in {"array"}
}

_unreadable contains "iis.designations.inetmgr_readers[]" if {
	some v1 in input.iis.designations.inetmgr_readers
	not type_name(v1) in {"string"}
}

_unreadable contains "iis.designations.inetmgr_readers[]" if {
	some v1 in input.iis.designations.inetmgr_readers
	trim_space(v1) == ""
}

_unreadable contains "iis.designations.web_manager_groups" if {
	v := input.iis.designations.web_manager_groups
	not type_name(v) in {"array"}
}

_unreadable contains "iis.designations.web_manager_groups[]" if {
	some v1 in input.iis.designations.web_manager_groups
	not type_name(v1) in {"string"}
}

_unreadable contains "iis.designations.web_manager_groups[]" if {
	some v1 in input.iis.designations.web_manager_groups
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

_unreadable contains "iis.features[]" if {
	count(input.iis.features) > 0
	every x in input.iis.features {
		is_string(x)
		trim_space(x) == ""
	}
}

_unreadable contains "iis.files.inetmgr_acl" if {
	v := input.iis.files.inetmgr_acl
	not type_name(v) in {"array"}
}

_unreadable contains "iis.files.inetmgr_acl[].rights" if {
	some v1 in input.iis.files.inetmgr_acl
	v := v1.rights
	not type_name(v) in {"string"}
}

_unreadable contains "iis.files.inetmgr_acl[].rights" if {
	some v1 in input.iis.files.inetmgr_acl
	not "rights" in object.keys(v1)
}

_unreadable contains "iis.files.inetpub_acl" if {
	v := input.iis.files.inetpub_acl
	not type_name(v) in {"array"}
}

_unreadable contains "iis.files.inetpub_acl[].rights" if {
	some v1 in input.iis.files.inetpub_acl
	v := v1.rights
	not type_name(v) in {"string"}
}

_unreadable contains "iis.files.inetpub_acl[].rights" if {
	some v1 in input.iis.files.inetpub_acl
	trim_space(v1.rights) == ""
}

_unreadable contains "iis.files.inetpub_acl[].rights" if {
	some v1 in input.iis.files.inetpub_acl
	not "rights" in object.keys(v1)
}

_unreadable contains "iis.server.custom_headers" if {
	v := input.iis.server.custom_headers
	not type_name(v) in {"array"}
}

_unreadable contains "iis.server.custom_headers[]" if {
	some v1 in input.iis.server.custom_headers
	not type_name(v1) in {"string"}
}

_unreadable contains "iis.server.custom_headers[]" if {
	some v1 in input.iis.server.custom_headers
	trim_space(v1) == ""
}

_unreadable contains "iis.server.hsts_supported" if {
	v := input.iis.server.hsts_supported
	not type_name(v) in {"boolean"}
}

_unreadable contains "iis.server.log.custom_fields[]" if {
	some v1 in input.iis.server.log.custom_fields
	not type_name(v1) in {"object"}
}

_unreadable contains "iis.server.log.custom_fields[].source_name" if {
	some v1 in input.iis.server.log.custom_fields
	v := v1.source_name
	not type_name(v) in {"string"}
}

_unreadable contains "iis.server.log.custom_fields[].source_name" if {
	some v1 in input.iis.server.log.custom_fields
	not "source_name" in object.keys(v1)
}

_unreadable contains "iis.server.log.custom_fields[].source_type" if {
	some v1 in input.iis.server.log.custom_fields
	v := v1.source_type
	not type_name(v) in {"string"}
}

_unreadable contains "iis.server.log.custom_fields[].source_type" if {
	some v1 in input.iis.server.log.custom_fields
	not "source_type" in object.keys(v1)
}

_unreadable contains "iis.server.mime_map[]" if {
	some v1 in input.iis.server.mime_map
	not type_name(v1) in {"object"}
}

_unreadable contains "iis.server.mime_map[].file_extension" if {
	some v1 in input.iis.server.mime_map
	v := v1.file_extension
	not type_name(v) in {"string"}
}

_unreadable contains "iis.server.mime_map[].file_extension" if {
	some v1 in input.iis.server.mime_map
	trim_space(v1.file_extension) == ""
}

_unreadable contains "iis.server.mime_map[].file_extension" if {
	some v1 in input.iis.server.mime_map
	not "file_extension" in object.keys(v1)
}

_unreadable contains "iis.server.proxy.enabled" if {
	v := input.iis.server.proxy.enabled
	not type_name(v) in {"boolean"}
}

_unreadable contains "iis.wmsvc.ip_restrictions" if {
	v := input.iis.wmsvc.ip_restrictions
	not type_name(v) in {"array"}
}

_unreadable contains "iis.wmsvc.ip_restrictions[]" if {
	some v1 in input.iis.wmsvc.ip_restrictions
	not type_name(v1) in {"object"}
}

_unreadable contains "registry[]" if {
	some v1 in input.registry
	not type_name(v1) in {"object"}
}

_unreadable contains "registry[].DisabledByDefault" if {
	some v1 in input.registry
	v := v1.DisabledByDefault
	not type_name(v) in {"number", "string"}
}

_unreadable contains "registry[].Enabled" if {
	some v1 in input.registry
	v := v1.Enabled
	not type_name(v) in {"number", "string"}
}

# the rules that read each of those places
_readers := {
	"iis.designations.approved_programs": {"IIST-SV-000148"},
	"iis.designations.approved_programs[]": {"IIST-SV-000148"},
	"iis.designations.inetmgr_readers": {"IIST-SV-000147"},
	"iis.designations.inetmgr_readers[]": {"IIST-SV-000147"},
	"iis.designations.web_manager_groups": {"IIST-SV-000147"},
	"iis.designations.web_manager_groups[]": {"IIST-SV-000147"},
	"iis.features": {"IIST-SV-000125", "IIST-SV-000134", "IIST-SV-000135", "IIST-SV-000137", "IIST-SV-000149", "IIST-SV-000159", "IIST-SV-000215"},
	"iis.features[]": {"IIST-SV-000125", "IIST-SV-000134", "IIST-SV-000135", "IIST-SV-000137", "IIST-SV-000149", "IIST-SV-000159", "IIST-SV-000215"},
	"iis.files.inetmgr_acl": {"IIST-SV-000147"},
	"iis.files.inetmgr_acl[].rights": {"IIST-SV-000147"},
	"iis.files.inetpub_acl": {"IIST-SV-000144"},
	"iis.files.inetpub_acl[].rights": {"IIST-SV-000144"},
	"iis.server.custom_headers": {"IIST-SV-000215"},
	"iis.server.custom_headers[]": {"IIST-SV-000215"},
	"iis.server.hsts_supported": {"IIST-SV-000205"},
	"iis.server.log.custom_fields[]": {"IIST-SV-000110", "IIST-SV-000111"},
	"iis.server.log.custom_fields[].source_name": {"IIST-SV-000110", "IIST-SV-000111"},
	"iis.server.log.custom_fields[].source_type": {"IIST-SV-000110", "IIST-SV-000111"},
	"iis.server.mime_map": {"IIST-SV-000124"},
	"iis.server.mime_map[]": {"IIST-SV-000124"},
	"iis.server.mime_map[].file_extension": {"IIST-SV-000124"},
	"iis.server.proxy.enabled": {"IIST-SV-000119"},
	"iis.wmsvc.ip_restrictions": {"IIST-SV-000142"},
	"iis.wmsvc.ip_restrictions[]": {"IIST-SV-000142"},
	"registry[]": {"IIST-SV-000153", "IIST-SV-000154"},
	"registry[].DisabledByDefault": {"IIST-SV-000153", "IIST-SV-000154"},
	"registry[].Enabled": {"IIST-SV-000153", "IIST-SV-000154"},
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
		finding_r_iist_sv_000103,
		finding_r_iist_sv_000110,
		finding_r_iist_sv_000111,
		finding_r_iist_sv_000116,
		finding_r_iist_sv_000117,
		finding_r_iist_sv_000118,
		finding_r_iist_sv_000119,
		finding_r_iist_sv_000120,
		finding_r_iist_sv_000121,
		finding_r_iist_sv_000123,
		finding_r_iist_sv_000124,
		finding_r_iist_sv_000125,
		finding_r_iist_sv_000130,
		finding_r_iist_sv_000131,
		finding_r_iist_sv_000132,
		finding_r_iist_sv_000134,
		finding_r_iist_sv_000135,
		finding_r_iist_sv_000136,
		finding_r_iist_sv_000137,
		finding_r_iist_sv_000138,
		finding_r_iist_sv_000140,
		finding_r_iist_sv_000142,
		finding_r_iist_sv_000143,
		finding_r_iist_sv_000144,
		finding_r_iist_sv_000145,
		finding_r_iist_sv_000147,
		finding_r_iist_sv_000148,
		finding_r_iist_sv_000149,
		finding_r_iist_sv_000151,
		finding_r_iist_sv_000152,
		finding_r_iist_sv_000153,
		finding_r_iist_sv_000154,
		finding_r_iist_sv_000156,
		finding_r_iist_sv_000158,
		finding_r_iist_sv_000159,
		finding_r_iist_sv_000160,
		finding_r_iist_sv_000200,
		finding_r_iist_sv_000205,
		finding_r_iist_sv_000215,
		finding_r_iist_sv_000220,
	]
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
