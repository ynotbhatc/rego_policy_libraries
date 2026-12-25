# METADATA
# title: "DISA STIG — Microsoft Windows Server Domain Name System (DNS) Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_windows_server_dns
#   source: disa
#   domains: [windows, network]
#   coverage:
#     checks: 80
#     cited: 80
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.windows_server_dns.core

# DISA STIG — Microsoft Windows Server Domain Name System (DNS) Security Technical Implementation Guide
# V2R6 | Release: 6 Benchmark Date: 30 Sep 2026
# 80 rules — every rule in the catalog (5 CAT I): 53 machine-checked,
# 3 machine-checked plus an attestation, 24 attestation-only (DISA's check is a
# documentation review or human judgment); 54 carry the check's Not Applicable clause.
# IDs/severities/titles verified against the DISA XCCDF on 2026-12-05
# (tools/stig_generators/gen_windows_services.py; regenerate, don't hand-edit).
# FAIL-CLOSED: a rule whose evidence is absent is Open with detail
# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until
# input.attest.<key> is true; Not_Applicable only on an explicit fact. Input contract:
#   Windows Server DNS input contract (one evaluation per DNS server; DnsServer PowerShell module via
#   ansible.windows.win_powershell, community.windows.win_dns_* where they apply, ansible.windows.win_reg_stat):
#     input.dns.server.recursion_enabled     : Get-DnsServerRecursion .Enable (bool)
#     input.dns.server.forwarders            : Get-DnsServerForwarder .IPAddress (list; [] when none)
#     input.dns.server.use_root_hint         : Get-DnsServerForwarder .UseRootHint (bool)
#     input.dns.server.root_hints            : Get-DnsServerRootHint -> [{name_server}] ([] when empty)
#     input.dns.server.event_log_level       : Get-DnsServerDiagnostics .EventLogLevel (0 none, 1 errors, 2 errors and
#                                              warnings, 4 all events)
#     input.dns.server.enable_version_query  : Get-DnsServerSetting -All .EnableVersionQuery (0 = version queries refused)
#     input.dns.server.enable_dnssec         : Get-DnsServerSetting -All .EnableDnsSec (1 = DNSSEC aware)
#     input.dns.server.rrl_mode              : Get-DnsServerResponseRateLimiting .Mode ("Enable" / "Disable" / "LogOnly")
#     input.dns.zones                        : Get-DnsServerZone (+ per-zone queries) -> [{name, zone_type, is_ds_integrated,
#                                              is_auto_created, dynamic_update ("None"|"NonsecureAndSecure"|"Secure"),
#                                              secure_secondaries ("NoTransfer"|"TransferToZoneNameServer"|"TransferToSecureServers"|
#                                              "TransferAnyServer"), notify ("NoNotify"|"Notify"|"NotifyServers"),
#                                              wins_lookup (bool, a WINS record is configured), rr_types (record types present,
#                                              Get-DnsServerResourceRecord), aaaa_addresses (AAAA record data),
#                                              rrsig_query_ok (bool: Resolve-DnsName <host in zone> -Server <this server> -DnssecOk
#                                              returned RRSIG records), soa_serial, ns_soa_serials [{server, serial}],
#                                              ns_checks [{server, responded (bool), authoritative (bool)}] (each NS queried for a
#                                              host record), delegated_children [names], ds_owners [names] (Get-DnsServerResourceRecord
#                                              -RRType DS), dnssec {ds_validity_hours, ksk_dnskey_validity_hours, zsk_dnskey_validity_hours
#                                              (Get-DnsServerDnsSecZoneSetting / Get-DnsServerSigningKey), algorithms [..],
#                                              ksk_auto_rollover [bool per KSK], nsec3param_inception, dnskey_inception}}]
#                                              Auto-created zones and TrustAnchors are out of scope; a zone whose is_ds_integrated is
#                                              not true is treated as file-backed.
#     input.dns.trust_anchors                : Get-DnsServerTrustAnchor per hosted zone -> [{zone, type ("DNSKEY"|"DS")}]
#     input.dns.nrpt_policies                : Get-DnsClientNrptPolicy -> [{namespace, dnssec_validation_required (bool)}]
#     input.dns.ipsec_rules                  : connection security rules (Get-NetIPsecRule + auth sets) -> [{name, protocol,
#                                              local_ports [..], inbound_security, outbound_security ("Request"),
#                                              signing_algorithm ("RSA"), first_auth_methods [{method ("MachineCert"), ca_issuer}],
#                                              remote_addresses [..]}]
#     input.dns.log_acl                      : Get-Acl "DNS Server.evtx" .Access -> [{identity, access_type, rights}]
#     input.dns.crypto_keys_folder_exists    : bool, %ALLUSERSPROFILE%\Microsoft\Crypto\Keys exists
#     input.dns.crypto_keys_acl              : Get-Acl (recurse) of that folder -> [{path, identity, access_type, rights}]
#     input.dns.crypto_folder_exists         : bool, %ALLUSERSPROFILE%\Microsoft\Crypto exists
#     input.dns.crypto_owners                : owners of that folder, subfolders and files -> [{path, owner}]
#     input.dns.service_account              : the account the DNS Server service runs as (Win32_Service StartName)
#     input.network.adapters                 : enabled adapters with an IP address -> [{name, dhcp_enabled (bool),
#                                              ip_addresses [..], gateways [..]}]
#     input.user_rights[<constant>]          : accounts holding a user right (secedit export; an unassigned right is absent)
#     input.dns.environment                  : explicit facts the N/A clauses read: classified (bool), caching_only (bool,
#                                              serves no zones authoritatively), caching_server (bool, standalone caching role),
#                                              sinkhole_not_authoritative (bool), all_dns_servers_ad_integrated (bool),
#                                              all_zone_name_servers_are_dcs (bool), non_ad_secondaries (bool)
#     input.dns.designations                 : organization data: internal_root_servers [names], auditors_group,
#                                              security_log_app_accounts [names], dns_server_ips [..], internal_ca (issuer)
#     input.collection_status.<query>        : "ok" when a list query ran to completion (zones, trust_anchors,
#                                              nrpt_policies, ipsec_rules, adapters)
#     input.attest.<key>                     : organizational attestations (see each rule)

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

# ── DNS helpers ────────────────────────────────────────────────────────────────────────────────
# zones in scope: not auto-created, not the TrustAnchors zone
_in_scope(z) if {
	not z.is_auto_created == true
	z.name != "TrustAnchors"
}

# file-backed (non-AD-integrated) zone; a zone not positively AD-integrated counts as file-backed
_file(z) if {
	_in_scope(z)
	not z.is_ds_integrated == true
}

_zones_ran if {
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
}

# the server hosts only Active Directory-integrated zones (the N/A clause of most DNSSEC checks)
_only_ad if {
	_zones_ran
	count([z | some z in input.dns.zones; _file(z)]) == 0
}

_classified if input.dns.environment.classified == true

_read_rights := {
	"Read", "ReadAndExecute", "ReadData", "ListDirectory", "ReadAttributes", "ReadExtendedAttributes",
	"ReadPermissions", "Synchronize", "ExecuteFile", "Traverse", "GenericRead", "-2147483648",
}

_read_only(a) if a.access_type == "Deny"

_read_only(a) if {
	a.access_type == "Allow"
	every r in _rights(a.rights) {
		r in _read_rights
	}
}

_hours_in(v, lo, hi) if {
	n := _num(v)
	n >= lo
	n <= hi
}

_fips_algs := {"RsaSha1", "RsaSha1NSec3", "RsaSha256", "RsaSha512", "ECDsaP256Sha256", "ECDsaP384Sha384"}

_link_local(a) if {
	is_string(a)
	some p in ["fe8", "fe9", "fea", "feb"]
	startswith(lower(trim_space(a)), p)
}

_right(c) := v if {
	is_object(input.user_rights)
	v := object.get(input.user_rights, c, [])
	is_array(v)
}

# a connection security rule that authenticates DNS server-to-server traffic as the checks describe
_ipsec_auth_ok(r) if {
	r.inbound_security == "Request"
	r.outbound_security == "Request"
	r.signing_algorithm == "RSA"
}

_ipsec_tcp53(r) if {
	_ipsec_auth_ok(r)
	upper(r.protocol) == "TCP"
	"53" in {sprintf("%v", [p]) | some p in r.local_ports}
	every ip in input.dns.designations.dns_server_ips {
		ip in {a | some a in r.remote_addresses}
	}
}

_ipsec_cert(r) if {
	_ipsec_auth_ok(r)
	some m in r.first_auth_methods
	m.method == "MachineCert"
	m.ca_issuer == input.dns.designations.internal_ca
}

_trust_points(name) := count([t | some t in input.dns.trust_anchors; lower(t.zone) == lower(name); t.type == "DNSKEY"])

_log_ace_ok(e) if _short(e.identity) in {"eventlog", "system", "administrators"}

_log_ace_ok(e) if {
	not _short(e.identity) in {"eventlog", "system", "administrators"}
	_read_only(e)
}

_keys_ace_ok(e) if _short(e.identity) in {"system", "administrators"}

_keys_ace_ok(e) if {
	not _short(e.identity) in {"system", "administrators"}
	_read_only(e)
}

# LocalSystem is reported as the owner NT AUTHORITY\SYSTEM
_owner_is_service(o) if _short(o) == _short(input.dns.service_account)

_owner_is_service(o) if {
	lower(input.dns.service_account) == "localsystem"
	_short(o) == "system"
}

_dnssec_used if {
	some z in input.dns.zones
	_file(z)
	z.rrsig_query_ok == true
}

# WDNS-22-000001 | V-259334 | CAT II | machine
missing_r_wdns_22_000001 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"]]; not _collected(p)]

default r_wdns_22_000001 := false

_ok_r_wdns_22_000001(x) if {
	not _in_scope(x)
}

_ok_r_wdns_22_000001(x) if {
	x.is_ds_integrated == false
}

_ok_r_wdns_22_000001(x) if {
	x.dynamic_update == "Secure"
}

bad_r_wdns_22_000001 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000001(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000001 := []

r_wdns_22_000001 if {
	count(missing_r_wdns_22_000001) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000001) == 0
}

default na_r_wdns_22_000001 := false

status_r_wdns_22_000001 := "Not_Applicable" if na_r_wdns_22_000001

status_r_wdns_22_000001 := "Not_a_Finding" if {
	not na_r_wdns_22_000001
	r_wdns_22_000001
}

status_r_wdns_22_000001 := "Open" if {
	not na_r_wdns_22_000001
	not r_wdns_22_000001
}

detail_r_wdns_22_000001 := "WDNS-22-000001: Not_Applicable — " if na_r_wdns_22_000001

detail_r_wdns_22_000001 := "WDNS-22-000001: Not_a_Finding" if {
	not na_r_wdns_22_000001
	r_wdns_22_000001
}

detail_r_wdns_22_000001 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000001", concat(", ", missing_r_wdns_22_000001)]) if {
	not na_r_wdns_22_000001
	count(missing_r_wdns_22_000001) > 0
}

detail_r_wdns_22_000001 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000001", "every AD-integrated zone must allow only \"Secure only\" dynamic updates", concat(", ", bad_r_wdns_22_000001)]) if {
	not na_r_wdns_22_000001
	count(missing_r_wdns_22_000001) == 0
	not r_wdns_22_000001
	count(bad_r_wdns_22_000001) > 0
}

detail_r_wdns_22_000001 := "WDNS-22-000001: check failed — every AD-integrated zone must allow only \"Secure only\" dynamic updates" if {
	not na_r_wdns_22_000001
	count(missing_r_wdns_22_000001) == 0
	not r_wdns_22_000001
	count(bad_r_wdns_22_000001) == 0
}

finding_r_wdns_22_000001 := {
	"vuln_id": "V-259334",
	"stig_id": "WDNS-22-000001",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must restrict incoming dynamic update requests to known clients.",
	"check_type": "machine",
	"status": status_r_wdns_22_000001,
	"detail": detail_r_wdns_22_000001,
}

# WDNS-22-000002 | V-259335 | CAT II | machine
missing_r_wdns_22_000002 := [concat(".", p) | some p in [["dns", "server", "event_log_level"]]; not _collected(p)]

default r_wdns_22_000002 := false

r_wdns_22_000002 if {
	count(missing_r_wdns_22_000002) == 0
	input.dns.server.event_log_level in {2, 4}
}

default na_r_wdns_22_000002 := false

status_r_wdns_22_000002 := "Not_Applicable" if na_r_wdns_22_000002

status_r_wdns_22_000002 := "Not_a_Finding" if {
	not na_r_wdns_22_000002
	r_wdns_22_000002
}

status_r_wdns_22_000002 := "Open" if {
	not na_r_wdns_22_000002
	not r_wdns_22_000002
}

detail_r_wdns_22_000002 := "WDNS-22-000002: Not_Applicable — " if na_r_wdns_22_000002

detail_r_wdns_22_000002 := "WDNS-22-000002: Not_a_Finding" if {
	not na_r_wdns_22_000002
	r_wdns_22_000002
}

detail_r_wdns_22_000002 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000002", concat(", ", missing_r_wdns_22_000002)]) if {
	not na_r_wdns_22_000002
	count(missing_r_wdns_22_000002) > 0
}

detail_r_wdns_22_000002 := "WDNS-22-000002: check failed — DNS Event Logging must be \"Errors and warnings\" (2) or \"All events\" (4)" if {
	not na_r_wdns_22_000002
	count(missing_r_wdns_22_000002) == 0
	not r_wdns_22_000002
}

finding_r_wdns_22_000002 := {
	"vuln_id": "V-259335",
	"stig_id": "WDNS-22-000002",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must be configured to record who added/modified/deleted DNS zone information.",
	"check_type": "machine",
	"status": status_r_wdns_22_000002,
	"detail": detail_r_wdns_22_000002,
}

# WDNS-22-000003 | V-259336 | CAT II | attestation
missing_r_wdns_22_000003 := [concat(".", p) | some p in [["dns", "environment", "all_zone_name_servers_are_dcs"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000003 := [concat(".", p) | some p in [["dns", "environment", "all_zone_name_servers_are_dcs"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000003 if {
	count([p | some p in [["dns", "environment", "all_zone_name_servers_are_dcs"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000003) == 0
}

default r_wdns_22_000003 := false

r_wdns_22_000003 if {
	count(missing_r_wdns_22_000003) == 0
	count(untyped_r_wdns_22_000003) == 0
	input.attest.dns_identity_validation_errors_notified == true
}

default na_r_wdns_22_000003 := false

na_r_wdns_22_000003 if {
	selectors_ok_r_wdns_22_000003
	_only_ad
	input.dns.environment.all_zone_name_servers_are_dcs == true
}

status_r_wdns_22_000003 := "Not_Applicable" if na_r_wdns_22_000003

status_r_wdns_22_000003 := "Not_a_Finding" if {
	not na_r_wdns_22_000003
	r_wdns_22_000003
}

status_r_wdns_22_000003 := "Open" if {
	not na_r_wdns_22_000003
	not r_wdns_22_000003
}

detail_r_wdns_22_000003 := "WDNS-22-000003: Not_Applicable — the server hosts only AD-integrated zones and every other name server for them is a domain controller" if na_r_wdns_22_000003

detail_r_wdns_22_000003 := "WDNS-22-000003: Not_a_Finding" if {
	not na_r_wdns_22_000003
	r_wdns_22_000003
}

detail_r_wdns_22_000003 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000003", concat(", ", missing_r_wdns_22_000003)]) if {
	not na_r_wdns_22_000003
	count(missing_r_wdns_22_000003) > 0
}

detail_r_wdns_22_000003 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000003", concat(", ", untyped_r_wdns_22_000003)]) if {
	not na_r_wdns_22_000003
	count(missing_r_wdns_22_000003) == 0
	count(untyped_r_wdns_22_000003) > 0
}

detail_r_wdns_22_000003 := "WDNS-22-000003: not attested — input.attest.dns_identity_validation_errors_notified must be true (a third-party event monitoring system notifies the administrator, or a documented procedure requires daily DNS log review)" if {
	not na_r_wdns_22_000003
	count(missing_r_wdns_22_000003) == 0
	count(untyped_r_wdns_22_000003) == 0
	not r_wdns_22_000003
}

finding_r_wdns_22_000003 := {
	"vuln_id": "V-259336",
	"stig_id": "WDNS-22-000003",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must notify the DNS administrator in the event of an error validating another DNS server's identity.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000003,
	"detail": detail_r_wdns_22_000003,
}

# WDNS-22-000004 | V-259337 | CAT II | machine
missing_r_wdns_22_000004 := [concat(".", p) | some p in [["dns", "server", "event_log_level"]]; not _collected(p)]

default r_wdns_22_000004 := false

r_wdns_22_000004 if {
	count(missing_r_wdns_22_000004) == 0
	input.dns.server.event_log_level in {2, 4}
}

default na_r_wdns_22_000004 := false

status_r_wdns_22_000004 := "Not_Applicable" if na_r_wdns_22_000004

status_r_wdns_22_000004 := "Not_a_Finding" if {
	not na_r_wdns_22_000004
	r_wdns_22_000004
}

status_r_wdns_22_000004 := "Open" if {
	not na_r_wdns_22_000004
	not r_wdns_22_000004
}

detail_r_wdns_22_000004 := "WDNS-22-000004: Not_Applicable — " if na_r_wdns_22_000004

detail_r_wdns_22_000004 := "WDNS-22-000004: Not_a_Finding" if {
	not na_r_wdns_22_000004
	r_wdns_22_000004
}

detail_r_wdns_22_000004 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000004", concat(", ", missing_r_wdns_22_000004)]) if {
	not na_r_wdns_22_000004
	count(missing_r_wdns_22_000004) > 0
}

detail_r_wdns_22_000004 := "WDNS-22-000004: check failed — DNS Event Logging must be \"Errors and warnings\" (2) or \"All events\" (4)" if {
	not na_r_wdns_22_000004
	count(missing_r_wdns_22_000004) == 0
	not r_wdns_22_000004
}

finding_r_wdns_22_000004 := {
	"vuln_id": "V-259337",
	"stig_id": "WDNS-22-000004",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server log must be enabled.",
	"check_type": "machine",
	"status": status_r_wdns_22_000004,
	"detail": detail_r_wdns_22_000004,
}

# WDNS-22-000006 | V-259338 | CAT II | machine
missing_r_wdns_22_000006 := [concat(".", p) | some p in [["user_rights"], ["dns", "log_acl"], ["dns", "designations", "auditors_group"], ["dns", "designations", "security_log_app_accounts"]]; not _collected(p)]

default r_wdns_22_000006 := false

r_wdns_22_000006 if {
	count(missing_r_wdns_22_000006) == 0
	allowed := {"administrators", lower(input.dns.designations.auditors_group)} | {lower(a) | some a in input.dns.designations.security_log_app_accounts}
	every a in _right("SeSecurityPrivilege") {
		_short(a) in {_short(x) | some x in allowed}
	}
	count(input.dns.log_acl) > 0
	every e in input.dns.log_acl {
		_log_ace_ok(e)
	}
}

default na_r_wdns_22_000006 := false

status_r_wdns_22_000006 := "Not_Applicable" if na_r_wdns_22_000006

status_r_wdns_22_000006 := "Not_a_Finding" if {
	not na_r_wdns_22_000006
	r_wdns_22_000006
}

status_r_wdns_22_000006 := "Open" if {
	not na_r_wdns_22_000006
	not r_wdns_22_000006
}

detail_r_wdns_22_000006 := "WDNS-22-000006: Not_Applicable — " if na_r_wdns_22_000006

detail_r_wdns_22_000006 := "WDNS-22-000006: Not_a_Finding" if {
	not na_r_wdns_22_000006
	r_wdns_22_000006
}

detail_r_wdns_22_000006 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000006", concat(", ", missing_r_wdns_22_000006)]) if {
	not na_r_wdns_22_000006
	count(missing_r_wdns_22_000006) > 0
}

detail_r_wdns_22_000006 := "WDNS-22-000006: check failed — \"Manage auditing and security log\" only for Administrators, the Auditors group or documented application accounts, and no account other than EventLog, SYSTEM and Administrators above READ on DNS Server.evtx" if {
	not na_r_wdns_22_000006
	count(missing_r_wdns_22_000006) == 0
	not r_wdns_22_000006
}

finding_r_wdns_22_000006 := {
	"vuln_id": "V-259338",
	"stig_id": "WDNS-22-000006",
	"severity": "CAT II",
	"rule_title": "The \"Manage auditing and security log\" user right must be assigned only to authorized personnel.",
	"check_type": "machine",
	"status": status_r_wdns_22_000006,
	"detail": detail_r_wdns_22_000006,
}

# WDNS-22-000007 | V-259339 | CAT II | machine
missing_r_wdns_22_000007 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000007 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000007 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000007) == 0
}

default r_wdns_22_000007 := false

_ok_r_wdns_22_000007(x) if {
	not _file(x)
}

_ok_r_wdns_22_000007(x) if {
	_hours_in(x.dnssec.ds_validity_hours, 48, 168)
}

bad_r_wdns_22_000007 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000007(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000007 := []

r_wdns_22_000007 if {
	count(missing_r_wdns_22_000007) == 0
	count(untyped_r_wdns_22_000007) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000007) == 0
}

default na_r_wdns_22_000007 := false

na_r_wdns_22_000007 if {
	selectors_ok_r_wdns_22_000007
	_only_ad
}

na_r_wdns_22_000007 if {
	selectors_ok_r_wdns_22_000007
	_classified
}

status_r_wdns_22_000007 := "Not_Applicable" if na_r_wdns_22_000007

status_r_wdns_22_000007 := "Not_a_Finding" if {
	not na_r_wdns_22_000007
	r_wdns_22_000007
}

status_r_wdns_22_000007 := "Open" if {
	not na_r_wdns_22_000007
	not r_wdns_22_000007
}

detail_r_wdns_22_000007 := "WDNS-22-000007: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000007

detail_r_wdns_22_000007 := "WDNS-22-000007: Not_a_Finding" if {
	not na_r_wdns_22_000007
	r_wdns_22_000007
}

detail_r_wdns_22_000007 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000007", concat(", ", missing_r_wdns_22_000007)]) if {
	not na_r_wdns_22_000007
	count(missing_r_wdns_22_000007) > 0
}

detail_r_wdns_22_000007 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000007", concat(", ", untyped_r_wdns_22_000007)]) if {
	not na_r_wdns_22_000007
	count(missing_r_wdns_22_000007) == 0
	count(untyped_r_wdns_22_000007) > 0
}

detail_r_wdns_22_000007 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000007", "the DS RRSIG validity period of every file-backed zone must be 48 to 168 hours", concat(", ", bad_r_wdns_22_000007)]) if {
	not na_r_wdns_22_000007
	count(missing_r_wdns_22_000007) == 0
	count(untyped_r_wdns_22_000007) == 0
	not r_wdns_22_000007
	count(bad_r_wdns_22_000007) > 0
}

detail_r_wdns_22_000007 := "WDNS-22-000007: check failed — the DS RRSIG validity period of every file-backed zone must be 48 to 168 hours" if {
	not na_r_wdns_22_000007
	count(missing_r_wdns_22_000007) == 0
	count(untyped_r_wdns_22_000007) == 0
	not r_wdns_22_000007
	count(bad_r_wdns_22_000007) == 0
}

finding_r_wdns_22_000007 := {
	"vuln_id": "V-259339",
	"stig_id": "WDNS-22-000007",
	"severity": "CAT II",
	"rule_title": "The validity period for the Resource Record Signatures (RRSIGs) covering the Delegation Signer (DS) Resource Record (RR) for a zone's delegated children must be no less than two days and no more than one week.",
	"check_type": "machine",
	"status": status_r_wdns_22_000007,
	"detail": detail_r_wdns_22_000007,
}

# WDNS-22-000008 | V-259340 | CAT II | attestation
missing_r_wdns_22_000008 := [concat(".", p) | some p in [["dns", "environment", "all_dns_servers_ad_integrated"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000008 := [concat(".", p) | some p in [["dns", "environment", "all_dns_servers_ad_integrated"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000008 if {
	count([p | some p in [["dns", "environment", "all_dns_servers_ad_integrated"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000008) == 0
}

default r_wdns_22_000008 := false

r_wdns_22_000008 if {
	count(missing_r_wdns_22_000008) == 0
	count(untyped_r_wdns_22_000008) == 0
	input.attest.name_servers_geographically_dispersed == true
}

default na_r_wdns_22_000008 := false

na_r_wdns_22_000008 if {
	selectors_ok_r_wdns_22_000008
	input.dns.environment.all_dns_servers_ad_integrated == true
}

status_r_wdns_22_000008 := "Not_Applicable" if na_r_wdns_22_000008

status_r_wdns_22_000008 := "Not_a_Finding" if {
	not na_r_wdns_22_000008
	r_wdns_22_000008
}

status_r_wdns_22_000008 := "Open" if {
	not na_r_wdns_22_000008
	not r_wdns_22_000008
}

detail_r_wdns_22_000008 := "WDNS-22-000008: Not_Applicable — all Windows DNS servers are AD integrated" if na_r_wdns_22_000008

detail_r_wdns_22_000008 := "WDNS-22-000008: Not_a_Finding" if {
	not na_r_wdns_22_000008
	r_wdns_22_000008
}

detail_r_wdns_22_000008 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000008", concat(", ", missing_r_wdns_22_000008)]) if {
	not na_r_wdns_22_000008
	count(missing_r_wdns_22_000008) > 0
}

detail_r_wdns_22_000008 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000008", concat(", ", untyped_r_wdns_22_000008)]) if {
	not na_r_wdns_22_000008
	count(missing_r_wdns_22_000008) == 0
	count(untyped_r_wdns_22_000008) > 0
}

detail_r_wdns_22_000008 := "WDNS-22-000008: not attested — input.attest.name_servers_geographically_dispersed must be true (authoritative name servers are not in the same building as the primary unless the primary is hidden)" if {
	not na_r_wdns_22_000008
	count(missing_r_wdns_22_000008) == 0
	count(untyped_r_wdns_22_000008) == 0
	not r_wdns_22_000008
}

finding_r_wdns_22_000008 := {
	"vuln_id": "V-259340",
	"stig_id": "WDNS-22-000008",
	"severity": "CAT II",
	"rule_title": "The Windows DNS name servers for a zone must be geographically dispersed.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000008,
	"detail": detail_r_wdns_22_000008,
}

# WDNS-22-000009 | V-259341 | CAT II | machine
missing_r_wdns_22_000009 := [concat(".", p) | some p in [["dns", "server", "recursion_enabled"], ["dns", "server", "forwarders"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000009 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000009 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000009) == 0
}

default r_wdns_22_000009 := false

r_wdns_22_000009 if {
	count(missing_r_wdns_22_000009) == 0
	count(untyped_r_wdns_22_000009) == 0
	input.dns.server.recursion_enabled == false
}

default na_r_wdns_22_000009 := false

na_r_wdns_22_000009 if {
	selectors_ok_r_wdns_22_000009
	is_array(input.dns.server.forwarders)
	count(input.dns.server.forwarders) > 0
}

na_r_wdns_22_000009 if {
	selectors_ok_r_wdns_22_000009
	_classified
}

status_r_wdns_22_000009 := "Not_Applicable" if na_r_wdns_22_000009

status_r_wdns_22_000009 := "Not_a_Finding" if {
	not na_r_wdns_22_000009
	r_wdns_22_000009
}

status_r_wdns_22_000009 := "Open" if {
	not na_r_wdns_22_000009
	not r_wdns_22_000009
}

detail_r_wdns_22_000009 := "WDNS-22-000009: Not_Applicable — forwarders are enabled and configured, or the network is classified" if na_r_wdns_22_000009

detail_r_wdns_22_000009 := "WDNS-22-000009: Not_a_Finding" if {
	not na_r_wdns_22_000009
	r_wdns_22_000009
}

detail_r_wdns_22_000009 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000009", concat(", ", missing_r_wdns_22_000009)]) if {
	not na_r_wdns_22_000009
	count(missing_r_wdns_22_000009) > 0
}

detail_r_wdns_22_000009 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000009", concat(", ", untyped_r_wdns_22_000009)]) if {
	not na_r_wdns_22_000009
	count(missing_r_wdns_22_000009) == 0
	count(untyped_r_wdns_22_000009) > 0
}

detail_r_wdns_22_000009 := "WDNS-22-000009: check failed — \"Disable recursion\" must be selected when forwarders are not enabled and configured" if {
	not na_r_wdns_22_000009
	count(missing_r_wdns_22_000009) == 0
	count(untyped_r_wdns_22_000009) == 0
	not r_wdns_22_000009
}

finding_r_wdns_22_000009 := {
	"vuln_id": "V-259341",
	"stig_id": "WDNS-22-000009",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must prohibit recursion on authoritative name servers for which forwarders have not been configured for external queries.",
	"check_type": "machine",
	"status": status_r_wdns_22_000009,
	"detail": detail_r_wdns_22_000009,
}

# WDNS-22-000010 | V-259342 | CAT II | machine+attestation
missing_r_wdns_22_000010 := [concat(".", p) | some p in [["dns", "server", "use_root_hint"], ["dns", "server", "forwarders"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000010 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000010 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000010) == 0
}

default r_wdns_22_000010 := false

r_wdns_22_000010 if {
	count(missing_r_wdns_22_000010) == 0
	count(untyped_r_wdns_22_000010) == 0
	input.dns.server.use_root_hint == false
	input.attest.forwarders_dow_managed_or_ers == true
}

default na_r_wdns_22_000010 := false

na_r_wdns_22_000010 if {
	selectors_ok_r_wdns_22_000010
	is_array(input.dns.server.forwarders)
	count(input.dns.server.forwarders) == 0
}

na_r_wdns_22_000010 if {
	selectors_ok_r_wdns_22_000010
	_classified
}

status_r_wdns_22_000010 := "Not_Applicable" if na_r_wdns_22_000010

status_r_wdns_22_000010 := "Not_a_Finding" if {
	not na_r_wdns_22_000010
	r_wdns_22_000010
}

status_r_wdns_22_000010 := "Open" if {
	not na_r_wdns_22_000010
	not r_wdns_22_000010
}

detail_r_wdns_22_000010 := "WDNS-22-000010: Not_Applicable — forwarders are not used, or the network is classified" if na_r_wdns_22_000010

detail_r_wdns_22_000010 := "WDNS-22-000010: Not_a_Finding" if {
	not na_r_wdns_22_000010
	r_wdns_22_000010
}

detail_r_wdns_22_000010 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000010", concat(", ", missing_r_wdns_22_000010)]) if {
	not na_r_wdns_22_000010
	count(missing_r_wdns_22_000010) > 0
}

detail_r_wdns_22_000010 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000010", concat(", ", untyped_r_wdns_22_000010)]) if {
	not na_r_wdns_22_000010
	count(missing_r_wdns_22_000010) == 0
	count(untyped_r_wdns_22_000010) > 0
}

detail_r_wdns_22_000010 := "WDNS-22-000010: check failed — \"Use root hints if no forwarders are available\" must not be selected; and input.attest.forwarders_dow_managed_or_ers must be true (every forwarder is a DoW-managed DNS server or the DoW ERS)" if {
	not na_r_wdns_22_000010
	count(missing_r_wdns_22_000010) == 0
	count(untyped_r_wdns_22_000010) == 0
	not r_wdns_22_000010
}

finding_r_wdns_22_000010 := {
	"vuln_id": "V-259342",
	"stig_id": "WDNS-22-000010",
	"severity": "CAT II",
	"rule_title": "Forwarders on an authoritative Windows DNS Server, if enabled for external resolution, must forward only to an internal, non-Active Directory (AD)-integrated DNS server or to the DoW Enterprise Recursive Services (ERS).",
	"check_type": "machine+attestation",
	"status": status_r_wdns_22_000010,
	"detail": detail_r_wdns_22_000010,
}

# WDNS-22-000011 | V-259343 | CAT I | machine
missing_r_wdns_22_000011 := [concat(".", p) | some p in [["dns", "server", "enable_dnssec"], ["dns", "environment", "sinkhole_not_authoritative"], ["dns", "environment", "caching_server"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000011 := [concat(".", p) | some p in [["dns", "environment", "sinkhole_not_authoritative"], ["dns", "environment", "caching_server"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000011 if {
	count([p | some p in [["dns", "environment", "sinkhole_not_authoritative"], ["dns", "environment", "caching_server"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000011) == 0
}

default r_wdns_22_000011 := false

r_wdns_22_000011 if {
	count(missing_r_wdns_22_000011) == 0
	count(untyped_r_wdns_22_000011) == 0
	_num(input.dns.server.enable_dnssec) == 1
}

default na_r_wdns_22_000011 := false

na_r_wdns_22_000011 if {
	selectors_ok_r_wdns_22_000011
	input.dns.environment.sinkhole_not_authoritative == true
}

na_r_wdns_22_000011 if {
	selectors_ok_r_wdns_22_000011
	input.dns.environment.caching_server == false
}

status_r_wdns_22_000011 := "Not_Applicable" if na_r_wdns_22_000011

status_r_wdns_22_000011 := "Not_a_Finding" if {
	not na_r_wdns_22_000011
	r_wdns_22_000011
}

status_r_wdns_22_000011 := "Open" if {
	not na_r_wdns_22_000011
	not r_wdns_22_000011
}

detail_r_wdns_22_000011 := "WDNS-22-000011: Not_Applicable — not a non-AD-integrated standalone caching server, or a sinkhole name server that is not authoritative for any zone" if na_r_wdns_22_000011

detail_r_wdns_22_000011 := "WDNS-22-000011: Not_a_Finding" if {
	not na_r_wdns_22_000011
	r_wdns_22_000011
}

detail_r_wdns_22_000011 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000011", concat(", ", missing_r_wdns_22_000011)]) if {
	not na_r_wdns_22_000011
	count(missing_r_wdns_22_000011) > 0
}

detail_r_wdns_22_000011 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000011", concat(", ", untyped_r_wdns_22_000011)]) if {
	not na_r_wdns_22_000011
	count(missing_r_wdns_22_000011) == 0
	count(untyped_r_wdns_22_000011) > 0
}

detail_r_wdns_22_000011 := "WDNS-22-000011: check failed — the standalone caching DNS server must be DNSSEC aware (EnableDnsSec = 1)" if {
	not na_r_wdns_22_000011
	count(missing_r_wdns_22_000011) == 0
	count(untyped_r_wdns_22_000011) == 0
	not r_wdns_22_000011
}

finding_r_wdns_22_000011 := {
	"vuln_id": "V-259343",
	"stig_id": "WDNS-22-000011",
	"severity": "CAT I",
	"rule_title": "The Windows DNS Server with a caching name server role must restrict recursive query responses to only the IP addresses and IP address ranges of known supported clients.",
	"check_type": "machine",
	"status": status_r_wdns_22_000011,
	"detail": detail_r_wdns_22_000011,
}

# WDNS-22-000013 | V-259344 | CAT II | machine
missing_r_wdns_22_000013 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000013 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000013 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000013) == 0
}

default r_wdns_22_000013 := false

_ok_r_wdns_22_000013(x) if {
	not _file(x)
}

_ok_r_wdns_22_000013(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000013 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000013(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000013 := []

r_wdns_22_000013 if {
	count(missing_r_wdns_22_000013) == 0
	count(untyped_r_wdns_22_000013) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000013) == 0
}

default na_r_wdns_22_000013 := false

na_r_wdns_22_000013 if {
	selectors_ok_r_wdns_22_000013
	_only_ad
}

na_r_wdns_22_000013 if {
	selectors_ok_r_wdns_22_000013
	_classified
}

status_r_wdns_22_000013 := "Not_Applicable" if na_r_wdns_22_000013

status_r_wdns_22_000013 := "Not_a_Finding" if {
	not na_r_wdns_22_000013
	r_wdns_22_000013
}

status_r_wdns_22_000013 := "Open" if {
	not na_r_wdns_22_000013
	not r_wdns_22_000013
}

detail_r_wdns_22_000013 := "WDNS-22-000013: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000013

detail_r_wdns_22_000013 := "WDNS-22-000013: Not_a_Finding" if {
	not na_r_wdns_22_000013
	r_wdns_22_000013
}

detail_r_wdns_22_000013 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000013", concat(", ", missing_r_wdns_22_000013)]) if {
	not na_r_wdns_22_000013
	count(missing_r_wdns_22_000013) > 0
}

detail_r_wdns_22_000013 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000013", concat(", ", untyped_r_wdns_22_000013)]) if {
	not na_r_wdns_22_000013
	count(missing_r_wdns_22_000013) == 0
	count(untyped_r_wdns_22_000013) > 0
}

detail_r_wdns_22_000013 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000013", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000013)]) if {
	not na_r_wdns_22_000013
	count(missing_r_wdns_22_000013) == 0
	count(untyped_r_wdns_22_000013) == 0
	not r_wdns_22_000013
	count(bad_r_wdns_22_000013) > 0
}

detail_r_wdns_22_000013 := "WDNS-22-000013: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000013
	count(missing_r_wdns_22_000013) == 0
	count(untyped_r_wdns_22_000013) == 0
	not r_wdns_22_000013
	count(bad_r_wdns_22_000013) == 0
}

finding_r_wdns_22_000013 := {
	"vuln_id": "V-259344",
	"stig_id": "WDNS-22-000013",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must implement cryptographic mechanisms to detect changes to information during transmission.",
	"check_type": "machine",
	"status": status_r_wdns_22_000013,
	"detail": detail_r_wdns_22_000013,
}

# WDNS-22-000014 | V-259345 | CAT II | machine
missing_r_wdns_22_000014 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000014 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000014 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000014) == 0
}

default r_wdns_22_000014 := false

_ok_r_wdns_22_000014(x) if {
	not _file(x)
}

_ok_r_wdns_22_000014(x) if {
	_hours_in(x.dnssec.ksk_dnskey_validity_hours, 48, 168)
	_hours_in(x.dnssec.zsk_dnskey_validity_hours, 48, 168)
}

bad_r_wdns_22_000014 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000014(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000014 := []

r_wdns_22_000014 if {
	count(missing_r_wdns_22_000014) == 0
	count(untyped_r_wdns_22_000014) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000014) == 0
}

default na_r_wdns_22_000014 := false

na_r_wdns_22_000014 if {
	selectors_ok_r_wdns_22_000014
	_only_ad
}

na_r_wdns_22_000014 if {
	selectors_ok_r_wdns_22_000014
	_classified
}

status_r_wdns_22_000014 := "Not_Applicable" if na_r_wdns_22_000014

status_r_wdns_22_000014 := "Not_a_Finding" if {
	not na_r_wdns_22_000014
	r_wdns_22_000014
}

status_r_wdns_22_000014 := "Open" if {
	not na_r_wdns_22_000014
	not r_wdns_22_000014
}

detail_r_wdns_22_000014 := "WDNS-22-000014: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000014

detail_r_wdns_22_000014 := "WDNS-22-000014: Not_a_Finding" if {
	not na_r_wdns_22_000014
	r_wdns_22_000014
}

detail_r_wdns_22_000014 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000014", concat(", ", missing_r_wdns_22_000014)]) if {
	not na_r_wdns_22_000014
	count(missing_r_wdns_22_000014) > 0
}

detail_r_wdns_22_000014 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000014", concat(", ", untyped_r_wdns_22_000014)]) if {
	not na_r_wdns_22_000014
	count(missing_r_wdns_22_000014) == 0
	count(untyped_r_wdns_22_000014) > 0
}

detail_r_wdns_22_000014 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000014", "the KSK and ZSK DNSKEY signature validity period of every file-backed zone must be 48 to 168 hours", concat(", ", bad_r_wdns_22_000014)]) if {
	not na_r_wdns_22_000014
	count(missing_r_wdns_22_000014) == 0
	count(untyped_r_wdns_22_000014) == 0
	not r_wdns_22_000014
	count(bad_r_wdns_22_000014) > 0
}

detail_r_wdns_22_000014 := "WDNS-22-000014: check failed — the KSK and ZSK DNSKEY signature validity period of every file-backed zone must be 48 to 168 hours" if {
	not na_r_wdns_22_000014
	count(missing_r_wdns_22_000014) == 0
	count(untyped_r_wdns_22_000014) == 0
	not r_wdns_22_000014
	count(bad_r_wdns_22_000014) == 0
}

finding_r_wdns_22_000014 := {
	"vuln_id": "V-259345",
	"stig_id": "WDNS-22-000014",
	"severity": "CAT II",
	"rule_title": "The validity period for the Resource Record Signatures (RRSIGs) covering a zone's DNSKEY RRSet must be no less than two days and no more than one week.",
	"check_type": "machine",
	"status": status_r_wdns_22_000014,
	"detail": detail_r_wdns_22_000014,
}

# WDNS-22-000015 | V-259346 | CAT II | machine
missing_r_wdns_22_000015 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000015 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000015 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000015) == 0
}

default r_wdns_22_000015 := false

_ok_r_wdns_22_000015(x) if {
	not _file(x)
}

_ok_r_wdns_22_000015(x) if {
	"NSEC3" in x.rr_types
}

bad_r_wdns_22_000015 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000015(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000015 := []

r_wdns_22_000015 if {
	count(missing_r_wdns_22_000015) == 0
	count(untyped_r_wdns_22_000015) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000015) == 0
}

default na_r_wdns_22_000015 := false

na_r_wdns_22_000015 if {
	selectors_ok_r_wdns_22_000015
	_only_ad
}

na_r_wdns_22_000015 if {
	selectors_ok_r_wdns_22_000015
	_classified
}

status_r_wdns_22_000015 := "Not_Applicable" if na_r_wdns_22_000015

status_r_wdns_22_000015 := "Not_a_Finding" if {
	not na_r_wdns_22_000015
	r_wdns_22_000015
}

status_r_wdns_22_000015 := "Open" if {
	not na_r_wdns_22_000015
	not r_wdns_22_000015
}

detail_r_wdns_22_000015 := "WDNS-22-000015: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000015

detail_r_wdns_22_000015 := "WDNS-22-000015: Not_a_Finding" if {
	not na_r_wdns_22_000015
	r_wdns_22_000015
}

detail_r_wdns_22_000015 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000015", concat(", ", missing_r_wdns_22_000015)]) if {
	not na_r_wdns_22_000015
	count(missing_r_wdns_22_000015) > 0
}

detail_r_wdns_22_000015 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000015", concat(", ", untyped_r_wdns_22_000015)]) if {
	not na_r_wdns_22_000015
	count(missing_r_wdns_22_000015) == 0
	count(untyped_r_wdns_22_000015) > 0
}

detail_r_wdns_22_000015 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000015", "NSEC3 records must be returned for every file-backed zone", concat(", ", bad_r_wdns_22_000015)]) if {
	not na_r_wdns_22_000015
	count(missing_r_wdns_22_000015) == 0
	count(untyped_r_wdns_22_000015) == 0
	not r_wdns_22_000015
	count(bad_r_wdns_22_000015) > 0
}

detail_r_wdns_22_000015 := "WDNS-22-000015: check failed — NSEC3 records must be returned for every file-backed zone" if {
	not na_r_wdns_22_000015
	count(missing_r_wdns_22_000015) == 0
	count(untyped_r_wdns_22_000015) == 0
	not r_wdns_22_000015
	count(bad_r_wdns_22_000015) == 0
}

finding_r_wdns_22_000015 := {
	"vuln_id": "V-259346",
	"stig_id": "WDNS-22-000015",
	"severity": "CAT II",
	"rule_title": "NSEC3 must be used for all internal DNS zones.",
	"check_type": "machine",
	"status": status_r_wdns_22_000015,
	"detail": detail_r_wdns_22_000015,
}

# WDNS-22-000016 | V-259347 | CAT I | machine
missing_r_wdns_22_000016 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "caching_only"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000016 := [concat(".", p) | some p in [["dns", "environment", "caching_only"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000016 if {
	count([p | some p in [["dns", "environment", "caching_only"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000016) == 0
}

default r_wdns_22_000016 := false

_ok_r_wdns_22_000016(x) if {
	not _in_scope(x)
}

_ok_r_wdns_22_000016(x) if {
	count(x.ns_checks) > 0
	every c in x.ns_checks {
		c.responded == true
		c.authoritative == true
	}
}

bad_r_wdns_22_000016 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000016(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000016 := []

r_wdns_22_000016 if {
	count(missing_r_wdns_22_000016) == 0
	count(untyped_r_wdns_22_000016) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000016) == 0
}

default na_r_wdns_22_000016 := false

na_r_wdns_22_000016 if {
	selectors_ok_r_wdns_22_000016
	input.dns.environment.caching_only == true
}

status_r_wdns_22_000016 := "Not_Applicable" if na_r_wdns_22_000016

status_r_wdns_22_000016 := "Not_a_Finding" if {
	not na_r_wdns_22_000016
	r_wdns_22_000016
}

status_r_wdns_22_000016 := "Open" if {
	not na_r_wdns_22_000016
	not r_wdns_22_000016
}

detail_r_wdns_22_000016 := "WDNS-22-000016: Not_Applicable — the server is only a caching server and hosts no zone authoritatively" if na_r_wdns_22_000016

detail_r_wdns_22_000016 := "WDNS-22-000016: Not_a_Finding" if {
	not na_r_wdns_22_000016
	r_wdns_22_000016
}

detail_r_wdns_22_000016 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000016", concat(", ", missing_r_wdns_22_000016)]) if {
	not na_r_wdns_22_000016
	count(missing_r_wdns_22_000016) > 0
}

detail_r_wdns_22_000016 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000016", concat(", ", untyped_r_wdns_22_000016)]) if {
	not na_r_wdns_22_000016
	count(missing_r_wdns_22_000016) == 0
	count(untyped_r_wdns_22_000016) > 0
}

detail_r_wdns_22_000016 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000016", "every NS of every hosted zone must respond with an authoritative answer", concat(", ", bad_r_wdns_22_000016)]) if {
	not na_r_wdns_22_000016
	count(missing_r_wdns_22_000016) == 0
	count(untyped_r_wdns_22_000016) == 0
	not r_wdns_22_000016
	count(bad_r_wdns_22_000016) > 0
}

detail_r_wdns_22_000016 := "WDNS-22-000016: check failed — every NS of every hosted zone must respond with an authoritative answer" if {
	not na_r_wdns_22_000016
	count(missing_r_wdns_22_000016) == 0
	count(untyped_r_wdns_22_000016) == 0
	not r_wdns_22_000016
	count(bad_r_wdns_22_000016) == 0
}

finding_r_wdns_22_000016 := {
	"vuln_id": "V-259347",
	"stig_id": "WDNS-22-000016",
	"severity": "CAT I",
	"rule_title": "The Windows DNS Server's zone files must have NS records that point to active name servers authoritative for the domain specified in that record.",
	"check_type": "machine",
	"status": status_r_wdns_22_000016,
	"detail": detail_r_wdns_22_000016,
}

# WDNS-22-000017 | V-259348 | CAT II | attestation
missing_r_wdns_22_000017 := [concat(".", p) | some p in [["dns", "environment", "all_dns_servers_ad_integrated"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000017 := [concat(".", p) | some p in [["dns", "environment", "all_dns_servers_ad_integrated"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000017 if {
	count([p | some p in [["dns", "environment", "all_dns_servers_ad_integrated"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000017) == 0
}

default r_wdns_22_000017 := false

r_wdns_22_000017 if {
	count(missing_r_wdns_22_000017) == 0
	count(untyped_r_wdns_22_000017) == 0
	input.attest.name_servers_on_different_segments == true
}

default na_r_wdns_22_000017 := false

na_r_wdns_22_000017 if {
	selectors_ok_r_wdns_22_000017
	input.dns.environment.all_dns_servers_ad_integrated == true
}

status_r_wdns_22_000017 := "Not_Applicable" if na_r_wdns_22_000017

status_r_wdns_22_000017 := "Not_a_Finding" if {
	not na_r_wdns_22_000017
	r_wdns_22_000017
}

status_r_wdns_22_000017 := "Open" if {
	not na_r_wdns_22_000017
	not r_wdns_22_000017
}

detail_r_wdns_22_000017 := "WDNS-22-000017: Not_Applicable — all Windows DNS servers are AD integrated" if na_r_wdns_22_000017

detail_r_wdns_22_000017 := "WDNS-22-000017: Not_a_Finding" if {
	not na_r_wdns_22_000017
	r_wdns_22_000017
}

detail_r_wdns_22_000017 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000017", concat(", ", missing_r_wdns_22_000017)]) if {
	not na_r_wdns_22_000017
	count(missing_r_wdns_22_000017) > 0
}

detail_r_wdns_22_000017 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000017", concat(", ", untyped_r_wdns_22_000017)]) if {
	not na_r_wdns_22_000017
	count(missing_r_wdns_22_000017) == 0
	count(untyped_r_wdns_22_000017) > 0
}

detail_r_wdns_22_000017 := "WDNS-22-000017: not attested — input.attest.name_servers_on_different_segments must be true (authoritative name servers are not all on one network segment unless the primary is hidden)" if {
	not na_r_wdns_22_000017
	count(missing_r_wdns_22_000017) == 0
	count(untyped_r_wdns_22_000017) == 0
	not r_wdns_22_000017
}

finding_r_wdns_22_000017 := {
	"vuln_id": "V-259348",
	"stig_id": "WDNS-22-000017",
	"severity": "CAT II",
	"rule_title": "All authoritative name servers for a zone must be located on different network segments.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000017,
	"detail": detail_r_wdns_22_000017,
}

# WDNS-22-000018 | V-259349 | CAT II | machine
missing_r_wdns_22_000018 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"]]; not _collected(p)]

default r_wdns_22_000018 := false

_ok_r_wdns_22_000018(x) if {
	not _file(x)
}

_ok_r_wdns_22_000018(x) if {
	count(x.ns_soa_serials) > 0
	every s in x.ns_soa_serials {
		_num(s.serial) == _num(x.soa_serial)
	}
}

bad_r_wdns_22_000018 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000018(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000018 := []

r_wdns_22_000018 if {
	count(missing_r_wdns_22_000018) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000018) == 0
}

default na_r_wdns_22_000018 := false

na_r_wdns_22_000018 if {
	_only_ad
}

status_r_wdns_22_000018 := "Not_Applicable" if na_r_wdns_22_000018

status_r_wdns_22_000018 := "Not_a_Finding" if {
	not na_r_wdns_22_000018
	r_wdns_22_000018
}

status_r_wdns_22_000018 := "Open" if {
	not na_r_wdns_22_000018
	not r_wdns_22_000018
}

detail_r_wdns_22_000018 := "WDNS-22-000018: Not_Applicable — the server hosts only AD-integrated zones" if na_r_wdns_22_000018

detail_r_wdns_22_000018 := "WDNS-22-000018: Not_a_Finding" if {
	not na_r_wdns_22_000018
	r_wdns_22_000018
}

detail_r_wdns_22_000018 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000018", concat(", ", missing_r_wdns_22_000018)]) if {
	not na_r_wdns_22_000018
	count(missing_r_wdns_22_000018) > 0
}

detail_r_wdns_22_000018 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000018", "the SOA serial number of every file-backed zone must be the same on all its authoritative name servers", concat(", ", bad_r_wdns_22_000018)]) if {
	not na_r_wdns_22_000018
	count(missing_r_wdns_22_000018) == 0
	not r_wdns_22_000018
	count(bad_r_wdns_22_000018) > 0
}

detail_r_wdns_22_000018 := "WDNS-22-000018: check failed — the SOA serial number of every file-backed zone must be the same on all its authoritative name servers" if {
	not na_r_wdns_22_000018
	count(missing_r_wdns_22_000018) == 0
	not r_wdns_22_000018
	count(bad_r_wdns_22_000018) == 0
}

finding_r_wdns_22_000018 := {
	"vuln_id": "V-259349",
	"stig_id": "WDNS-22-000018",
	"severity": "CAT II",
	"rule_title": "All authoritative name servers for a zone must have the same version of zone information.",
	"check_type": "machine",
	"status": status_r_wdns_22_000018,
	"detail": detail_r_wdns_22_000018,
}

# WDNS-22-000019 | V-259350 | CAT I | machine
missing_r_wdns_22_000019 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000019 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000019 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000019) == 0
}

default r_wdns_22_000019 := false

_ok_r_wdns_22_000019(x) if {
	not _file(x)
}

_ok_r_wdns_22_000019(x) if {
	every t in {"RRSIG", "DNSKEY", "NSEC3"} {
		t in x.rr_types
	}
}

bad_r_wdns_22_000019 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000019(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000019 := []

r_wdns_22_000019 if {
	count(missing_r_wdns_22_000019) == 0
	count(untyped_r_wdns_22_000019) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000019) == 0
}

default na_r_wdns_22_000019 := false

na_r_wdns_22_000019 if {
	selectors_ok_r_wdns_22_000019
	_only_ad
}

na_r_wdns_22_000019 if {
	selectors_ok_r_wdns_22_000019
	_classified
}

status_r_wdns_22_000019 := "Not_Applicable" if na_r_wdns_22_000019

status_r_wdns_22_000019 := "Not_a_Finding" if {
	not na_r_wdns_22_000019
	r_wdns_22_000019
}

status_r_wdns_22_000019 := "Open" if {
	not na_r_wdns_22_000019
	not r_wdns_22_000019
}

detail_r_wdns_22_000019 := "WDNS-22-000019: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000019

detail_r_wdns_22_000019 := "WDNS-22-000019: Not_a_Finding" if {
	not na_r_wdns_22_000019
	r_wdns_22_000019
}

detail_r_wdns_22_000019 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000019", concat(", ", missing_r_wdns_22_000019)]) if {
	not na_r_wdns_22_000019
	count(missing_r_wdns_22_000019) > 0
}

detail_r_wdns_22_000019 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000019", concat(", ", untyped_r_wdns_22_000019)]) if {
	not na_r_wdns_22_000019
	count(missing_r_wdns_22_000019) == 0
	count(untyped_r_wdns_22_000019) > 0
}

detail_r_wdns_22_000019 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000019", "every file-backed zone must contain RRSIG, DNSKEY and NSEC3 records", concat(", ", bad_r_wdns_22_000019)]) if {
	not na_r_wdns_22_000019
	count(missing_r_wdns_22_000019) == 0
	count(untyped_r_wdns_22_000019) == 0
	not r_wdns_22_000019
	count(bad_r_wdns_22_000019) > 0
}

detail_r_wdns_22_000019 := "WDNS-22-000019: check failed — every file-backed zone must contain RRSIG, DNSKEY and NSEC3 records" if {
	not na_r_wdns_22_000019
	count(missing_r_wdns_22_000019) == 0
	count(untyped_r_wdns_22_000019) == 0
	not r_wdns_22_000019
	count(bad_r_wdns_22_000019) == 0
}

finding_r_wdns_22_000019 := {
	"vuln_id": "V-259350",
	"stig_id": "WDNS-22-000019",
	"severity": "CAT I",
	"rule_title": "The Windows DNS Server must be configured to enable DNSSEC Resource Records (RRs).",
	"check_type": "machine",
	"status": status_r_wdns_22_000019,
	"detail": detail_r_wdns_22_000019,
}

# WDNS-22-000020 | V-259351 | CAT II | machine
missing_r_wdns_22_000020 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000020 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000020 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000020) == 0
}

default r_wdns_22_000020 := false

_ok_r_wdns_22_000020(x) if {
	not _file(x)
}

_ok_r_wdns_22_000020(x) if {
	count(x.dnssec.algorithms) > 0
	every a in x.dnssec.algorithms {
		a in _fips_algs
	}
}

bad_r_wdns_22_000020 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000020(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000020 := []

r_wdns_22_000020 if {
	count(missing_r_wdns_22_000020) == 0
	count(untyped_r_wdns_22_000020) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000020) == 0
}

default na_r_wdns_22_000020 := false

na_r_wdns_22_000020 if {
	selectors_ok_r_wdns_22_000020
	_only_ad
}

na_r_wdns_22_000020 if {
	selectors_ok_r_wdns_22_000020
	_classified
}

status_r_wdns_22_000020 := "Not_Applicable" if na_r_wdns_22_000020

status_r_wdns_22_000020 := "Not_a_Finding" if {
	not na_r_wdns_22_000020
	r_wdns_22_000020
}

status_r_wdns_22_000020 := "Open" if {
	not na_r_wdns_22_000020
	not r_wdns_22_000020
}

detail_r_wdns_22_000020 := "WDNS-22-000020: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000020

detail_r_wdns_22_000020 := "WDNS-22-000020: Not_a_Finding" if {
	not na_r_wdns_22_000020
	r_wdns_22_000020
}

detail_r_wdns_22_000020 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000020", concat(", ", missing_r_wdns_22_000020)]) if {
	not na_r_wdns_22_000020
	count(missing_r_wdns_22_000020) > 0
}

detail_r_wdns_22_000020 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000020", concat(", ", untyped_r_wdns_22_000020)]) if {
	not na_r_wdns_22_000020
	count(missing_r_wdns_22_000020) == 0
	count(untyped_r_wdns_22_000020) > 0
}

detail_r_wdns_22_000020 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000020", "the DNSKEY algorithm of every file-backed zone must be RsaSha1 or stronger", concat(", ", bad_r_wdns_22_000020)]) if {
	not na_r_wdns_22_000020
	count(missing_r_wdns_22_000020) == 0
	count(untyped_r_wdns_22_000020) == 0
	not r_wdns_22_000020
	count(bad_r_wdns_22_000020) > 0
}

detail_r_wdns_22_000020 := "WDNS-22-000020: check failed — the DNSKEY algorithm of every file-backed zone must be RsaSha1 or stronger" if {
	not na_r_wdns_22_000020
	count(missing_r_wdns_22_000020) == 0
	count(untyped_r_wdns_22_000020) == 0
	not r_wdns_22_000020
	count(bad_r_wdns_22_000020) == 0
}

finding_r_wdns_22_000020 := {
	"vuln_id": "V-259351",
	"stig_id": "WDNS-22-000020",
	"severity": "CAT II",
	"rule_title": "The digital signature algorithm used for DNSSEC-enabled zones must be FIPS-compatible.",
	"check_type": "machine",
	"status": status_r_wdns_22_000020,
	"detail": detail_r_wdns_22_000020,
}

# WDNS-22-000021 | V-259352 | CAT II | attestation
missing_r_wdns_22_000021 := []

default r_wdns_22_000021 := false

r_wdns_22_000021 if {
	count(missing_r_wdns_22_000021) == 0
	input.attest.split_zone_records_separated == true
}

default na_r_wdns_22_000021 := false

status_r_wdns_22_000021 := "Not_Applicable" if na_r_wdns_22_000021

status_r_wdns_22_000021 := "Not_a_Finding" if {
	not na_r_wdns_22_000021
	r_wdns_22_000021
}

status_r_wdns_22_000021 := "Open" if {
	not na_r_wdns_22_000021
	not r_wdns_22_000021
}

detail_r_wdns_22_000021 := "WDNS-22-000021: Not_Applicable — " if na_r_wdns_22_000021

detail_r_wdns_22_000021 := "WDNS-22-000021: Not_a_Finding" if {
	not na_r_wdns_22_000021
	r_wdns_22_000021
}

detail_r_wdns_22_000021 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000021", concat(", ", missing_r_wdns_22_000021)]) if {
	not na_r_wdns_22_000021
	count(missing_r_wdns_22_000021) > 0
}

detail_r_wdns_22_000021 := "WDNS-22-000021: not attested — input.attest.split_zone_records_separated must be true (internal servers hold no records resolving outside, external servers none resolving inside)" if {
	not na_r_wdns_22_000021
	count(missing_r_wdns_22_000021) == 0
	not r_wdns_22_000021
}

finding_r_wdns_22_000021 := {
	"vuln_id": "V-259352",
	"stig_id": "WDNS-22-000021",
	"severity": "CAT II",
	"rule_title": "For zones split between the external and internal sides of a network, the resource records (RRs) for the external hosts must be separate from the RRs for the internal hosts.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000021,
	"detail": detail_r_wdns_22_000021,
}

# WDNS-22-000022 | V-259353 | CAT II | attestation
missing_r_wdns_22_000022 := []

default r_wdns_22_000022 := false

r_wdns_22_000022 if {
	count(missing_r_wdns_22_000022) == 0
	input.attest.external_ns_unreachable_from_inside == true
}

default na_r_wdns_22_000022 := false

status_r_wdns_22_000022 := "Not_Applicable" if na_r_wdns_22_000022

status_r_wdns_22_000022 := "Not_a_Finding" if {
	not na_r_wdns_22_000022
	r_wdns_22_000022
}

status_r_wdns_22_000022 := "Open" if {
	not na_r_wdns_22_000022
	not r_wdns_22_000022
}

detail_r_wdns_22_000022 := "WDNS-22-000022: Not_Applicable — " if na_r_wdns_22_000022

detail_r_wdns_22_000022 := "WDNS-22-000022: Not_a_Finding" if {
	not na_r_wdns_22_000022
	r_wdns_22_000022
}

detail_r_wdns_22_000022 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000022", concat(", ", missing_r_wdns_22_000022)]) if {
	not na_r_wdns_22_000022
	count(missing_r_wdns_22_000022) > 0
}

detail_r_wdns_22_000022 := "WDNS-22-000022: not attested — input.attest.external_ns_unreachable_from_inside must be true (the host or network firewall blocks internal hosts from querying the external DNS server)" if {
	not na_r_wdns_22_000022
	count(missing_r_wdns_22_000022) == 0
	not r_wdns_22_000022
}

finding_r_wdns_22_000022 := {
	"vuln_id": "V-259353",
	"stig_id": "WDNS-22-000022",
	"severity": "CAT II",
	"rule_title": "In a split DNS configuration between the external and internal networks, the external name server must be configured to not be reachable from inside resolvers.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000022,
	"detail": detail_r_wdns_22_000022,
}

# WDNS-22-000024 | V-259354 | CAT II | machine
missing_r_wdns_22_000024 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"]]; not _collected(p)]

default r_wdns_22_000024 := false

_ok_r_wdns_22_000024(x) if {
	not _in_scope(x)
}

_ok_r_wdns_22_000024(_) if {
	input.dns.environment.all_dns_servers_ad_integrated == true
}

_ok_r_wdns_22_000024(x) if {
	x.secure_secondaries in {"NoTransfer", "TransferToZoneNameServer", "TransferToSecureServers"}
}

bad_r_wdns_22_000024 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000024(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000024 := []

r_wdns_22_000024 if {
	count(missing_r_wdns_22_000024) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000024) == 0
}

default na_r_wdns_22_000024 := false

status_r_wdns_22_000024 := "Not_Applicable" if na_r_wdns_22_000024

status_r_wdns_22_000024 := "Not_a_Finding" if {
	not na_r_wdns_22_000024
	r_wdns_22_000024
}

status_r_wdns_22_000024 := "Open" if {
	not na_r_wdns_22_000024
	not r_wdns_22_000024
}

detail_r_wdns_22_000024 := "WDNS-22-000024: Not_Applicable — " if na_r_wdns_22_000024

detail_r_wdns_22_000024 := "WDNS-22-000024: Not_a_Finding" if {
	not na_r_wdns_22_000024
	r_wdns_22_000024
}

detail_r_wdns_22_000024 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000024", concat(", ", missing_r_wdns_22_000024)]) if {
	not na_r_wdns_22_000024
	count(missing_r_wdns_22_000024) > 0
}

detail_r_wdns_22_000024 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000024", "no zone may allow zone transfers \"To any server\"", concat(", ", bad_r_wdns_22_000024)]) if {
	not na_r_wdns_22_000024
	count(missing_r_wdns_22_000024) == 0
	not r_wdns_22_000024
	count(bad_r_wdns_22_000024) > 0
}

detail_r_wdns_22_000024 := "WDNS-22-000024: check failed — no zone may allow zone transfers \"To any server\"" if {
	not na_r_wdns_22_000024
	count(missing_r_wdns_22_000024) == 0
	not r_wdns_22_000024
	count(bad_r_wdns_22_000024) == 0
}

finding_r_wdns_22_000024 := {
	"vuln_id": "V-259354",
	"stig_id": "WDNS-22-000024",
	"severity": "CAT II",
	"rule_title": "Primary authoritative name servers must be configured to only receive zone transfer requests from specified secondary name servers.",
	"check_type": "machine",
	"status": status_r_wdns_22_000024,
	"detail": detail_r_wdns_22_000024,
}

# WDNS-22-000025 | V-259355 | CAT II | attestation
missing_r_wdns_22_000025 := []

default r_wdns_22_000025 := false

r_wdns_22_000025 if {
	count(missing_r_wdns_22_000025) == 0
	input.attest.file_zone_permissions_restricted == true
}

default na_r_wdns_22_000025 := false

na_r_wdns_22_000025 if {
	_only_ad
}

status_r_wdns_22_000025 := "Not_Applicable" if na_r_wdns_22_000025

status_r_wdns_22_000025 := "Not_a_Finding" if {
	not na_r_wdns_22_000025
	r_wdns_22_000025
}

status_r_wdns_22_000025 := "Open" if {
	not na_r_wdns_22_000025
	not r_wdns_22_000025
}

detail_r_wdns_22_000025 := "WDNS-22-000025: Not_Applicable — the server hosts only AD-integrated zones" if na_r_wdns_22_000025

detail_r_wdns_22_000025 := "WDNS-22-000025: Not_a_Finding" if {
	not na_r_wdns_22_000025
	r_wdns_22_000025
}

detail_r_wdns_22_000025 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000025", concat(", ", missing_r_wdns_22_000025)]) if {
	not na_r_wdns_22_000025
	count(missing_r_wdns_22_000025) > 0
}

detail_r_wdns_22_000025 := "WDNS-22-000025: not attested — input.attest.file_zone_permissions_restricted must be true (no account other than DNS administrators and the DNS service account has more than READ on the zone data)" if {
	not na_r_wdns_22_000025
	count(missing_r_wdns_22_000025) == 0
	not r_wdns_22_000025
}

finding_r_wdns_22_000025 := {
	"vuln_id": "V-259355",
	"stig_id": "WDNS-22-000025",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Servers zone database files must not be accessible for edit/write by users and/or processes other than the Windows DNS Server service account and/or the DNS database administrator.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000025,
	"detail": detail_r_wdns_22_000025,
}

# WDNS-22-000026 | V-259356 | CAT II | attestation
missing_r_wdns_22_000026 := []

default r_wdns_22_000026 := false

r_wdns_22_000026 if {
	count(missing_r_wdns_22_000026) == 0
	input.attest.internal_external_dns_separated == true
}

default na_r_wdns_22_000026 := false

status_r_wdns_22_000026 := "Not_Applicable" if na_r_wdns_22_000026

status_r_wdns_22_000026 := "Not_a_Finding" if {
	not na_r_wdns_22_000026
	r_wdns_22_000026
}

status_r_wdns_22_000026 := "Open" if {
	not na_r_wdns_22_000026
	not r_wdns_22_000026
}

detail_r_wdns_22_000026 := "WDNS-22-000026: Not_Applicable — " if na_r_wdns_22_000026

detail_r_wdns_22_000026 := "WDNS-22-000026: Not_a_Finding" if {
	not na_r_wdns_22_000026
	r_wdns_22_000026
}

detail_r_wdns_22_000026 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000026", concat(", ", missing_r_wdns_22_000026)]) if {
	not na_r_wdns_22_000026
	count(missing_r_wdns_22_000026) > 0
}

detail_r_wdns_22_000026 := "WDNS-22-000026: not attested — input.attest.internal_external_dns_separated must be true (zones that need both internal and external resolution are served by separate internal and external DNS servers)" if {
	not na_r_wdns_22_000026
	count(missing_r_wdns_22_000026) == 0
	not r_wdns_22_000026
}

finding_r_wdns_22_000026 := {
	"vuln_id": "V-259356",
	"stig_id": "WDNS-22-000026",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must implement internal/external role separation.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000026,
	"detail": detail_r_wdns_22_000026,
}

# WDNS-22-000027 | V-259357 | CAT II | machine
missing_r_wdns_22_000027 := [concat(".", p) | some p in [["dns", "server", "root_hints"], ["dns", "designations", "internal_root_servers"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000027 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000027 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000027) == 0
}

default r_wdns_22_000027 := false

r_wdns_22_000027 if {
	count(missing_r_wdns_22_000027) == 0
	count(untyped_r_wdns_22_000027) == 0
	is_array(input.dns.server.root_hints)
	every h in input.dns.server.root_hints {
		lower(h.name_server) in {lower(n) | some n in input.dns.designations.internal_root_servers}
	}
}

default na_r_wdns_22_000027 := false

na_r_wdns_22_000027 if {
	selectors_ok_r_wdns_22_000027
	_classified
}

status_r_wdns_22_000027 := "Not_Applicable" if na_r_wdns_22_000027

status_r_wdns_22_000027 := "Not_a_Finding" if {
	not na_r_wdns_22_000027
	r_wdns_22_000027
}

status_r_wdns_22_000027 := "Open" if {
	not na_r_wdns_22_000027
	not r_wdns_22_000027
}

detail_r_wdns_22_000027 := "WDNS-22-000027: Not_Applicable — the server is on a classified network" if na_r_wdns_22_000027

detail_r_wdns_22_000027 := "WDNS-22-000027: Not_a_Finding" if {
	not na_r_wdns_22_000027
	r_wdns_22_000027
}

detail_r_wdns_22_000027 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000027", concat(", ", missing_r_wdns_22_000027)]) if {
	not na_r_wdns_22_000027
	count(missing_r_wdns_22_000027) > 0
}

detail_r_wdns_22_000027 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000027", concat(", ", untyped_r_wdns_22_000027)]) if {
	not na_r_wdns_22_000027
	count(missing_r_wdns_22_000027) == 0
	count(untyped_r_wdns_22_000027) > 0
}

detail_r_wdns_22_000027 := "WDNS-22-000027: check failed — Root Hints must be empty or hold only the internal root servers" if {
	not na_r_wdns_22_000027
	count(missing_r_wdns_22_000027) == 0
	count(untyped_r_wdns_22_000027) == 0
	not r_wdns_22_000027
}

finding_r_wdns_22_000027 := {
	"vuln_id": "V-259357",
	"stig_id": "WDNS-22-000027",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server authoritative for local zones must only point root hints to the DNS servers that host the internal root domain.",
	"check_type": "machine",
	"status": status_r_wdns_22_000027,
	"detail": detail_r_wdns_22_000027,
}

# WDNS-22-000029 | V-259358 | CAT II | attestation
missing_r_wdns_22_000029 := []

default r_wdns_22_000029 := false

r_wdns_22_000029 if {
	count(missing_r_wdns_22_000029) == 0
	input.attest.no_records_resolving_to_other_zones == true
}

default na_r_wdns_22_000029 := false

status_r_wdns_22_000029 := "Not_Applicable" if na_r_wdns_22_000029

status_r_wdns_22_000029 := "Not_a_Finding" if {
	not na_r_wdns_22_000029
	r_wdns_22_000029
}

status_r_wdns_22_000029 := "Open" if {
	not na_r_wdns_22_000029
	not r_wdns_22_000029
}

detail_r_wdns_22_000029 := "WDNS-22-000029: Not_Applicable — " if na_r_wdns_22_000029

detail_r_wdns_22_000029 := "WDNS-22-000029: Not_a_Finding" if {
	not na_r_wdns_22_000029
	r_wdns_22_000029
}

detail_r_wdns_22_000029 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000029", concat(", ", missing_r_wdns_22_000029)]) if {
	not na_r_wdns_22_000029
	count(missing_r_wdns_22_000029) > 0
}

detail_r_wdns_22_000029 := "WDNS-22-000029: not attested — input.attest.no_records_resolving_to_other_zones must be true (records resolving to an FQDN in another zone are only the exceptions the check lists)" if {
	not na_r_wdns_22_000029
	count(missing_r_wdns_22_000029) == 0
	not r_wdns_22_000029
}

finding_r_wdns_22_000029 := {
	"vuln_id": "V-259358",
	"stig_id": "WDNS-22-000029",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Servers zone files must not include resource records that resolve to a fully qualified domain name residing in another zone.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000029,
	"detail": detail_r_wdns_22_000029,
}

# WDNS-22-000030 | V-259359 | CAT II | attestation
missing_r_wdns_22_000030 := []

default r_wdns_22_000030 := false

r_wdns_22_000030 if {
	count(missing_r_wdns_22_000030) == 0
	input.attest.no_stale_zone_spanning_cnames == true
}

default na_r_wdns_22_000030 := false

status_r_wdns_22_000030 := "Not_Applicable" if na_r_wdns_22_000030

status_r_wdns_22_000030 := "Not_a_Finding" if {
	not na_r_wdns_22_000030
	r_wdns_22_000030
}

status_r_wdns_22_000030 := "Open" if {
	not na_r_wdns_22_000030
	not r_wdns_22_000030
}

detail_r_wdns_22_000030 := "WDNS-22-000030: Not_Applicable — " if na_r_wdns_22_000030

detail_r_wdns_22_000030 := "WDNS-22-000030: Not_a_Finding" if {
	not na_r_wdns_22_000030
	r_wdns_22_000030
}

detail_r_wdns_22_000030 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000030", concat(", ", missing_r_wdns_22_000030)]) if {
	not na_r_wdns_22_000030
	count(missing_r_wdns_22_000030) > 0
}

detail_r_wdns_22_000030 := "WDNS-22-000030: not attested — input.attest.no_stale_zone_spanning_cnames must be true (no zone-spanning CNAME older than six months outside the listed exceptions)" if {
	not na_r_wdns_22_000030
	count(missing_r_wdns_22_000030) == 0
	not r_wdns_22_000030
}

finding_r_wdns_22_000030 := {
	"vuln_id": "V-259359",
	"stig_id": "WDNS-22-000030",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server's zone files must not include CNAME records pointing to a zone with lesser security for more than six months.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000030,
	"detail": detail_r_wdns_22_000030,
}

# WDNS-22-000031 | V-259360 | CAT II | machine
missing_r_wdns_22_000031 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"]]; not _collected(p)]

default r_wdns_22_000031 := false

_ok_r_wdns_22_000031(x) if {
	not _in_scope(x)
}

_ok_r_wdns_22_000031(x) if {
	every a in x.aaaa_addresses {
		regex.match(`^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(%.+)?$`, trim_space(a))
		not _link_local(a)
	}
}

bad_r_wdns_22_000031 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000031(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000031 := []

r_wdns_22_000031 if {
	count(missing_r_wdns_22_000031) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000031) == 0
}

default na_r_wdns_22_000031 := false

status_r_wdns_22_000031 := "Not_Applicable" if na_r_wdns_22_000031

status_r_wdns_22_000031 := "Not_a_Finding" if {
	not na_r_wdns_22_000031
	r_wdns_22_000031
}

status_r_wdns_22_000031 := "Open" if {
	not na_r_wdns_22_000031
	not r_wdns_22_000031
}

detail_r_wdns_22_000031 := "WDNS-22-000031: Not_Applicable — " if na_r_wdns_22_000031

detail_r_wdns_22_000031 := "WDNS-22-000031: Not_a_Finding" if {
	not na_r_wdns_22_000031
	r_wdns_22_000031
}

detail_r_wdns_22_000031 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000031", concat(", ", missing_r_wdns_22_000031)]) if {
	not na_r_wdns_22_000031
	count(missing_r_wdns_22_000031) > 0
}

detail_r_wdns_22_000031 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000031", "no zone may hold an IPv6 link-local address (prefix FE8, FE9, FEA or FEB)", concat(", ", bad_r_wdns_22_000031)]) if {
	not na_r_wdns_22_000031
	count(missing_r_wdns_22_000031) == 0
	not r_wdns_22_000031
	count(bad_r_wdns_22_000031) > 0
}

detail_r_wdns_22_000031 := "WDNS-22-000031: check failed — no zone may hold an IPv6 link-local address (prefix FE8, FE9, FEA or FEB)" if {
	not na_r_wdns_22_000031
	count(missing_r_wdns_22_000031) == 0
	not r_wdns_22_000031
	count(bad_r_wdns_22_000031) == 0
}

finding_r_wdns_22_000031 := {
	"vuln_id": "V-259360",
	"stig_id": "WDNS-22-000031",
	"severity": "CAT II",
	"rule_title": "Nonroutable IPv6 link-local scope addresses must not be configured in any zone.",
	"check_type": "machine",
	"status": status_r_wdns_22_000031,
	"detail": detail_r_wdns_22_000031,
}

# WDNS-22-000032 | V-259361 | CAT II | attestation
missing_r_wdns_22_000032 := []

default r_wdns_22_000032 := false

r_wdns_22_000032 if {
	count(missing_r_wdns_22_000032) == 0
	input.attest.aaaa_hosts_dual_stack == true
}

default na_r_wdns_22_000032 := false

status_r_wdns_22_000032 := "Not_Applicable" if na_r_wdns_22_000032

status_r_wdns_22_000032 := "Not_a_Finding" if {
	not na_r_wdns_22_000032
	r_wdns_22_000032
}

status_r_wdns_22_000032 := "Open" if {
	not na_r_wdns_22_000032
	not r_wdns_22_000032
}

detail_r_wdns_22_000032 := "WDNS-22-000032: Not_Applicable — " if na_r_wdns_22_000032

detail_r_wdns_22_000032 := "WDNS-22-000032: Not_a_Finding" if {
	not na_r_wdns_22_000032
	r_wdns_22_000032
}

detail_r_wdns_22_000032 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000032", concat(", ", missing_r_wdns_22_000032)]) if {
	not na_r_wdns_22_000032
	count(missing_r_wdns_22_000032) > 0
}

detail_r_wdns_22_000032 := "WDNS-22-000032: not attested — input.attest.aaaa_hosts_dual_stack must be true (every host with both A and AAAA records is dual stack)" if {
	not na_r_wdns_22_000032
	count(missing_r_wdns_22_000032) == 0
	not r_wdns_22_000032
}

finding_r_wdns_22_000032 := {
	"vuln_id": "V-259361",
	"stig_id": "WDNS-22-000032",
	"severity": "CAT II",
	"rule_title": "AAAA addresses must not be configured in a zone for hosts that are not dual stack.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000032,
	"detail": detail_r_wdns_22_000032,
}

# WDNS-22-000035 | V-259363 | CAT II | machine
missing_r_wdns_22_000035 := [concat(".", p) | some p in [["dns", "ipsec_rules"], ["dns", "designations", "dns_server_ips"]]; not _collected(p)]

default r_wdns_22_000035 := false

r_wdns_22_000035 if {
	count(missing_r_wdns_22_000035) == 0
	is_array(input.dns.ipsec_rules)
	count(input.dns.designations.dns_server_ips) > 0
	some r in input.dns.ipsec_rules
	_ipsec_tcp53(r)
}

default na_r_wdns_22_000035 := false

na_r_wdns_22_000035 if {
	_only_ad
}

status_r_wdns_22_000035 := "Not_Applicable" if na_r_wdns_22_000035

status_r_wdns_22_000035 := "Not_a_Finding" if {
	not na_r_wdns_22_000035
	r_wdns_22_000035
}

status_r_wdns_22_000035 := "Open" if {
	not na_r_wdns_22_000035
	not r_wdns_22_000035
}

detail_r_wdns_22_000035 := "WDNS-22-000035: Not_Applicable — the server hosts only AD-integrated zones" if na_r_wdns_22_000035

detail_r_wdns_22_000035 := "WDNS-22-000035: Not_a_Finding" if {
	not na_r_wdns_22_000035
	r_wdns_22_000035
}

detail_r_wdns_22_000035 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000035", concat(", ", missing_r_wdns_22_000035)]) if {
	not na_r_wdns_22_000035
	count(missing_r_wdns_22_000035) > 0
}

detail_r_wdns_22_000035 := "WDNS-22-000035: check failed — a connection security rule for TCP 53 must request authentication inbound and outbound, sign with RSA and name every DNS server address" if {
	not na_r_wdns_22_000035
	count(missing_r_wdns_22_000035) == 0
	not r_wdns_22_000035
}

finding_r_wdns_22_000035 := {
	"vuln_id": "V-259363",
	"stig_id": "WDNS-22-000035",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must uniquely identify the other DNS server before responding to a server-to-server transaction.",
	"check_type": "machine",
	"status": status_r_wdns_22_000035,
	"detail": detail_r_wdns_22_000035,
}

# WDNS-22-000036 | V-259364 | CAT II | machine
missing_r_wdns_22_000036 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"]]; not _collected(p)]

default r_wdns_22_000036 := false

_ok_r_wdns_22_000036(x) if {
	not _file(x)
}

_ok_r_wdns_22_000036(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000036 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000036(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000036 := []

r_wdns_22_000036 if {
	count(missing_r_wdns_22_000036) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000036) == 0
}

default na_r_wdns_22_000036 := false

status_r_wdns_22_000036 := "Not_Applicable" if na_r_wdns_22_000036

status_r_wdns_22_000036 := "Not_a_Finding" if {
	not na_r_wdns_22_000036
	r_wdns_22_000036
}

status_r_wdns_22_000036 := "Open" if {
	not na_r_wdns_22_000036
	not r_wdns_22_000036
}

detail_r_wdns_22_000036 := "WDNS-22-000036: Not_Applicable — " if na_r_wdns_22_000036

detail_r_wdns_22_000036 := "WDNS-22-000036: Not_a_Finding" if {
	not na_r_wdns_22_000036
	r_wdns_22_000036
}

detail_r_wdns_22_000036 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000036", concat(", ", missing_r_wdns_22_000036)]) if {
	not na_r_wdns_22_000036
	count(missing_r_wdns_22_000036) > 0
}

detail_r_wdns_22_000036 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000036", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone (zones that are completely AD-integrated are not a finding)", concat(", ", bad_r_wdns_22_000036)]) if {
	not na_r_wdns_22_000036
	count(missing_r_wdns_22_000036) == 0
	not r_wdns_22_000036
	count(bad_r_wdns_22_000036) > 0
}

detail_r_wdns_22_000036 := "WDNS-22-000036: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone (zones that are completely AD-integrated are not a finding)" if {
	not na_r_wdns_22_000036
	count(missing_r_wdns_22_000036) == 0
	not r_wdns_22_000036
	count(bad_r_wdns_22_000036) == 0
}

finding_r_wdns_22_000036 := {
	"vuln_id": "V-259364",
	"stig_id": "WDNS-22-000036",
	"severity": "CAT II",
	"rule_title": "The secondary Windows DNS name servers must cryptographically authenticate zone transfers from primary name servers.",
	"check_type": "machine",
	"status": status_r_wdns_22_000036,
	"detail": detail_r_wdns_22_000036,
}

# WDNS-22-000037 | V-259365 | CAT II | machine
missing_r_wdns_22_000037 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "non_ad_secondaries"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000037 := [concat(".", p) | some p in [["dns", "environment", "non_ad_secondaries"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000037 if {
	count([p | some p in [["dns", "environment", "non_ad_secondaries"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000037) == 0
}

default r_wdns_22_000037 := false

_ok_r_wdns_22_000037(x) if {
	not _in_scope(x)
}

_ok_r_wdns_22_000037(x) if {
	x.secure_secondaries in {"NoTransfer", "TransferToZoneNameServer", "TransferToSecureServers"}
}

bad_r_wdns_22_000037 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000037(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000037 := []

r_wdns_22_000037 if {
	count(missing_r_wdns_22_000037) == 0
	count(untyped_r_wdns_22_000037) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000037) == 0
}

default na_r_wdns_22_000037 := false

na_r_wdns_22_000037 if {
	selectors_ok_r_wdns_22_000037
	_only_ad
	input.dns.environment.non_ad_secondaries == false
}

status_r_wdns_22_000037 := "Not_Applicable" if na_r_wdns_22_000037

status_r_wdns_22_000037 := "Not_a_Finding" if {
	not na_r_wdns_22_000037
	r_wdns_22_000037
}

status_r_wdns_22_000037 := "Open" if {
	not na_r_wdns_22_000037
	not r_wdns_22_000037
}

detail_r_wdns_22_000037 := "WDNS-22-000037: Not_Applicable — the server hosts only AD-integrated zones and no non-AD-integrated server is a secondary for them" if na_r_wdns_22_000037

detail_r_wdns_22_000037 := "WDNS-22-000037: Not_a_Finding" if {
	not na_r_wdns_22_000037
	r_wdns_22_000037
}

detail_r_wdns_22_000037 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000037", concat(", ", missing_r_wdns_22_000037)]) if {
	not na_r_wdns_22_000037
	count(missing_r_wdns_22_000037) > 0
}

detail_r_wdns_22_000037 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000037", concat(", ", untyped_r_wdns_22_000037)]) if {
	not na_r_wdns_22_000037
	count(missing_r_wdns_22_000037) == 0
	count(untyped_r_wdns_22_000037) > 0
}

detail_r_wdns_22_000037 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000037", "no zone may allow zone transfers \"To any server\"", concat(", ", bad_r_wdns_22_000037)]) if {
	not na_r_wdns_22_000037
	count(missing_r_wdns_22_000037) == 0
	count(untyped_r_wdns_22_000037) == 0
	not r_wdns_22_000037
	count(bad_r_wdns_22_000037) > 0
}

detail_r_wdns_22_000037 := "WDNS-22-000037: check failed — no zone may allow zone transfers \"To any server\"" if {
	not na_r_wdns_22_000037
	count(missing_r_wdns_22_000037) == 0
	count(untyped_r_wdns_22_000037) == 0
	not r_wdns_22_000037
	count(bad_r_wdns_22_000037) == 0
}

finding_r_wdns_22_000037 := {
	"vuln_id": "V-259365",
	"stig_id": "WDNS-22-000037",
	"severity": "CAT II",
	"rule_title": "The Windows DNS primary server must only send zone transfers to a specific list of secondary name servers.",
	"check_type": "machine",
	"status": status_r_wdns_22_000037,
	"detail": detail_r_wdns_22_000037,
}

# WDNS-22-000038 | V-259366 | CAT II | machine
missing_r_wdns_22_000038 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000038 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000038 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000038) == 0
}

default r_wdns_22_000038 := false

_ok_r_wdns_22_000038(x) if {
	not _file(x)
}

_ok_r_wdns_22_000038(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000038 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000038(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000038 := []

r_wdns_22_000038 if {
	count(missing_r_wdns_22_000038) == 0
	count(untyped_r_wdns_22_000038) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000038) == 0
}

default na_r_wdns_22_000038 := false

na_r_wdns_22_000038 if {
	selectors_ok_r_wdns_22_000038
	_only_ad
}

na_r_wdns_22_000038 if {
	selectors_ok_r_wdns_22_000038
	_classified
}

status_r_wdns_22_000038 := "Not_Applicable" if na_r_wdns_22_000038

status_r_wdns_22_000038 := "Not_a_Finding" if {
	not na_r_wdns_22_000038
	r_wdns_22_000038
}

status_r_wdns_22_000038 := "Open" if {
	not na_r_wdns_22_000038
	not r_wdns_22_000038
}

detail_r_wdns_22_000038 := "WDNS-22-000038: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000038

detail_r_wdns_22_000038 := "WDNS-22-000038: Not_a_Finding" if {
	not na_r_wdns_22_000038
	r_wdns_22_000038
}

detail_r_wdns_22_000038 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000038", concat(", ", missing_r_wdns_22_000038)]) if {
	not na_r_wdns_22_000038
	count(missing_r_wdns_22_000038) > 0
}

detail_r_wdns_22_000038 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000038", concat(", ", untyped_r_wdns_22_000038)]) if {
	not na_r_wdns_22_000038
	count(missing_r_wdns_22_000038) == 0
	count(untyped_r_wdns_22_000038) > 0
}

detail_r_wdns_22_000038 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000038", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000038)]) if {
	not na_r_wdns_22_000038
	count(missing_r_wdns_22_000038) == 0
	count(untyped_r_wdns_22_000038) == 0
	not r_wdns_22_000038
	count(bad_r_wdns_22_000038) > 0
}

detail_r_wdns_22_000038 := "WDNS-22-000038: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000038
	count(missing_r_wdns_22_000038) == 0
	count(untyped_r_wdns_22_000038) == 0
	not r_wdns_22_000038
	count(bad_r_wdns_22_000038) == 0
}

finding_r_wdns_22_000038 := {
	"vuln_id": "V-259366",
	"stig_id": "WDNS-22-000038",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must provide its identity with returned DNS information by enabling DNSSEC and TSIG/SIG(0).",
	"check_type": "machine",
	"status": status_r_wdns_22_000038,
	"detail": detail_r_wdns_22_000038,
}

# WDNS-22-000039 | V-259367 | CAT II | machine
missing_r_wdns_22_000039 := [concat(".", p) | some p in [["dns", "crypto_keys_acl"], ["dns", "environment", "classified"], ["dns", "crypto_keys_folder_exists"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000039 := [concat(".", p) | some p in [["dns", "environment", "classified"], ["dns", "crypto_keys_folder_exists"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000039 if {
	count([p | some p in [["dns", "environment", "classified"], ["dns", "crypto_keys_folder_exists"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000039) == 0
}

default r_wdns_22_000039 := false

r_wdns_22_000039 if {
	count(missing_r_wdns_22_000039) == 0
	count(untyped_r_wdns_22_000039) == 0
	count(input.dns.crypto_keys_acl) > 0
	every e in input.dns.crypto_keys_acl {
		_keys_ace_ok(e)
	}
}

default na_r_wdns_22_000039 := false

na_r_wdns_22_000039 if {
	selectors_ok_r_wdns_22_000039
	_only_ad
}

na_r_wdns_22_000039 if {
	selectors_ok_r_wdns_22_000039
	_classified
}

na_r_wdns_22_000039 if {
	selectors_ok_r_wdns_22_000039
	input.dns.crypto_keys_folder_exists == false
}

status_r_wdns_22_000039 := "Not_Applicable" if na_r_wdns_22_000039

status_r_wdns_22_000039 := "Not_a_Finding" if {
	not na_r_wdns_22_000039
	r_wdns_22_000039
}

status_r_wdns_22_000039 := "Open" if {
	not na_r_wdns_22_000039
	not r_wdns_22_000039
}

detail_r_wdns_22_000039 := "WDNS-22-000039: Not_Applicable — AD-integrated zones only, classified network, or the Crypto\\Keys folder does not exist" if na_r_wdns_22_000039

detail_r_wdns_22_000039 := "WDNS-22-000039: Not_a_Finding" if {
	not na_r_wdns_22_000039
	r_wdns_22_000039
}

detail_r_wdns_22_000039 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000039", concat(", ", missing_r_wdns_22_000039)]) if {
	not na_r_wdns_22_000039
	count(missing_r_wdns_22_000039) > 0
}

detail_r_wdns_22_000039 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000039", concat(", ", untyped_r_wdns_22_000039)]) if {
	not na_r_wdns_22_000039
	count(missing_r_wdns_22_000039) == 0
	count(untyped_r_wdns_22_000039) > 0
}

detail_r_wdns_22_000039 := "WDNS-22-000039: check failed — no account other than SYSTEM and Administrators may have more than READ on Crypto\\Keys, its subfolders and files" if {
	not na_r_wdns_22_000039
	count(missing_r_wdns_22_000039) == 0
	count(untyped_r_wdns_22_000039) == 0
	not r_wdns_22_000039
}

finding_r_wdns_22_000039 := {
	"vuln_id": "V-259367",
	"stig_id": "WDNS-22-000039",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must be configured to enforce authorized access to the corresponding private key.",
	"check_type": "machine",
	"status": status_r_wdns_22_000039,
	"detail": detail_r_wdns_22_000039,
}

# WDNS-22-000040 | V-259368 | CAT II | machine
missing_r_wdns_22_000040 := [concat(".", p) | some p in [["dns", "crypto_owners"], ["dns", "service_account"], ["dns", "environment", "classified"], ["dns", "crypto_folder_exists"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000040 := [concat(".", p) | some p in [["dns", "environment", "classified"], ["dns", "crypto_folder_exists"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000040 if {
	count([p | some p in [["dns", "environment", "classified"], ["dns", "crypto_folder_exists"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000040) == 0
}

default r_wdns_22_000040 := false

r_wdns_22_000040 if {
	count(missing_r_wdns_22_000040) == 0
	count(untyped_r_wdns_22_000040) == 0
	count(input.dns.crypto_owners) > 0
	every o in input.dns.crypto_owners {
		_owner_is_service(o.owner)
	}
}

default na_r_wdns_22_000040 := false

na_r_wdns_22_000040 if {
	selectors_ok_r_wdns_22_000040
	_only_ad
}

na_r_wdns_22_000040 if {
	selectors_ok_r_wdns_22_000040
	_classified
}

na_r_wdns_22_000040 if {
	selectors_ok_r_wdns_22_000040
	input.dns.crypto_folder_exists == false
}

status_r_wdns_22_000040 := "Not_Applicable" if na_r_wdns_22_000040

status_r_wdns_22_000040 := "Not_a_Finding" if {
	not na_r_wdns_22_000040
	r_wdns_22_000040
}

status_r_wdns_22_000040 := "Open" if {
	not na_r_wdns_22_000040
	not r_wdns_22_000040
}

detail_r_wdns_22_000040 := "WDNS-22-000040: Not_Applicable — AD-integrated zones only, classified network, or the Crypto folder does not exist" if na_r_wdns_22_000040

detail_r_wdns_22_000040 := "WDNS-22-000040: Not_a_Finding" if {
	not na_r_wdns_22_000040
	r_wdns_22_000040
}

detail_r_wdns_22_000040 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000040", concat(", ", missing_r_wdns_22_000040)]) if {
	not na_r_wdns_22_000040
	count(missing_r_wdns_22_000040) > 0
}

detail_r_wdns_22_000040 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000040", concat(", ", untyped_r_wdns_22_000040)]) if {
	not na_r_wdns_22_000040
	count(missing_r_wdns_22_000040) == 0
	count(untyped_r_wdns_22_000040) > 0
}

detail_r_wdns_22_000040 := "WDNS-22-000040: check failed — the owner of the Crypto folder, its subfolders and files must be the DNS Server service account" if {
	not na_r_wdns_22_000040
	count(missing_r_wdns_22_000040) == 0
	count(untyped_r_wdns_22_000040) == 0
	not r_wdns_22_000040
}

finding_r_wdns_22_000040 := {
	"vuln_id": "V-259368",
	"stig_id": "WDNS-22-000040",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server key file must be owned by the account under which the Windows DNS Server service is run.",
	"check_type": "machine",
	"status": status_r_wdns_22_000040,
	"detail": detail_r_wdns_22_000040,
}

# WDNS-22-000042 | V-259370 | CAT II | attestation
missing_r_wdns_22_000042 := [concat(".", p) | some p in [["dns", "environment", "classified"], ["dns", "environment", "caching_only"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000042 := [concat(".", p) | some p in [["dns", "environment", "classified"], ["dns", "environment", "caching_only"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000042 if {
	count([p | some p in [["dns", "environment", "classified"], ["dns", "environment", "caching_only"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000042) == 0
}

default r_wdns_22_000042 := false

r_wdns_22_000042 if {
	count(missing_r_wdns_22_000042) == 0
	count(untyped_r_wdns_22_000042) == 0
	input.attest.zsk_private_key_only_on_dynamic_update_server == true
}

default na_r_wdns_22_000042 := false

na_r_wdns_22_000042 if {
	selectors_ok_r_wdns_22_000042
	_only_ad
}

na_r_wdns_22_000042 if {
	selectors_ok_r_wdns_22_000042
	_classified
}

na_r_wdns_22_000042 if {
	selectors_ok_r_wdns_22_000042
	input.dns.environment.caching_only == true
}

status_r_wdns_22_000042 := "Not_Applicable" if na_r_wdns_22_000042

status_r_wdns_22_000042 := "Not_a_Finding" if {
	not na_r_wdns_22_000042
	r_wdns_22_000042
}

status_r_wdns_22_000042 := "Open" if {
	not na_r_wdns_22_000042
	not r_wdns_22_000042
}

detail_r_wdns_22_000042 := "WDNS-22-000042: Not_Applicable — AD-integrated zones only, classified network, or caching role only" if na_r_wdns_22_000042

detail_r_wdns_22_000042 := "WDNS-22-000042: Not_a_Finding" if {
	not na_r_wdns_22_000042
	r_wdns_22_000042
}

detail_r_wdns_22_000042 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000042", concat(", ", missing_r_wdns_22_000042)]) if {
	not na_r_wdns_22_000042
	count(missing_r_wdns_22_000042) > 0
}

detail_r_wdns_22_000042 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000042", concat(", ", untyped_r_wdns_22_000042)]) if {
	not na_r_wdns_22_000042
	count(missing_r_wdns_22_000042) == 0
	count(untyped_r_wdns_22_000042) > 0
}

detail_r_wdns_22_000042 := "WDNS-22-000042: not attested — input.attest.zsk_private_key_only_on_dynamic_update_server must be true (no non-AD-integrated server with file-backed zones that refuses dynamic updates holds the ZSK private key)" if {
	not na_r_wdns_22_000042
	count(missing_r_wdns_22_000042) == 0
	count(untyped_r_wdns_22_000042) == 0
	not r_wdns_22_000042
}

finding_r_wdns_22_000042 := {
	"vuln_id": "V-259370",
	"stig_id": "WDNS-22-000042",
	"severity": "CAT II",
	"rule_title": "The private key corresponding to the zone signing key (ZSK) must only be stored on the name server that does support dynamic updates.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000042,
	"detail": detail_r_wdns_22_000042,
}

# WDNS-22-000043 | V-259371 | CAT II | attestation
missing_r_wdns_22_000043 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000043 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000043 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000043) == 0
}

default r_wdns_22_000043 := false

r_wdns_22_000043 if {
	count(missing_r_wdns_22_000043) == 0
	count(untyped_r_wdns_22_000043) == 0
	input.attest.revocation_data_cached_locally == true
}

default na_r_wdns_22_000043 := false

na_r_wdns_22_000043 if {
	selectors_ok_r_wdns_22_000043
	_only_ad
}

na_r_wdns_22_000043 if {
	selectors_ok_r_wdns_22_000043
	_classified
}

status_r_wdns_22_000043 := "Not_Applicable" if na_r_wdns_22_000043

status_r_wdns_22_000043 := "Not_a_Finding" if {
	not na_r_wdns_22_000043
	r_wdns_22_000043
}

status_r_wdns_22_000043 := "Open" if {
	not na_r_wdns_22_000043
	not r_wdns_22_000043
}

detail_r_wdns_22_000043 := "WDNS-22-000043: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000043

detail_r_wdns_22_000043 := "WDNS-22-000043: Not_a_Finding" if {
	not na_r_wdns_22_000043
	r_wdns_22_000043
}

detail_r_wdns_22_000043 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000043", concat(", ", missing_r_wdns_22_000043)]) if {
	not na_r_wdns_22_000043
	count(missing_r_wdns_22_000043) > 0
}

detail_r_wdns_22_000043 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000043", concat(", ", untyped_r_wdns_22_000043)]) if {
	not na_r_wdns_22_000043
	count(missing_r_wdns_22_000043) == 0
	count(untyped_r_wdns_22_000043) > 0
}

detail_r_wdns_22_000043 := "WDNS-22-000043: not attested — input.attest.revocation_data_cached_locally must be true (a local cache of revocation data (e.g. a local OCSP responder) is in place)" if {
	not na_r_wdns_22_000043
	count(missing_r_wdns_22_000043) == 0
	count(untyped_r_wdns_22_000043) == 0
	not r_wdns_22_000043
}

finding_r_wdns_22_000043 := {
	"vuln_id": "V-259371",
	"stig_id": "WDNS-22-000043",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must implement a local cache of revocation data for PKI authentication.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000043,
	"detail": detail_r_wdns_22_000043,
}

# WDNS-22-000044 | V-259372 | CAT II | machine
missing_r_wdns_22_000044 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000044 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000044 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000044) == 0
}

default r_wdns_22_000044 := false

_ok_r_wdns_22_000044(x) if {
	not _file(x)
}

_ok_r_wdns_22_000044(x) if {
	_nonempty(x.dnssec.nsec3param_inception)
	x.dnssec.nsec3param_inception == x.dnssec.dnskey_inception
}

bad_r_wdns_22_000044 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000044(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000044 := []

r_wdns_22_000044 if {
	count(missing_r_wdns_22_000044) == 0
	count(untyped_r_wdns_22_000044) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000044) == 0
}

default na_r_wdns_22_000044 := false

na_r_wdns_22_000044 if {
	selectors_ok_r_wdns_22_000044
	_only_ad
}

na_r_wdns_22_000044 if {
	selectors_ok_r_wdns_22_000044
	_classified
}

status_r_wdns_22_000044 := "Not_Applicable" if na_r_wdns_22_000044

status_r_wdns_22_000044 := "Not_a_Finding" if {
	not na_r_wdns_22_000044
	r_wdns_22_000044
}

status_r_wdns_22_000044 := "Open" if {
	not na_r_wdns_22_000044
	not r_wdns_22_000044
}

detail_r_wdns_22_000044 := "WDNS-22-000044: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000044

detail_r_wdns_22_000044 := "WDNS-22-000044: Not_a_Finding" if {
	not na_r_wdns_22_000044
	r_wdns_22_000044
}

detail_r_wdns_22_000044 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000044", concat(", ", missing_r_wdns_22_000044)]) if {
	not na_r_wdns_22_000044
	count(missing_r_wdns_22_000044) > 0
}

detail_r_wdns_22_000044 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000044", concat(", ", untyped_r_wdns_22_000044)]) if {
	not na_r_wdns_22_000044
	count(missing_r_wdns_22_000044) == 0
	count(untyped_r_wdns_22_000044) > 0
}

detail_r_wdns_22_000044 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000044", "the RRSIG NSEC3PARAM inception of every file-backed zone must equal the RRSIG DNSKEY inception", concat(", ", bad_r_wdns_22_000044)]) if {
	not na_r_wdns_22_000044
	count(missing_r_wdns_22_000044) == 0
	count(untyped_r_wdns_22_000044) == 0
	not r_wdns_22_000044
	count(bad_r_wdns_22_000044) > 0
}

detail_r_wdns_22_000044 := "WDNS-22-000044: check failed — the RRSIG NSEC3PARAM inception of every file-backed zone must equal the RRSIG DNSKEY inception" if {
	not na_r_wdns_22_000044
	count(missing_r_wdns_22_000044) == 0
	count(untyped_r_wdns_22_000044) == 0
	not r_wdns_22_000044
	count(bad_r_wdns_22_000044) == 0
}

finding_r_wdns_22_000044 := {
	"vuln_id": "V-259372",
	"stig_id": "WDNS-22-000044",
	"severity": "CAT II",
	"rule_title": "The salt value for zones signed using NSEC3 resource records (RRs) must be changed every time the zone is completely re-signed.",
	"check_type": "machine",
	"status": status_r_wdns_22_000044,
	"detail": detail_r_wdns_22_000044,
}

# WDNS-22-000045 | V-259373 | CAT II | machine
missing_r_wdns_22_000045 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000045 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000045 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000045) == 0
}

default r_wdns_22_000045 := false

_ok_r_wdns_22_000045(x) if {
	not _file(x)
}

_ok_r_wdns_22_000045(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000045 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000045(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000045 := []

r_wdns_22_000045 if {
	count(missing_r_wdns_22_000045) == 0
	count(untyped_r_wdns_22_000045) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000045) == 0
}

default na_r_wdns_22_000045 := false

na_r_wdns_22_000045 if {
	selectors_ok_r_wdns_22_000045
	_only_ad
}

na_r_wdns_22_000045 if {
	selectors_ok_r_wdns_22_000045
	_classified
}

status_r_wdns_22_000045 := "Not_Applicable" if na_r_wdns_22_000045

status_r_wdns_22_000045 := "Not_a_Finding" if {
	not na_r_wdns_22_000045
	r_wdns_22_000045
}

status_r_wdns_22_000045 := "Open" if {
	not na_r_wdns_22_000045
	not r_wdns_22_000045
}

detail_r_wdns_22_000045 := "WDNS-22-000045: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000045

detail_r_wdns_22_000045 := "WDNS-22-000045: Not_a_Finding" if {
	not na_r_wdns_22_000045
	r_wdns_22_000045
}

detail_r_wdns_22_000045 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000045", concat(", ", missing_r_wdns_22_000045)]) if {
	not na_r_wdns_22_000045
	count(missing_r_wdns_22_000045) > 0
}

detail_r_wdns_22_000045 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000045", concat(", ", untyped_r_wdns_22_000045)]) if {
	not na_r_wdns_22_000045
	count(missing_r_wdns_22_000045) == 0
	count(untyped_r_wdns_22_000045) > 0
}

detail_r_wdns_22_000045 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000045", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000045)]) if {
	not na_r_wdns_22_000045
	count(missing_r_wdns_22_000045) == 0
	count(untyped_r_wdns_22_000045) == 0
	not r_wdns_22_000045
	count(bad_r_wdns_22_000045) > 0
}

detail_r_wdns_22_000045 := "WDNS-22-000045: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000045
	count(missing_r_wdns_22_000045) == 0
	count(untyped_r_wdns_22_000045) == 0
	not r_wdns_22_000045
	count(bad_r_wdns_22_000045) == 0
}

finding_r_wdns_22_000045 := {
	"vuln_id": "V-259373",
	"stig_id": "WDNS-22-000045",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must include data origin with authoritative data the system returns in response to external name/address resolution queries.",
	"check_type": "machine",
	"status": status_r_wdns_22_000045,
	"detail": detail_r_wdns_22_000045,
}

# WDNS-22-000046 | V-259374 | CAT II | machine
missing_r_wdns_22_000046 := [concat(".", p) | some p in [["network", "adapters"], ["collection_status", "adapters"]]; not _collected(p)]

default r_wdns_22_000046 := false

r_wdns_22_000046 if {
	count(missing_r_wdns_22_000046) == 0
	is_array(input.network.adapters)
	count(input.network.adapters) > 0
	every a in input.network.adapters {
		a.dhcp_enabled == false
		count(a.ip_addresses) > 0
		count(a.gateways) > 0
	}
}

default na_r_wdns_22_000046 := false

status_r_wdns_22_000046 := "Not_Applicable" if na_r_wdns_22_000046

status_r_wdns_22_000046 := "Not_a_Finding" if {
	not na_r_wdns_22_000046
	r_wdns_22_000046
}

status_r_wdns_22_000046 := "Open" if {
	not na_r_wdns_22_000046
	not r_wdns_22_000046
}

detail_r_wdns_22_000046 := "WDNS-22-000046: Not_Applicable — " if na_r_wdns_22_000046

detail_r_wdns_22_000046 := "WDNS-22-000046: Not_a_Finding" if {
	not na_r_wdns_22_000046
	r_wdns_22_000046
}

detail_r_wdns_22_000046 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000046", concat(", ", missing_r_wdns_22_000046)]) if {
	not na_r_wdns_22_000046
	count(missing_r_wdns_22_000046) > 0
}

detail_r_wdns_22_000046 := "WDNS-22-000046: check failed — every adapter must use a statically configured IP address, mask/prefix and default gateway" if {
	not na_r_wdns_22_000046
	count(missing_r_wdns_22_000046) == 0
	not r_wdns_22_000046
}

finding_r_wdns_22_000046 := {
	"vuln_id": "V-259374",
	"stig_id": "WDNS-22-000046",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server's IP address must be statically defined and configured locally on the server.",
	"check_type": "machine",
	"status": status_r_wdns_22_000046,
	"detail": detail_r_wdns_22_000046,
}

# WDNS-22-000047 | V-259375 | CAT II | machine
missing_r_wdns_22_000047 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000047 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000047 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000047) == 0
}

default r_wdns_22_000047 := false

_ok_r_wdns_22_000047(x) if {
	not _file(x)
}

_ok_r_wdns_22_000047(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000047 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000047(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000047 := []

r_wdns_22_000047 if {
	count(missing_r_wdns_22_000047) == 0
	count(untyped_r_wdns_22_000047) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000047) == 0
}

default na_r_wdns_22_000047 := false

na_r_wdns_22_000047 if {
	selectors_ok_r_wdns_22_000047
	_only_ad
}

na_r_wdns_22_000047 if {
	selectors_ok_r_wdns_22_000047
	_classified
}

status_r_wdns_22_000047 := "Not_Applicable" if na_r_wdns_22_000047

status_r_wdns_22_000047 := "Not_a_Finding" if {
	not na_r_wdns_22_000047
	r_wdns_22_000047
}

status_r_wdns_22_000047 := "Open" if {
	not na_r_wdns_22_000047
	not r_wdns_22_000047
}

detail_r_wdns_22_000047 := "WDNS-22-000047: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000047

detail_r_wdns_22_000047 := "WDNS-22-000047: Not_a_Finding" if {
	not na_r_wdns_22_000047
	r_wdns_22_000047
}

detail_r_wdns_22_000047 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000047", concat(", ", missing_r_wdns_22_000047)]) if {
	not na_r_wdns_22_000047
	count(missing_r_wdns_22_000047) > 0
}

detail_r_wdns_22_000047 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000047", concat(", ", untyped_r_wdns_22_000047)]) if {
	not na_r_wdns_22_000047
	count(missing_r_wdns_22_000047) == 0
	count(untyped_r_wdns_22_000047) > 0
}

detail_r_wdns_22_000047 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000047", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000047)]) if {
	not na_r_wdns_22_000047
	count(missing_r_wdns_22_000047) == 0
	count(untyped_r_wdns_22_000047) == 0
	not r_wdns_22_000047
	count(bad_r_wdns_22_000047) > 0
}

detail_r_wdns_22_000047 := "WDNS-22-000047: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000047
	count(missing_r_wdns_22_000047) == 0
	count(untyped_r_wdns_22_000047) == 0
	not r_wdns_22_000047
	count(bad_r_wdns_22_000047) == 0
}

finding_r_wdns_22_000047 := {
	"vuln_id": "V-259375",
	"stig_id": "WDNS-22-000047",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must return data information in response to internal name/address resolution queries.",
	"check_type": "machine",
	"status": status_r_wdns_22_000047,
	"detail": detail_r_wdns_22_000047,
}

# WDNS-22-000048 | V-259376 | CAT II | machine
missing_r_wdns_22_000048 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000048 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000048 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000048) == 0
}

default r_wdns_22_000048 := false

_ok_r_wdns_22_000048(x) if {
	not _file(x)
}

_ok_r_wdns_22_000048(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000048 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000048(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000048 := []

r_wdns_22_000048 if {
	count(missing_r_wdns_22_000048) == 0
	count(untyped_r_wdns_22_000048) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000048) == 0
}

default na_r_wdns_22_000048 := false

na_r_wdns_22_000048 if {
	selectors_ok_r_wdns_22_000048
	_only_ad
}

na_r_wdns_22_000048 if {
	selectors_ok_r_wdns_22_000048
	_classified
}

status_r_wdns_22_000048 := "Not_Applicable" if na_r_wdns_22_000048

status_r_wdns_22_000048 := "Not_a_Finding" if {
	not na_r_wdns_22_000048
	r_wdns_22_000048
}

status_r_wdns_22_000048 := "Open" if {
	not na_r_wdns_22_000048
	not r_wdns_22_000048
}

detail_r_wdns_22_000048 := "WDNS-22-000048: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000048

detail_r_wdns_22_000048 := "WDNS-22-000048: Not_a_Finding" if {
	not na_r_wdns_22_000048
	r_wdns_22_000048
}

detail_r_wdns_22_000048 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000048", concat(", ", missing_r_wdns_22_000048)]) if {
	not na_r_wdns_22_000048
	count(missing_r_wdns_22_000048) > 0
}

detail_r_wdns_22_000048 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000048", concat(", ", untyped_r_wdns_22_000048)]) if {
	not na_r_wdns_22_000048
	count(missing_r_wdns_22_000048) == 0
	count(untyped_r_wdns_22_000048) > 0
}

detail_r_wdns_22_000048 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000048", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000048)]) if {
	not na_r_wdns_22_000048
	count(missing_r_wdns_22_000048) == 0
	count(untyped_r_wdns_22_000048) == 0
	not r_wdns_22_000048
	count(bad_r_wdns_22_000048) > 0
}

detail_r_wdns_22_000048 := "WDNS-22-000048: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000048
	count(missing_r_wdns_22_000048) == 0
	count(untyped_r_wdns_22_000048) == 0
	not r_wdns_22_000048
	count(bad_r_wdns_22_000048) == 0
}

finding_r_wdns_22_000048 := {
	"vuln_id": "V-259376",
	"stig_id": "WDNS-22-000048",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must use DNSSEC data within queries to confirm data origin to DNS resolvers.",
	"check_type": "machine",
	"status": status_r_wdns_22_000048,
	"detail": detail_r_wdns_22_000048,
}

# WDNS-22-000049 | V-259377 | CAT II | machine
missing_r_wdns_22_000049 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"]]; not _collected(p)]

default r_wdns_22_000049 := false

_ok_r_wdns_22_000049(x) if {
	not _in_scope(x)
}

_ok_r_wdns_22_000049(x) if {
	x.wins_lookup == false
}

bad_r_wdns_22_000049 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000049(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000049 := []

r_wdns_22_000049 if {
	count(missing_r_wdns_22_000049) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000049) == 0
}

default na_r_wdns_22_000049 := false

status_r_wdns_22_000049 := "Not_Applicable" if na_r_wdns_22_000049

status_r_wdns_22_000049 := "Not_a_Finding" if {
	not na_r_wdns_22_000049
	r_wdns_22_000049
}

status_r_wdns_22_000049 := "Open" if {
	not na_r_wdns_22_000049
	not r_wdns_22_000049
}

detail_r_wdns_22_000049 := "WDNS-22-000049: Not_Applicable — " if na_r_wdns_22_000049

detail_r_wdns_22_000049 := "WDNS-22-000049: Not_a_Finding" if {
	not na_r_wdns_22_000049
	r_wdns_22_000049
}

detail_r_wdns_22_000049 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000049", concat(", ", missing_r_wdns_22_000049)]) if {
	not na_r_wdns_22_000049
	count(missing_r_wdns_22_000049) > 0
}

detail_r_wdns_22_000049 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000049", "\"Use WINS forward lookup\" must not be selected on any zone", concat(", ", bad_r_wdns_22_000049)]) if {
	not na_r_wdns_22_000049
	count(missing_r_wdns_22_000049) == 0
	not r_wdns_22_000049
	count(bad_r_wdns_22_000049) > 0
}

detail_r_wdns_22_000049 := "WDNS-22-000049: check failed — \"Use WINS forward lookup\" must not be selected on any zone" if {
	not na_r_wdns_22_000049
	count(missing_r_wdns_22_000049) == 0
	not r_wdns_22_000049
	count(bad_r_wdns_22_000049) == 0
}

finding_r_wdns_22_000049 := {
	"vuln_id": "V-259377",
	"stig_id": "WDNS-22-000049",
	"severity": "CAT II",
	"rule_title": "WINS lookups must be disabled on the Windows DNS Server.",
	"check_type": "machine",
	"status": status_r_wdns_22_000049,
	"detail": detail_r_wdns_22_000049,
}

# WDNS-22-000050 | V-259378 | CAT II | machine
missing_r_wdns_22_000050 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000050 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000050 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000050) == 0
}

default r_wdns_22_000050 := false

_ok_r_wdns_22_000050(x) if {
	not _file(x)
}

_ok_r_wdns_22_000050(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000050 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000050(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000050 := []

r_wdns_22_000050 if {
	count(missing_r_wdns_22_000050) == 0
	count(untyped_r_wdns_22_000050) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000050) == 0
}

default na_r_wdns_22_000050 := false

na_r_wdns_22_000050 if {
	selectors_ok_r_wdns_22_000050
	_only_ad
}

na_r_wdns_22_000050 if {
	selectors_ok_r_wdns_22_000050
	_classified
}

status_r_wdns_22_000050 := "Not_Applicable" if na_r_wdns_22_000050

status_r_wdns_22_000050 := "Not_a_Finding" if {
	not na_r_wdns_22_000050
	r_wdns_22_000050
}

status_r_wdns_22_000050 := "Open" if {
	not na_r_wdns_22_000050
	not r_wdns_22_000050
}

detail_r_wdns_22_000050 := "WDNS-22-000050: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000050

detail_r_wdns_22_000050 := "WDNS-22-000050: Not_a_Finding" if {
	not na_r_wdns_22_000050
	r_wdns_22_000050
}

detail_r_wdns_22_000050 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000050", concat(", ", missing_r_wdns_22_000050)]) if {
	not na_r_wdns_22_000050
	count(missing_r_wdns_22_000050) > 0
}

detail_r_wdns_22_000050 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000050", concat(", ", untyped_r_wdns_22_000050)]) if {
	not na_r_wdns_22_000050
	count(missing_r_wdns_22_000050) == 0
	count(untyped_r_wdns_22_000050) > 0
}

detail_r_wdns_22_000050 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000050", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000050)]) if {
	not na_r_wdns_22_000050
	count(missing_r_wdns_22_000050) == 0
	count(untyped_r_wdns_22_000050) == 0
	not r_wdns_22_000050
	count(bad_r_wdns_22_000050) > 0
}

detail_r_wdns_22_000050 := "WDNS-22-000050: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000050
	count(missing_r_wdns_22_000050) == 0
	count(untyped_r_wdns_22_000050) == 0
	not r_wdns_22_000050
	count(bad_r_wdns_22_000050) == 0
}

finding_r_wdns_22_000050 := {
	"vuln_id": "V-259378",
	"stig_id": "WDNS-22-000050",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must use DNSSEC data within queries to confirm data integrity to DNS resolvers.",
	"check_type": "machine",
	"status": status_r_wdns_22_000050,
	"detail": detail_r_wdns_22_000050,
}

# WDNS-22-000051 | V-259379 | CAT II | machine
missing_r_wdns_22_000051 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000051 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000051 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000051) == 0
}

default r_wdns_22_000051 := false

_ok_r_wdns_22_000051(x) if {
	not _file(x)
}

_ok_r_wdns_22_000051(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000051 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000051(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000051 := []

r_wdns_22_000051 if {
	count(missing_r_wdns_22_000051) == 0
	count(untyped_r_wdns_22_000051) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000051) == 0
}

default na_r_wdns_22_000051 := false

na_r_wdns_22_000051 if {
	selectors_ok_r_wdns_22_000051
	_only_ad
}

na_r_wdns_22_000051 if {
	selectors_ok_r_wdns_22_000051
	_classified
}

status_r_wdns_22_000051 := "Not_Applicable" if na_r_wdns_22_000051

status_r_wdns_22_000051 := "Not_a_Finding" if {
	not na_r_wdns_22_000051
	r_wdns_22_000051
}

status_r_wdns_22_000051 := "Open" if {
	not na_r_wdns_22_000051
	not r_wdns_22_000051
}

detail_r_wdns_22_000051 := "WDNS-22-000051: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000051

detail_r_wdns_22_000051 := "WDNS-22-000051: Not_a_Finding" if {
	not na_r_wdns_22_000051
	r_wdns_22_000051
}

detail_r_wdns_22_000051 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000051", concat(", ", missing_r_wdns_22_000051)]) if {
	not na_r_wdns_22_000051
	count(missing_r_wdns_22_000051) > 0
}

detail_r_wdns_22_000051 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000051", concat(", ", untyped_r_wdns_22_000051)]) if {
	not na_r_wdns_22_000051
	count(missing_r_wdns_22_000051) == 0
	count(untyped_r_wdns_22_000051) > 0
}

detail_r_wdns_22_000051 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000051", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000051)]) if {
	not na_r_wdns_22_000051
	count(missing_r_wdns_22_000051) == 0
	count(untyped_r_wdns_22_000051) == 0
	not r_wdns_22_000051
	count(bad_r_wdns_22_000051) > 0
}

detail_r_wdns_22_000051 := "WDNS-22-000051: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000051
	count(missing_r_wdns_22_000051) == 0
	count(untyped_r_wdns_22_000051) == 0
	not r_wdns_22_000051
	count(bad_r_wdns_22_000051) == 0
}

finding_r_wdns_22_000051 := {
	"vuln_id": "V-259379",
	"stig_id": "WDNS-22-000051",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must be configured with the Delegation Signer (DS) Resource Records (RR) carrying the signature for the RR that contains the public key of the child zone.",
	"check_type": "machine",
	"status": status_r_wdns_22_000051,
	"detail": detail_r_wdns_22_000051,
}

# WDNS-22-000052 | V-259380 | CAT II | machine
missing_r_wdns_22_000052 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000052 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000052 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000052) == 0
}

default r_wdns_22_000052 := false

_ok_r_wdns_22_000052(x) if {
	not _file(x)
}

_ok_r_wdns_22_000052(x) if {
	every t in {"RRSIG", "NSEC3", "DNSKEY"} {
		t in x.rr_types
	}
}

bad_r_wdns_22_000052 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000052(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000052 := []

r_wdns_22_000052 if {
	count(missing_r_wdns_22_000052) == 0
	count(untyped_r_wdns_22_000052) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000052) == 0
}

default na_r_wdns_22_000052 := false

na_r_wdns_22_000052 if {
	selectors_ok_r_wdns_22_000052
	_only_ad
}

na_r_wdns_22_000052 if {
	selectors_ok_r_wdns_22_000052
	_classified
}

status_r_wdns_22_000052 := "Not_Applicable" if na_r_wdns_22_000052

status_r_wdns_22_000052 := "Not_a_Finding" if {
	not na_r_wdns_22_000052
	r_wdns_22_000052
}

status_r_wdns_22_000052 := "Open" if {
	not na_r_wdns_22_000052
	not r_wdns_22_000052
}

detail_r_wdns_22_000052 := "WDNS-22-000052: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000052

detail_r_wdns_22_000052 := "WDNS-22-000052: Not_a_Finding" if {
	not na_r_wdns_22_000052
	r_wdns_22_000052
}

detail_r_wdns_22_000052 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000052", concat(", ", missing_r_wdns_22_000052)]) if {
	not na_r_wdns_22_000052
	count(missing_r_wdns_22_000052) > 0
}

detail_r_wdns_22_000052 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000052", concat(", ", untyped_r_wdns_22_000052)]) if {
	not na_r_wdns_22_000052
	count(missing_r_wdns_22_000052) == 0
	count(untyped_r_wdns_22_000052) > 0
}

detail_r_wdns_22_000052 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000052", "the RRSet of every file-backed zone must include RRSIG, NSEC3 and DNSKEY records", concat(", ", bad_r_wdns_22_000052)]) if {
	not na_r_wdns_22_000052
	count(missing_r_wdns_22_000052) == 0
	count(untyped_r_wdns_22_000052) == 0
	not r_wdns_22_000052
	count(bad_r_wdns_22_000052) > 0
}

detail_r_wdns_22_000052 := "WDNS-22-000052: check failed — the RRSet of every file-backed zone must include RRSIG, NSEC3 and DNSKEY records" if {
	not na_r_wdns_22_000052
	count(missing_r_wdns_22_000052) == 0
	count(untyped_r_wdns_22_000052) == 0
	not r_wdns_22_000052
	count(bad_r_wdns_22_000052) == 0
}

finding_r_wdns_22_000052 := {
	"vuln_id": "V-259380",
	"stig_id": "WDNS-22-000052",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must enforce approved authorizations between DNS servers using digital signatures in the Resource Record Set (RRSet).",
	"check_type": "machine",
	"status": status_r_wdns_22_000052,
	"detail": detail_r_wdns_22_000052,
}

# WDNS-22-000053 | V-259381 | CAT II | machine
missing_r_wdns_22_000053 := [concat(".", p) | some p in [["dns", "nrpt_policies"], ["collection_status", "nrpt_policies"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000053 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000053 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000053) == 0
}

default r_wdns_22_000053 := false

r_wdns_22_000053 if {
	count(missing_r_wdns_22_000053) == 0
	count(untyped_r_wdns_22_000053) == 0
	is_array(input.dns.nrpt_policies)
	count(input.dns.nrpt_policies) > 0
	every p in input.dns.nrpt_policies {
		p.dnssec_validation_required == true
	}
}

default na_r_wdns_22_000053 := false

na_r_wdns_22_000053 if {
	selectors_ok_r_wdns_22_000053
	_only_ad
}

na_r_wdns_22_000053 if {
	selectors_ok_r_wdns_22_000053
	_classified
}

status_r_wdns_22_000053 := "Not_Applicable" if na_r_wdns_22_000053

status_r_wdns_22_000053 := "Not_a_Finding" if {
	not na_r_wdns_22_000053
	r_wdns_22_000053
}

status_r_wdns_22_000053 := "Open" if {
	not na_r_wdns_22_000053
	not r_wdns_22_000053
}

detail_r_wdns_22_000053 := "WDNS-22-000053: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000053

detail_r_wdns_22_000053 := "WDNS-22-000053: Not_a_Finding" if {
	not na_r_wdns_22_000053
	r_wdns_22_000053
}

detail_r_wdns_22_000053 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000053", concat(", ", missing_r_wdns_22_000053)]) if {
	not na_r_wdns_22_000053
	count(missing_r_wdns_22_000053) > 0
}

detail_r_wdns_22_000053 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000053", concat(", ", untyped_r_wdns_22_000053)]) if {
	not na_r_wdns_22_000053
	count(missing_r_wdns_22_000053) == 0
	count(untyped_r_wdns_22_000053) > 0
}

detail_r_wdns_22_000053 := "WDNS-22-000053: check failed — Get-DnsClientNrptPolicy must return entries and DnsSecValidationRequired must be True" if {
	not na_r_wdns_22_000053
	count(missing_r_wdns_22_000053) == 0
	count(untyped_r_wdns_22_000053) == 0
	not r_wdns_22_000053
}

finding_r_wdns_22_000053 := {
	"vuln_id": "V-259381",
	"stig_id": "WDNS-22-000053",
	"severity": "CAT II",
	"rule_title": "The Name Resolution Policy Table (NRPT) must be configured in Group Policy to enforce clients to request DNSSEC validation for a domain.",
	"check_type": "machine",
	"status": status_r_wdns_22_000053,
	"detail": detail_r_wdns_22_000053,
}

# WDNS-22-000054 | V-259382 | CAT II | machine
missing_r_wdns_22_000054 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000054 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000054 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000054) == 0
}

default r_wdns_22_000054 := false

_ok_r_wdns_22_000054(x) if {
	not _file(x)
}

_ok_r_wdns_22_000054(x) if {
	every c in x.delegated_children {
		lower(c) in {lower(o) | some o in x.ds_owners}
	}
}

bad_r_wdns_22_000054 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000054(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000054 := []

r_wdns_22_000054 if {
	count(missing_r_wdns_22_000054) == 0
	count(untyped_r_wdns_22_000054) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000054) == 0
}

default na_r_wdns_22_000054 := false

na_r_wdns_22_000054 if {
	selectors_ok_r_wdns_22_000054
	_only_ad
}

na_r_wdns_22_000054 if {
	selectors_ok_r_wdns_22_000054
	_classified
}

status_r_wdns_22_000054 := "Not_Applicable" if na_r_wdns_22_000054

status_r_wdns_22_000054 := "Not_a_Finding" if {
	not na_r_wdns_22_000054
	r_wdns_22_000054
}

status_r_wdns_22_000054 := "Open" if {
	not na_r_wdns_22_000054
	not r_wdns_22_000054
}

detail_r_wdns_22_000054 := "WDNS-22-000054: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000054

detail_r_wdns_22_000054 := "WDNS-22-000054: Not_a_Finding" if {
	not na_r_wdns_22_000054
	r_wdns_22_000054
}

detail_r_wdns_22_000054 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000054", concat(", ", missing_r_wdns_22_000054)]) if {
	not na_r_wdns_22_000054
	count(missing_r_wdns_22_000054) > 0
}

detail_r_wdns_22_000054 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000054", concat(", ", untyped_r_wdns_22_000054)]) if {
	not na_r_wdns_22_000054
	count(missing_r_wdns_22_000054) == 0
	count(untyped_r_wdns_22_000054) > 0
}

detail_r_wdns_22_000054 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000054", "every delegated child zone of a file-backed zone must have DS records in the parent", concat(", ", bad_r_wdns_22_000054)]) if {
	not na_r_wdns_22_000054
	count(missing_r_wdns_22_000054) == 0
	count(untyped_r_wdns_22_000054) == 0
	not r_wdns_22_000054
	count(bad_r_wdns_22_000054) > 0
}

detail_r_wdns_22_000054 := "WDNS-22-000054: check failed — every delegated child zone of a file-backed zone must have DS records in the parent" if {
	not na_r_wdns_22_000054
	count(missing_r_wdns_22_000054) == 0
	count(untyped_r_wdns_22_000054) == 0
	not r_wdns_22_000054
	count(bad_r_wdns_22_000054) == 0
}

finding_r_wdns_22_000054 := {
	"vuln_id": "V-259382",
	"stig_id": "WDNS-22-000054",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must be configured to validate an authentication chain of parent and child domains via response data.",
	"check_type": "machine",
	"status": status_r_wdns_22_000054,
	"detail": detail_r_wdns_22_000054,
}

# WDNS-22-000055 | V-259383 | CAT II | machine
missing_r_wdns_22_000055 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000055 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000055 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000055) == 0
}

default r_wdns_22_000055 := false

_ok_r_wdns_22_000055(x) if {
	not _file(x)
}

_ok_r_wdns_22_000055(x) if {
	_trust_points(x.name) >= 2
}

bad_r_wdns_22_000055 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000055(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000055 := []

r_wdns_22_000055 if {
	count(missing_r_wdns_22_000055) == 0
	count(untyped_r_wdns_22_000055) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000055) == 0
}

default na_r_wdns_22_000055 := false

na_r_wdns_22_000055 if {
	selectors_ok_r_wdns_22_000055
	_only_ad
}

na_r_wdns_22_000055 if {
	selectors_ok_r_wdns_22_000055
	_classified
}

status_r_wdns_22_000055 := "Not_Applicable" if na_r_wdns_22_000055

status_r_wdns_22_000055 := "Not_a_Finding" if {
	not na_r_wdns_22_000055
	r_wdns_22_000055
}

status_r_wdns_22_000055 := "Open" if {
	not na_r_wdns_22_000055
	not r_wdns_22_000055
}

detail_r_wdns_22_000055 := "WDNS-22-000055: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000055

detail_r_wdns_22_000055 := "WDNS-22-000055: Not_a_Finding" if {
	not na_r_wdns_22_000055
	r_wdns_22_000055
}

detail_r_wdns_22_000055 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000055", concat(", ", missing_r_wdns_22_000055)]) if {
	not na_r_wdns_22_000055
	count(missing_r_wdns_22_000055) > 0
}

detail_r_wdns_22_000055 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000055", concat(", ", untyped_r_wdns_22_000055)]) if {
	not na_r_wdns_22_000055
	count(missing_r_wdns_22_000055) == 0
	count(untyped_r_wdns_22_000055) > 0
}

detail_r_wdns_22_000055 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000055", "each hosted file-backed zone must show its DNSKEY trust points (active and standby) on the validating server", concat(", ", bad_r_wdns_22_000055)]) if {
	not na_r_wdns_22_000055
	count(missing_r_wdns_22_000055) == 0
	count(untyped_r_wdns_22_000055) == 0
	not r_wdns_22_000055
	count(bad_r_wdns_22_000055) > 0
}

detail_r_wdns_22_000055 := "WDNS-22-000055: check failed — each hosted file-backed zone must show its DNSKEY trust points (active and standby) on the validating server" if {
	not na_r_wdns_22_000055
	count(missing_r_wdns_22_000055) == 0
	count(untyped_r_wdns_22_000055) == 0
	not r_wdns_22_000055
	count(bad_r_wdns_22_000055) == 0
}

finding_r_wdns_22_000055 := {
	"vuln_id": "V-259383",
	"stig_id": "WDNS-22-000055",
	"severity": "CAT II",
	"rule_title": "Trust anchors must be exported from authoritative Windows DNS Servers and distributed to validating Windows DNS Servers.",
	"check_type": "machine",
	"status": status_r_wdns_22_000055,
	"detail": detail_r_wdns_22_000055,
}

# WDNS-22-000056 | V-259384 | CAT II | machine
missing_r_wdns_22_000056 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000056 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000056 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000056) == 0
}

default r_wdns_22_000056 := false

_ok_r_wdns_22_000056(x) if {
	not _file(x)
}

_ok_r_wdns_22_000056(x) if {
	count(x.dnssec.ksk_auto_rollover) > 0
	every k in x.dnssec.ksk_auto_rollover {
		k == true
	}
}

bad_r_wdns_22_000056 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000056(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000056 := []

r_wdns_22_000056 if {
	count(missing_r_wdns_22_000056) == 0
	count(untyped_r_wdns_22_000056) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000056) == 0
}

default na_r_wdns_22_000056 := false

na_r_wdns_22_000056 if {
	selectors_ok_r_wdns_22_000056
	_only_ad
}

na_r_wdns_22_000056 if {
	selectors_ok_r_wdns_22_000056
	_classified
}

status_r_wdns_22_000056 := "Not_Applicable" if na_r_wdns_22_000056

status_r_wdns_22_000056 := "Not_a_Finding" if {
	not na_r_wdns_22_000056
	r_wdns_22_000056
}

status_r_wdns_22_000056 := "Open" if {
	not na_r_wdns_22_000056
	not r_wdns_22_000056
}

detail_r_wdns_22_000056 := "WDNS-22-000056: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000056

detail_r_wdns_22_000056 := "WDNS-22-000056: Not_a_Finding" if {
	not na_r_wdns_22_000056
	r_wdns_22_000056
}

detail_r_wdns_22_000056 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000056", concat(", ", missing_r_wdns_22_000056)]) if {
	not na_r_wdns_22_000056
	count(missing_r_wdns_22_000056) > 0
}

detail_r_wdns_22_000056 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000056", concat(", ", untyped_r_wdns_22_000056)]) if {
	not na_r_wdns_22_000056
	count(missing_r_wdns_22_000056) == 0
	count(untyped_r_wdns_22_000056) > 0
}

detail_r_wdns_22_000056 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000056", "\"Enable automatic rollover\" must be selected for every KSK of every file-backed zone", concat(", ", bad_r_wdns_22_000056)]) if {
	not na_r_wdns_22_000056
	count(missing_r_wdns_22_000056) == 0
	count(untyped_r_wdns_22_000056) == 0
	not r_wdns_22_000056
	count(bad_r_wdns_22_000056) > 0
}

detail_r_wdns_22_000056 := "WDNS-22-000056: check failed — \"Enable automatic rollover\" must be selected for every KSK of every file-backed zone" if {
	not na_r_wdns_22_000056
	count(missing_r_wdns_22_000056) == 0
	count(untyped_r_wdns_22_000056) == 0
	not r_wdns_22_000056
	count(bad_r_wdns_22_000056) == 0
}

finding_r_wdns_22_000056 := {
	"vuln_id": "V-259384",
	"stig_id": "WDNS-22-000056",
	"severity": "CAT II",
	"rule_title": "Automatic Update of Trust Anchors must be enabled on key rollover.",
	"check_type": "machine",
	"status": status_r_wdns_22_000056,
	"detail": detail_r_wdns_22_000056,
}

# WDNS-22-000057 | V-259385 | CAT II | machine
missing_r_wdns_22_000057 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000057 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000057 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000057) == 0
}

default r_wdns_22_000057 := false

_ok_r_wdns_22_000057(x) if {
	not _file(x)
}

_ok_r_wdns_22_000057(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000057 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000057(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000057 := []

r_wdns_22_000057 if {
	count(missing_r_wdns_22_000057) == 0
	count(untyped_r_wdns_22_000057) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000057) == 0
}

default na_r_wdns_22_000057 := false

na_r_wdns_22_000057 if {
	selectors_ok_r_wdns_22_000057
	_only_ad
}

na_r_wdns_22_000057 if {
	selectors_ok_r_wdns_22_000057
	_classified
}

status_r_wdns_22_000057 := "Not_Applicable" if na_r_wdns_22_000057

status_r_wdns_22_000057 := "Not_a_Finding" if {
	not na_r_wdns_22_000057
	r_wdns_22_000057
}

status_r_wdns_22_000057 := "Open" if {
	not na_r_wdns_22_000057
	not r_wdns_22_000057
}

detail_r_wdns_22_000057 := "WDNS-22-000057: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000057

detail_r_wdns_22_000057 := "WDNS-22-000057: Not_a_Finding" if {
	not na_r_wdns_22_000057
	r_wdns_22_000057
}

detail_r_wdns_22_000057 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000057", concat(", ", missing_r_wdns_22_000057)]) if {
	not na_r_wdns_22_000057
	count(missing_r_wdns_22_000057) > 0
}

detail_r_wdns_22_000057 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000057", concat(", ", untyped_r_wdns_22_000057)]) if {
	not na_r_wdns_22_000057
	count(missing_r_wdns_22_000057) == 0
	count(untyped_r_wdns_22_000057) > 0
}

detail_r_wdns_22_000057 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000057", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000057)]) if {
	not na_r_wdns_22_000057
	count(missing_r_wdns_22_000057) == 0
	count(untyped_r_wdns_22_000057) == 0
	not r_wdns_22_000057
	count(bad_r_wdns_22_000057) > 0
}

detail_r_wdns_22_000057 := "WDNS-22-000057: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000057
	count(missing_r_wdns_22_000057) == 0
	count(untyped_r_wdns_22_000057) == 0
	not r_wdns_22_000057
	count(bad_r_wdns_22_000057) == 0
}

finding_r_wdns_22_000057 := {
	"vuln_id": "V-259385",
	"stig_id": "WDNS-22-000057",
	"severity": "CAT II",
	"rule_title": "The Windows DNS secondary servers must request data origin authentication verification from the primary server when requesting name/address resolution.",
	"check_type": "machine",
	"status": status_r_wdns_22_000057,
	"detail": detail_r_wdns_22_000057,
}

# WDNS-22-000058 | V-259386 | CAT II | machine
missing_r_wdns_22_000058 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000058 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000058 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000058) == 0
}

default r_wdns_22_000058 := false

_ok_r_wdns_22_000058(x) if {
	not _file(x)
}

_ok_r_wdns_22_000058(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000058 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000058(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000058 := []

r_wdns_22_000058 if {
	count(missing_r_wdns_22_000058) == 0
	count(untyped_r_wdns_22_000058) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000058) == 0
}

default na_r_wdns_22_000058 := false

na_r_wdns_22_000058 if {
	selectors_ok_r_wdns_22_000058
	_only_ad
}

na_r_wdns_22_000058 if {
	selectors_ok_r_wdns_22_000058
	_classified
}

status_r_wdns_22_000058 := "Not_Applicable" if na_r_wdns_22_000058

status_r_wdns_22_000058 := "Not_a_Finding" if {
	not na_r_wdns_22_000058
	r_wdns_22_000058
}

status_r_wdns_22_000058 := "Open" if {
	not na_r_wdns_22_000058
	not r_wdns_22_000058
}

detail_r_wdns_22_000058 := "WDNS-22-000058: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000058

detail_r_wdns_22_000058 := "WDNS-22-000058: Not_a_Finding" if {
	not na_r_wdns_22_000058
	r_wdns_22_000058
}

detail_r_wdns_22_000058 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000058", concat(", ", missing_r_wdns_22_000058)]) if {
	not na_r_wdns_22_000058
	count(missing_r_wdns_22_000058) > 0
}

detail_r_wdns_22_000058 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000058", concat(", ", untyped_r_wdns_22_000058)]) if {
	not na_r_wdns_22_000058
	count(missing_r_wdns_22_000058) == 0
	count(untyped_r_wdns_22_000058) > 0
}

detail_r_wdns_22_000058 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000058", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000058)]) if {
	not na_r_wdns_22_000058
	count(missing_r_wdns_22_000058) == 0
	count(untyped_r_wdns_22_000058) == 0
	not r_wdns_22_000058
	count(bad_r_wdns_22_000058) > 0
}

detail_r_wdns_22_000058 := "WDNS-22-000058: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000058
	count(missing_r_wdns_22_000058) == 0
	count(untyped_r_wdns_22_000058) == 0
	not r_wdns_22_000058
	count(bad_r_wdns_22_000058) == 0
}

finding_r_wdns_22_000058 := {
	"vuln_id": "V-259386",
	"stig_id": "WDNS-22-000058",
	"severity": "CAT II",
	"rule_title": "The Windows DNS secondary server must request data integrity verification from the primary server when requesting name/address resolution.",
	"check_type": "machine",
	"status": status_r_wdns_22_000058,
	"detail": detail_r_wdns_22_000058,
}

# WDNS-22-000059 | V-259387 | CAT II | machine
missing_r_wdns_22_000059 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000059 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000059 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000059) == 0
}

default r_wdns_22_000059 := false

_ok_r_wdns_22_000059(x) if {
	not _file(x)
}

_ok_r_wdns_22_000059(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000059 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000059(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000059 := []

r_wdns_22_000059 if {
	count(missing_r_wdns_22_000059) == 0
	count(untyped_r_wdns_22_000059) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000059) == 0
}

default na_r_wdns_22_000059 := false

na_r_wdns_22_000059 if {
	selectors_ok_r_wdns_22_000059
	_only_ad
}

na_r_wdns_22_000059 if {
	selectors_ok_r_wdns_22_000059
	_classified
}

status_r_wdns_22_000059 := "Not_Applicable" if na_r_wdns_22_000059

status_r_wdns_22_000059 := "Not_a_Finding" if {
	not na_r_wdns_22_000059
	r_wdns_22_000059
}

status_r_wdns_22_000059 := "Open" if {
	not na_r_wdns_22_000059
	not r_wdns_22_000059
}

detail_r_wdns_22_000059 := "WDNS-22-000059: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000059

detail_r_wdns_22_000059 := "WDNS-22-000059: Not_a_Finding" if {
	not na_r_wdns_22_000059
	r_wdns_22_000059
}

detail_r_wdns_22_000059 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000059", concat(", ", missing_r_wdns_22_000059)]) if {
	not na_r_wdns_22_000059
	count(missing_r_wdns_22_000059) > 0
}

detail_r_wdns_22_000059 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000059", concat(", ", untyped_r_wdns_22_000059)]) if {
	not na_r_wdns_22_000059
	count(missing_r_wdns_22_000059) == 0
	count(untyped_r_wdns_22_000059) > 0
}

detail_r_wdns_22_000059 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000059", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000059)]) if {
	not na_r_wdns_22_000059
	count(missing_r_wdns_22_000059) == 0
	count(untyped_r_wdns_22_000059) == 0
	not r_wdns_22_000059
	count(bad_r_wdns_22_000059) > 0
}

detail_r_wdns_22_000059 := "WDNS-22-000059: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000059
	count(missing_r_wdns_22_000059) == 0
	count(untyped_r_wdns_22_000059) == 0
	not r_wdns_22_000059
	count(bad_r_wdns_22_000059) == 0
}

finding_r_wdns_22_000059 := {
	"vuln_id": "V-259387",
	"stig_id": "WDNS-22-000059",
	"severity": "CAT II",
	"rule_title": "The Windows DNS secondary server must validate data integrity verification on the name/address resolution responses received from primary name servers.",
	"check_type": "machine",
	"status": status_r_wdns_22_000059,
	"detail": detail_r_wdns_22_000059,
}

# WDNS-22-000060 | V-259388 | CAT II | machine
missing_r_wdns_22_000060 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000060 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000060 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000060) == 0
}

default r_wdns_22_000060 := false

_ok_r_wdns_22_000060(x) if {
	not _file(x)
}

_ok_r_wdns_22_000060(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000060 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000060(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000060 := []

r_wdns_22_000060 if {
	count(missing_r_wdns_22_000060) == 0
	count(untyped_r_wdns_22_000060) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000060) == 0
}

default na_r_wdns_22_000060 := false

na_r_wdns_22_000060 if {
	selectors_ok_r_wdns_22_000060
	_only_ad
}

na_r_wdns_22_000060 if {
	selectors_ok_r_wdns_22_000060
	_classified
}

status_r_wdns_22_000060 := "Not_Applicable" if na_r_wdns_22_000060

status_r_wdns_22_000060 := "Not_a_Finding" if {
	not na_r_wdns_22_000060
	r_wdns_22_000060
}

status_r_wdns_22_000060 := "Open" if {
	not na_r_wdns_22_000060
	not r_wdns_22_000060
}

detail_r_wdns_22_000060 := "WDNS-22-000060: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000060

detail_r_wdns_22_000060 := "WDNS-22-000060: Not_a_Finding" if {
	not na_r_wdns_22_000060
	r_wdns_22_000060
}

detail_r_wdns_22_000060 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000060", concat(", ", missing_r_wdns_22_000060)]) if {
	not na_r_wdns_22_000060
	count(missing_r_wdns_22_000060) > 0
}

detail_r_wdns_22_000060 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000060", concat(", ", untyped_r_wdns_22_000060)]) if {
	not na_r_wdns_22_000060
	count(missing_r_wdns_22_000060) == 0
	count(untyped_r_wdns_22_000060) > 0
}

detail_r_wdns_22_000060 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000060", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000060)]) if {
	not na_r_wdns_22_000060
	count(missing_r_wdns_22_000060) == 0
	count(untyped_r_wdns_22_000060) == 0
	not r_wdns_22_000060
	count(bad_r_wdns_22_000060) > 0
}

detail_r_wdns_22_000060 := "WDNS-22-000060: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000060
	count(missing_r_wdns_22_000060) == 0
	count(untyped_r_wdns_22_000060) == 0
	not r_wdns_22_000060
	count(bad_r_wdns_22_000060) == 0
}

finding_r_wdns_22_000060 := {
	"vuln_id": "V-259388",
	"stig_id": "WDNS-22-000060",
	"severity": "CAT II",
	"rule_title": "The Windows DNS secondary server must validate data origin verification authentication on the name/address resolution responses received from primary name servers.",
	"check_type": "machine",
	"status": status_r_wdns_22_000060,
	"detail": detail_r_wdns_22_000060,
}

# WDNS-22-000061 | V-259389 | CAT II | machine
missing_r_wdns_22_000061 := [concat(".", p) | some p in [["dns", "ipsec_rules"], ["dns", "designations", "internal_ca"]]; not _collected(p)]

default r_wdns_22_000061 := false

r_wdns_22_000061 if {
	count(missing_r_wdns_22_000061) == 0
	is_array(input.dns.ipsec_rules)
	some r in input.dns.ipsec_rules
	_ipsec_cert(r)
}

default na_r_wdns_22_000061 := false

na_r_wdns_22_000061 if {
	_only_ad
}

status_r_wdns_22_000061 := "Not_Applicable" if na_r_wdns_22_000061

status_r_wdns_22_000061 := "Not_a_Finding" if {
	not na_r_wdns_22_000061
	r_wdns_22_000061
}

status_r_wdns_22_000061 := "Open" if {
	not na_r_wdns_22_000061
	not r_wdns_22_000061
}

detail_r_wdns_22_000061 := "WDNS-22-000061: Not_Applicable — the server hosts only AD-integrated zones" if na_r_wdns_22_000061

detail_r_wdns_22_000061 := "WDNS-22-000061: Not_a_Finding" if {
	not na_r_wdns_22_000061
	r_wdns_22_000061
}

detail_r_wdns_22_000061 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000061", concat(", ", missing_r_wdns_22_000061)]) if {
	not na_r_wdns_22_000061
	count(missing_r_wdns_22_000061) > 0
}

detail_r_wdns_22_000061 := "WDNS-22-000061: check failed — a connection security rule must request authentication inbound and outbound, sign with RSA and use a computer certificate from the internally managed AD CS CA" if {
	not na_r_wdns_22_000061
	count(missing_r_wdns_22_000061) == 0
	not r_wdns_22_000061
}

finding_r_wdns_22_000061 := {
	"vuln_id": "V-259389",
	"stig_id": "WDNS-22-000061",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must protect the authenticity of zone transfers via transaction signing.",
	"check_type": "machine",
	"status": status_r_wdns_22_000061,
	"detail": detail_r_wdns_22_000061,
}

# WDNS-22-000062 | V-259390 | CAT I | machine
missing_r_wdns_22_000062 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000062 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000062 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000062) == 0
}

default r_wdns_22_000062 := false

_ok_r_wdns_22_000062(x) if {
	not _file(x)
}

_ok_r_wdns_22_000062(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000062 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000062(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000062 := []

r_wdns_22_000062 if {
	count(missing_r_wdns_22_000062) == 0
	count(untyped_r_wdns_22_000062) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000062) == 0
}

default na_r_wdns_22_000062 := false

na_r_wdns_22_000062 if {
	selectors_ok_r_wdns_22_000062
	_only_ad
}

na_r_wdns_22_000062 if {
	selectors_ok_r_wdns_22_000062
	_classified
}

status_r_wdns_22_000062 := "Not_Applicable" if na_r_wdns_22_000062

status_r_wdns_22_000062 := "Not_a_Finding" if {
	not na_r_wdns_22_000062
	r_wdns_22_000062
}

status_r_wdns_22_000062 := "Open" if {
	not na_r_wdns_22_000062
	not r_wdns_22_000062
}

detail_r_wdns_22_000062 := "WDNS-22-000062: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000062

detail_r_wdns_22_000062 := "WDNS-22-000062: Not_a_Finding" if {
	not na_r_wdns_22_000062
	r_wdns_22_000062
}

detail_r_wdns_22_000062 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000062", concat(", ", missing_r_wdns_22_000062)]) if {
	not na_r_wdns_22_000062
	count(missing_r_wdns_22_000062) > 0
}

detail_r_wdns_22_000062 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000062", concat(", ", untyped_r_wdns_22_000062)]) if {
	not na_r_wdns_22_000062
	count(missing_r_wdns_22_000062) == 0
	count(untyped_r_wdns_22_000062) > 0
}

detail_r_wdns_22_000062 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000062", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000062)]) if {
	not na_r_wdns_22_000062
	count(missing_r_wdns_22_000062) == 0
	count(untyped_r_wdns_22_000062) == 0
	not r_wdns_22_000062
	count(bad_r_wdns_22_000062) > 0
}

detail_r_wdns_22_000062 := "WDNS-22-000062: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000062
	count(missing_r_wdns_22_000062) == 0
	count(untyped_r_wdns_22_000062) == 0
	not r_wdns_22_000062
	count(bad_r_wdns_22_000062) == 0
}

finding_r_wdns_22_000062 := {
	"vuln_id": "V-259390",
	"stig_id": "WDNS-22-000062",
	"severity": "CAT I",
	"rule_title": "The Windows DNS Server must protect the authenticity of dynamic updates via transaction signing.",
	"check_type": "machine",
	"status": status_r_wdns_22_000062,
	"detail": detail_r_wdns_22_000062,
}

# WDNS-22-000063 | V-259391 | CAT II | machine
missing_r_wdns_22_000063 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000063 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000063 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000063) == 0
}

default r_wdns_22_000063 := false

_ok_r_wdns_22_000063(x) if {
	not _file(x)
}

_ok_r_wdns_22_000063(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000063 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000063(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000063 := []

r_wdns_22_000063 if {
	count(missing_r_wdns_22_000063) == 0
	count(untyped_r_wdns_22_000063) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000063) == 0
}

default na_r_wdns_22_000063 := false

na_r_wdns_22_000063 if {
	selectors_ok_r_wdns_22_000063
	_only_ad
}

na_r_wdns_22_000063 if {
	selectors_ok_r_wdns_22_000063
	_classified
}

status_r_wdns_22_000063 := "Not_Applicable" if na_r_wdns_22_000063

status_r_wdns_22_000063 := "Not_a_Finding" if {
	not na_r_wdns_22_000063
	r_wdns_22_000063
}

status_r_wdns_22_000063 := "Open" if {
	not na_r_wdns_22_000063
	not r_wdns_22_000063
}

detail_r_wdns_22_000063 := "WDNS-22-000063: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000063

detail_r_wdns_22_000063 := "WDNS-22-000063: Not_a_Finding" if {
	not na_r_wdns_22_000063
	r_wdns_22_000063
}

detail_r_wdns_22_000063 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000063", concat(", ", missing_r_wdns_22_000063)]) if {
	not na_r_wdns_22_000063
	count(missing_r_wdns_22_000063) > 0
}

detail_r_wdns_22_000063 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000063", concat(", ", untyped_r_wdns_22_000063)]) if {
	not na_r_wdns_22_000063
	count(missing_r_wdns_22_000063) == 0
	count(untyped_r_wdns_22_000063) > 0
}

detail_r_wdns_22_000063 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000063", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000063)]) if {
	not na_r_wdns_22_000063
	count(missing_r_wdns_22_000063) == 0
	count(untyped_r_wdns_22_000063) == 0
	not r_wdns_22_000063
	count(bad_r_wdns_22_000063) > 0
}

detail_r_wdns_22_000063 := "WDNS-22-000063: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000063
	count(missing_r_wdns_22_000063) == 0
	count(untyped_r_wdns_22_000063) == 0
	not r_wdns_22_000063
	count(bad_r_wdns_22_000063) == 0
}

finding_r_wdns_22_000063 := {
	"vuln_id": "V-259391",
	"stig_id": "WDNS-22-000063",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must protect the authenticity of query responses via DNSSEC.",
	"check_type": "machine",
	"status": status_r_wdns_22_000063,
	"detail": detail_r_wdns_22_000063,
}

# WDNS-22-000064 | V-259392 | CAT II | machine
missing_r_wdns_22_000064 := [concat(".", p) | some p in [["dns", "ipsec_rules"], ["dns", "designations", "internal_ca"], ["dns", "environment", "caching_only"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000064 := [concat(".", p) | some p in [["dns", "environment", "caching_only"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000064 if {
	count([p | some p in [["dns", "environment", "caching_only"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000064) == 0
}

default r_wdns_22_000064 := false

r_wdns_22_000064 if {
	count(missing_r_wdns_22_000064) == 0
	count(untyped_r_wdns_22_000064) == 0
	is_array(input.dns.ipsec_rules)
	some r in input.dns.ipsec_rules
	_ipsec_cert(r)
}

default na_r_wdns_22_000064 := false

na_r_wdns_22_000064 if {
	selectors_ok_r_wdns_22_000064
	_only_ad
}

na_r_wdns_22_000064 if {
	selectors_ok_r_wdns_22_000064
	input.dns.environment.caching_only == true
}

status_r_wdns_22_000064 := "Not_Applicable" if na_r_wdns_22_000064

status_r_wdns_22_000064 := "Not_a_Finding" if {
	not na_r_wdns_22_000064
	r_wdns_22_000064
}

status_r_wdns_22_000064 := "Open" if {
	not na_r_wdns_22_000064
	not r_wdns_22_000064
}

detail_r_wdns_22_000064 := "WDNS-22-000064: Not_Applicable — the server hosts only AD-integrated zones, or has only a caching role" if na_r_wdns_22_000064

detail_r_wdns_22_000064 := "WDNS-22-000064: Not_a_Finding" if {
	not na_r_wdns_22_000064
	r_wdns_22_000064
}

detail_r_wdns_22_000064 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000064", concat(", ", missing_r_wdns_22_000064)]) if {
	not na_r_wdns_22_000064
	count(missing_r_wdns_22_000064) > 0
}

detail_r_wdns_22_000064 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000064", concat(", ", untyped_r_wdns_22_000064)]) if {
	not na_r_wdns_22_000064
	count(missing_r_wdns_22_000064) == 0
	count(untyped_r_wdns_22_000064) > 0
}

detail_r_wdns_22_000064 := "WDNS-22-000064: check failed — the DNSSEC server-to-server rule must use a computer certificate issued by the internally managed AD CS CA" if {
	not na_r_wdns_22_000064
	count(missing_r_wdns_22_000064) == 0
	count(untyped_r_wdns_22_000064) == 0
	not r_wdns_22_000064
}

finding_r_wdns_22_000064 := {
	"vuln_id": "V-259392",
	"stig_id": "WDNS-22-000064",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must use an approved DoW PKI certificate authority.",
	"check_type": "machine",
	"status": status_r_wdns_22_000064,
	"detail": detail_r_wdns_22_000064,
}

# WDNS-22-000065 | V-259393 | CAT II | attestation
missing_r_wdns_22_000065 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000065 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000065 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000065) == 0
}

default r_wdns_22_000065 := false

r_wdns_22_000065 if {
	count(missing_r_wdns_22_000065) == 0
	count(untyped_r_wdns_22_000065) == 0
	input.attest.dns_key_backups_protected == true
}

default na_r_wdns_22_000065 := false

na_r_wdns_22_000065 if {
	selectors_ok_r_wdns_22_000065
	_only_ad
}

na_r_wdns_22_000065 if {
	selectors_ok_r_wdns_22_000065
	_classified
}

status_r_wdns_22_000065 := "Not_Applicable" if na_r_wdns_22_000065

status_r_wdns_22_000065 := "Not_a_Finding" if {
	not na_r_wdns_22_000065
	r_wdns_22_000065
}

status_r_wdns_22_000065 := "Open" if {
	not na_r_wdns_22_000065
	not r_wdns_22_000065
}

detail_r_wdns_22_000065 := "WDNS-22-000065: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000065

detail_r_wdns_22_000065 := "WDNS-22-000065: Not_a_Finding" if {
	not na_r_wdns_22_000065
	r_wdns_22_000065
}

detail_r_wdns_22_000065 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000065", concat(", ", missing_r_wdns_22_000065)]) if {
	not na_r_wdns_22_000065
	count(missing_r_wdns_22_000065) > 0
}

detail_r_wdns_22_000065 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000065", concat(", ", untyped_r_wdns_22_000065)]) if {
	not na_r_wdns_22_000065
	count(missing_r_wdns_22_000065) == 0
	count(untyped_r_wdns_22_000065) > 0
}

detail_r_wdns_22_000065 := "WDNS-22-000065: not attested — input.attest.dns_key_backups_protected must be true (the backup policy protects the backup medium of the keys at or above the server's level)" if {
	not na_r_wdns_22_000065
	count(missing_r_wdns_22_000065) == 0
	count(untyped_r_wdns_22_000065) == 0
	not r_wdns_22_000065
}

finding_r_wdns_22_000065 := {
	"vuln_id": "V-259393",
	"stig_id": "WDNS-22-000065",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must protect secret/private cryptographic keys while at rest.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000065,
	"detail": detail_r_wdns_22_000065,
}

# WDNS-22-000066 | V-259394 | CAT II | attestation
missing_r_wdns_22_000066 := []

default r_wdns_22_000066 := false

r_wdns_22_000066 if {
	count(missing_r_wdns_22_000066) == 0
	input.attest.file_zone_records_validated_annually == true
}

default na_r_wdns_22_000066 := false

na_r_wdns_22_000066 if {
	_only_ad
}

status_r_wdns_22_000066 := "Not_Applicable" if na_r_wdns_22_000066

status_r_wdns_22_000066 := "Not_a_Finding" if {
	not na_r_wdns_22_000066
	r_wdns_22_000066
}

status_r_wdns_22_000066 := "Open" if {
	not na_r_wdns_22_000066
	not r_wdns_22_000066
}

detail_r_wdns_22_000066 := "WDNS-22-000066: Not_Applicable — the server hosts only AD-integrated zones" if na_r_wdns_22_000066

detail_r_wdns_22_000066 := "WDNS-22-000066: Not_a_Finding" if {
	not na_r_wdns_22_000066
	r_wdns_22_000066
}

detail_r_wdns_22_000066 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000066", concat(", ", missing_r_wdns_22_000066)]) if {
	not na_r_wdns_22_000066
	count(missing_r_wdns_22_000066) > 0
}

detail_r_wdns_22_000066 := "WDNS-22-000066: not attested — input.attest.file_zone_records_validated_annually must be true (a separate record database is kept and every non-AD zone record was validated within a year)" if {
	not na_r_wdns_22_000066
	count(missing_r_wdns_22_000066) == 0
	not r_wdns_22_000066
}

finding_r_wdns_22_000066 := {
	"vuln_id": "V-259394",
	"stig_id": "WDNS-22-000066",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must only contain zone records that have been validated annually.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000066,
	"detail": detail_r_wdns_22_000066,
}

# WDNS-22-000067 | V-259395 | CAT II | machine
missing_r_wdns_22_000067 := [concat(".", p) | some p in [["user_rights"]]; not _collected(p)]

default r_wdns_22_000067 := false

r_wdns_22_000067 if {
	count(missing_r_wdns_22_000067) == 0
	every a in _right("SeRemoteInteractiveLogonRight") {
		_short(a) == "administrators"
	}
	"guests" in {_short(a) | some a in _right("SeDenyNetworkLogonRight")}
	"guests" in {_short(a) | some a in _right("SeDenyInteractiveLogonRight")}
}

default na_r_wdns_22_000067 := false

status_r_wdns_22_000067 := "Not_Applicable" if na_r_wdns_22_000067

status_r_wdns_22_000067 := "Not_a_Finding" if {
	not na_r_wdns_22_000067
	r_wdns_22_000067
}

status_r_wdns_22_000067 := "Open" if {
	not na_r_wdns_22_000067
	not r_wdns_22_000067
}

detail_r_wdns_22_000067 := "WDNS-22-000067: Not_Applicable — " if na_r_wdns_22_000067

detail_r_wdns_22_000067 := "WDNS-22-000067: Not_a_Finding" if {
	not na_r_wdns_22_000067
	r_wdns_22_000067
}

detail_r_wdns_22_000067 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000067", concat(", ", missing_r_wdns_22_000067)]) if {
	not na_r_wdns_22_000067
	count(missing_r_wdns_22_000067) > 0
}

detail_r_wdns_22_000067 := "WDNS-22-000067: check failed — \"Allow log on through Remote Desktop Services\" only Administrators; Guests in \"Deny access to this computer from the network\" and \"Deny log on locally\"" if {
	not na_r_wdns_22_000067
	count(missing_r_wdns_22_000067) == 0
	not r_wdns_22_000067
}

finding_r_wdns_22_000067 := {
	"vuln_id": "V-259395",
	"stig_id": "WDNS-22-000067",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must restrict individuals from using it for launching denial-of-service (DoS) attacks against other information systems.",
	"check_type": "machine",
	"status": status_r_wdns_22_000067,
	"detail": detail_r_wdns_22_000067,
}

# WDNS-22-000068 | V-259396 | CAT II | machine
missing_r_wdns_22_000068 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "non_ad_secondaries"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000068 := [concat(".", p) | some p in [["dns", "environment", "non_ad_secondaries"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000068 if {
	count([p | some p in [["dns", "environment", "non_ad_secondaries"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000068) == 0
}

default r_wdns_22_000068 := false

_ok_r_wdns_22_000068(x) if {
	not _in_scope(x)
}

_ok_r_wdns_22_000068(x) if {
	x.secure_secondaries == "NoTransfer"
}

_ok_r_wdns_22_000068(x) if {
	x.notify in {"Notify", "NotifyServers"}
}

bad_r_wdns_22_000068 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000068(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000068 := []

r_wdns_22_000068 if {
	count(missing_r_wdns_22_000068) == 0
	count(untyped_r_wdns_22_000068) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000068) == 0
}

default na_r_wdns_22_000068 := false

na_r_wdns_22_000068 if {
	selectors_ok_r_wdns_22_000068
	_only_ad
	input.dns.environment.non_ad_secondaries == false
}

status_r_wdns_22_000068 := "Not_Applicable" if na_r_wdns_22_000068

status_r_wdns_22_000068 := "Not_a_Finding" if {
	not na_r_wdns_22_000068
	r_wdns_22_000068
}

status_r_wdns_22_000068 := "Open" if {
	not na_r_wdns_22_000068
	not r_wdns_22_000068
}

detail_r_wdns_22_000068 := "WDNS-22-000068: Not_Applicable — the server hosts only AD-integrated zones and no non-AD-integrated server is a secondary for them" if na_r_wdns_22_000068

detail_r_wdns_22_000068 := "WDNS-22-000068: Not_a_Finding" if {
	not na_r_wdns_22_000068
	r_wdns_22_000068
}

detail_r_wdns_22_000068 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000068", concat(", ", missing_r_wdns_22_000068)]) if {
	not na_r_wdns_22_000068
	count(missing_r_wdns_22_000068) > 0
}

detail_r_wdns_22_000068 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000068", concat(", ", untyped_r_wdns_22_000068)]) if {
	not na_r_wdns_22_000068
	count(missing_r_wdns_22_000068) == 0
	count(untyped_r_wdns_22_000068) > 0
}

detail_r_wdns_22_000068 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000068", "every zone that allows zone transfers must have Notify enabled", concat(", ", bad_r_wdns_22_000068)]) if {
	not na_r_wdns_22_000068
	count(missing_r_wdns_22_000068) == 0
	count(untyped_r_wdns_22_000068) == 0
	not r_wdns_22_000068
	count(bad_r_wdns_22_000068) > 0
}

detail_r_wdns_22_000068 := "WDNS-22-000068: check failed — every zone that allows zone transfers must have Notify enabled" if {
	not na_r_wdns_22_000068
	count(missing_r_wdns_22_000068) == 0
	count(untyped_r_wdns_22_000068) == 0
	not r_wdns_22_000068
	count(bad_r_wdns_22_000068) == 0
}

finding_r_wdns_22_000068 := {
	"vuln_id": "V-259396",
	"stig_id": "WDNS-22-000068",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must use DNS Notify to prevent denial of service (DoS) through increase in workload.",
	"check_type": "machine",
	"status": status_r_wdns_22_000068,
	"detail": detail_r_wdns_22_000068,
}

# WDNS-22-000069 | V-259397 | CAT I | machine
missing_r_wdns_22_000069 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000069 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000069 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000069) == 0
}

default r_wdns_22_000069 := false

_ok_r_wdns_22_000069(x) if {
	not _file(x)
}

_ok_r_wdns_22_000069(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000069 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000069(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000069 := []

r_wdns_22_000069 if {
	count(missing_r_wdns_22_000069) == 0
	count(untyped_r_wdns_22_000069) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000069) == 0
}

default na_r_wdns_22_000069 := false

na_r_wdns_22_000069 if {
	selectors_ok_r_wdns_22_000069
	_only_ad
}

na_r_wdns_22_000069 if {
	selectors_ok_r_wdns_22_000069
	_classified
}

status_r_wdns_22_000069 := "Not_Applicable" if na_r_wdns_22_000069

status_r_wdns_22_000069 := "Not_a_Finding" if {
	not na_r_wdns_22_000069
	r_wdns_22_000069
}

status_r_wdns_22_000069 := "Open" if {
	not na_r_wdns_22_000069
	not r_wdns_22_000069
}

detail_r_wdns_22_000069 := "WDNS-22-000069: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000069

detail_r_wdns_22_000069 := "WDNS-22-000069: Not_a_Finding" if {
	not na_r_wdns_22_000069
	r_wdns_22_000069
}

detail_r_wdns_22_000069 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000069", concat(", ", missing_r_wdns_22_000069)]) if {
	not na_r_wdns_22_000069
	count(missing_r_wdns_22_000069) > 0
}

detail_r_wdns_22_000069 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000069", concat(", ", untyped_r_wdns_22_000069)]) if {
	not na_r_wdns_22_000069
	count(missing_r_wdns_22_000069) == 0
	count(untyped_r_wdns_22_000069) > 0
}

detail_r_wdns_22_000069 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000069", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000069)]) if {
	not na_r_wdns_22_000069
	count(missing_r_wdns_22_000069) == 0
	count(untyped_r_wdns_22_000069) == 0
	not r_wdns_22_000069
	count(bad_r_wdns_22_000069) > 0
}

detail_r_wdns_22_000069 := "WDNS-22-000069: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000069
	count(missing_r_wdns_22_000069) == 0
	count(untyped_r_wdns_22_000069) == 0
	not r_wdns_22_000069
	count(bad_r_wdns_22_000069) == 0
}

finding_r_wdns_22_000069 := {
	"vuln_id": "V-259397",
	"stig_id": "WDNS-22-000069",
	"severity": "CAT I",
	"rule_title": "The Windows DNS Server must protect the integrity of transmitted information.",
	"check_type": "machine",
	"status": status_r_wdns_22_000069,
	"detail": detail_r_wdns_22_000069,
}

# WDNS-22-000070 | V-259398 | CAT II | machine
missing_r_wdns_22_000070 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000070 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000070 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000070) == 0
}

default r_wdns_22_000070 := false

_ok_r_wdns_22_000070(x) if {
	not _file(x)
}

_ok_r_wdns_22_000070(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000070 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000070(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000070 := []

r_wdns_22_000070 if {
	count(missing_r_wdns_22_000070) == 0
	count(untyped_r_wdns_22_000070) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000070) == 0
}

default na_r_wdns_22_000070 := false

na_r_wdns_22_000070 if {
	selectors_ok_r_wdns_22_000070
	_only_ad
}

na_r_wdns_22_000070 if {
	selectors_ok_r_wdns_22_000070
	_classified
}

status_r_wdns_22_000070 := "Not_Applicable" if na_r_wdns_22_000070

status_r_wdns_22_000070 := "Not_a_Finding" if {
	not na_r_wdns_22_000070
	r_wdns_22_000070
}

status_r_wdns_22_000070 := "Open" if {
	not na_r_wdns_22_000070
	not r_wdns_22_000070
}

detail_r_wdns_22_000070 := "WDNS-22-000070: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000070

detail_r_wdns_22_000070 := "WDNS-22-000070: Not_a_Finding" if {
	not na_r_wdns_22_000070
	r_wdns_22_000070
}

detail_r_wdns_22_000070 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000070", concat(", ", missing_r_wdns_22_000070)]) if {
	not na_r_wdns_22_000070
	count(missing_r_wdns_22_000070) > 0
}

detail_r_wdns_22_000070 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000070", concat(", ", untyped_r_wdns_22_000070)]) if {
	not na_r_wdns_22_000070
	count(missing_r_wdns_22_000070) == 0
	count(untyped_r_wdns_22_000070) > 0
}

detail_r_wdns_22_000070 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000070", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000070)]) if {
	not na_r_wdns_22_000070
	count(missing_r_wdns_22_000070) == 0
	count(untyped_r_wdns_22_000070) == 0
	not r_wdns_22_000070
	count(bad_r_wdns_22_000070) > 0
}

detail_r_wdns_22_000070 := "WDNS-22-000070: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000070
	count(missing_r_wdns_22_000070) == 0
	count(untyped_r_wdns_22_000070) == 0
	not r_wdns_22_000070
	count(bad_r_wdns_22_000070) == 0
}

finding_r_wdns_22_000070 := {
	"vuln_id": "V-259398",
	"stig_id": "WDNS-22-000070",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must maintain the integrity of information during preparation for transmission.",
	"check_type": "machine",
	"status": status_r_wdns_22_000070,
	"detail": detail_r_wdns_22_000070,
}

# WDNS-22-000071 | V-259399 | CAT II | machine
missing_r_wdns_22_000071 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"], ["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000071 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000071 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000071) == 0
}

default r_wdns_22_000071 := false

_ok_r_wdns_22_000071(x) if {
	not _file(x)
}

_ok_r_wdns_22_000071(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000071 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000071(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000071 := []

r_wdns_22_000071 if {
	count(missing_r_wdns_22_000071) == 0
	count(untyped_r_wdns_22_000071) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000071) == 0
}

default na_r_wdns_22_000071 := false

na_r_wdns_22_000071 if {
	selectors_ok_r_wdns_22_000071
	_only_ad
}

na_r_wdns_22_000071 if {
	selectors_ok_r_wdns_22_000071
	_classified
}

status_r_wdns_22_000071 := "Not_Applicable" if na_r_wdns_22_000071

status_r_wdns_22_000071 := "Not_a_Finding" if {
	not na_r_wdns_22_000071
	r_wdns_22_000071
}

status_r_wdns_22_000071 := "Open" if {
	not na_r_wdns_22_000071
	not r_wdns_22_000071
}

detail_r_wdns_22_000071 := "WDNS-22-000071: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000071

detail_r_wdns_22_000071 := "WDNS-22-000071: Not_a_Finding" if {
	not na_r_wdns_22_000071
	r_wdns_22_000071
}

detail_r_wdns_22_000071 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000071", concat(", ", missing_r_wdns_22_000071)]) if {
	not na_r_wdns_22_000071
	count(missing_r_wdns_22_000071) > 0
}

detail_r_wdns_22_000071 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000071", concat(", ", untyped_r_wdns_22_000071)]) if {
	not na_r_wdns_22_000071
	count(missing_r_wdns_22_000071) == 0
	count(untyped_r_wdns_22_000071) > 0
}

detail_r_wdns_22_000071 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000071", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000071)]) if {
	not na_r_wdns_22_000071
	count(missing_r_wdns_22_000071) == 0
	count(untyped_r_wdns_22_000071) == 0
	not r_wdns_22_000071
	count(bad_r_wdns_22_000071) > 0
}

detail_r_wdns_22_000071 := "WDNS-22-000071: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000071
	count(missing_r_wdns_22_000071) == 0
	count(untyped_r_wdns_22_000071) == 0
	not r_wdns_22_000071
	count(bad_r_wdns_22_000071) == 0
}

finding_r_wdns_22_000071 := {
	"vuln_id": "V-259399",
	"stig_id": "WDNS-22-000071",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must maintain the integrity of information during reception.",
	"check_type": "machine",
	"status": status_r_wdns_22_000071,
	"detail": detail_r_wdns_22_000071,
}

# WDNS-22-000072 | V-259400 | CAT II | machine
missing_r_wdns_22_000072 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"]]; not _collected(p)]

default r_wdns_22_000072 := false

_ok_r_wdns_22_000072(x) if {
	not _file(x)
}

_ok_r_wdns_22_000072(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000072 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000072(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000072 := []

r_wdns_22_000072 if {
	count(missing_r_wdns_22_000072) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000072) == 0
}

default na_r_wdns_22_000072 := false

na_r_wdns_22_000072 if {
	_only_ad
}

status_r_wdns_22_000072 := "Not_Applicable" if na_r_wdns_22_000072

status_r_wdns_22_000072 := "Not_a_Finding" if {
	not na_r_wdns_22_000072
	r_wdns_22_000072
}

status_r_wdns_22_000072 := "Open" if {
	not na_r_wdns_22_000072
	not r_wdns_22_000072
}

detail_r_wdns_22_000072 := "WDNS-22-000072: Not_Applicable — the server hosts only AD-integrated zones" if na_r_wdns_22_000072

detail_r_wdns_22_000072 := "WDNS-22-000072: Not_a_Finding" if {
	not na_r_wdns_22_000072
	r_wdns_22_000072
}

detail_r_wdns_22_000072 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000072", concat(", ", missing_r_wdns_22_000072)]) if {
	not na_r_wdns_22_000072
	count(missing_r_wdns_22_000072) > 0
}

detail_r_wdns_22_000072 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000072", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000072)]) if {
	not na_r_wdns_22_000072
	count(missing_r_wdns_22_000072) == 0
	not r_wdns_22_000072
	count(bad_r_wdns_22_000072) > 0
}

detail_r_wdns_22_000072 := "WDNS-22-000072: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000072
	count(missing_r_wdns_22_000072) == 0
	not r_wdns_22_000072
	count(bad_r_wdns_22_000072) == 0
}

finding_r_wdns_22_000072 := {
	"vuln_id": "V-259400",
	"stig_id": "WDNS-22-000072",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must implement NIST FIPS-validated cryptography for provisioning digital signatures, generating cryptographic hashes, and protecting unclassified information requiring confidentiality.",
	"check_type": "machine",
	"status": status_r_wdns_22_000072,
	"detail": detail_r_wdns_22_000072,
}

# WDNS-22-000073 | V-259401 | CAT II | attestation
missing_r_wdns_22_000073 := []

default r_wdns_22_000073 := false

r_wdns_22_000073 if {
	count(missing_r_wdns_22_000073) == 0
	input.attest.zone_data_matches_environment == true
}

default na_r_wdns_22_000073 := false

status_r_wdns_22_000073 := "Not_Applicable" if na_r_wdns_22_000073

status_r_wdns_22_000073 := "Not_a_Finding" if {
	not na_r_wdns_22_000073
	r_wdns_22_000073
}

status_r_wdns_22_000073 := "Open" if {
	not na_r_wdns_22_000073
	not r_wdns_22_000073
}

detail_r_wdns_22_000073 := "WDNS-22-000073: Not_Applicable — " if na_r_wdns_22_000073

detail_r_wdns_22_000073 := "WDNS-22-000073: Not_a_Finding" if {
	not na_r_wdns_22_000073
	r_wdns_22_000073
}

detail_r_wdns_22_000073 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000073", concat(", ", missing_r_wdns_22_000073)]) if {
	not na_r_wdns_22_000073
	count(missing_r_wdns_22_000073) > 0
}

detail_r_wdns_22_000073 := "WDNS-22-000073: not attested — input.attest.zone_data_matches_environment must be true (no zone information is for a different IP range or domain than the environment)" if {
	not na_r_wdns_22_000073
	count(missing_r_wdns_22_000073) == 0
	not r_wdns_22_000073
}

finding_r_wdns_22_000073 := {
	"vuln_id": "V-259401",
	"stig_id": "WDNS-22-000073",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must be configured to only allow zone information that reflects the environment for which it is authoritative, including IP ranges and IP versions.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000073,
	"detail": detail_r_wdns_22_000073,
}

# WDNS-22-000074 | V-259402 | CAT II | machine+attestation
missing_r_wdns_22_000074 := [concat(".", p) | some p in [["dns", "environment", "all_dns_servers_ad_integrated"]]; not _collected(p)]

default r_wdns_22_000074 := false

r_wdns_22_000074 if {
	count(missing_r_wdns_22_000074) == 0
	input.dns.environment.all_dns_servers_ad_integrated == true
}

r_wdns_22_000074 if {
	count(missing_r_wdns_22_000074) == 0
	input.dns.environment.all_dns_servers_ad_integrated == false
	input.attest.secondary_reroling_procedure_documented == true
}

default na_r_wdns_22_000074 := false

status_r_wdns_22_000074 := "Not_Applicable" if na_r_wdns_22_000074

status_r_wdns_22_000074 := "Not_a_Finding" if {
	not na_r_wdns_22_000074
	r_wdns_22_000074
}

status_r_wdns_22_000074 := "Open" if {
	not na_r_wdns_22_000074
	not r_wdns_22_000074
}

detail_r_wdns_22_000074 := "WDNS-22-000074: Not_Applicable — " if na_r_wdns_22_000074

detail_r_wdns_22_000074 := "WDNS-22-000074: Not_a_Finding" if {
	not na_r_wdns_22_000074
	r_wdns_22_000074
}

detail_r_wdns_22_000074 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000074", concat(", ", missing_r_wdns_22_000074)]) if {
	not na_r_wdns_22_000074
	count(missing_r_wdns_22_000074) > 0
}

detail_r_wdns_22_000074 := "WDNS-22-000074: check failed — all DNS servers are AD integrated, or procedures to re-role a non-AD-integrated secondary to primary are documented (input.attest.secondary_reroling_procedure_documented)" if {
	not na_r_wdns_22_000074
	count(missing_r_wdns_22_000074) == 0
	not r_wdns_22_000074
}

finding_r_wdns_22_000074 := {
	"vuln_id": "V-259402",
	"stig_id": "WDNS-22-000074",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must follow procedures to re-role a secondary name server as the primary name server if the primary name server permanently loses functionality.",
	"check_type": "machine+attestation",
	"status": status_r_wdns_22_000074,
	"detail": detail_r_wdns_22_000074,
}

# WDNS-22-000075 | V-259403 | CAT II | machine
missing_r_wdns_22_000075 := [concat(".", p) | some p in [["dns", "server", "enable_version_query"]]; not _collected(p)]

default r_wdns_22_000075 := false

r_wdns_22_000075 if {
	count(missing_r_wdns_22_000075) == 0
	_num(input.dns.server.enable_version_query) == 0
}

default na_r_wdns_22_000075 := false

status_r_wdns_22_000075 := "Not_Applicable" if na_r_wdns_22_000075

status_r_wdns_22_000075 := "Not_a_Finding" if {
	not na_r_wdns_22_000075
	r_wdns_22_000075
}

status_r_wdns_22_000075 := "Open" if {
	not na_r_wdns_22_000075
	not r_wdns_22_000075
}

detail_r_wdns_22_000075 := "WDNS-22-000075: Not_Applicable — " if na_r_wdns_22_000075

detail_r_wdns_22_000075 := "WDNS-22-000075: Not_a_Finding" if {
	not na_r_wdns_22_000075
	r_wdns_22_000075
}

detail_r_wdns_22_000075 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000075", concat(", ", missing_r_wdns_22_000075)]) if {
	not na_r_wdns_22_000075
	count(missing_r_wdns_22_000075) > 0
}

detail_r_wdns_22_000075 := "WDNS-22-000075: check failed — the server must refuse version.bind CHAOS TXT queries (EnableVersionQuery = 0)" if {
	not na_r_wdns_22_000075
	count(missing_r_wdns_22_000075) == 0
	not r_wdns_22_000075
}

finding_r_wdns_22_000075 := {
	"vuln_id": "V-259403",
	"stig_id": "WDNS-22-000075",
	"severity": "CAT II",
	"rule_title": "The DNS Name Server software must be configured to refuse queries for its version information.",
	"check_type": "machine",
	"status": status_r_wdns_22_000075,
	"detail": detail_r_wdns_22_000075,
}

# WDNS-22-000076 | V-259404 | CAT II | machine+attestation
missing_r_wdns_22_000076 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"]]; not _collected(p)]

default r_wdns_22_000076 := false

_ok_r_wdns_22_000076(x) if {
	not _in_scope(x)
}

_ok_r_wdns_22_000076(x) if {
	count({t | some t in x.rr_types} & {"HINFO", "RP", "LOC"}) == 0
}

bad_r_wdns_22_000076 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000076(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000076 := []

r_wdns_22_000076 if {
	count(missing_r_wdns_22_000076) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000076) == 0
	input.attest.txt_records_not_revealing == true
}

default na_r_wdns_22_000076 := false

status_r_wdns_22_000076 := "Not_Applicable" if na_r_wdns_22_000076

status_r_wdns_22_000076 := "Not_a_Finding" if {
	not na_r_wdns_22_000076
	r_wdns_22_000076
}

status_r_wdns_22_000076 := "Open" if {
	not na_r_wdns_22_000076
	not r_wdns_22_000076
}

detail_r_wdns_22_000076 := "WDNS-22-000076: Not_Applicable — " if na_r_wdns_22_000076

detail_r_wdns_22_000076 := "WDNS-22-000076: Not_a_Finding" if {
	not na_r_wdns_22_000076
	r_wdns_22_000076
}

detail_r_wdns_22_000076 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000076", concat(", ", missing_r_wdns_22_000076)]) if {
	not na_r_wdns_22_000076
	count(missing_r_wdns_22_000076) > 0
}

detail_r_wdns_22_000076 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000076", "no zone may hold HINFO, RP or LOC records; and input.attest.txt_records_not_revealing must be true (no TXT record reveals information about the organization)", concat(", ", bad_r_wdns_22_000076)]) if {
	not na_r_wdns_22_000076
	count(missing_r_wdns_22_000076) == 0
	not r_wdns_22_000076
	count(bad_r_wdns_22_000076) > 0
}

detail_r_wdns_22_000076 := "WDNS-22-000076: check failed — no zone may hold HINFO, RP or LOC records; and input.attest.txt_records_not_revealing must be true (no TXT record reveals information about the organization)" if {
	not na_r_wdns_22_000076
	count(missing_r_wdns_22_000076) == 0
	not r_wdns_22_000076
	count(bad_r_wdns_22_000076) == 0
}

finding_r_wdns_22_000076 := {
	"vuln_id": "V-259404",
	"stig_id": "WDNS-22-000076",
	"severity": "CAT II",
	"rule_title": "The HINFO, RP, TXT, and LOC RR types must not be used in the zone SOA.",
	"check_type": "machine+attestation",
	"status": status_r_wdns_22_000076,
	"detail": detail_r_wdns_22_000076,
}

# WDNS-22-000077 | V-259405 | CAT II | attestation
missing_r_wdns_22_000077 := []

default r_wdns_22_000077 := false

r_wdns_22_000077 if {
	count(missing_r_wdns_22_000077) == 0
	input.attest.component_failure_notification == true
}

default na_r_wdns_22_000077 := false

status_r_wdns_22_000077 := "Not_Applicable" if na_r_wdns_22_000077

status_r_wdns_22_000077 := "Not_a_Finding" if {
	not na_r_wdns_22_000077
	r_wdns_22_000077
}

status_r_wdns_22_000077 := "Open" if {
	not na_r_wdns_22_000077
	not r_wdns_22_000077
}

detail_r_wdns_22_000077 := "WDNS-22-000077: Not_Applicable — " if na_r_wdns_22_000077

detail_r_wdns_22_000077 := "WDNS-22-000077: Not_a_Finding" if {
	not na_r_wdns_22_000077
	r_wdns_22_000077
}

detail_r_wdns_22_000077 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000077", concat(", ", missing_r_wdns_22_000077)]) if {
	not na_r_wdns_22_000077
	count(missing_r_wdns_22_000077) > 0
}

detail_r_wdns_22_000077 := "WDNS-22-000077: not attested — input.attest.component_failure_notification must be true (a third-party monitor notifies the SA of component failures, or a documented daily diagnostic-log review)" if {
	not na_r_wdns_22_000077
	count(missing_r_wdns_22_000077) == 0
	not r_wdns_22_000077
}

finding_r_wdns_22_000077 := {
	"vuln_id": "V-259405",
	"stig_id": "WDNS-22-000077",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must, when a component failure is detected, activate a notification to the system administrator.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000077,
	"detail": detail_r_wdns_22_000077,
}

# WDNS-22-000078 | V-259406 | CAT II | machine
missing_r_wdns_22_000078 := [concat(".", p) | some p in [["dns", "zones"], ["collection_status", "zones"]]; not _collected(p)]

default r_wdns_22_000078 := false

_ok_r_wdns_22_000078(x) if {
	not _file(x)
}

_ok_r_wdns_22_000078(x) if {
	x.rrsig_query_ok == true
}

bad_r_wdns_22_000078 := [_name(x) | some x in input.dns.zones; not _ok_r_wdns_22_000078(x)] if is_array(input.dns.zones)

default bad_r_wdns_22_000078 := []

r_wdns_22_000078 if {
	count(missing_r_wdns_22_000078) == 0
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
	count(bad_r_wdns_22_000078) == 0
}

default na_r_wdns_22_000078 := false

na_r_wdns_22_000078 if {
	_only_ad
}

status_r_wdns_22_000078 := "Not_Applicable" if na_r_wdns_22_000078

status_r_wdns_22_000078 := "Not_a_Finding" if {
	not na_r_wdns_22_000078
	r_wdns_22_000078
}

status_r_wdns_22_000078 := "Open" if {
	not na_r_wdns_22_000078
	not r_wdns_22_000078
}

detail_r_wdns_22_000078 := "WDNS-22-000078: Not_Applicable — the server hosts only AD-integrated zones" if na_r_wdns_22_000078

detail_r_wdns_22_000078 := "WDNS-22-000078: Not_a_Finding" if {
	not na_r_wdns_22_000078
	r_wdns_22_000078
}

detail_r_wdns_22_000078 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000078", concat(", ", missing_r_wdns_22_000078)]) if {
	not na_r_wdns_22_000078
	count(missing_r_wdns_22_000078) > 0
}

detail_r_wdns_22_000078 := sprintf("%s: check failed — %s; failing: %s", ["WDNS-22-000078", "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone", concat(", ", bad_r_wdns_22_000078)]) if {
	not na_r_wdns_22_000078
	count(missing_r_wdns_22_000078) == 0
	not r_wdns_22_000078
	count(bad_r_wdns_22_000078) > 0
}

detail_r_wdns_22_000078 := "WDNS-22-000078: check failed — Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every file-backed zone" if {
	not na_r_wdns_22_000078
	count(missing_r_wdns_22_000078) == 0
	not r_wdns_22_000078
	count(bad_r_wdns_22_000078) == 0
}

finding_r_wdns_22_000078 := {
	"vuln_id": "V-259406",
	"stig_id": "WDNS-22-000078",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must verify the correct operation of security functions upon startup and/or restart, upon command by a user with privileged access, and/or every 30 days.",
	"check_type": "machine",
	"status": status_r_wdns_22_000078,
	"detail": detail_r_wdns_22_000078,
}

# WDNS-22-000079 | V-259407 | CAT II | attestation
missing_r_wdns_22_000079 := []

default r_wdns_22_000079 := false

r_wdns_22_000079 if {
	count(missing_r_wdns_22_000079) == 0
	input.attest.dow_system_monitoring_installed == true
}

default na_r_wdns_22_000079 := false

status_r_wdns_22_000079 := "Not_Applicable" if na_r_wdns_22_000079

status_r_wdns_22_000079 := "Not_a_Finding" if {
	not na_r_wdns_22_000079
	r_wdns_22_000079
}

status_r_wdns_22_000079 := "Open" if {
	not na_r_wdns_22_000079
	not r_wdns_22_000079
}

detail_r_wdns_22_000079 := "WDNS-22-000079: Not_Applicable — " if na_r_wdns_22_000079

detail_r_wdns_22_000079 := "WDNS-22-000079: Not_a_Finding" if {
	not na_r_wdns_22_000079
	r_wdns_22_000079
}

detail_r_wdns_22_000079 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000079", concat(", ", missing_r_wdns_22_000079)]) if {
	not na_r_wdns_22_000079
	count(missing_r_wdns_22_000079) > 0
}

detail_r_wdns_22_000079 := "WDNS-22-000079: not attested — input.attest.dow_system_monitoring_installed must be true (all required DoW system monitoring products are installed and enabled)" if {
	not na_r_wdns_22_000079
	count(missing_r_wdns_22_000079) == 0
	not r_wdns_22_000079
}

finding_r_wdns_22_000079 := {
	"vuln_id": "V-259407",
	"stig_id": "WDNS-22-000079",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must verify the correct operation of security functions upon system startup and/or restart, upon command by a user with privileged access, and/or every 30 days.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000079,
	"detail": detail_r_wdns_22_000079,
}

# WDNS-22-000080 | V-259408 | CAT II | attestation
missing_r_wdns_22_000080 := []

default r_wdns_22_000080 := false

r_wdns_22_000080 if {
	count(missing_r_wdns_22_000080) == 0
	input.attest.signed_zone_transfer_anomalies_notified == true
}

default na_r_wdns_22_000080 := false

na_r_wdns_22_000080 if {
	_only_ad
}

status_r_wdns_22_000080 := "Not_Applicable" if na_r_wdns_22_000080

status_r_wdns_22_000080 := "Not_a_Finding" if {
	not na_r_wdns_22_000080
	r_wdns_22_000080
}

status_r_wdns_22_000080 := "Open" if {
	not na_r_wdns_22_000080
	not r_wdns_22_000080
}

detail_r_wdns_22_000080 := "WDNS-22-000080: Not_Applicable — the server hosts only AD-integrated zones" if na_r_wdns_22_000080

detail_r_wdns_22_000080 := "WDNS-22-000080: Not_a_Finding" if {
	not na_r_wdns_22_000080
	r_wdns_22_000080
}

detail_r_wdns_22_000080 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000080", concat(", ", missing_r_wdns_22_000080)]) if {
	not na_r_wdns_22_000080
	count(missing_r_wdns_22_000080) > 0
}

detail_r_wdns_22_000080 := "WDNS-22-000080: not attested — input.attest.signed_zone_transfer_anomalies_notified must be true (a third-party monitor notifies on DNSSEC/TSIG anomalies, or a documented daily diagnostic-log review)" if {
	not na_r_wdns_22_000080
	count(missing_r_wdns_22_000080) == 0
	not r_wdns_22_000080
}

finding_r_wdns_22_000080 := {
	"vuln_id": "V-259408",
	"stig_id": "WDNS-22-000080",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must log the event and notify the system administrator when anomalies in the operation of the signed zone transfers are discovered.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000080,
	"detail": detail_r_wdns_22_000080,
}

# WDNS-22-000081 | V-259409 | CAT II | attestation
missing_r_wdns_22_000081 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000081 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000081 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000081) == 0
}

default r_wdns_22_000081 := false

r_wdns_22_000081 if {
	count(missing_r_wdns_22_000081) == 0
	count(untyped_r_wdns_22_000081) == 0
	input.attest.dnssec_tsig_breakage_notified == true
}

default na_r_wdns_22_000081 := false

na_r_wdns_22_000081 if {
	selectors_ok_r_wdns_22_000081
	_only_ad
}

na_r_wdns_22_000081 if {
	selectors_ok_r_wdns_22_000081
	_classified
}

status_r_wdns_22_000081 := "Not_Applicable" if na_r_wdns_22_000081

status_r_wdns_22_000081 := "Not_a_Finding" if {
	not na_r_wdns_22_000081
	r_wdns_22_000081
}

status_r_wdns_22_000081 := "Open" if {
	not na_r_wdns_22_000081
	not r_wdns_22_000081
}

detail_r_wdns_22_000081 := "WDNS-22-000081: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000081

detail_r_wdns_22_000081 := "WDNS-22-000081: Not_a_Finding" if {
	not na_r_wdns_22_000081
	r_wdns_22_000081
}

detail_r_wdns_22_000081 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000081", concat(", ", missing_r_wdns_22_000081)]) if {
	not na_r_wdns_22_000081
	count(missing_r_wdns_22_000081) > 0
}

detail_r_wdns_22_000081 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000081", concat(", ", untyped_r_wdns_22_000081)]) if {
	not na_r_wdns_22_000081
	count(missing_r_wdns_22_000081) == 0
	count(untyped_r_wdns_22_000081) > 0
}

detail_r_wdns_22_000081 := "WDNS-22-000081: not attested — input.attest.dnssec_tsig_breakage_notified must be true (a third-party monitor notifies the ISSO/ISSM/DNS admin when secure updates break, or a documented daily review)" if {
	not na_r_wdns_22_000081
	count(missing_r_wdns_22_000081) == 0
	count(untyped_r_wdns_22_000081) == 0
	not r_wdns_22_000081
}

finding_r_wdns_22_000081 := {
	"vuln_id": "V-259409",
	"stig_id": "WDNS-22-000081",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server must be configured to notify the information system security officer (ISSO), information system security manager (ISSM), or DNS administrator when functionality of DNSSEC/TSIG has been removed or b",
	"check_type": "attestation",
	"status": status_r_wdns_22_000081,
	"detail": detail_r_wdns_22_000081,
}

# WDNS-22-000090 | V-259410 | CAT II | attestation
missing_r_wdns_22_000090 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000090 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000090 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000090) == 0
}

default r_wdns_22_000090 := false

r_wdns_22_000090 if {
	count(missing_r_wdns_22_000090) == 0
	count(untyped_r_wdns_22_000090) == 0
	input.attest.unique_tsig_key_per_host_pair == true
}

default na_r_wdns_22_000090 := false

na_r_wdns_22_000090 if {
	selectors_ok_r_wdns_22_000090
	_only_ad
}

na_r_wdns_22_000090 if {
	selectors_ok_r_wdns_22_000090
	_classified
}

na_r_wdns_22_000090 if {
	selectors_ok_r_wdns_22_000090
	_dnssec_used
}

status_r_wdns_22_000090 := "Not_Applicable" if na_r_wdns_22_000090

status_r_wdns_22_000090 := "Not_a_Finding" if {
	not na_r_wdns_22_000090
	r_wdns_22_000090
}

status_r_wdns_22_000090 := "Open" if {
	not na_r_wdns_22_000090
	not r_wdns_22_000090
}

detail_r_wdns_22_000090 := "WDNS-22-000090: Not_Applicable — AD-integrated zones only, classified network, or DNSSEC is used" if na_r_wdns_22_000090

detail_r_wdns_22_000090 := "WDNS-22-000090: Not_a_Finding" if {
	not na_r_wdns_22_000090
	r_wdns_22_000090
}

detail_r_wdns_22_000090 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000090", concat(", ", missing_r_wdns_22_000090)]) if {
	not na_r_wdns_22_000090
	count(missing_r_wdns_22_000090) > 0
}

detail_r_wdns_22_000090 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000090", concat(", ", untyped_r_wdns_22_000090)]) if {
	not na_r_wdns_22_000090
	count(missing_r_wdns_22_000090) == 0
	count(untyped_r_wdns_22_000090) > 0
}

detail_r_wdns_22_000090 := "WDNS-22-000090: not attested — input.attest.unique_tsig_key_per_host_pair must be true (each pair of communicating hosts has a unique TSIG key)" if {
	not na_r_wdns_22_000090
	count(missing_r_wdns_22_000090) == 0
	count(untyped_r_wdns_22_000090) == 0
	not r_wdns_22_000090
}

finding_r_wdns_22_000090 := {
	"vuln_id": "V-259410",
	"stig_id": "WDNS-22-000090",
	"severity": "CAT II",
	"rule_title": "A unique Transaction Signature (TSIG) key must be generated for each pair of communicating hosts.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000090,
	"detail": detail_r_wdns_22_000090,
}

# WDNS-22-000092 | V-259411 | CAT II | attestation
missing_r_wdns_22_000092 := []

default r_wdns_22_000092 := false

r_wdns_22_000092 if {
	count(missing_r_wdns_22_000092) == 0
	input.attest.nonlocal_maintenance_mfa == true
}

default na_r_wdns_22_000092 := false

status_r_wdns_22_000092 := "Not_Applicable" if na_r_wdns_22_000092

status_r_wdns_22_000092 := "Not_a_Finding" if {
	not na_r_wdns_22_000092
	r_wdns_22_000092
}

status_r_wdns_22_000092 := "Open" if {
	not na_r_wdns_22_000092
	not r_wdns_22_000092
}

detail_r_wdns_22_000092 := "WDNS-22-000092: Not_Applicable — " if na_r_wdns_22_000092

detail_r_wdns_22_000092 := "WDNS-22-000092: Not_a_Finding" if {
	not na_r_wdns_22_000092
	r_wdns_22_000092
}

detail_r_wdns_22_000092 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000092", concat(", ", missing_r_wdns_22_000092)]) if {
	not na_r_wdns_22_000092
	count(missing_r_wdns_22_000092) > 0
}

detail_r_wdns_22_000092 := "WDNS-22-000092: not attested — input.attest.nonlocal_maintenance_mfa must be true (multifactor authentication is used for nonlocal maintenance and diagnostic access)" if {
	not na_r_wdns_22_000092
	count(missing_r_wdns_22_000092) == 0
	not r_wdns_22_000092
}

finding_r_wdns_22_000092 := {
	"vuln_id": "V-259411",
	"stig_id": "WDNS-22-000092",
	"severity": "CAT II",
	"rule_title": "The DNS server implementation must employ strong authenticators in the establishment of nonlocal maintenance and diagnostic sessions.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000092,
	"detail": detail_r_wdns_22_000092,
}

# WDNS-22-000107 | V-259414 | CAT II | attestation
missing_r_wdns_22_000107 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_wdns_22_000107 := [concat(".", p) | some p in [["dns", "environment", "classified"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_wdns_22_000107 if {
	count([p | some p in [["dns", "environment", "classified"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_wdns_22_000107) == 0
}

default r_wdns_22_000107 := false

r_wdns_22_000107 if {
	count(missing_r_wdns_22_000107) == 0
	count(untyped_r_wdns_22_000107) == 0
	input.attest.no_private_keys_on_static_primary == true
}

default na_r_wdns_22_000107 := false

na_r_wdns_22_000107 if {
	selectors_ok_r_wdns_22_000107
	_only_ad
}

na_r_wdns_22_000107 if {
	selectors_ok_r_wdns_22_000107
	_classified
}

status_r_wdns_22_000107 := "Not_Applicable" if na_r_wdns_22_000107

status_r_wdns_22_000107 := "Not_a_Finding" if {
	not na_r_wdns_22_000107
	r_wdns_22_000107
}

status_r_wdns_22_000107 := "Open" if {
	not na_r_wdns_22_000107
	not r_wdns_22_000107
}

detail_r_wdns_22_000107 := "WDNS-22-000107: Not_Applicable — the server hosts only AD-integrated zones, or is on a classified network" if na_r_wdns_22_000107

detail_r_wdns_22_000107 := "WDNS-22-000107: Not_a_Finding" if {
	not na_r_wdns_22_000107
	r_wdns_22_000107
}

detail_r_wdns_22_000107 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000107", concat(", ", missing_r_wdns_22_000107)]) if {
	not na_r_wdns_22_000107
	count(missing_r_wdns_22_000107) > 0
}

detail_r_wdns_22_000107 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["WDNS-22-000107", concat(", ", untyped_r_wdns_22_000107)]) if {
	not na_r_wdns_22_000107
	count(missing_r_wdns_22_000107) == 0
	count(untyped_r_wdns_22_000107) > 0
}

detail_r_wdns_22_000107 := "WDNS-22-000107: not attested — input.attest.no_private_keys_on_static_primary must be true (a primary that refuses dynamic updates holds neither the ZSK nor the KSK private key)" if {
	not na_r_wdns_22_000107
	count(missing_r_wdns_22_000107) == 0
	count(untyped_r_wdns_22_000107) == 0
	not r_wdns_22_000107
}

finding_r_wdns_22_000107 := {
	"vuln_id": "V-259414",
	"stig_id": "WDNS-22-000107",
	"severity": "CAT II",
	"rule_title": "The private keys corresponding to both the zone signing key (ZSK) and the key signing key (KSK) must not be kept on the DNSSEC-aware primary authoritative name server when the name server does not support dynamic updates",
	"check_type": "attestation",
	"status": status_r_wdns_22_000107,
	"detail": detail_r_wdns_22_000107,
}

# WDNS-22-000115 | V-259415 | CAT II | attestation
missing_r_wdns_22_000115 := []

default r_wdns_22_000115 := false

r_wdns_22_000115 if {
	count(missing_r_wdns_22_000115) == 0
	input.attest.dns_audit_records_backed_up_weekly == true
}

default na_r_wdns_22_000115 := false

status_r_wdns_22_000115 := "Not_Applicable" if na_r_wdns_22_000115

status_r_wdns_22_000115 := "Not_a_Finding" if {
	not na_r_wdns_22_000115
	r_wdns_22_000115
}

status_r_wdns_22_000115 := "Open" if {
	not na_r_wdns_22_000115
	not r_wdns_22_000115
}

detail_r_wdns_22_000115 := "WDNS-22-000115: Not_Applicable — " if na_r_wdns_22_000115

detail_r_wdns_22_000115 := "WDNS-22-000115: Not_a_Finding" if {
	not na_r_wdns_22_000115
	r_wdns_22_000115
}

detail_r_wdns_22_000115 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000115", concat(", ", missing_r_wdns_22_000115)]) if {
	not na_r_wdns_22_000115
	count(missing_r_wdns_22_000115) > 0
}

detail_r_wdns_22_000115 := "WDNS-22-000115: not attested — input.attest.dns_audit_records_backed_up_weekly must be true (audit records are backed up to another system at least every seven days)" if {
	not na_r_wdns_22_000115
	count(missing_r_wdns_22_000115) == 0
	not r_wdns_22_000115
}

finding_r_wdns_22_000115 := {
	"vuln_id": "V-259415",
	"stig_id": "WDNS-22-000115",
	"severity": "CAT II",
	"rule_title": "The Windows DNS Server audit records must be backed up at least every seven days onto a different system or system component than the system or component being audited.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000115,
	"detail": detail_r_wdns_22_000115,
}

# WDNS-22-000119 | V-259416 | CAT II | attestation
missing_r_wdns_22_000119 := []

default r_wdns_22_000119 := false

r_wdns_22_000119 if {
	count(missing_r_wdns_22_000119) == 0
	input.attest.internal_ns_unreachable_from_outside == true
}

default na_r_wdns_22_000119 := false

status_r_wdns_22_000119 := "Not_Applicable" if na_r_wdns_22_000119

status_r_wdns_22_000119 := "Not_a_Finding" if {
	not na_r_wdns_22_000119
	r_wdns_22_000119
}

status_r_wdns_22_000119 := "Open" if {
	not na_r_wdns_22_000119
	not r_wdns_22_000119
}

detail_r_wdns_22_000119 := "WDNS-22-000119: Not_Applicable — " if na_r_wdns_22_000119

detail_r_wdns_22_000119 := "WDNS-22-000119: Not_a_Finding" if {
	not na_r_wdns_22_000119
	r_wdns_22_000119
}

detail_r_wdns_22_000119 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000119", concat(", ", missing_r_wdns_22_000119)]) if {
	not na_r_wdns_22_000119
	count(missing_r_wdns_22_000119) > 0
}

detail_r_wdns_22_000119 := "WDNS-22-000119: not attested — input.attest.internal_ns_unreachable_from_outside must be true (the host or network firewall blocks external hosts from querying the internal DNS server)" if {
	not na_r_wdns_22_000119
	count(missing_r_wdns_22_000119) == 0
	not r_wdns_22_000119
}

finding_r_wdns_22_000119 := {
	"vuln_id": "V-259416",
	"stig_id": "WDNS-22-000119",
	"severity": "CAT II",
	"rule_title": "In a split DNS configuration, where separate name servers are used between the external and internal networks, the internal name server must be configured to not be reachable from outside resolvers.",
	"check_type": "attestation",
	"status": status_r_wdns_22_000119,
	"detail": detail_r_wdns_22_000119,
}

# WDNS-22-000120 | V-259417 | CAT II | machine
missing_r_wdns_22_000120 := [concat(".", p) | some p in [["dns", "server", "rrl_mode"]]; not _collected(p)]

default r_wdns_22_000120 := false

r_wdns_22_000120 if {
	count(missing_r_wdns_22_000120) == 0
	input.dns.server.rrl_mode == "Enable"
}

default na_r_wdns_22_000120 := false

status_r_wdns_22_000120 := "Not_Applicable" if na_r_wdns_22_000120

status_r_wdns_22_000120 := "Not_a_Finding" if {
	not na_r_wdns_22_000120
	r_wdns_22_000120
}

status_r_wdns_22_000120 := "Open" if {
	not na_r_wdns_22_000120
	not r_wdns_22_000120
}

detail_r_wdns_22_000120 := "WDNS-22-000120: Not_Applicable — " if na_r_wdns_22_000120

detail_r_wdns_22_000120 := "WDNS-22-000120: Not_a_Finding" if {
	not na_r_wdns_22_000120
	r_wdns_22_000120
}

detail_r_wdns_22_000120 := sprintf("%s: evidence missing — %s not collected", ["WDNS-22-000120", concat(", ", missing_r_wdns_22_000120)]) if {
	not na_r_wdns_22_000120
	count(missing_r_wdns_22_000120) > 0
}

detail_r_wdns_22_000120 := "WDNS-22-000120: check failed — Response Rate Limiting Mode must be \"Enable\"" if {
	not na_r_wdns_22_000120
	count(missing_r_wdns_22_000120) == 0
	not r_wdns_22_000120
}

finding_r_wdns_22_000120 := {
	"vuln_id": "V-259417",
	"stig_id": "WDNS-22-000120",
	"severity": "CAT II",
	"rule_title": "Windows DNS response rate limiting (RRL) must be enabled.",
	"check_type": "machine",
	"status": status_r_wdns_22_000120,
	"detail": detail_r_wdns_22_000120,
}

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "collection_status" if {
	v := input.collection_status
	not type_name(v) in {"object"}
}

_unreadable contains "collection_status.adapters" if {
	v := input.collection_status.adapters
	not type_name(v) in {"string"}
}

_unreadable contains "collection_status.nrpt_policies" if {
	v := input.collection_status.nrpt_policies
	not type_name(v) in {"string"}
}

_unreadable contains "collection_status.zones" if {
	v := input.collection_status.zones
	not type_name(v) in {"string"}
}

_unreadable contains "dns" if {
	v := input.dns
	not type_name(v) in {"object"}
}

_unreadable contains "dns.crypto_keys_acl" if {
	v := input.dns.crypto_keys_acl
	not type_name(v) in {"array"}
}

_unreadable contains "dns.crypto_keys_acl[].access_type" if {
	some v1 in input.dns.crypto_keys_acl
	v := v1.access_type
	not type_name(v) in {"string"}
}

_unreadable contains "dns.crypto_keys_acl[].access_type" if {
	some v1 in input.dns.crypto_keys_acl
	not "access_type" in object.keys(v1)
}

_unreadable contains "dns.crypto_keys_acl[].rights" if {
	some v1 in input.dns.crypto_keys_acl
	v := v1.rights
	not type_name(v) in {"string"}
}

_unreadable contains "dns.crypto_keys_acl[].rights" if {
	some v1 in input.dns.crypto_keys_acl
	trim_space(v1.rights) == ""
}

_unreadable contains "dns.crypto_keys_acl[].rights" if {
	some v1 in input.dns.crypto_keys_acl
	not "rights" in object.keys(v1)
}

_unreadable contains "dns.crypto_owners" if {
	v := input.dns.crypto_owners
	not type_name(v) in {"array"}
}

_unreadable contains "dns.designations.dns_server_ips" if {
	v := input.dns.designations.dns_server_ips
	not type_name(v) in {"array"}
}

_unreadable contains "dns.designations.internal_root_servers" if {
	v := input.dns.designations.internal_root_servers
	not type_name(v) in {"array"}
}

_unreadable contains "dns.designations.internal_root_servers[]" if {
	some v1 in input.dns.designations.internal_root_servers
	not type_name(v1) in {"string"}
}

_unreadable contains "dns.designations.internal_root_servers[]" if {
	some v1 in input.dns.designations.internal_root_servers
	trim_space(v1) == ""
}

_unreadable contains "dns.designations.security_log_app_accounts" if {
	v := input.dns.designations.security_log_app_accounts
	not type_name(v) in {"array"}
}

_unreadable contains "dns.designations.security_log_app_accounts[]" if {
	some v1 in input.dns.designations.security_log_app_accounts
	not type_name(v1) in {"string"}
}

_unreadable contains "dns.designations.security_log_app_accounts[]" if {
	some v1 in input.dns.designations.security_log_app_accounts
	trim_space(v1) == ""
}

_unreadable contains "dns.environment" if {
	v := input.dns.environment
	not type_name(v) in {"object"}
}

_unreadable contains "dns.environment.all_dns_servers_ad_integrated" if {
	v := input.dns.environment.all_dns_servers_ad_integrated
	not type_name(v) in {"boolean"}
}

_unreadable contains "dns.ipsec_rules[]" if {
	some v1 in input.dns.ipsec_rules
	not type_name(v1) in {"object"}
}

_unreadable contains "dns.ipsec_rules[].first_auth_methods" if {
	some v1 in input.dns.ipsec_rules
	v := v1.first_auth_methods
	not type_name(v) in {"array"}
}

_unreadable contains "dns.ipsec_rules[].first_auth_methods[]" if {
	some v1 in input.dns.ipsec_rules
	some v2 in v1.first_auth_methods
	not type_name(v2) in {"object"}
}

_unreadable contains "dns.ipsec_rules[].local_ports" if {
	some v1 in input.dns.ipsec_rules
	v := v1.local_ports
	not type_name(v) in {"array"}
}

_unreadable contains "dns.ipsec_rules[].local_ports[]" if {
	some v1 in input.dns.ipsec_rules
	some v2 in v1.local_ports
	not type_name(v2) in {"string"}
}

_unreadable contains "dns.ipsec_rules[].local_ports[]" if {
	some v1 in input.dns.ipsec_rules
	some v2 in v1.local_ports
	trim_space(v2) == ""
}

_unreadable contains "dns.ipsec_rules[].remote_addresses[]" if {
	some v1 in input.dns.ipsec_rules
	some v2 in v1.remote_addresses
	not type_name(v2) in {"string"}
}

_unreadable contains "dns.ipsec_rules[].remote_addresses[]" if {
	some v1 in input.dns.ipsec_rules
	some v2 in v1.remote_addresses
	trim_space(v2) == ""
}

_unreadable contains "dns.log_acl" if {
	v := input.dns.log_acl
	not type_name(v) in {"array"}
}

_unreadable contains "dns.log_acl[].access_type" if {
	some v1 in input.dns.log_acl
	v := v1.access_type
	not type_name(v) in {"string"}
}

_unreadable contains "dns.log_acl[].access_type" if {
	some v1 in input.dns.log_acl
	not "access_type" in object.keys(v1)
}

_unreadable contains "dns.log_acl[].rights" if {
	some v1 in input.dns.log_acl
	v := v1.rights
	not type_name(v) in {"string"}
}

_unreadable contains "dns.log_acl[].rights" if {
	some v1 in input.dns.log_acl
	trim_space(v1.rights) == ""
}

_unreadable contains "dns.log_acl[].rights" if {
	some v1 in input.dns.log_acl
	not "rights" in object.keys(v1)
}

_unreadable contains "dns.server.forwarders" if {
	v := input.dns.server.forwarders
	not type_name(v) in {"array"}
}

_unreadable contains "dns.server.forwarders[]" if {
	some v1 in input.dns.server.forwarders
	not type_name(v1) in {"string"}
}

_unreadable contains "dns.server.forwarders[]" if {
	some v1 in input.dns.server.forwarders
	trim_space(v1) == ""
}

_unreadable contains "dns.server.forwarders[]" if {
	count(input.dns.server.forwarders) > 0
	every x in input.dns.server.forwarders {
		is_string(x)
		trim_space(x) == ""
	}
}

_unreadable contains "dns.server.root_hints" if {
	v := input.dns.server.root_hints
	not type_name(v) in {"array"}
}

_unreadable contains "dns.server.root_hints[]" if {
	some v1 in input.dns.server.root_hints
	not type_name(v1) in {"object"}
}

_unreadable contains "dns.server.root_hints[].name_server" if {
	some v1 in input.dns.server.root_hints
	v := v1.name_server
	not type_name(v) in {"string"}
}

_unreadable contains "dns.server.use_root_hint" if {
	v := input.dns.server.use_root_hint
	not type_name(v) in {"boolean"}
}

_unreadable contains "dns.trust_anchors[]" if {
	some v1 in input.dns.trust_anchors
	not type_name(v1) in {"object"}
}

_unreadable contains "dns.trust_anchors[].type" if {
	some v1 in input.dns.trust_anchors
	not "type" in object.keys(v1)
}

_unreadable contains "dns.trust_anchors[].zone" if {
	some v1 in input.dns.trust_anchors
	not "zone" in object.keys(v1)
}

_unreadable contains "dns.zones" if {
	v := input.dns.zones
	not type_name(v) in {"array"}
}

_unreadable contains "dns.zones[]" if {
	some v1 in input.dns.zones
	not type_name(v1) in {"object"}
}

_unreadable contains "dns.zones[].aaaa_addresses" if {
	some v1 in input.dns.zones
	v := v1.aaaa_addresses
	not type_name(v) in {"array"}
}

_unreadable contains "dns.zones[].delegated_children" if {
	some v1 in input.dns.zones
	v := v1.delegated_children
	not type_name(v) in {"array"}
}

_unreadable contains "dns.zones[].dnssec.algorithms" if {
	some v1 in input.dns.zones
	v := v1.dnssec.algorithms
	not type_name(v) in {"array"}
}

_unreadable contains "dns.zones[].dnssec.ksk_auto_rollover" if {
	some v1 in input.dns.zones
	v := v1.dnssec.ksk_auto_rollover
	not type_name(v) in {"array"}
}

_unreadable contains "dns.zones[].ds_owners" if {
	some v1 in input.dns.zones
	v := v1.ds_owners
	not type_name(v) in {"array"}
}

_unreadable contains "dns.zones[].ds_owners[]" if {
	some v1 in input.dns.zones
	some v2 in v1.ds_owners
	not type_name(v2) in {"string"}
}

_unreadable contains "dns.zones[].ds_owners[]" if {
	some v1 in input.dns.zones
	some v2 in v1.ds_owners
	trim_space(v2) == ""
}

_unreadable contains "dns.zones[].is_auto_created" if {
	some v1 in input.dns.zones
	v := v1.is_auto_created
	not type_name(v) in {"boolean"}
}

_unreadable contains "dns.zones[].is_auto_created" if {
	some v1 in input.dns.zones
	not "is_auto_created" in object.keys(v1)
}

_unreadable contains "dns.zones[].is_ds_integrated" if {
	some v1 in input.dns.zones
	v := v1.is_ds_integrated
	not type_name(v) in {"boolean", "null"}
}

_unreadable contains "dns.zones[].is_ds_integrated" if {
	some v1 in input.dns.zones
	not "is_ds_integrated" in object.keys(v1)
}

_unreadable contains "dns.zones[].name" if {
	some v1 in input.dns.zones
	v := v1.name
	not type_name(v) in {"string"}
}

_unreadable contains "dns.zones[].name" if {
	some v1 in input.dns.zones
	not "name" in object.keys(v1)
}

_unreadable contains "dns.zones[].notify" if {
	some v1 in input.dns.zones
	v := v1.notify
	not type_name(v) in {"string"}
}

_unreadable contains "dns.zones[].notify" if {
	some v1 in input.dns.zones
	not "notify" in object.keys(v1)
}

_unreadable contains "dns.zones[].ns_checks" if {
	some v1 in input.dns.zones
	v := v1.ns_checks
	not type_name(v) in {"array"}
}

_unreadable contains "dns.zones[].ns_soa_serials" if {
	some v1 in input.dns.zones
	v := v1.ns_soa_serials
	not type_name(v) in {"array"}
}

_unreadable contains "dns.zones[].rr_types" if {
	some v1 in input.dns.zones
	v := v1.rr_types
	not type_name(v) in {"array"}
}

_unreadable contains "dns.zones[].rr_types" if {
	some v1 in input.dns.zones
	not "rr_types" in object.keys(v1)
}

_unreadable contains "dns.zones[].rr_types[]" if {
	some v1 in input.dns.zones
	some v2 in v1.rr_types
	not type_name(v2) in {"string"}
}

_unreadable contains "dns.zones[].rr_types[]" if {
	some v1 in input.dns.zones
	some v2 in v1.rr_types
	trim_space(v2) == ""
}

_unreadable contains "dns.zones[].rrsig_query_ok" if {
	some v1 in input.dns.zones
	v := v1.rrsig_query_ok
	not type_name(v) in {"boolean"}
}

_unreadable contains "dns.zones[].rrsig_query_ok" if {
	some v1 in input.dns.zones
	not "rrsig_query_ok" in object.keys(v1)
}

_unreadable contains "network.adapters[].gateways" if {
	some v1 in input.network.adapters
	v := v1.gateways
	not type_name(v) in {"array"}
}

_unreadable contains "network.adapters[].gateways[]" if {
	some v1 in input.network.adapters
	some v2 in v1.gateways
	not type_name(v2) in {"string"}
}

_unreadable contains "network.adapters[].gateways[]" if {
	some v1 in input.network.adapters
	some v2 in v1.gateways
	trim_space(v2) == ""
}

_unreadable contains "network.adapters[].gateways[]" if {
	some v1 in input.network.adapters
	count(v1.gateways) > 0
	every x in v1.gateways {
		is_string(x)
		trim_space(x) == ""
	}
}

_unreadable contains "network.adapters[].ip_addresses" if {
	some v1 in input.network.adapters
	v := v1.ip_addresses
	not type_name(v) in {"array"}
}

_unreadable contains "network.adapters[].ip_addresses[]" if {
	some v1 in input.network.adapters
	some v2 in v1.ip_addresses
	not type_name(v2) in {"string"}
}

_unreadable contains "network.adapters[].ip_addresses[]" if {
	some v1 in input.network.adapters
	some v2 in v1.ip_addresses
	trim_space(v2) == ""
}

_unreadable contains "network.adapters[].ip_addresses[]" if {
	some v1 in input.network.adapters
	count(v1.ip_addresses) > 0
	every x in v1.ip_addresses {
		is_string(x)
		trim_space(x) == ""
	}
}

_unreadable contains "user_rights.SeDenyInteractiveLogonRight[]" if {
	some v1 in input.user_rights.SeDenyInteractiveLogonRight
	not type_name(v1) in {"string"}
}

_unreadable contains "user_rights.SeDenyInteractiveLogonRight[]" if {
	some v1 in input.user_rights.SeDenyInteractiveLogonRight
	trim_space(v1) == ""
}

_unreadable contains "user_rights.SeDenyNetworkLogonRight[]" if {
	some v1 in input.user_rights.SeDenyNetworkLogonRight
	not type_name(v1) in {"string"}
}

_unreadable contains "user_rights.SeDenyNetworkLogonRight[]" if {
	some v1 in input.user_rights.SeDenyNetworkLogonRight
	trim_space(v1) == ""
}

_unreadable contains "user_rights.SeRemoteInteractiveLogonRight" if {
	not "SeRemoteInteractiveLogonRight" in object.keys(input.user_rights)
}

_unreadable contains "user_rights.SeSecurityPrivilege" if {
	not "SeSecurityPrivilege" in object.keys(input.user_rights)
}

# the rules that read each of those places
_readers := {
	"collection_status": {"WDNS-22-000001", "WDNS-22-000003", "WDNS-22-000007", "WDNS-22-000013", "WDNS-22-000014", "WDNS-22-000015", "WDNS-22-000016", "WDNS-22-000018", "WDNS-22-000019", "WDNS-22-000020", "WDNS-22-000024", "WDNS-22-000025", "WDNS-22-000031", "WDNS-22-000035", "WDNS-22-000036", "WDNS-22-000037", "WDNS-22-000038", "WDNS-22-000039", "WDNS-22-000040", "WDNS-22-000042", "WDNS-22-000043", "WDNS-22-000044", "WDNS-22-000045", "WDNS-22-000046", "WDNS-22-000047", "WDNS-22-000048", "WDNS-22-000049", "WDNS-22-000050", "WDNS-22-000051", "WDNS-22-000052", "WDNS-22-000053", "WDNS-22-000054", "WDNS-22-000055", "WDNS-22-000056", "WDNS-22-000057", "WDNS-22-000058", "WDNS-22-000059", "WDNS-22-000060", "WDNS-22-000061", "WDNS-22-000062", "WDNS-22-000063", "WDNS-22-000064", "WDNS-22-000065", "WDNS-22-000066", "WDNS-22-000068", "WDNS-22-000069", "WDNS-22-000070", "WDNS-22-000071", "WDNS-22-000072", "WDNS-22-000076", "WDNS-22-000078", "WDNS-22-000080", "WDNS-22-000081", "WDNS-22-000090", "WDNS-22-000107"},
	"collection_status.adapters": {"WDNS-22-000046"},
	"collection_status.nrpt_policies": {"WDNS-22-000053"},
	"collection_status.zones": {"WDNS-22-000001", "WDNS-22-000003", "WDNS-22-000007", "WDNS-22-000013", "WDNS-22-000014", "WDNS-22-000015", "WDNS-22-000016", "WDNS-22-000018", "WDNS-22-000019", "WDNS-22-000020", "WDNS-22-000024", "WDNS-22-000025", "WDNS-22-000031", "WDNS-22-000035", "WDNS-22-000036", "WDNS-22-000037", "WDNS-22-000038", "WDNS-22-000039", "WDNS-22-000040", "WDNS-22-000042", "WDNS-22-000043", "WDNS-22-000044", "WDNS-22-000045", "WDNS-22-000047", "WDNS-22-000048", "WDNS-22-000049", "WDNS-22-000050", "WDNS-22-000051", "WDNS-22-000052", "WDNS-22-000053", "WDNS-22-000054", "WDNS-22-000055", "WDNS-22-000056", "WDNS-22-000057", "WDNS-22-000058", "WDNS-22-000059", "WDNS-22-000060", "WDNS-22-000061", "WDNS-22-000062", "WDNS-22-000063", "WDNS-22-000064", "WDNS-22-000065", "WDNS-22-000066", "WDNS-22-000068", "WDNS-22-000069", "WDNS-22-000070", "WDNS-22-000071", "WDNS-22-000072", "WDNS-22-000076", "WDNS-22-000078", "WDNS-22-000080", "WDNS-22-000081", "WDNS-22-000090", "WDNS-22-000107"},
	"dns": {"WDNS-22-000001", "WDNS-22-000002", "WDNS-22-000003", "WDNS-22-000004", "WDNS-22-000006", "WDNS-22-000007", "WDNS-22-000008", "WDNS-22-000009", "WDNS-22-000010", "WDNS-22-000011", "WDNS-22-000013", "WDNS-22-000014", "WDNS-22-000015", "WDNS-22-000016", "WDNS-22-000017", "WDNS-22-000018", "WDNS-22-000019", "WDNS-22-000020", "WDNS-22-000024", "WDNS-22-000025", "WDNS-22-000027", "WDNS-22-000031", "WDNS-22-000035", "WDNS-22-000036", "WDNS-22-000037", "WDNS-22-000038", "WDNS-22-000039", "WDNS-22-000040", "WDNS-22-000042", "WDNS-22-000043", "WDNS-22-000044", "WDNS-22-000045", "WDNS-22-000047", "WDNS-22-000048", "WDNS-22-000049", "WDNS-22-000050", "WDNS-22-000051", "WDNS-22-000052", "WDNS-22-000053", "WDNS-22-000054", "WDNS-22-000055", "WDNS-22-000056", "WDNS-22-000057", "WDNS-22-000058", "WDNS-22-000059", "WDNS-22-000060", "WDNS-22-000061", "WDNS-22-000062", "WDNS-22-000063", "WDNS-22-000064", "WDNS-22-000065", "WDNS-22-000066", "WDNS-22-000068", "WDNS-22-000069", "WDNS-22-000070", "WDNS-22-000071", "WDNS-22-000072", "WDNS-22-000074", "WDNS-22-000075", "WDNS-22-000076", "WDNS-22-000078", "WDNS-22-000080", "WDNS-22-000081", "WDNS-22-000090", "WDNS-22-000107", "WDNS-22-000120"},
	"dns.crypto_keys_acl": {"WDNS-22-000039"},
	"dns.crypto_keys_acl[].access_type": {"WDNS-22-000039"},
	"dns.crypto_keys_acl[].rights": {"WDNS-22-000039"},
	"dns.crypto_owners": {"WDNS-22-000040"},
	"dns.designations.dns_server_ips": {"WDNS-22-000035"},
	"dns.designations.internal_root_servers": {"WDNS-22-000027"},
	"dns.designations.internal_root_servers[]": {"WDNS-22-000027"},
	"dns.designations.security_log_app_accounts": {"WDNS-22-000006"},
	"dns.designations.security_log_app_accounts[]": {"WDNS-22-000006"},
	"dns.environment": {"WDNS-22-000003", "WDNS-22-000007", "WDNS-22-000008", "WDNS-22-000009", "WDNS-22-000010", "WDNS-22-000011", "WDNS-22-000013", "WDNS-22-000014", "WDNS-22-000015", "WDNS-22-000016", "WDNS-22-000017", "WDNS-22-000019", "WDNS-22-000020", "WDNS-22-000024", "WDNS-22-000027", "WDNS-22-000037", "WDNS-22-000038", "WDNS-22-000039", "WDNS-22-000040", "WDNS-22-000042", "WDNS-22-000043", "WDNS-22-000044", "WDNS-22-000045", "WDNS-22-000047", "WDNS-22-000048", "WDNS-22-000050", "WDNS-22-000051", "WDNS-22-000052", "WDNS-22-000053", "WDNS-22-000054", "WDNS-22-000055", "WDNS-22-000056", "WDNS-22-000057", "WDNS-22-000058", "WDNS-22-000059", "WDNS-22-000060", "WDNS-22-000062", "WDNS-22-000063", "WDNS-22-000064", "WDNS-22-000065", "WDNS-22-000068", "WDNS-22-000069", "WDNS-22-000070", "WDNS-22-000071", "WDNS-22-000074", "WDNS-22-000081", "WDNS-22-000090", "WDNS-22-000107"},
	"dns.environment.all_dns_servers_ad_integrated": {"WDNS-22-000008", "WDNS-22-000017", "WDNS-22-000024", "WDNS-22-000074"},
	"dns.ipsec_rules[]": {"WDNS-22-000035", "WDNS-22-000061", "WDNS-22-000064"},
	"dns.ipsec_rules[].first_auth_methods": {"WDNS-22-000061", "WDNS-22-000064"},
	"dns.ipsec_rules[].first_auth_methods[]": {"WDNS-22-000061", "WDNS-22-000064"},
	"dns.ipsec_rules[].local_ports": {"WDNS-22-000035"},
	"dns.ipsec_rules[].local_ports[]": {"WDNS-22-000035"},
	"dns.ipsec_rules[].remote_addresses[]": {"WDNS-22-000035"},
	"dns.log_acl": {"WDNS-22-000006"},
	"dns.log_acl[].access_type": {"WDNS-22-000006"},
	"dns.log_acl[].rights": {"WDNS-22-000006"},
	"dns.server.forwarders": {"WDNS-22-000009", "WDNS-22-000010"},
	"dns.server.forwarders[]": {"WDNS-22-000009", "WDNS-22-000010"},
	"dns.server.root_hints": {"WDNS-22-000027"},
	"dns.server.root_hints[]": {"WDNS-22-000027"},
	"dns.server.root_hints[].name_server": {"WDNS-22-000027"},
	"dns.server.use_root_hint": {"WDNS-22-000010"},
	"dns.trust_anchors[]": {"WDNS-22-000055"},
	"dns.trust_anchors[].type": {"WDNS-22-000055"},
	"dns.trust_anchors[].zone": {"WDNS-22-000055"},
	"dns.zones": {"WDNS-22-000001", "WDNS-22-000003", "WDNS-22-000007", "WDNS-22-000013", "WDNS-22-000014", "WDNS-22-000015", "WDNS-22-000016", "WDNS-22-000018", "WDNS-22-000019", "WDNS-22-000020", "WDNS-22-000024", "WDNS-22-000025", "WDNS-22-000031", "WDNS-22-000035", "WDNS-22-000036", "WDNS-22-000037", "WDNS-22-000038", "WDNS-22-000039", "WDNS-22-000040", "WDNS-22-000042", "WDNS-22-000043", "WDNS-22-000044", "WDNS-22-000045", "WDNS-22-000047", "WDNS-22-000048", "WDNS-22-000049", "WDNS-22-000050", "WDNS-22-000051", "WDNS-22-000052", "WDNS-22-000053", "WDNS-22-000054", "WDNS-22-000055", "WDNS-22-000056", "WDNS-22-000057", "WDNS-22-000058", "WDNS-22-000059", "WDNS-22-000060", "WDNS-22-000061", "WDNS-22-000062", "WDNS-22-000063", "WDNS-22-000064", "WDNS-22-000065", "WDNS-22-000066", "WDNS-22-000068", "WDNS-22-000069", "WDNS-22-000070", "WDNS-22-000071", "WDNS-22-000072", "WDNS-22-000076", "WDNS-22-000078", "WDNS-22-000080", "WDNS-22-000081", "WDNS-22-000090", "WDNS-22-000107"},
	"dns.zones[]": {"WDNS-22-000001", "WDNS-22-000003", "WDNS-22-000007", "WDNS-22-000013", "WDNS-22-000014", "WDNS-22-000015", "WDNS-22-000016", "WDNS-22-000018", "WDNS-22-000019", "WDNS-22-000020", "WDNS-22-000024", "WDNS-22-000025", "WDNS-22-000031", "WDNS-22-000035", "WDNS-22-000036", "WDNS-22-000037", "WDNS-22-000038", "WDNS-22-000039", "WDNS-22-000040", "WDNS-22-000042", "WDNS-22-000043", "WDNS-22-000044", "WDNS-22-000045", "WDNS-22-000047", "WDNS-22-000048", "WDNS-22-000049", "WDNS-22-000050", "WDNS-22-000051", "WDNS-22-000052", "WDNS-22-000053", "WDNS-22-000054", "WDNS-22-000055", "WDNS-22-000056", "WDNS-22-000057", "WDNS-22-000058", "WDNS-22-000059", "WDNS-22-000060", "WDNS-22-000061", "WDNS-22-000062", "WDNS-22-000063", "WDNS-22-000064", "WDNS-22-000065", "WDNS-22-000066", "WDNS-22-000068", "WDNS-22-000069", "WDNS-22-000070", "WDNS-22-000071", "WDNS-22-000072", "WDNS-22-000076", "WDNS-22-000078", "WDNS-22-000080", "WDNS-22-000081", "WDNS-22-000090", "WDNS-22-000107"},
	"dns.zones[].aaaa_addresses": {"WDNS-22-000031"},
	"dns.zones[].delegated_children": {"WDNS-22-000054"},
	"dns.zones[].dnssec.algorithms": {"WDNS-22-000020"},
	"dns.zones[].dnssec.ksk_auto_rollover": {"WDNS-22-000056"},
	"dns.zones[].ds_owners": {"WDNS-22-000054"},
	"dns.zones[].ds_owners[]": {"WDNS-22-000054"},
	"dns.zones[].is_auto_created": {"WDNS-22-000001", "WDNS-22-000003", "WDNS-22-000007", "WDNS-22-000013", "WDNS-22-000014", "WDNS-22-000015", "WDNS-22-000016", "WDNS-22-000018", "WDNS-22-000019", "WDNS-22-000020", "WDNS-22-000024", "WDNS-22-000025", "WDNS-22-000031", "WDNS-22-000035", "WDNS-22-000036", "WDNS-22-000037", "WDNS-22-000038", "WDNS-22-000039", "WDNS-22-000040", "WDNS-22-000042", "WDNS-22-000043", "WDNS-22-000044", "WDNS-22-000045", "WDNS-22-000047", "WDNS-22-000048", "WDNS-22-000049", "WDNS-22-000050", "WDNS-22-000051", "WDNS-22-000052", "WDNS-22-000053", "WDNS-22-000054", "WDNS-22-000055", "WDNS-22-000056", "WDNS-22-000057", "WDNS-22-000058", "WDNS-22-000059", "WDNS-22-000060", "WDNS-22-000061", "WDNS-22-000062", "WDNS-22-000063", "WDNS-22-000064", "WDNS-22-000065", "WDNS-22-000066", "WDNS-22-000068", "WDNS-22-000069", "WDNS-22-000070", "WDNS-22-000071", "WDNS-22-000072", "WDNS-22-000076", "WDNS-22-000078", "WDNS-22-000080", "WDNS-22-000081", "WDNS-22-000090", "WDNS-22-000107"},
	"dns.zones[].is_ds_integrated": {"WDNS-22-000001", "WDNS-22-000003", "WDNS-22-000007", "WDNS-22-000013", "WDNS-22-000014", "WDNS-22-000015", "WDNS-22-000018", "WDNS-22-000019", "WDNS-22-000020", "WDNS-22-000025", "WDNS-22-000035", "WDNS-22-000036", "WDNS-22-000037", "WDNS-22-000038", "WDNS-22-000039", "WDNS-22-000040", "WDNS-22-000042", "WDNS-22-000043", "WDNS-22-000044", "WDNS-22-000045", "WDNS-22-000047", "WDNS-22-000048", "WDNS-22-000050", "WDNS-22-000051", "WDNS-22-000052", "WDNS-22-000053", "WDNS-22-000054", "WDNS-22-000055", "WDNS-22-000056", "WDNS-22-000057", "WDNS-22-000058", "WDNS-22-000059", "WDNS-22-000060", "WDNS-22-000061", "WDNS-22-000062", "WDNS-22-000063", "WDNS-22-000064", "WDNS-22-000065", "WDNS-22-000066", "WDNS-22-000068", "WDNS-22-000069", "WDNS-22-000070", "WDNS-22-000071", "WDNS-22-000072", "WDNS-22-000078", "WDNS-22-000080", "WDNS-22-000081", "WDNS-22-000090", "WDNS-22-000107"},
	"dns.zones[].name": {"WDNS-22-000001", "WDNS-22-000003", "WDNS-22-000007", "WDNS-22-000013", "WDNS-22-000014", "WDNS-22-000015", "WDNS-22-000016", "WDNS-22-000018", "WDNS-22-000019", "WDNS-22-000020", "WDNS-22-000024", "WDNS-22-000025", "WDNS-22-000031", "WDNS-22-000035", "WDNS-22-000036", "WDNS-22-000037", "WDNS-22-000038", "WDNS-22-000039", "WDNS-22-000040", "WDNS-22-000042", "WDNS-22-000043", "WDNS-22-000044", "WDNS-22-000045", "WDNS-22-000047", "WDNS-22-000048", "WDNS-22-000049", "WDNS-22-000050", "WDNS-22-000051", "WDNS-22-000052", "WDNS-22-000053", "WDNS-22-000054", "WDNS-22-000055", "WDNS-22-000056", "WDNS-22-000057", "WDNS-22-000058", "WDNS-22-000059", "WDNS-22-000060", "WDNS-22-000061", "WDNS-22-000062", "WDNS-22-000063", "WDNS-22-000064", "WDNS-22-000065", "WDNS-22-000066", "WDNS-22-000068", "WDNS-22-000069", "WDNS-22-000070", "WDNS-22-000071", "WDNS-22-000072", "WDNS-22-000076", "WDNS-22-000078", "WDNS-22-000080", "WDNS-22-000081", "WDNS-22-000090", "WDNS-22-000107"},
	"dns.zones[].notify": {"WDNS-22-000068"},
	"dns.zones[].ns_checks": {"WDNS-22-000016"},
	"dns.zones[].ns_soa_serials": {"WDNS-22-000018"},
	"dns.zones[].rr_types": {"WDNS-22-000015", "WDNS-22-000019", "WDNS-22-000052", "WDNS-22-000076"},
	"dns.zones[].rr_types[]": {"WDNS-22-000015", "WDNS-22-000019", "WDNS-22-000052", "WDNS-22-000076"},
	"dns.zones[].rrsig_query_ok": {"WDNS-22-000013", "WDNS-22-000036", "WDNS-22-000038", "WDNS-22-000045", "WDNS-22-000047", "WDNS-22-000048", "WDNS-22-000050", "WDNS-22-000051", "WDNS-22-000057", "WDNS-22-000058", "WDNS-22-000059", "WDNS-22-000060", "WDNS-22-000062", "WDNS-22-000063", "WDNS-22-000069", "WDNS-22-000070", "WDNS-22-000071", "WDNS-22-000072", "WDNS-22-000078", "WDNS-22-000090"},
	"network.adapters[].gateways": {"WDNS-22-000046"},
	"network.adapters[].gateways[]": {"WDNS-22-000046"},
	"network.adapters[].ip_addresses": {"WDNS-22-000046"},
	"network.adapters[].ip_addresses[]": {"WDNS-22-000046"},
	"user_rights.SeDenyInteractiveLogonRight[]": {"WDNS-22-000067"},
	"user_rights.SeDenyNetworkLogonRight[]": {"WDNS-22-000067"},
	"user_rights.SeRemoteInteractiveLogonRight": {"WDNS-22-000067"},
	"user_rights.SeSecurityPrivilege": {"WDNS-22-000006"},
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
		finding_r_wdns_22_000001,
		finding_r_wdns_22_000002,
		finding_r_wdns_22_000003,
		finding_r_wdns_22_000004,
		finding_r_wdns_22_000006,
		finding_r_wdns_22_000007,
		finding_r_wdns_22_000008,
		finding_r_wdns_22_000009,
		finding_r_wdns_22_000010,
		finding_r_wdns_22_000011,
		finding_r_wdns_22_000013,
		finding_r_wdns_22_000014,
		finding_r_wdns_22_000015,
		finding_r_wdns_22_000016,
		finding_r_wdns_22_000017,
		finding_r_wdns_22_000018,
		finding_r_wdns_22_000019,
		finding_r_wdns_22_000020,
		finding_r_wdns_22_000021,
		finding_r_wdns_22_000022,
		finding_r_wdns_22_000024,
		finding_r_wdns_22_000025,
		finding_r_wdns_22_000026,
		finding_r_wdns_22_000027,
		finding_r_wdns_22_000029,
		finding_r_wdns_22_000030,
		finding_r_wdns_22_000031,
		finding_r_wdns_22_000032,
		finding_r_wdns_22_000035,
		finding_r_wdns_22_000036,
		finding_r_wdns_22_000037,
		finding_r_wdns_22_000038,
		finding_r_wdns_22_000039,
		finding_r_wdns_22_000040,
		finding_r_wdns_22_000042,
		finding_r_wdns_22_000043,
		finding_r_wdns_22_000044,
		finding_r_wdns_22_000045,
		finding_r_wdns_22_000046,
		finding_r_wdns_22_000047,
		finding_r_wdns_22_000048,
		finding_r_wdns_22_000049,
		finding_r_wdns_22_000050,
		finding_r_wdns_22_000051,
		finding_r_wdns_22_000052,
		finding_r_wdns_22_000053,
		finding_r_wdns_22_000054,
		finding_r_wdns_22_000055,
		finding_r_wdns_22_000056,
		finding_r_wdns_22_000057,
		finding_r_wdns_22_000058,
		finding_r_wdns_22_000059,
		finding_r_wdns_22_000060,
		finding_r_wdns_22_000061,
		finding_r_wdns_22_000062,
		finding_r_wdns_22_000063,
		finding_r_wdns_22_000064,
		finding_r_wdns_22_000065,
		finding_r_wdns_22_000066,
		finding_r_wdns_22_000067,
		finding_r_wdns_22_000068,
		finding_r_wdns_22_000069,
		finding_r_wdns_22_000070,
		finding_r_wdns_22_000071,
		finding_r_wdns_22_000072,
		finding_r_wdns_22_000073,
		finding_r_wdns_22_000074,
		finding_r_wdns_22_000075,
		finding_r_wdns_22_000076,
		finding_r_wdns_22_000077,
		finding_r_wdns_22_000078,
		finding_r_wdns_22_000079,
		finding_r_wdns_22_000080,
		finding_r_wdns_22_000081,
		finding_r_wdns_22_000090,
		finding_r_wdns_22_000092,
		finding_r_wdns_22_000107,
		finding_r_wdns_22_000115,
		finding_r_wdns_22_000119,
		finding_r_wdns_22_000120,
	]
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
