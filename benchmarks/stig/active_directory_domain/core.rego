# METADATA
# title: "DISA STIG — Active Directory Domain Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_active_directory_domain
#   source: disa
#   domains: [windows, identity]
#   coverage:
#     checks: 36
#     cited: 36
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.active_directory_domain.core

# DISA STIG — Active Directory Domain Security Technical Implementation Guide
# V3R8 | Release: 8 Benchmark Date: 30 Sep 2026
# 36 rules — every rule in the catalog (5 CAT I): 16 machine-checked,
# 2 machine-checked plus an attestation, 18 attestation-only (DISA's check is a
# documentation review or human judgment); 11 carry the check's Not Applicable clause.
# IDs/severities/titles verified against the DISA XCCDF on 2026-12-05
# (tools/stig_generators/gen_windows_services.py; regenerate, don't hand-edit).
# FAIL-CLOSED: a rule whose evidence is absent is Open with detail
# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until
# input.attest.<key> is true; Not_Applicable only on an explicit fact. Input contract:
#   Active Directory Domain input contract (one evaluation per domain, on a domain controller of that domain;
#   facts from microsoft.ad modules / the ActiveDirectory PowerShell module via ansible.windows.win_powershell):
#     input.ad.domain                 : Get-ADDomain {dns_root, domain_mode ("Windows2016Domain"),
#                                       expire_ntlm_secrets_on_smart_card (bool, msDS-ExpirePasswordsOnSmartCardOnlyAccounts)}
#     input.ad.forest_domains         : Get-ADForest .Domains (DNS names of every domain in this forest)
#     input.ad.groups[<group name>]   : recursive members of the group (Get-ADGroupMember -Recursive, users and computers;
#                                       the Pre-Windows 2000 Compatible Access entry is the DIRECT membership including
#                                       foreign security principals) -> [{name, sam_account_name, sid, object_class,
#                                       domain (DNS name of the member's domain), account_not_delegated (bool)}]
#                                       Required groups: Enterprise Admins, Domain Admins, Schema Admins, Administrators,
#                                       Account Operators, Backup Operators, Server Operators, Print Operators, Protected Users,
#                                       Pre-Windows 2000 Compatible Access, Incoming Forest Trust Builders,
#                                       Group Policy Creator Owners, and every designated group named below
#     input.ad.designations           : organization data the checks compare against
#         .member_server_admin_groups  : names of the domain member server administrator groups
#         .workstation_admin_groups    : names of the domain workstation administrator groups
#         .service_accounts            : sAMAccountNames of service (non-personnel) accounts
#         .availability_exclusion      : at most one sAMAccountName left out of Protected Users for Kerberos availability ([] for none)
#         .documented_members          : {"Incoming Forest Trust Builders": [sam...], "Group Policy Creator Owners": [sam...]}
#                                        the members documented as necessary with the ISSO
#         .same_org_forest_domains     : DNS names of outside domains maintained by the same organization / same policies
#         .public_facing_servers_present : bool
#         .dcs_span_enclaves           : bool, domain controllers are located in more than one enclave
#         .vpn_used_between_enclaves   : bool
#         .availability_categorization : "low" | "moderate" | "high" (RMF availability of the domain)
#     input.ad.computers_without_laps  : Get-ADComputer -Filter * -Properties msLAPS-EncryptedPassword (or msLAPS-Password)
#                                       where the attribute is null -> [{name, enabled}]
#     input.ad.unconstrained_delegation_computers : Get-ADComputer -Filter {(TrustedForDelegation -eq $True) -and
#                                       (PrimaryGroupID -eq 515)} -> [{name}]
#     input.ad.trusts                 : Get-ADTrust -Filter * plus netdom output -> [{name, trust_type ("External"|"Forest"|
#                                       "Realm"|...), direction ("Inbound"|"Outbound"|"BiDirectional"),
#                                       selective_authentication (bool), sid_filtering_enabled (bool: netdom /quarantine
#                                       reports "SID filtering is enabled for this trust"), sid_history_disabled (bool:
#                                       netdom /enablesidhistory reports "SID history is disabled for this trust"; forest trusts)}]
#     input.ad.domain_controllers     : Get-ADDomainController -Filter * -> [{name, is_read_only}]
#     input.ad.sites                  : Get-ADReplicationSite -Filter * -> [{name}]
#     input.ad.site_links             : Get-ADReplicationSiteLink -Filter * (IP transport) -> [{name, replication_frequency_minutes,
#                                       replication_available_daily (bool: the ReplicationSchedule allows replication at least daily)}]
#     input.ad.host_is_domain_controller : bool
#     input.audit_policy[<subcategory>] : auditpol /get /category:* setting ("Success and Failure", "Success", "Failure", "No Auditing")
#     input.collection_status.<query> : "ok" when a list query ran to completion (computers_without_laps,
#                                       unconstrained_delegation, trusts, domain_controllers, sites)
#     input.attest.<key>              : organizational attestations (see each rule)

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

# ── domain helpers ─────────────────────────────────────────────────────────────────────────────
_mode_rank := {
	"Windows2000Domain": 0, "Windows2003InterimDomain": 1, "Windows2003Domain": 2, "Windows2008Domain": 3,
	"Windows2008R2Domain": 4, "Windows2012Domain": 5, "Windows2012R2Domain": 6, "Windows2016Domain": 7,
	"Windows2025Domain": 10,
}

_dfl := _mode_rank[input.ad.domain.domain_mode]

# the object classes of a personnel user account: user, and inetOrgPerson, a subclass of user ([MS-ADSC]); AD.0017
# (Protected Users) is about these only, service accounts excluded
_user_classes := {"user", "inetOrgPerson"}

# every account a privileged group can hold besides computers (AD.0018) and foreign principals: the user classes and the
# managed service accounts. AD.0001-AD.0005 judge "accounts" and "all privileged accounts", so a gMSA counts. A member
# of any other class is evidence that cannot be read (the object_class enumeration in the evidence guard)
_account_classes := _user_classes | {"msDS-ManagedServiceAccount", "msDS-GroupManagedServiceAccount", "msDS-DelegatedManagedServiceAccount"}

# account SIDs in a group (recursive membership as collected); undefined when the group was not collected
_user_sids(g) := {m.sid | some m in input.ad.groups[g]; m.object_class in _account_classes} if is_array(input.ad.groups[g])

_all_sids(g) := {m.sid | some m in input.ad.groups[g]} if is_array(input.ad.groups[g])

# union of the user SIDs of several groups; undefined when any of them was not collected
_users_of(gs) := u if {
	every g in gs {
		is_array(input.ad.groups[g])
	}
	u := {s | some g in gs; some s in _user_sids(g)}
}

# every group named in the designations is collected (a designated group without membership data proves nothing)
_designated_collected if {
	every g in array.concat(input.ad.designations.member_server_admin_groups, input.ad.designations.workstation_admin_groups) {
		is_array(input.ad.groups[g])
	}
}

_srv_groups := {g | some g in input.ad.designations.member_server_admin_groups}

_wks_groups := {g | some g in input.ad.designations.workstation_admin_groups}

_srv_wks_groups := _srv_groups | _wks_groups

# accounts no member of group set A may also hold (by SID)
_disjoint(a, b) if count(a & b) == 0

# privileged groups (built-in administrative groups and the designated administrator groups)
_privileged_groups := ({
	"Enterprise Admins", "Domain Admins", "Schema Admins", "Administrators", "Account Operators",
	"Backup Operators", "Server Operators", "Print Operators",
} | _srv_groups) | _wks_groups

_privileged_members := [m | some g in _privileged_groups; some m in input.ad.groups[g]; m.object_class in _account_classes]

_protected_scope := {"Enterprise Admins", "Domain Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators"}

_protected_sids := _all_sids("Protected Users")

# personnel accounts of the local domain in the Protected Users scope groups, minus service accounts and the
# (at most one) availability exclusion
_needs_protected := {m.sid |
	some g in _protected_scope
	some m in input.ad.groups[g]
	m.object_class in _user_classes
	lower(m.domain) == lower(input.ad.domain.dns_root)
	not lower(m.sam_account_name) in {lower(s) | some s in input.ad.designations.service_accounts}
	not lower(m.sam_account_name) in {lower(s) | some s in input.ad.designations.availability_exclusion}
}

_outgoing(t) if t.direction in {"Outbound", "BiDirectional"}

_trust_sid_ok(t) if not _outgoing(t)

_trust_sid_ok(t) if {
	_outgoing(t)
	t.trust_type != "Forest"
	t.sid_filtering_enabled == true
}

_trust_sid_ok(t) if {
	_outgoing(t)
	t.trust_type == "Forest"
	t.sid_filtering_enabled == true
	t.sid_history_disabled == true
}

_selective_ok(t) if not _outgoing(t)

_selective_ok(t) if t.trust_type != "Forest"

_selective_ok(t) if {
	_outgoing(t)
	t.trust_type == "Forest"
	t.selective_authentication == true
}

_outside_ok(m) if lower(m.domain) in {lower(d) | some d in input.ad.forest_domains}

_outside_ok(m) if lower(m.domain) in {lower(d) | some d in input.ad.designations.same_org_forest_domains}

_documented(g) if {
	is_array(input.ad.groups[g])
	docs := {lower(s) | some s in input.ad.designations.documented_members[g]}
	every m in input.ad.groups[g] {
		lower(m.sam_account_name) in docs
	}
}

_site_link_ok(l) if {
	n := _num(l.replication_frequency_minutes)
	n > 0
	n <= 1440
	l.replication_available_daily == true
}

# AD.0001 | V-243466 | CAT I | machine
missing_r_ad_0001 := [concat(".", p) | some p in [["ad", "groups"], ["ad", "designations", "workstation_admin_groups"], ["ad", "designations", "member_server_admin_groups"]]; not _collected(p)]

default r_ad_0001 := false

r_ad_0001 if {
	count(missing_r_ad_0001) == 0
	_designated_collected
	ea := _user_sids("Enterprise Admins")
	others := _users_of({"Domain Admins", "Schema Admins", "Backup Operators", "Server Operators"} | _srv_wks_groups)
	_disjoint(ea, others)
}

default na_r_ad_0001 := false

status_r_ad_0001 := "Not_Applicable" if na_r_ad_0001

status_r_ad_0001 := "Not_a_Finding" if {
	not na_r_ad_0001
	r_ad_0001
}

status_r_ad_0001 := "Open" if {
	not na_r_ad_0001
	not r_ad_0001
}

detail_r_ad_0001 := "AD.0001: Not_Applicable — " if na_r_ad_0001

detail_r_ad_0001 := "AD.0001: Not_a_Finding" if {
	not na_r_ad_0001
	r_ad_0001
}

detail_r_ad_0001 := sprintf("%s: evidence missing — %s not collected", ["AD.0001", concat(", ", missing_r_ad_0001)]) if {
	not na_r_ad_0001
	count(missing_r_ad_0001) > 0
}

detail_r_ad_0001 := "AD.0001: check failed — no Enterprise Admins account may also be a member of Domain Admins, Schema Admins, Backup Operators, Server Operators or a designated member server or workstation administrator group" if {
	not na_r_ad_0001
	count(missing_r_ad_0001) == 0
	not r_ad_0001
}

finding_r_ad_0001 := {
	"vuln_id": "V-243466",
	"stig_id": "AD.0001",
	"severity": "CAT I",
	"rule_title": "Membership to the Enterprise Admins group must be restricted to accounts used only to manage the Active Directory Forest.",
	"check_type": "machine",
	"status": status_r_ad_0001,
	"detail": detail_r_ad_0001,
}

# AD.0002 | V-243467 | CAT I | machine
missing_r_ad_0002 := [concat(".", p) | some p in [["ad", "groups"], ["ad", "designations", "member_server_admin_groups"], ["ad", "designations", "workstation_admin_groups"]]; not _collected(p)]

default r_ad_0002 := false

r_ad_0002 if {
	count(missing_r_ad_0002) == 0
	_designated_collected
	da := _user_sids("Domain Admins")
	others := _users_of({"Enterprise Admins"} | _srv_wks_groups)
	_disjoint(da, others)
}

default na_r_ad_0002 := false

status_r_ad_0002 := "Not_Applicable" if na_r_ad_0002

status_r_ad_0002 := "Not_a_Finding" if {
	not na_r_ad_0002
	r_ad_0002
}

status_r_ad_0002 := "Open" if {
	not na_r_ad_0002
	not r_ad_0002
}

detail_r_ad_0002 := "AD.0002: Not_Applicable — " if na_r_ad_0002

detail_r_ad_0002 := "AD.0002: Not_a_Finding" if {
	not na_r_ad_0002
	r_ad_0002
}

detail_r_ad_0002 := sprintf("%s: evidence missing — %s not collected", ["AD.0002", concat(", ", missing_r_ad_0002)]) if {
	not na_r_ad_0002
	count(missing_r_ad_0002) > 0
}

detail_r_ad_0002 := "AD.0002: check failed — no Domain Admins account may also be a member of Enterprise Admins or a designated member server or workstation administrator group" if {
	not na_r_ad_0002
	count(missing_r_ad_0002) == 0
	not r_ad_0002
}

finding_r_ad_0002 := {
	"vuln_id": "V-243467",
	"stig_id": "AD.0002",
	"severity": "CAT I",
	"rule_title": "Membership to the Domain Admins group must be restricted to accounts used only to manage the Active Directory domain and domain controllers.",
	"check_type": "machine",
	"status": status_r_ad_0002,
	"detail": detail_r_ad_0002,
}

# AD.0003 | V-243468 | CAT II | machine
missing_r_ad_0003 := [concat(".", p) | some p in [["ad", "groups"], ["ad", "designations", "member_server_admin_groups"], ["ad", "designations", "workstation_admin_groups"]]; not _collected(p)]

default r_ad_0003 := false

r_ad_0003 if {
	count(missing_r_ad_0003) == 0
	_designated_collected
	count(_srv_groups) > 0
	srv := _users_of(_srv_groups)
	others := _users_of({"Enterprise Admins", "Domain Admins"} | _wks_groups)
	_disjoint(srv, others)
}

default na_r_ad_0003 := false

status_r_ad_0003 := "Not_Applicable" if na_r_ad_0003

status_r_ad_0003 := "Not_a_Finding" if {
	not na_r_ad_0003
	r_ad_0003
}

status_r_ad_0003 := "Open" if {
	not na_r_ad_0003
	not r_ad_0003
}

detail_r_ad_0003 := "AD.0003: Not_Applicable — " if na_r_ad_0003

detail_r_ad_0003 := "AD.0003: Not_a_Finding" if {
	not na_r_ad_0003
	r_ad_0003
}

detail_r_ad_0003 := sprintf("%s: evidence missing — %s not collected", ["AD.0003", concat(", ", missing_r_ad_0003)]) if {
	not na_r_ad_0003
	count(missing_r_ad_0003) > 0
}

detail_r_ad_0003 := "AD.0003: check failed — member server administrator groups must be designated, and no member of one may also be in Enterprise Admins, Domain Admins or a workstation administrator group" if {
	not na_r_ad_0003
	count(missing_r_ad_0003) == 0
	not r_ad_0003
}

finding_r_ad_0003 := {
	"vuln_id": "V-243468",
	"stig_id": "AD.0003",
	"severity": "CAT II",
	"rule_title": "Administrators must have separate accounts specifically for managing domain member servers.",
	"check_type": "machine",
	"status": status_r_ad_0003,
	"detail": detail_r_ad_0003,
}

# AD.0004 | V-243469 | CAT II | machine
missing_r_ad_0004 := [concat(".", p) | some p in [["ad", "groups"], ["ad", "designations", "workstation_admin_groups"], ["ad", "designations", "member_server_admin_groups"]]; not _collected(p)]

default r_ad_0004 := false

r_ad_0004 if {
	count(missing_r_ad_0004) == 0
	_designated_collected
	count(_wks_groups) > 0
	wks := _users_of(_wks_groups)
	others := _users_of({"Enterprise Admins", "Domain Admins"} | _srv_groups)
	_disjoint(wks, others)
}

default na_r_ad_0004 := false

status_r_ad_0004 := "Not_Applicable" if na_r_ad_0004

status_r_ad_0004 := "Not_a_Finding" if {
	not na_r_ad_0004
	r_ad_0004
}

status_r_ad_0004 := "Open" if {
	not na_r_ad_0004
	not r_ad_0004
}

detail_r_ad_0004 := "AD.0004: Not_Applicable — " if na_r_ad_0004

detail_r_ad_0004 := "AD.0004: Not_a_Finding" if {
	not na_r_ad_0004
	r_ad_0004
}

detail_r_ad_0004 := sprintf("%s: evidence missing — %s not collected", ["AD.0004", concat(", ", missing_r_ad_0004)]) if {
	not na_r_ad_0004
	count(missing_r_ad_0004) > 0
}

detail_r_ad_0004 := "AD.0004: check failed — workstation administrator groups must be designated, and no member of one may also be in Enterprise Admins, Domain Admins or a member server administrator group" if {
	not na_r_ad_0004
	count(missing_r_ad_0004) == 0
	not r_ad_0004
}

finding_r_ad_0004 := {
	"vuln_id": "V-243469",
	"stig_id": "AD.0004",
	"severity": "CAT II",
	"rule_title": "Administrators must have separate accounts specifically for managing domain workstations.",
	"check_type": "machine",
	"status": status_r_ad_0004,
	"detail": detail_r_ad_0004,
}

# AD.0005 | V-243470 | CAT I | machine
missing_r_ad_0005 := [concat(".", p) | some p in [["ad", "groups"], ["ad", "designations", "member_server_admin_groups"], ["ad", "designations", "workstation_admin_groups"]]; not _collected(p)]

default r_ad_0005 := false

r_ad_0005 if {
	count(missing_r_ad_0005) == 0
	_designated_collected
	every g in _privileged_groups {
		is_array(input.ad.groups[g])
	}
	every m in _privileged_members {
		m.account_not_delegated == true
	}
}

default na_r_ad_0005 := false

status_r_ad_0005 := "Not_Applicable" if na_r_ad_0005

status_r_ad_0005 := "Not_a_Finding" if {
	not na_r_ad_0005
	r_ad_0005
}

status_r_ad_0005 := "Open" if {
	not na_r_ad_0005
	not r_ad_0005
}

detail_r_ad_0005 := "AD.0005: Not_Applicable — " if na_r_ad_0005

detail_r_ad_0005 := "AD.0005: Not_a_Finding" if {
	not na_r_ad_0005
	r_ad_0005
}

detail_r_ad_0005 := sprintf("%s: evidence missing — %s not collected", ["AD.0005", concat(", ", missing_r_ad_0005)]) if {
	not na_r_ad_0005
	count(missing_r_ad_0005) > 0
}

detail_r_ad_0005 := "AD.0005: check failed — \"Account is sensitive and cannot be delegated\" must be set on every privileged account" if {
	not na_r_ad_0005
	count(missing_r_ad_0005) == 0
	not r_ad_0005
}

finding_r_ad_0005 := {
	"vuln_id": "V-243470",
	"stig_id": "AD.0005",
	"severity": "CAT I",
	"rule_title": "Delegation of privileged accounts must be prohibited.",
	"check_type": "machine",
	"status": status_r_ad_0005,
	"detail": detail_r_ad_0005,
}

# AD.0008 | V-243471 | CAT II | machine+attestation
missing_r_ad_0008 := [concat(".", p) | some p in [["ad", "computers_without_laps"], ["collection_status", "computers_without_laps"]]; not _collected(p)]

default r_ad_0008 := false

r_ad_0008 if {
	count(missing_r_ad_0008) == 0
	is_array(input.ad.computers_without_laps)
	input.collection_status.computers_without_laps == "ok"
	count([c | some c in input.ad.computers_without_laps; not c.enabled == false]) == 0
}

r_ad_0008 if {
	count(missing_r_ad_0008) == 0
	input.attest.local_admin_passwords_unique_other_process == true
}

default na_r_ad_0008 := false

status_r_ad_0008 := "Not_Applicable" if na_r_ad_0008

status_r_ad_0008 := "Not_a_Finding" if {
	not na_r_ad_0008
	r_ad_0008
}

status_r_ad_0008 := "Open" if {
	not na_r_ad_0008
	not r_ad_0008
}

detail_r_ad_0008 := "AD.0008: Not_Applicable — " if na_r_ad_0008

detail_r_ad_0008 := "AD.0008: Not_a_Finding" if {
	not na_r_ad_0008
	r_ad_0008
}

detail_r_ad_0008 := sprintf("%s: evidence missing — %s not collected", ["AD.0008", concat(", ", missing_r_ad_0008)]) if {
	not na_r_ad_0008
	count(missing_r_ad_0008) > 0
}

detail_r_ad_0008 := "AD.0008: check failed — every active computer must have a LAPS-managed local administrator password (no enabled computer without msLAPS-EncryptedPassword / msLAPS-Password) (or input.attest.local_admin_passwords_unique_other_process: every listed active system is managed by another AO-approved process that keeps local administrator passwords unique)" if {
	not na_r_ad_0008
	count(missing_r_ad_0008) == 0
	not r_ad_0008
}

finding_r_ad_0008 := {
	"vuln_id": "V-243471",
	"stig_id": "AD.0008",
	"severity": "CAT II",
	"rule_title": "Local administrator accounts on domain systems must not share the same password.",
	"check_type": "machine+attestation",
	"status": status_r_ad_0008,
	"detail": detail_r_ad_0008,
}

# AD.0009 | V-243472 | CAT II | attestation
missing_r_ad_0009 := []

default r_ad_0009 := false

r_ad_0009 if {
	count(missing_r_ad_0009) == 0
	input.attest.ea_da_separate_smart_cards == true
}

default na_r_ad_0009 := false

status_r_ad_0009 := "Not_Applicable" if na_r_ad_0009

status_r_ad_0009 := "Not_a_Finding" if {
	not na_r_ad_0009
	r_ad_0009
}

status_r_ad_0009 := "Open" if {
	not na_r_ad_0009
	not r_ad_0009
}

detail_r_ad_0009 := "AD.0009: Not_Applicable — " if na_r_ad_0009

detail_r_ad_0009 := "AD.0009: Not_a_Finding" if {
	not na_r_ad_0009
	r_ad_0009
}

detail_r_ad_0009 := sprintf("%s: evidence missing — %s not collected", ["AD.0009", concat(", ", missing_r_ad_0009)]) if {
	not na_r_ad_0009
	count(missing_r_ad_0009) > 0
}

detail_r_ad_0009 := "AD.0009: not attested — input.attest.ea_da_separate_smart_cards must be true (EA and DA accounts use smart cards separate from those of any other account)" if {
	not na_r_ad_0009
	count(missing_r_ad_0009) == 0
	not r_ad_0009
}

finding_r_ad_0009 := {
	"vuln_id": "V-243472",
	"stig_id": "AD.0009",
	"severity": "CAT II",
	"rule_title": "Separate smart cards must be used for Enterprise Admin (EA) and Domain Admin (DA) accounts from smart cards used for other accounts.",
	"check_type": "attestation",
	"status": status_r_ad_0009,
	"detail": detail_r_ad_0009,
}

# AD.0013 | V-243473 | CAT II | attestation
missing_r_ad_0013 := [concat(".", p) | some p in [["ad", "designations", "public_facing_servers_present"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_ad_0013 := [concat(".", p) | some p in [["ad", "designations", "public_facing_servers_present"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_ad_0013 if {
	count([p | some p in [["ad", "designations", "public_facing_servers_present"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_ad_0013) == 0
}

default r_ad_0013 := false

r_ad_0013 if {
	count(missing_r_ad_0013) == 0
	count(untyped_r_ad_0013) == 0
	input.attest.public_facing_servers_separate_admin_accounts == true
}

default na_r_ad_0013 := false

na_r_ad_0013 if {
	selectors_ok_r_ad_0013
	input.ad.designations.public_facing_servers_present == false
}

status_r_ad_0013 := "Not_Applicable" if na_r_ad_0013

status_r_ad_0013 := "Not_a_Finding" if {
	not na_r_ad_0013
	r_ad_0013
}

status_r_ad_0013 := "Open" if {
	not na_r_ad_0013
	not r_ad_0013
}

detail_r_ad_0013 := "AD.0013: Not_Applicable — the domain has no public facing servers" if na_r_ad_0013

detail_r_ad_0013 := "AD.0013: Not_a_Finding" if {
	not na_r_ad_0013
	r_ad_0013
}

detail_r_ad_0013 := sprintf("%s: evidence missing — %s not collected", ["AD.0013", concat(", ", missing_r_ad_0013)]) if {
	not na_r_ad_0013
	count(missing_r_ad_0013) > 0
}

detail_r_ad_0013 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["AD.0013", concat(", ", untyped_r_ad_0013)]) if {
	not na_r_ad_0013
	count(missing_r_ad_0013) == 0
	count(untyped_r_ad_0013) > 0
}

detail_r_ad_0013 := "AD.0013: not attested — input.attest.public_facing_servers_separate_admin_accounts must be true (no domain account or group used to manage internal servers is in the local Administrators group of a public facing server)" if {
	not na_r_ad_0013
	count(missing_r_ad_0013) == 0
	count(untyped_r_ad_0013) == 0
	not r_ad_0013
}

finding_r_ad_0013 := {
	"vuln_id": "V-243473",
	"stig_id": "AD.0013",
	"severity": "CAT II",
	"rule_title": "Separate domain accounts must be used to manage public facing servers from any domain accounts used to manage internal servers.",
	"check_type": "attestation",
	"status": status_r_ad_0013,
	"detail": detail_r_ad_0013,
}

# AD.0015 | V-243475 | CAT II | attestation
missing_r_ad_0015 := []

default r_ad_0015 := false

r_ad_0015 if {
	count(missing_r_ad_0015) == 0
	input.attest.dc_internet_access_blocked == true
}

default na_r_ad_0015 := false

status_r_ad_0015 := "Not_Applicable" if na_r_ad_0015

status_r_ad_0015 := "Not_a_Finding" if {
	not na_r_ad_0015
	r_ad_0015
}

status_r_ad_0015 := "Open" if {
	not na_r_ad_0015
	not r_ad_0015
}

detail_r_ad_0015 := "AD.0015: Not_Applicable — " if na_r_ad_0015

detail_r_ad_0015 := "AD.0015: Not_a_Finding" if {
	not na_r_ad_0015
	r_ad_0015
}

detail_r_ad_0015 := sprintf("%s: evidence missing — %s not collected", ["AD.0015", concat(", ", missing_r_ad_0015)]) if {
	not na_r_ad_0015
	count(missing_r_ad_0015) > 0
}

detail_r_ad_0015 := "AD.0015: not attested — input.attest.dc_internet_access_blocked must be true (domain controllers are blocked from Internet access; any critical exception is documented and approved)" if {
	not na_r_ad_0015
	count(missing_r_ad_0015) == 0
	not r_ad_0015
}

finding_r_ad_0015 := {
	"vuln_id": "V-243475",
	"stig_id": "AD.0015",
	"severity": "CAT II",
	"rule_title": "Domain controllers must be blocked from Internet access.",
	"check_type": "attestation",
	"status": status_r_ad_0015,
	"detail": detail_r_ad_0015,
}

# AD.0016 | V-243476 | CAT II | machine+attestation
missing_r_ad_0016 := [concat(".", p) | some p in [["ad", "domain", "domain_mode"]]; not _collected(p)]

default r_ad_0016 := false

r_ad_0016 if {
	count(missing_r_ad_0016) == 0
	is_number(_dfl)
	_dfl >= 7
	input.ad.domain.expire_ntlm_secrets_on_smart_card == true
}

r_ad_0016 if {
	count(missing_r_ad_0016) == 0
	is_number(_dfl)
	_dfl < 7
	input.attest.smartcard_nt_hash_rotated_60_days == true
}

default na_r_ad_0016 := false

status_r_ad_0016 := "Not_Applicable" if na_r_ad_0016

status_r_ad_0016 := "Not_a_Finding" if {
	not na_r_ad_0016
	r_ad_0016
}

status_r_ad_0016 := "Open" if {
	not na_r_ad_0016
	not r_ad_0016
}

detail_r_ad_0016 := "AD.0016: Not_Applicable — " if na_r_ad_0016

detail_r_ad_0016 := "AD.0016: Not_a_Finding" if {
	not na_r_ad_0016
	r_ad_0016
}

detail_r_ad_0016 := sprintf("%s: evidence missing — %s not collected", ["AD.0016", concat(", ", missing_r_ad_0016)]) if {
	not na_r_ad_0016
	count(missing_r_ad_0016) > 0
}

detail_r_ad_0016 := "AD.0016: check failed — at domain functional level Windows Server 2016 or higher \"Enable rolling of expiring NTLM secrets\" (msDS-ExpirePasswordsOnSmartCardOnlyAccounts) must be on; below it, input.attest.smartcard_nt_hash_rotated_60_days" if {
	not na_r_ad_0016
	count(missing_r_ad_0016) == 0
	not r_ad_0016
}

finding_r_ad_0016 := {
	"vuln_id": "V-243476",
	"stig_id": "AD.0016",
	"severity": "CAT II",
	"rule_title": "All accounts, privileged and unprivileged, that require smart cards must have the underlying NT hash rotated at least every 60 days.",
	"check_type": "machine+attestation",
	"status": status_r_ad_0016,
	"detail": detail_r_ad_0016,
}

# AD.0017 | V-243477 | CAT II | machine
missing_r_ad_0017 := [concat(".", p) | some p in [["ad", "groups"], ["ad", "domain", "dns_root"], ["ad", "domain", "domain_mode"], ["ad", "designations", "service_accounts"], ["ad", "designations", "availability_exclusion"]]; not _collected(p)]

default r_ad_0017 := false

r_ad_0017 if {
	count(missing_r_ad_0017) == 0
	every g in _protected_scope | {"Protected Users"} {
		is_array(input.ad.groups[g])
	}
	count(input.ad.designations.availability_exclusion) <= 1
	every s in _needs_protected {
		s in _protected_sids
	}
}

default na_r_ad_0017 := false

na_r_ad_0017 if {
	is_number(_dfl)
	_dfl < 6
}

status_r_ad_0017 := "Not_Applicable" if na_r_ad_0017

status_r_ad_0017 := "Not_a_Finding" if {
	not na_r_ad_0017
	r_ad_0017
}

status_r_ad_0017 := "Open" if {
	not na_r_ad_0017
	not r_ad_0017
}

detail_r_ad_0017 := "AD.0017: Not_Applicable — domain functional level is below Windows Server 2012 R2" if na_r_ad_0017

detail_r_ad_0017 := "AD.0017: Not_a_Finding" if {
	not na_r_ad_0017
	r_ad_0017
}

detail_r_ad_0017 := sprintf("%s: evidence missing — %s not collected", ["AD.0017", concat(", ", missing_r_ad_0017)]) if {
	not na_r_ad_0017
	count(missing_r_ad_0017) > 0
}

detail_r_ad_0017 := "AD.0017: check failed — every personnel account of the local domain in Enterprise Admins, Domain Admins, Schema Admins, Administrators, Account Operators or Backup Operators must be in Protected Users (one availability account may be excluded)" if {
	not na_r_ad_0017
	count(missing_r_ad_0017) == 0
	not r_ad_0017
}

finding_r_ad_0017 := {
	"vuln_id": "V-243477",
	"stig_id": "AD.0017",
	"severity": "CAT II",
	"rule_title": "User accounts with domain level administrative privileges must be members of the Protected Users group in domains with a domain functional level of Windows 2012 R2 or higher.",
	"check_type": "machine",
	"status": status_r_ad_0017,
	"detail": detail_r_ad_0017,
}

# AD.0018 | V-243478 | CAT II | machine
missing_r_ad_0018 := [concat(".", p) | some p in [["ad", "unconstrained_delegation_computers"], ["collection_status", "unconstrained_delegation"]]; not _collected(p)]

default r_ad_0018 := false

r_ad_0018 if {
	count(missing_r_ad_0018) == 0
	is_array(input.ad.unconstrained_delegation_computers)
	input.collection_status.unconstrained_delegation == "ok"
	count(input.ad.unconstrained_delegation_computers) == 0
}

default na_r_ad_0018 := false

status_r_ad_0018 := "Not_Applicable" if na_r_ad_0018

status_r_ad_0018 := "Not_a_Finding" if {
	not na_r_ad_0018
	r_ad_0018
}

status_r_ad_0018 := "Open" if {
	not na_r_ad_0018
	not r_ad_0018
}

detail_r_ad_0018 := "AD.0018: Not_Applicable — " if na_r_ad_0018

detail_r_ad_0018 := "AD.0018: Not_a_Finding" if {
	not na_r_ad_0018
	r_ad_0018
}

detail_r_ad_0018 := sprintf("%s: evidence missing — %s not collected", ["AD.0018", concat(", ", missing_r_ad_0018)]) if {
	not na_r_ad_0018
	count(missing_r_ad_0018) > 0
}

detail_r_ad_0018 := "AD.0018: check failed — no domain computer (PrimaryGroupID 515, excluding DCs) may be trusted for unconstrained delegation" if {
	not na_r_ad_0018
	count(missing_r_ad_0018) == 0
	not r_ad_0018
}

finding_r_ad_0018 := {
	"vuln_id": "V-243478",
	"stig_id": "AD.0018",
	"severity": "CAT II",
	"rule_title": "Domain-joined systems (excluding domain controllers) must not be configured for unconstrained delegation.",
	"check_type": "machine",
	"status": status_r_ad_0018,
	"detail": detail_r_ad_0018,
}

# AD.0151 | V-243479 | CAT II | attestation
missing_r_ad_0151 := []

default r_ad_0151 := false

r_ad_0151 if {
	count(missing_r_ad_0151) == 0
	input.attest.dsrm_passwords_changed_annually == true
}

default na_r_ad_0151 := false

status_r_ad_0151 := "Not_Applicable" if na_r_ad_0151

status_r_ad_0151 := "Not_a_Finding" if {
	not na_r_ad_0151
	r_ad_0151
}

status_r_ad_0151 := "Open" if {
	not na_r_ad_0151
	not r_ad_0151
}

detail_r_ad_0151 := "AD.0151: Not_Applicable — " if na_r_ad_0151

detail_r_ad_0151 := "AD.0151: Not_a_Finding" if {
	not na_r_ad_0151
	r_ad_0151
}

detail_r_ad_0151 := sprintf("%s: evidence missing — %s not collected", ["AD.0151", concat(", ", missing_r_ad_0151)]) if {
	not na_r_ad_0151
	count(missing_r_ad_0151) > 0
}

detail_r_ad_0151 := "AD.0151: not attested — input.attest.dsrm_passwords_changed_annually must be true (the DSRM password of every DC was changed within the last year (event 4794 or site process review))" if {
	not na_r_ad_0151
	count(missing_r_ad_0151) == 0
	not r_ad_0151
}

finding_r_ad_0151 := {
	"vuln_id": "V-243479",
	"stig_id": "AD.0151",
	"severity": "CAT II",
	"rule_title": "The Directory Service Restore Mode (DSRM) passwords must be changed on each Domain Controller (DC) at least annually.",
	"check_type": "attestation",
	"status": status_r_ad_0151,
	"detail": detail_r_ad_0151,
}

# AD.0160 | V-243480 | CAT II | machine
missing_r_ad_0160 := [concat(".", p) | some p in [["ad", "domain", "domain_mode"]]; not _collected(p)]

default r_ad_0160 := false

r_ad_0160 if {
	count(missing_r_ad_0160) == 0
	is_number(_dfl)
	_dfl >= 7
}

default na_r_ad_0160 := false

status_r_ad_0160 := "Not_Applicable" if na_r_ad_0160

status_r_ad_0160 := "Not_a_Finding" if {
	not na_r_ad_0160
	r_ad_0160
}

status_r_ad_0160 := "Open" if {
	not na_r_ad_0160
	not r_ad_0160
}

detail_r_ad_0160 := "AD.0160: Not_Applicable — " if na_r_ad_0160

detail_r_ad_0160 := "AD.0160: Not_a_Finding" if {
	not na_r_ad_0160
	r_ad_0160
}

detail_r_ad_0160 := sprintf("%s: evidence missing — %s not collected", ["AD.0160", concat(", ", missing_r_ad_0160)]) if {
	not na_r_ad_0160
	count(missing_r_ad_0160) > 0
}

detail_r_ad_0160 := "AD.0160: check failed — domain functional level must be Windows Server 2016 or higher" if {
	not na_r_ad_0160
	count(missing_r_ad_0160) == 0
	not r_ad_0160
}

finding_r_ad_0160 := {
	"vuln_id": "V-243480",
	"stig_id": "AD.0160",
	"severity": "CAT II",
	"rule_title": "The domain functional level must be at a Windows Server version still supported by Microsoft.",
	"check_type": "machine",
	"status": status_r_ad_0160,
	"detail": detail_r_ad_0160,
}

# AD.0170 | V-243481 | CAT II | attestation
missing_r_ad_0170 := []

default r_ad_0170 := false

r_ad_0170 if {
	count(missing_r_ad_0170) == 0
	input.attest.trusts_need_to_know_documented == true
}

default na_r_ad_0170 := false

status_r_ad_0170 := "Not_Applicable" if na_r_ad_0170

status_r_ad_0170 := "Not_a_Finding" if {
	not na_r_ad_0170
	r_ad_0170
}

status_r_ad_0170 := "Open" if {
	not na_r_ad_0170
	not r_ad_0170
}

detail_r_ad_0170 := "AD.0170: Not_Applicable — " if na_r_ad_0170

detail_r_ad_0170 := "AD.0170: Not_a_Finding" if {
	not na_r_ad_0170
	r_ad_0170
}

detail_r_ad_0170 := sprintf("%s: evidence missing — %s not collected", ["AD.0170", concat(", ", missing_r_ad_0170)]) if {
	not na_r_ad_0170
	count(missing_r_ad_0170) > 0
}

detail_r_ad_0170 := "AD.0170: not attested — input.attest.trusts_need_to_know_documented must be true (the documentation of every approved trust justifies its need-to-know basis)" if {
	not na_r_ad_0170
	count(missing_r_ad_0170) == 0
	not r_ad_0170
}

finding_r_ad_0170 := {
	"vuln_id": "V-243481",
	"stig_id": "AD.0170",
	"severity": "CAT II",
	"rule_title": "Access to need-to-know information must be restricted to an authorized community of interest.",
	"check_type": "attestation",
	"status": status_r_ad_0170,
	"detail": detail_r_ad_0170,
}

# AD.0180 | V-243482 | CAT I | attestation
missing_r_ad_0180 := []

default r_ad_0180 := false

r_ad_0180 if {
	count(missing_r_ad_0180) == 0
	input.attest.trusts_same_classification_or_cds == true
}

default na_r_ad_0180 := false

status_r_ad_0180 := "Not_Applicable" if na_r_ad_0180

status_r_ad_0180 := "Not_a_Finding" if {
	not na_r_ad_0180
	r_ad_0180
}

status_r_ad_0180 := "Open" if {
	not na_r_ad_0180
	not r_ad_0180
}

detail_r_ad_0180 := "AD.0180: Not_Applicable — " if na_r_ad_0180

detail_r_ad_0180 := "AD.0180: Not_a_Finding" if {
	not na_r_ad_0180
	r_ad_0180
}

detail_r_ad_0180 := sprintf("%s: evidence missing — %s not collected", ["AD.0180", concat(", ", missing_r_ad_0180)]) if {
	not na_r_ad_0180
	count(missing_r_ad_0180) > 0
}

detail_r_ad_0180 := "AD.0180: not attested — input.attest.trusts_same_classification_or_cds must be true (no trust connects to a directory of a different classification level without an approved cross-domain solution)" if {
	not na_r_ad_0180
	count(missing_r_ad_0180) == 0
	not r_ad_0180
}

finding_r_ad_0180 := {
	"vuln_id": "V-243482",
	"stig_id": "AD.0180",
	"severity": "CAT I",
	"rule_title": "Interconnections between DoW directory services of different classification levels must use a cross-domain solution that is approved for use with inter-classification trusts.",
	"check_type": "attestation",
	"status": status_r_ad_0180,
	"detail": detail_r_ad_0180,
}

# AD.0181 | V-243483 | CAT I | attestation
missing_r_ad_0181 := []

default r_ad_0181 := false

r_ad_0181 if {
	count(missing_r_ad_0181) == 0
	input.attest.non_dow_trusts_daa_approved == true
}

default na_r_ad_0181 := false

status_r_ad_0181 := "Not_Applicable" if na_r_ad_0181

status_r_ad_0181 := "Not_a_Finding" if {
	not na_r_ad_0181
	r_ad_0181
}

status_r_ad_0181 := "Open" if {
	not na_r_ad_0181
	not r_ad_0181
}

detail_r_ad_0181 := "AD.0181: Not_Applicable — " if na_r_ad_0181

detail_r_ad_0181 := "AD.0181: Not_a_Finding" if {
	not na_r_ad_0181
	r_ad_0181
}

detail_r_ad_0181 := sprintf("%s: evidence missing — %s not collected", ["AD.0181", concat(", ", missing_r_ad_0181)]) if {
	not na_r_ad_0181
	count(missing_r_ad_0181) > 0
}

detail_r_ad_0181 := "AD.0181: not attested — input.attest.non_dow_trusts_daa_approved must be true (every trust with a non-DoW entity has documented external connection approval and explicit DAA approval)" if {
	not na_r_ad_0181
	count(missing_r_ad_0181) == 0
	not r_ad_0181
}

finding_r_ad_0181 := {
	"vuln_id": "V-243483",
	"stig_id": "AD.0181",
	"severity": "CAT I",
	"rule_title": "A controlled interface must have interconnections among DoW information systems operating between DoW and non-DoW systems or networks.",
	"check_type": "attestation",
	"status": status_r_ad_0181,
	"detail": detail_r_ad_0181,
}

# AD.0190 | V-243484 | CAT II | machine
missing_r_ad_0190 := [concat(".", p) | some p in [["ad", "trusts"], ["collection_status", "trusts"]]; not _collected(p)]

default r_ad_0190 := false

_ok_r_ad_0190(x) if {
	_trust_sid_ok(x)
}

bad_r_ad_0190 := [_name(x) | some x in input.ad.trusts; not _ok_r_ad_0190(x)] if is_array(input.ad.trusts)

default bad_r_ad_0190 := []

r_ad_0190 if {
	count(missing_r_ad_0190) == 0
	is_array(input.ad.trusts)
	input.collection_status.trusts == "ok"
	count(bad_r_ad_0190) == 0
}

default na_r_ad_0190 := false

na_r_ad_0190 if {
	is_array(input.ad.trusts)
	input.collection_status.trusts == "ok"
	count(input.ad.trusts) == 0
}

status_r_ad_0190 := "Not_Applicable" if na_r_ad_0190

status_r_ad_0190 := "Not_a_Finding" if {
	not na_r_ad_0190
	r_ad_0190
}

status_r_ad_0190 := "Open" if {
	not na_r_ad_0190
	not r_ad_0190
}

detail_r_ad_0190 := "AD.0190: Not_Applicable — no trusts exist" if na_r_ad_0190

detail_r_ad_0190 := "AD.0190: Not_a_Finding" if {
	not na_r_ad_0190
	r_ad_0190
}

detail_r_ad_0190 := sprintf("%s: evidence missing — %s not collected", ["AD.0190", concat(", ", missing_r_ad_0190)]) if {
	not na_r_ad_0190
	count(missing_r_ad_0190) > 0
}

detail_r_ad_0190 := sprintf("%s: check failed — %s; failing: %s", ["AD.0190", "every outgoing trust must have SID filtering (quarantine) enabled, and every outgoing forest trust SID history disabled", concat(", ", bad_r_ad_0190)]) if {
	not na_r_ad_0190
	count(missing_r_ad_0190) == 0
	not r_ad_0190
	count(bad_r_ad_0190) > 0
}

detail_r_ad_0190 := "AD.0190: check failed — every outgoing trust must have SID filtering (quarantine) enabled, and every outgoing forest trust SID history disabled" if {
	not na_r_ad_0190
	count(missing_r_ad_0190) == 0
	not r_ad_0190
	count(bad_r_ad_0190) == 0
}

finding_r_ad_0190 := {
	"vuln_id": "V-243484",
	"stig_id": "AD.0190",
	"severity": "CAT II",
	"rule_title": "Security identifiers (SIDs) must be configured to use only authentication data of directly trusted external or forest trust.",
	"check_type": "machine",
	"status": status_r_ad_0190,
	"detail": detail_r_ad_0190,
}

# AD.0200 | V-243485 | CAT II | machine
missing_r_ad_0200 := [concat(".", p) | some p in [["ad", "trusts"], ["collection_status", "trusts"]]; not _collected(p)]

default r_ad_0200 := false

_ok_r_ad_0200(x) if {
	_selective_ok(x)
}

bad_r_ad_0200 := [_name(x) | some x in input.ad.trusts; not _ok_r_ad_0200(x)] if is_array(input.ad.trusts)

default bad_r_ad_0200 := []

r_ad_0200 if {
	count(missing_r_ad_0200) == 0
	is_array(input.ad.trusts)
	input.collection_status.trusts == "ok"
	count(bad_r_ad_0200) == 0
}

default na_r_ad_0200 := false

status_r_ad_0200 := "Not_Applicable" if na_r_ad_0200

status_r_ad_0200 := "Not_a_Finding" if {
	not na_r_ad_0200
	r_ad_0200
}

status_r_ad_0200 := "Open" if {
	not na_r_ad_0200
	not r_ad_0200
}

detail_r_ad_0200 := "AD.0200: Not_Applicable — " if na_r_ad_0200

detail_r_ad_0200 := "AD.0200: Not_a_Finding" if {
	not na_r_ad_0200
	r_ad_0200
}

detail_r_ad_0200 := sprintf("%s: evidence missing — %s not collected", ["AD.0200", concat(", ", missing_r_ad_0200)]) if {
	not na_r_ad_0200
	count(missing_r_ad_0200) > 0
}

detail_r_ad_0200 := sprintf("%s: check failed — %s; failing: %s", ["AD.0200", "Selective Authentication must be enabled on every outgoing forest trust", concat(", ", bad_r_ad_0200)]) if {
	not na_r_ad_0200
	count(missing_r_ad_0200) == 0
	not r_ad_0200
	count(bad_r_ad_0200) > 0
}

detail_r_ad_0200 := "AD.0200: check failed — Selective Authentication must be enabled on every outgoing forest trust" if {
	not na_r_ad_0200
	count(missing_r_ad_0200) == 0
	not r_ad_0200
	count(bad_r_ad_0200) == 0
}

finding_r_ad_0200 := {
	"vuln_id": "V-243485",
	"stig_id": "AD.0200",
	"severity": "CAT II",
	"rule_title": "Selective Authentication must be enabled on outgoing forest trusts.",
	"check_type": "machine",
	"status": status_r_ad_0200,
	"detail": detail_r_ad_0200,
}

# AD.0205 | V-269097 | CAT II | machine
missing_r_ad_0205 := [concat(".", p) | some p in [["audit_policy", "Kerberos Authentication Service"], ["audit_policy", "Kerberos Service Ticket Operations"], ["ad", "host_is_domain_controller"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_ad_0205 := [concat(".", p) | some p in [["ad", "host_is_domain_controller"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_ad_0205 if {
	count([p | some p in [["ad", "host_is_domain_controller"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_ad_0205) == 0
}

default r_ad_0205 := false

r_ad_0205 if {
	count(missing_r_ad_0205) == 0
	count(untyped_r_ad_0205) == 0
	input.audit_policy["Kerberos Authentication Service"] == "Success and Failure"
	input.audit_policy["Kerberos Service Ticket Operations"] == "Success and Failure"
}

default na_r_ad_0205 := false

na_r_ad_0205 if {
	selectors_ok_r_ad_0205
	input.ad.host_is_domain_controller == false
}

status_r_ad_0205 := "Not_Applicable" if na_r_ad_0205

status_r_ad_0205 := "Not_a_Finding" if {
	not na_r_ad_0205
	r_ad_0205
}

status_r_ad_0205 := "Open" if {
	not na_r_ad_0205
	not r_ad_0205
}

detail_r_ad_0205 := "AD.0205: Not_Applicable — the system is not a domain controller" if na_r_ad_0205

detail_r_ad_0205 := "AD.0205: Not_a_Finding" if {
	not na_r_ad_0205
	r_ad_0205
}

detail_r_ad_0205 := sprintf("%s: evidence missing — %s not collected", ["AD.0205", concat(", ", missing_r_ad_0205)]) if {
	not na_r_ad_0205
	count(missing_r_ad_0205) > 0
}

detail_r_ad_0205 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["AD.0205", concat(", ", untyped_r_ad_0205)]) if {
	not na_r_ad_0205
	count(missing_r_ad_0205) == 0
	count(untyped_r_ad_0205) > 0
}

detail_r_ad_0205 := "AD.0205: check failed — \"Audit Kerberos Authentication Service\" and \"Audit Kerberos Service Ticket Operations\" must be \"Success and Failure\"" if {
	not na_r_ad_0205
	count(missing_r_ad_0205) == 0
	count(untyped_r_ad_0205) == 0
	not r_ad_0205
}

finding_r_ad_0205 := {
	"vuln_id": "V-269097",
	"stig_id": "AD.0205",
	"severity": "CAT II",
	"rule_title": "Windows Server domain controllers must have Kerberos logging enabled with servers hosting Active Directory Certificate Services (AD CS).",
	"check_type": "machine",
	"status": status_r_ad_0205,
	"detail": detail_r_ad_0205,
}

# AD.0220 | V-243486 | CAT II | machine
missing_r_ad_0220 := [concat(".", p) | some p in [["ad", "groups", "Pre-Windows 2000 Compatible Access"]]; not _collected(p)]

default r_ad_0220 := false

r_ad_0220 if {
	count(missing_r_ad_0220) == 0
	m := _all_sids("Pre-Windows 2000 Compatible Access")
	not "S-1-5-7" in m
	not "S-1-1-0" in m
}

default na_r_ad_0220 := false

status_r_ad_0220 := "Not_Applicable" if na_r_ad_0220

status_r_ad_0220 := "Not_a_Finding" if {
	not na_r_ad_0220
	r_ad_0220
}

status_r_ad_0220 := "Open" if {
	not na_r_ad_0220
	not r_ad_0220
}

detail_r_ad_0220 := "AD.0220: Not_Applicable — " if na_r_ad_0220

detail_r_ad_0220 := "AD.0220: Not_a_Finding" if {
	not na_r_ad_0220
	r_ad_0220
}

detail_r_ad_0220 := sprintf("%s: evidence missing — %s not collected", ["AD.0220", concat(", ", missing_r_ad_0220)]) if {
	not na_r_ad_0220
	count(missing_r_ad_0220) > 0
}

detail_r_ad_0220 := "AD.0220: check failed — Anonymous Logon (S-1-5-7) and Everyone (S-1-1-0) must not be members of Pre-Windows 2000 Compatible Access" if {
	not na_r_ad_0220
	count(missing_r_ad_0220) == 0
	not r_ad_0220
}

finding_r_ad_0220 := {
	"vuln_id": "V-243486",
	"stig_id": "AD.0220",
	"severity": "CAT II",
	"rule_title": "The Anonymous Logon and Everyone groups must not be members of the Pre-Windows 2000 Compatible Access group.",
	"check_type": "machine",
	"status": status_r_ad_0220,
	"detail": detail_r_ad_0220,
}

# AD.0240 | V-243487 | CAT II | machine
missing_r_ad_0240 := [concat(".", p) | some p in [["ad", "groups", "Incoming Forest Trust Builders"], ["ad", "groups", "Group Policy Creator Owners"], ["ad", "designations", "documented_members"]]; not _collected(p)]

default r_ad_0240 := false

r_ad_0240 if {
	count(missing_r_ad_0240) == 0
	_documented("Incoming Forest Trust Builders")
	_documented("Group Policy Creator Owners")
}

default na_r_ad_0240 := false

status_r_ad_0240 := "Not_Applicable" if na_r_ad_0240

status_r_ad_0240 := "Not_a_Finding" if {
	not na_r_ad_0240
	r_ad_0240
}

status_r_ad_0240 := "Open" if {
	not na_r_ad_0240
	not r_ad_0240
}

detail_r_ad_0240 := "AD.0240: Not_Applicable — " if na_r_ad_0240

detail_r_ad_0240 := "AD.0240: Not_a_Finding" if {
	not na_r_ad_0240
	r_ad_0240
}

detail_r_ad_0240 := sprintf("%s: evidence missing — %s not collected", ["AD.0240", concat(", ", missing_r_ad_0240)]) if {
	not na_r_ad_0240
	count(missing_r_ad_0240) > 0
}

detail_r_ad_0240 := "AD.0240: check failed — every member of Incoming Forest Trust Builders and Group Policy Creator Owners must be documented as necessary with the ISSO" if {
	not na_r_ad_0240
	count(missing_r_ad_0240) == 0
	not r_ad_0240
}

finding_r_ad_0240 := {
	"vuln_id": "V-243487",
	"stig_id": "AD.0240",
	"severity": "CAT II",
	"rule_title": "Membership in the Group Policy Creator Owners and Incoming Forest Trust Builders groups must be limited.",
	"check_type": "machine",
	"status": status_r_ad_0240,
	"detail": detail_r_ad_0240,
}

# AD.0260 | V-243488 | CAT III | attestation
missing_r_ad_0260 := []

default r_ad_0260 := false

r_ad_0260 if {
	count(missing_r_ad_0260) == 0
	input.attest.delegated_authority_accounts_listed == true
}

default na_r_ad_0260 := false

status_r_ad_0260 := "Not_Applicable" if na_r_ad_0260

status_r_ad_0260 := "Not_a_Finding" if {
	not na_r_ad_0260
	r_ad_0260
}

status_r_ad_0260 := "Open" if {
	not na_r_ad_0260
	not r_ad_0260
}

detail_r_ad_0260 := "AD.0260: Not_Applicable — " if na_r_ad_0260

detail_r_ad_0260 := "AD.0260: Not_a_Finding" if {
	not na_r_ad_0260
	r_ad_0260
}

detail_r_ad_0260 := sprintf("%s: evidence missing — %s not collected", ["AD.0260", concat(", ", missing_r_ad_0260)]) if {
	not na_r_ad_0260
	count(missing_r_ad_0260) > 0
}

detail_r_ad_0260 := "AD.0260: not attested — input.attest.delegated_authority_accounts_listed must be true (accounts with delegated AD authority are listed, and more than 10 are justified in documentation the IAM acknowledges)" if {
	not na_r_ad_0260
	count(missing_r_ad_0260) == 0
	not r_ad_0260
}

finding_r_ad_0260 := {
	"vuln_id": "V-243488",
	"stig_id": "AD.0260",
	"severity": "CAT III",
	"rule_title": "User accounts with delegated authority must be removed from Windows built-in administrative groups or remove the delegated authority from the accounts.",
	"check_type": "attestation",
	"status": status_r_ad_0260,
	"detail": detail_r_ad_0260,
}

# AD.0270 | V-243489 | CAT II | attestation
missing_r_ad_0270 := []

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_ad_0270 := [sprintf("%s[%d].%s", ["ad.domain_controllers", n, "is_read_only"]) | some n, x in input.ad.domain_controllers; not is_boolean(object.get(x, "is_read_only", null))]

selectors_ok_r_ad_0270 if {
	count(untyped_r_ad_0270) == 0
}

default r_ad_0270 := false

r_ad_0270 if {
	count(missing_r_ad_0270) == 0
	count(untyped_r_ad_0270) == 0
	input.attest.rodc_complies_with_directory_requirements == true
}

default na_r_ad_0270 := false

na_r_ad_0270 if {
	selectors_ok_r_ad_0270
	is_array(input.ad.domain_controllers)
	input.collection_status.domain_controllers == "ok"
	count([d | some d in input.ad.domain_controllers; not d.is_read_only == false]) == 0
}

status_r_ad_0270 := "Not_Applicable" if na_r_ad_0270

status_r_ad_0270 := "Not_a_Finding" if {
	not na_r_ad_0270
	r_ad_0270
}

status_r_ad_0270 := "Open" if {
	not na_r_ad_0270
	not r_ad_0270
}

detail_r_ad_0270 := "AD.0270: Not_Applicable — the domain has no read-only domain controller" if na_r_ad_0270

detail_r_ad_0270 := "AD.0270: Not_a_Finding" if {
	not na_r_ad_0270
	r_ad_0270
}

detail_r_ad_0270 := sprintf("%s: evidence missing — %s not collected", ["AD.0270", concat(", ", missing_r_ad_0270)]) if {
	not na_r_ad_0270
	count(missing_r_ad_0270) > 0
}

detail_r_ad_0270 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["AD.0270", concat(", ", untyped_r_ad_0270)]) if {
	not na_r_ad_0270
	count(missing_r_ad_0270) == 0
	count(untyped_r_ad_0270) > 0
}

detail_r_ad_0270 := "AD.0270: not attested — input.attest.rodc_complies_with_directory_requirements must be true (RODC VPN/IPSec per the Network Infrastructure STIG, minimal GPOs, DMZ inspection, patches)" if {
	not na_r_ad_0270
	count(missing_r_ad_0270) == 0
	count(untyped_r_ad_0270) == 0
	not r_ad_0270
}

finding_r_ad_0270 := {
	"vuln_id": "V-243489",
	"stig_id": "AD.0270",
	"severity": "CAT II",
	"rule_title": "Read-only Domain Controller (RODC) architecture and configuration must comply with directory services requirements.",
	"check_type": "attestation",
	"status": status_r_ad_0270,
	"detail": detail_r_ad_0270,
}

# AD.AU.0001 | V-243490 | CAT II | attestation
missing_r_ad_au_0001 := []

default r_ad_au_0001 := false

r_ad_au_0001 if {
	count(missing_r_ad_au_0001) == 0
	input.attest.admin_account_usage_monitored == true
}

default na_r_ad_au_0001 := false

status_r_ad_au_0001 := "Not_Applicable" if na_r_ad_au_0001

status_r_ad_au_0001 := "Not_a_Finding" if {
	not na_r_ad_au_0001
	r_ad_au_0001
}

status_r_ad_au_0001 := "Open" if {
	not na_r_ad_au_0001
	not r_ad_au_0001
}

detail_r_ad_au_0001 := "AD.AU.0001: Not_Applicable — " if na_r_ad_au_0001

detail_r_ad_au_0001 := "AD.AU.0001: Not_a_Finding" if {
	not na_r_ad_au_0001
	r_ad_au_0001
}

detail_r_ad_au_0001 := sprintf("%s: evidence missing — %s not collected", ["AD.AU.0001", concat(", ", missing_r_ad_au_0001)]) if {
	not na_r_ad_au_0001
	count(missing_r_ad_au_0001) > 0
}

detail_r_ad_au_0001 := "AD.AU.0001: not attested — input.attest.admin_account_usage_monitored must be true (events 4740, 4728, 4732, 4756, 4624, 4625 and 4648 for administrative accounts are monitored)" if {
	not na_r_ad_au_0001
	count(missing_r_ad_au_0001) == 0
	not r_ad_au_0001
}

finding_r_ad_au_0001 := {
	"vuln_id": "V-243490",
	"stig_id": "AD.AU.0001",
	"severity": "CAT II",
	"rule_title": "Usage of administrative accounts must be monitored for suspicious and anomalous activity.",
	"check_type": "attestation",
	"status": status_r_ad_au_0001,
	"detail": detail_r_ad_au_0001,
}

# AD.AU.0002 | V-243491 | CAT II | attestation
missing_r_ad_au_0002 := []

default r_ad_au_0002 := false

r_ad_au_0002 if {
	count(missing_r_ad_au_0002) == 0
	input.attest.local_account_remote_logon_monitored == true
}

default na_r_ad_au_0002 := false

status_r_ad_au_0002 := "Not_Applicable" if na_r_ad_au_0002

status_r_ad_au_0002 := "Not_a_Finding" if {
	not na_r_ad_au_0002
	r_ad_au_0002
}

status_r_ad_au_0002 := "Open" if {
	not na_r_ad_au_0002
	not r_ad_au_0002
}

detail_r_ad_au_0002 := "AD.AU.0002: Not_Applicable — " if na_r_ad_au_0002

detail_r_ad_au_0002 := "AD.AU.0002: Not_a_Finding" if {
	not na_r_ad_au_0002
	r_ad_au_0002
}

detail_r_ad_au_0002 := sprintf("%s: evidence missing — %s not collected", ["AD.AU.0002", concat(", ", missing_r_ad_au_0002)]) if {
	not na_r_ad_au_0002
	count(missing_r_ad_au_0002) > 0
}

detail_r_ad_au_0002 := "AD.AU.0002: not attested — input.attest.local_account_remote_logon_monitored must be true (events 4624/4625 with logon type 3, NTLM, non-domain, non-anonymous are monitored)" if {
	not na_r_ad_au_0002
	count(missing_r_ad_au_0002) == 0
	not r_ad_au_0002
}

finding_r_ad_au_0002 := {
	"vuln_id": "V-243491",
	"stig_id": "AD.AU.0002",
	"severity": "CAT II",
	"rule_title": "Systems must be monitored for attempts to use local accounts to log on remotely from other systems.",
	"check_type": "attestation",
	"status": status_r_ad_au_0002,
	"detail": detail_r_ad_au_0002,
}

# AD.AU.0003 | V-243492 | CAT II | attestation
missing_r_ad_au_0003 := []

default r_ad_au_0003 := false

r_ad_au_0003 if {
	count(missing_r_ad_au_0003) == 0
	input.attest.remote_desktop_logon_monitored == true
}

default na_r_ad_au_0003 := false

status_r_ad_au_0003 := "Not_Applicable" if na_r_ad_au_0003

status_r_ad_au_0003 := "Not_a_Finding" if {
	not na_r_ad_au_0003
	r_ad_au_0003
}

status_r_ad_au_0003 := "Open" if {
	not na_r_ad_au_0003
	not r_ad_au_0003
}

detail_r_ad_au_0003 := "AD.AU.0003: Not_Applicable — " if na_r_ad_au_0003

detail_r_ad_au_0003 := "AD.AU.0003: Not_a_Finding" if {
	not na_r_ad_au_0003
	r_ad_au_0003
}

detail_r_ad_au_0003 := sprintf("%s: evidence missing — %s not collected", ["AD.AU.0003", concat(", ", missing_r_ad_au_0003)]) if {
	not na_r_ad_au_0003
	count(missing_r_ad_au_0003) > 0
}

detail_r_ad_au_0003 := "AD.AU.0003: not attested — input.attest.remote_desktop_logon_monitored must be true (event 4624 with logon type 10 and Negotiate is monitored)" if {
	not na_r_ad_au_0003
	count(missing_r_ad_au_0003) == 0
	not r_ad_au_0003
}

finding_r_ad_au_0003 := {
	"vuln_id": "V-243492",
	"stig_id": "AD.AU.0003",
	"severity": "CAT II",
	"rule_title": "Systems must be monitored for remote desktop logons.",
	"check_type": "attestation",
	"status": status_r_ad_au_0003,
	"detail": detail_r_ad_au_0003,
}

# DS00.0160_AD | V-243493 | CAT II | attestation
missing_r_ds00_0160_ad := []

default r_ds00_0160_ad := false

r_ds00_0160_ad if {
	count(missing_r_ds00_0160_ad) == 0
	input.attest.ad_backed_up_per_availability == true
}

default na_r_ds00_0160_ad := false

status_r_ds00_0160_ad := "Not_Applicable" if na_r_ds00_0160_ad

status_r_ds00_0160_ad := "Not_a_Finding" if {
	not na_r_ds00_0160_ad
	r_ds00_0160_ad
}

status_r_ds00_0160_ad := "Open" if {
	not na_r_ds00_0160_ad
	not r_ds00_0160_ad
}

detail_r_ds00_0160_ad := "DS00.0160_AD: Not_Applicable — " if na_r_ds00_0160_ad

detail_r_ds00_0160_ad := "DS00.0160_AD: Not_a_Finding" if {
	not na_r_ds00_0160_ad
	r_ds00_0160_ad
}

detail_r_ds00_0160_ad := sprintf("%s: evidence missing — %s not collected", ["DS00.0160_AD", concat(", ", missing_r_ds00_0160_ad)]) if {
	not na_r_ds00_0160_ad
	count(missing_r_ds00_0160_ad) > 0
}

detail_r_ds00_0160_ad := "DS00.0160_AD: not attested — input.attest.ad_backed_up_per_availability must be true (AD data incl. System State is backed up daily (availability moderate/high) or weekly (low))" if {
	not na_r_ds00_0160_ad
	count(missing_r_ds00_0160_ad) == 0
	not r_ds00_0160_ad
}

finding_r_ds00_0160_ad := {
	"vuln_id": "V-243493",
	"stig_id": "DS00.0160_AD",
	"severity": "CAT II",
	"rule_title": "Active Directory data must be backed up daily for systems with a Risk Management Framework categorization for Availability of moderate or high. Systems with a categorization of low must be backed up weekly.",
	"check_type": "attestation",
	"status": status_r_ds00_0160_ad,
	"detail": detail_r_ds00_0160_ad,
}

# DS00.1120_AD | V-243494 | CAT III | attestation
missing_r_ds00_1120_ad := []

default r_ds00_1120_ad := false

r_ds00_1120_ad if {
	count(missing_r_ds00_1120_ad) == 0
	input.attest.trusts_documented == true
}

default na_r_ds00_1120_ad := false

status_r_ds00_1120_ad := "Not_Applicable" if na_r_ds00_1120_ad

status_r_ds00_1120_ad := "Not_a_Finding" if {
	not na_r_ds00_1120_ad
	r_ds00_1120_ad
}

status_r_ds00_1120_ad := "Open" if {
	not na_r_ds00_1120_ad
	not r_ds00_1120_ad
}

detail_r_ds00_1120_ad := "DS00.1120_AD: Not_Applicable — " if na_r_ds00_1120_ad

detail_r_ds00_1120_ad := "DS00.1120_AD: Not_a_Finding" if {
	not na_r_ds00_1120_ad
	r_ds00_1120_ad
}

detail_r_ds00_1120_ad := sprintf("%s: evidence missing — %s not collected", ["DS00.1120_AD", concat(", ", missing_r_ds00_1120_ad)]) if {
	not na_r_ds00_1120_ad
	count(missing_r_ds00_1120_ad) > 0
}

detail_r_ds00_1120_ad := "DS00.1120_AD: not attested — input.attest.trusts_documented must be true (every trust is documented with type, other party, C/I/A categorization, classification, direction, transitivity, Selective Authentication and SID filtering)" if {
	not na_r_ds00_1120_ad
	count(missing_r_ds00_1120_ad) == 0
	not r_ds00_1120_ad
}

finding_r_ds00_1120_ad := {
	"vuln_id": "V-243494",
	"stig_id": "DS00.1120_AD",
	"severity": "CAT III",
	"rule_title": "Each cross-directory authentication configuration must be documented.",
	"check_type": "attestation",
	"status": status_r_ds00_1120_ad,
	"detail": detail_r_ds00_1120_ad,
}

# DS00.1140_AD | V-243495 | CAT II | attestation
missing_r_ds00_1140_ad := [concat(".", p) | some p in [["ad", "designations", "dcs_span_enclaves"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_ds00_1140_ad := [concat(".", p) | some p in [["ad", "designations", "dcs_span_enclaves"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_ds00_1140_ad if {
	count([p | some p in [["ad", "designations", "dcs_span_enclaves"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_ds00_1140_ad) == 0
}

default r_ds00_1140_ad := false

r_ds00_1140_ad if {
	count(missing_r_ds00_1140_ad) == 0
	count(untyped_r_ds00_1140_ad) == 0
	input.attest.cross_enclave_directory_traffic_vpn == true
}

default na_r_ds00_1140_ad := false

na_r_ds00_1140_ad if {
	selectors_ok_r_ds00_1140_ad
	input.ad.designations.dcs_span_enclaves == false
}

status_r_ds00_1140_ad := "Not_Applicable" if na_r_ds00_1140_ad

status_r_ds00_1140_ad := "Not_a_Finding" if {
	not na_r_ds00_1140_ad
	r_ds00_1140_ad
}

status_r_ds00_1140_ad := "Open" if {
	not na_r_ds00_1140_ad
	not r_ds00_1140_ad
}

detail_r_ds00_1140_ad := "DS00.1140_AD: Not_Applicable — domain controllers are not located in multiple enclaves" if na_r_ds00_1140_ad

detail_r_ds00_1140_ad := "DS00.1140_AD: Not_a_Finding" if {
	not na_r_ds00_1140_ad
	r_ds00_1140_ad
}

detail_r_ds00_1140_ad := sprintf("%s: evidence missing — %s not collected", ["DS00.1140_AD", concat(", ", missing_r_ds00_1140_ad)]) if {
	not na_r_ds00_1140_ad
	count(missing_r_ds00_1140_ad) > 0
}

detail_r_ds00_1140_ad := sprintf("%s: evidence invalid — %s must be boolean true or false", ["DS00.1140_AD", concat(", ", untyped_r_ds00_1140_ad)]) if {
	not na_r_ds00_1140_ad
	count(missing_r_ds00_1140_ad) == 0
	count(untyped_r_ds00_1140_ad) > 0
}

detail_r_ds00_1140_ad := "DS00.1140_AD: not attested — input.attest.cross_enclave_directory_traffic_vpn must be true (a VPN carries directory traffic across enclave boundaries; any ADAM use has an RODC migration plan)" if {
	not na_r_ds00_1140_ad
	count(missing_r_ds00_1140_ad) == 0
	count(untyped_r_ds00_1140_ad) == 0
	not r_ds00_1140_ad
}

finding_r_ds00_1140_ad := {
	"vuln_id": "V-243495",
	"stig_id": "DS00.1140_AD",
	"severity": "CAT II",
	"rule_title": "A VPN must be used to protect directory network traffic for directory service implementation spanning enclave boundaries.",
	"check_type": "attestation",
	"status": status_r_ds00_1140_ad,
	"detail": detail_r_ds00_1140_ad,
}

# DS00.3200_AD | V-243496 | CAT II | machine
missing_r_ds00_3200_ad := [concat(".", p) | some p in [["ad", "groups"], ["ad", "forest_domains"], ["ad", "designations", "same_org_forest_domains"]]; not _collected(p)]

default r_ds00_3200_ad := false

r_ds00_3200_ad if {
	count(missing_r_ds00_3200_ad) == 0
	every g in {"Incoming Forest Trust Builders", "Domain Admins", "Enterprise Admins", "Schema Admins", "Group Policy Creator Owners"} {
		is_array(input.ad.groups[g])
	}
	every g in {"Incoming Forest Trust Builders", "Domain Admins", "Enterprise Admins", "Schema Admins", "Group Policy Creator Owners"} {
		every m in input.ad.groups[g] {
			_outside_ok(m)
		}
	}
}

default na_r_ds00_3200_ad := false

status_r_ds00_3200_ad := "Not_Applicable" if na_r_ds00_3200_ad

status_r_ds00_3200_ad := "Not_a_Finding" if {
	not na_r_ds00_3200_ad
	r_ds00_3200_ad
}

status_r_ds00_3200_ad := "Open" if {
	not na_r_ds00_3200_ad
	not r_ds00_3200_ad
}

detail_r_ds00_3200_ad := "DS00.3200_AD: Not_Applicable — " if na_r_ds00_3200_ad

detail_r_ds00_3200_ad := "DS00.3200_AD: Not_a_Finding" if {
	not na_r_ds00_3200_ad
	r_ds00_3200_ad
}

detail_r_ds00_3200_ad := sprintf("%s: evidence missing — %s not collected", ["DS00.3200_AD", concat(", ", missing_r_ds00_3200_ad)]) if {
	not na_r_ds00_3200_ad
	count(missing_r_ds00_3200_ad) > 0
}

detail_r_ds00_3200_ad := "DS00.3200_AD: check failed — no member of Incoming Forest Trust Builders, Domain Admins, Enterprise Admins, Schema Admins or Group Policy Creator Owners may come from a domain outside the forest unless that domain is maintained by the same organization" if {
	not na_r_ds00_3200_ad
	count(missing_r_ds00_3200_ad) == 0
	not r_ds00_3200_ad
}

finding_r_ds00_3200_ad := {
	"vuln_id": "V-243496",
	"stig_id": "DS00.3200_AD",
	"severity": "CAT II",
	"rule_title": "Accounts from outside directories that are not part of the same organization or are not subject to the same security policies must be removed from all highly privileged groups.",
	"check_type": "machine",
	"status": status_r_ds00_3200_ad,
	"detail": detail_r_ds00_3200_ad,
}

# DS00.3230_AD | V-243497 | CAT II | machine
missing_r_ds00_3230_ad := [concat(".", p) | some p in [["ad", "sites"], ["ad", "site_links"], ["collection_status", "sites"]]; not _collected(p)]

default r_ds00_3230_ad := false

r_ds00_3230_ad if {
	count(missing_r_ds00_3230_ad) == 0
	count(input.ad.sites) > 1
	is_array(input.ad.site_links)
	count(input.ad.site_links) > 0
	every l in input.ad.site_links {
		_site_link_ok(l)
	}
}

default na_r_ds00_3230_ad := false

na_r_ds00_3230_ad if {
	is_array(input.ad.sites)
	input.collection_status.sites == "ok"
	count(input.ad.sites) == 1
}

status_r_ds00_3230_ad := "Not_Applicable" if na_r_ds00_3230_ad

status_r_ds00_3230_ad := "Not_a_Finding" if {
	not na_r_ds00_3230_ad
	r_ds00_3230_ad
}

status_r_ds00_3230_ad := "Open" if {
	not na_r_ds00_3230_ad
	not r_ds00_3230_ad
}

detail_r_ds00_3230_ad := "DS00.3230_AD: Not_Applicable — only a single site exists" if na_r_ds00_3230_ad

detail_r_ds00_3230_ad := "DS00.3230_AD: Not_a_Finding" if {
	not na_r_ds00_3230_ad
	r_ds00_3230_ad
}

detail_r_ds00_3230_ad := sprintf("%s: evidence missing — %s not collected", ["DS00.3230_AD", concat(", ", missing_r_ds00_3230_ad)]) if {
	not na_r_ds00_3230_ad
	count(missing_r_ds00_3230_ad) > 0
}

detail_r_ds00_3230_ad := "DS00.3230_AD: check failed — every inter-site IP site link must replicate every 1440 minutes or less with a schedule allowing replication at least daily" if {
	not na_r_ds00_3230_ad
	count(missing_r_ds00_3230_ad) == 0
	not r_ds00_3230_ad
}

finding_r_ds00_3230_ad := {
	"vuln_id": "V-243497",
	"stig_id": "DS00.3230_AD",
	"severity": "CAT II",
	"rule_title": "Inter-site replication must be enabled and configured to occur at least daily.",
	"check_type": "machine",
	"status": status_r_ds00_3230_ad,
	"detail": detail_r_ds00_3230_ad,
}

# DS00.4140_AD | V-243498 | CAT II | attestation
missing_r_ds00_4140_ad := [concat(".", p) | some p in [["ad", "designations", "dcs_span_enclaves"], ["ad", "designations", "vpn_used_between_enclaves"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_ds00_4140_ad := [concat(".", p) | some p in [["ad", "designations", "dcs_span_enclaves"], ["ad", "designations", "vpn_used_between_enclaves"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_ds00_4140_ad if {
	count([p | some p in [["ad", "designations", "dcs_span_enclaves"], ["ad", "designations", "vpn_used_between_enclaves"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_ds00_4140_ad) == 0
}

default r_ds00_4140_ad := false

r_ds00_4140_ad if {
	count(missing_r_ds00_4140_ad) == 0
	count(untyped_r_ds00_4140_ad) == 0
	input.attest.cross_enclave_vpn_traffic_ids_visible == true
}

default na_r_ds00_4140_ad := false

na_r_ds00_4140_ad if {
	selectors_ok_r_ds00_4140_ad
	input.ad.designations.dcs_span_enclaves == false
}

na_r_ds00_4140_ad if {
	selectors_ok_r_ds00_4140_ad
	input.ad.designations.vpn_used_between_enclaves == false
}

status_r_ds00_4140_ad := "Not_Applicable" if na_r_ds00_4140_ad

status_r_ds00_4140_ad := "Not_a_Finding" if {
	not na_r_ds00_4140_ad
	r_ds00_4140_ad
}

status_r_ds00_4140_ad := "Open" if {
	not na_r_ds00_4140_ad
	not r_ds00_4140_ad
}

detail_r_ds00_4140_ad := "DS00.4140_AD: Not_Applicable — domain controllers are not in multiple enclaves, or no VPN is used" if na_r_ds00_4140_ad

detail_r_ds00_4140_ad := "DS00.4140_AD: Not_a_Finding" if {
	not na_r_ds00_4140_ad
	r_ds00_4140_ad
}

detail_r_ds00_4140_ad := sprintf("%s: evidence missing — %s not collected", ["DS00.4140_AD", concat(", ", missing_r_ds00_4140_ad)]) if {
	not na_r_ds00_4140_ad
	count(missing_r_ds00_4140_ad) > 0
}

detail_r_ds00_4140_ad := sprintf("%s: evidence invalid — %s must be boolean true or false", ["DS00.4140_AD", concat(", ", untyped_r_ds00_4140_ad)]) if {
	not na_r_ds00_4140_ad
	count(missing_r_ds00_4140_ad) == 0
	count(untyped_r_ds00_4140_ad) > 0
}

detail_r_ds00_4140_ad := "DS00.4140_AD: not attested — input.attest.cross_enclave_vpn_traffic_ids_visible must be true (AD traffic carried by VPN between enclaves is visible to a network or host IDS)" if {
	not na_r_ds00_4140_ad
	count(missing_r_ds00_4140_ad) == 0
	count(untyped_r_ds00_4140_ad) == 0
	not r_ds00_4140_ad
}

finding_r_ds00_4140_ad := {
	"vuln_id": "V-243498",
	"stig_id": "DS00.4140_AD",
	"severity": "CAT II",
	"rule_title": "If a VPN is used in the AD implementation, the traffic must be inspected by the network Intrusion detection system (IDS).",
	"check_type": "attestation",
	"status": status_r_ds00_4140_ad,
	"detail": detail_r_ds00_4140_ad,
}

# DS00.6120_AD | V-243499 | CAT III | attestation
missing_r_ds00_6120_ad := []

default r_ds00_6120_ad := false

r_ds00_6120_ad if {
	count(missing_r_ds00_6120_ad) == 0
	input.attest.contingency_plan_includes_ad_hierarchy == true
}

default na_r_ds00_6120_ad := false

na_r_ds00_6120_ad if {
	input.ad.designations.availability_categorization == "low"
}

status_r_ds00_6120_ad := "Not_Applicable" if na_r_ds00_6120_ad

status_r_ds00_6120_ad := "Not_a_Finding" if {
	not na_r_ds00_6120_ad
	r_ds00_6120_ad
}

status_r_ds00_6120_ad := "Open" if {
	not na_r_ds00_6120_ad
	not r_ds00_6120_ad
}

detail_r_ds00_6120_ad := "DS00.6120_AD: Not_Applicable — availability categorization of the domain is low" if na_r_ds00_6120_ad

detail_r_ds00_6120_ad := "DS00.6120_AD: Not_a_Finding" if {
	not na_r_ds00_6120_ad
	r_ds00_6120_ad
}

detail_r_ds00_6120_ad := sprintf("%s: evidence missing — %s not collected", ["DS00.6120_AD", concat(", ", missing_r_ds00_6120_ad)]) if {
	not na_r_ds00_6120_ad
	count(missing_r_ds00_6120_ad) > 0
}

detail_r_ds00_6120_ad := "DS00.6120_AD: not attested — input.attest.contingency_plan_includes_ad_hierarchy must be true (the disaster recovery plan documents the AD forest, tree and domain structure)" if {
	not na_r_ds00_6120_ad
	count(missing_r_ds00_6120_ad) == 0
	not r_ds00_6120_ad
}

finding_r_ds00_6120_ad := {
	"vuln_id": "V-243499",
	"stig_id": "DS00.6120_AD",
	"severity": "CAT III",
	"rule_title": "Active Directory implementation information must be added to the organization contingency plan where the Risk Management Framework categorization for Availability is moderate or high.",
	"check_type": "attestation",
	"status": status_r_ds00_6120_ad,
	"detail": detail_r_ds00_6120_ad,
}

# DS00.6140_AD | V-243500 | CAT II | machine
missing_r_ds00_6140_ad := [concat(".", p) | some p in [["ad", "designations", "availability_categorization"], ["ad", "domain_controllers"], ["collection_status", "domain_controllers"]]; not _collected(p)]

default r_ds00_6140_ad := false

r_ds00_6140_ad if {
	count(missing_r_ds00_6140_ad) == 0
	input.ad.designations.availability_categorization in {"moderate", "high"}
	is_array(input.ad.domain_controllers)
	input.collection_status.domain_controllers == "ok"
	count(input.ad.domain_controllers) > 1
}

default na_r_ds00_6140_ad := false

na_r_ds00_6140_ad if {
	input.ad.designations.availability_categorization == "low"
}

status_r_ds00_6140_ad := "Not_Applicable" if na_r_ds00_6140_ad

status_r_ds00_6140_ad := "Not_a_Finding" if {
	not na_r_ds00_6140_ad
	r_ds00_6140_ad
}

status_r_ds00_6140_ad := "Open" if {
	not na_r_ds00_6140_ad
	not r_ds00_6140_ad
}

detail_r_ds00_6140_ad := "DS00.6140_AD: Not_Applicable — availability categorization of the domain is low" if na_r_ds00_6140_ad

detail_r_ds00_6140_ad := "DS00.6140_AD: Not_a_Finding" if {
	not na_r_ds00_6140_ad
	r_ds00_6140_ad
}

detail_r_ds00_6140_ad := sprintf("%s: evidence missing — %s not collected", ["DS00.6140_AD", concat(", ", missing_r_ds00_6140_ad)]) if {
	not na_r_ds00_6140_ad
	count(missing_r_ds00_6140_ad) > 0
}

detail_r_ds00_6140_ad := "DS00.6140_AD: check failed — the domain must be supported by more than one domain controller" if {
	not na_r_ds00_6140_ad
	count(missing_r_ds00_6140_ad) == 0
	not r_ds00_6140_ad
}

finding_r_ds00_6140_ad := {
	"vuln_id": "V-243500",
	"stig_id": "DS00.6140_AD",
	"severity": "CAT II",
	"rule_title": "Active Directory must be supported by multiple domain controllers where the Risk Management Framework categorization for Availability is moderate or high.",
	"check_type": "machine",
	"status": status_r_ds00_6140_ad,
	"detail": detail_r_ds00_6140_ad,
}

# DS00.7100_AD | V-243501 | CAT III | attestation
missing_r_ds00_7100_ad := []

default r_ds00_7100_ad := false

r_ds00_7100_ad if {
	count(missing_r_ds00_7100_ad) == 0
	input.attest.cpcon_trust_procedures_evaluated == true
}

default na_r_ds00_7100_ad := false

na_r_ds00_7100_ad if {
	is_array(input.ad.trusts)
	input.collection_status.trusts == "ok"
	count(input.ad.trusts) == 0
}

status_r_ds00_7100_ad := "Not_Applicable" if na_r_ds00_7100_ad

status_r_ds00_7100_ad := "Not_a_Finding" if {
	not na_r_ds00_7100_ad
	r_ds00_7100_ad
}

status_r_ds00_7100_ad := "Open" if {
	not na_r_ds00_7100_ad
	not r_ds00_7100_ad
}

detail_r_ds00_7100_ad := "DS00.7100_AD: Not_Applicable — no manual AD trusts (external, forest or realm) are defined" if na_r_ds00_7100_ad

detail_r_ds00_7100_ad := "DS00.7100_AD: Not_a_Finding" if {
	not na_r_ds00_7100_ad
	r_ds00_7100_ad
}

detail_r_ds00_7100_ad := sprintf("%s: evidence missing — %s not collected", ["DS00.7100_AD", concat(", ", missing_r_ds00_7100_ad)]) if {
	not na_r_ds00_7100_ad
	count(missing_r_ds00_7100_ad) > 0
}

detail_r_ds00_7100_ad := "DS00.7100_AD: not attested — input.attest.cpcon_trust_procedures_evaluated must be true (the IAM evaluated whether CPCON actions must disable manual trusts, and documented the procedure where needed)" if {
	not na_r_ds00_7100_ad
	count(missing_r_ds00_7100_ad) == 0
	not r_ds00_7100_ad
}

finding_r_ds00_7100_ad := {
	"vuln_id": "V-243501",
	"stig_id": "DS00.7100_AD",
	"severity": "CAT III",
	"rule_title": "The impact of CPCON changes on the cross-directory authentication configuration must be considered and procedures documented.",
	"check_type": "attestation",
	"status": status_r_ds00_7100_ad,
	"detail": detail_r_ds00_7100_ad,
}

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "ad" if {
	v := input.ad
	not type_name(v) in {"object"}
}

_unreadable contains "ad.designations" if {
	v := input.ad.designations
	not type_name(v) in {"object"}
}

_unreadable contains "ad.designations.availability_categorization" if {
	v := input.ad.designations.availability_categorization
	not type_name(v) in {"string"}
}

_unreadable contains "ad.designations.availability_exclusion" if {
	v := input.ad.designations.availability_exclusion
	not type_name(v) in {"array"}
}

_unreadable contains "ad.designations.documented_members[\"Group Policy Creator Owners\"]" if {
	v := input.ad.designations.documented_members["Group Policy Creator Owners"]
	not type_name(v) in {"array"}
}

_unreadable contains "ad.designations.documented_members[\"Group Policy Creator Owners\"][]" if {
	some v1 in input.ad.designations.documented_members["Group Policy Creator Owners"]
	not type_name(v1) in {"string"}
}

_unreadable contains "ad.designations.documented_members[\"Group Policy Creator Owners\"][]" if {
	some v1 in input.ad.designations.documented_members["Group Policy Creator Owners"]
	trim_space(v1) == ""
}

_unreadable contains "ad.designations.documented_members[\"Incoming Forest Trust Builders\"]" if {
	v := input.ad.designations.documented_members["Incoming Forest Trust Builders"]
	not type_name(v) in {"array"}
}

_unreadable contains "ad.designations.documented_members[\"Incoming Forest Trust Builders\"][]" if {
	some v1 in input.ad.designations.documented_members["Incoming Forest Trust Builders"]
	not type_name(v1) in {"string"}
}

_unreadable contains "ad.designations.documented_members[\"Incoming Forest Trust Builders\"][]" if {
	some v1 in input.ad.designations.documented_members["Incoming Forest Trust Builders"]
	trim_space(v1) == ""
}

_unreadable contains "ad.designations.same_org_forest_domains" if {
	v := input.ad.designations.same_org_forest_domains
	not type_name(v) in {"array"}
}

_unreadable contains "ad.designations.same_org_forest_domains[]" if {
	some v1 in input.ad.designations.same_org_forest_domains
	not type_name(v1) in {"string"}
}

_unreadable contains "ad.designations.same_org_forest_domains[]" if {
	some v1 in input.ad.designations.same_org_forest_domains
	trim_space(v1) == ""
}

_unreadable contains "ad.designations.service_accounts" if {
	v := input.ad.designations.service_accounts
	not type_name(v) in {"array"}
}

_unreadable contains "ad.designations.service_accounts[]" if {
	some v1 in input.ad.designations.service_accounts
	not type_name(v1) in {"string"}
}

_unreadable contains "ad.designations.service_accounts[]" if {
	some v1 in input.ad.designations.service_accounts
	trim_space(v1) == ""
}

_unreadable contains "ad.domain.dns_root" if {
	v := input.ad.domain.dns_root
	not type_name(v) in {"string"}
}

_unreadable contains "ad.domain.dns_root" if {
	trim_space(input.ad.domain.dns_root) == ""
}

_unreadable contains "ad.domain.domain_mode" if {
	v := input.ad.domain.domain_mode
	not type_name(v) in {"string"}
}

_unreadable contains "ad.domain_controllers" if {
	v := input.ad.domain_controllers
	not type_name(v) in {"array"}
}

_unreadable contains "ad.domain_controllers" if {
	not "domain_controllers" in object.keys(input.ad)
}

_unreadable contains "ad.domain_controllers[]" if {
	some v1 in input.ad.domain_controllers
	not type_name(v1) in {"object"}
}

_unreadable contains "ad.forest_domains" if {
	v := input.ad.forest_domains
	not type_name(v) in {"array"}
}

_unreadable contains "ad.forest_domains[]" if {
	some v1 in input.ad.forest_domains
	not type_name(v1) in {"string"}
}

_unreadable contains "ad.forest_domains[]" if {
	some v1 in input.ad.forest_domains
	trim_space(v1) == ""
}

_unreadable contains "ad.groups.Administrators[]" if {
	some v1 in input.ad.groups.Administrators
	not type_name(v1) in {"object"}
}

_unreadable contains "ad.groups.Administrators[].domain" if {
	some v1 in input.ad.groups.Administrators
	v := v1.domain
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups.Administrators[].domain" if {
	some v1 in input.ad.groups.Administrators
	not "domain" in object.keys(v1)
}

_unreadable contains "ad.groups.Administrators[].object_class" if {
	some v1 in input.ad.groups.Administrators
	v := v1.object_class
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups.Administrators[].object_class" if {
	some v1 in input.ad.groups.Administrators
	v := v1.object_class
	is_string(v)
	not v in {"computer", "foreignSecurityPrincipal", "group", "inetOrgPerson", "msDS-DelegatedManagedServiceAccount", "msDS-GroupManagedServiceAccount", "msDS-ManagedServiceAccount", "user"}
}

_unreadable contains "ad.groups.Administrators[].object_class" if {
	some v1 in input.ad.groups.Administrators
	not "object_class" in object.keys(v1)
}

_unreadable contains "ad.groups.Administrators[].sam_account_name" if {
	some v1 in input.ad.groups.Administrators
	v := v1.sam_account_name
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups.Administrators[].sam_account_name" if {
	some v1 in input.ad.groups.Administrators
	not "sam_account_name" in object.keys(v1)
}

_unreadable contains "ad.groups.Administrators[].sid" if {
	some v1 in input.ad.groups.Administrators
	not "sid" in object.keys(v1)
}

_unreadable contains "ad.groups[\"Account Operators\"][]" if {
	some v1 in input.ad.groups["Account Operators"]
	not type_name(v1) in {"object"}
}

_unreadable contains "ad.groups[\"Account Operators\"][]" if {
	some v1 in input.ad.groups["Account Operators"]
	count(object.keys(v1) & {"domain", "object_class", "sam_account_name", "sid"}) == 0
}

_unreadable contains "ad.groups[\"Account Operators\"][].object_class" if {
	some v1 in input.ad.groups["Account Operators"]
	v := v1.object_class
	is_string(v)
	not v in {"computer", "foreignSecurityPrincipal", "group", "inetOrgPerson", "msDS-DelegatedManagedServiceAccount", "msDS-GroupManagedServiceAccount", "msDS-ManagedServiceAccount", "user"}
}

_unreadable contains "ad.groups[\"Backup Operators\"][]" if {
	some v1 in input.ad.groups["Backup Operators"]
	not type_name(v1) in {"object"}
}

_unreadable contains "ad.groups[\"Backup Operators\"][]" if {
	some v1 in input.ad.groups["Backup Operators"]
	count(object.keys(v1) & {"domain", "object_class", "sam_account_name", "sid"}) == 0
}

_unreadable contains "ad.groups[\"Backup Operators\"][].domain" if {
	some v1 in input.ad.groups["Backup Operators"]
	v := v1.domain
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups[\"Backup Operators\"][].domain" if {
	some v1 in input.ad.groups["Backup Operators"]
	trim_space(v1.domain) == ""
}

_unreadable contains "ad.groups[\"Backup Operators\"][].object_class" if {
	some v1 in input.ad.groups["Backup Operators"]
	v := v1.object_class
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups[\"Backup Operators\"][].object_class" if {
	some v1 in input.ad.groups["Backup Operators"]
	trim_space(v1.object_class) == ""
}

_unreadable contains "ad.groups[\"Backup Operators\"][].object_class" if {
	some v1 in input.ad.groups["Backup Operators"]
	v := v1.object_class
	is_string(v)
	not v in {"computer", "foreignSecurityPrincipal", "group", "inetOrgPerson", "msDS-DelegatedManagedServiceAccount", "msDS-GroupManagedServiceAccount", "msDS-ManagedServiceAccount", "user"}
}

_unreadable contains "ad.groups[\"Backup Operators\"][].sam_account_name" if {
	some v1 in input.ad.groups["Backup Operators"]
	v := v1.sam_account_name
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups[\"Domain Admins\"][]" if {
	some v1 in input.ad.groups["Domain Admins"]
	not type_name(v1) in {"object"}
}

_unreadable contains "ad.groups[\"Domain Admins\"][].domain" if {
	some v1 in input.ad.groups["Domain Admins"]
	v := v1.domain
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups[\"Domain Admins\"][].domain" if {
	some v1 in input.ad.groups["Domain Admins"]
	not "domain" in object.keys(v1)
}

_unreadable contains "ad.groups[\"Domain Admins\"][].object_class" if {
	some v1 in input.ad.groups["Domain Admins"]
	v := v1.object_class
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups[\"Domain Admins\"][].object_class" if {
	some v1 in input.ad.groups["Domain Admins"]
	trim_space(v1.object_class) == ""
}

_unreadable contains "ad.groups[\"Domain Admins\"][].object_class" if {
	some v1 in input.ad.groups["Domain Admins"]
	v := v1.object_class
	is_string(v)
	not v in {"computer", "foreignSecurityPrincipal", "group", "inetOrgPerson", "msDS-DelegatedManagedServiceAccount", "msDS-GroupManagedServiceAccount", "msDS-ManagedServiceAccount", "user"}
}

_unreadable contains "ad.groups[\"Domain Admins\"][].object_class" if {
	some v1 in input.ad.groups["Domain Admins"]
	not "object_class" in object.keys(v1)
}

_unreadable contains "ad.groups[\"Domain Admins\"][].sam_account_name" if {
	some v1 in input.ad.groups["Domain Admins"]
	v := v1.sam_account_name
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups[\"Domain Admins\"][].sam_account_name" if {
	some v1 in input.ad.groups["Domain Admins"]
	not "sam_account_name" in object.keys(v1)
}

_unreadable contains "ad.groups[\"Domain Admins\"][].sid" if {
	some v1 in input.ad.groups["Domain Admins"]
	v := v1.sid
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups[\"Domain Admins\"][].sid" if {
	some v1 in input.ad.groups["Domain Admins"]
	trim_space(v1.sid) == ""
}

_unreadable contains "ad.groups[\"Domain Admins\"][].sid" if {
	some v1 in input.ad.groups["Domain Admins"]
	not "sid" in object.keys(v1)
}

_unreadable contains "ad.groups[\"Enterprise Admins\"][]" if {
	some v1 in input.ad.groups["Enterprise Admins"]
	not type_name(v1) in {"object"}
}

_unreadable contains "ad.groups[\"Enterprise Admins\"][].domain" if {
	some v1 in input.ad.groups["Enterprise Admins"]
	v := v1.domain
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups[\"Enterprise Admins\"][].domain" if {
	some v1 in input.ad.groups["Enterprise Admins"]
	not "domain" in object.keys(v1)
}

_unreadable contains "ad.groups[\"Enterprise Admins\"][].object_class" if {
	some v1 in input.ad.groups["Enterprise Admins"]
	v := v1.object_class
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups[\"Enterprise Admins\"][].object_class" if {
	some v1 in input.ad.groups["Enterprise Admins"]
	trim_space(v1.object_class) == ""
}

_unreadable contains "ad.groups[\"Enterprise Admins\"][].object_class" if {
	some v1 in input.ad.groups["Enterprise Admins"]
	v := v1.object_class
	is_string(v)
	not v in {"computer", "foreignSecurityPrincipal", "group", "inetOrgPerson", "msDS-DelegatedManagedServiceAccount", "msDS-GroupManagedServiceAccount", "msDS-ManagedServiceAccount", "user"}
}

_unreadable contains "ad.groups[\"Enterprise Admins\"][].object_class" if {
	some v1 in input.ad.groups["Enterprise Admins"]
	not "object_class" in object.keys(v1)
}

_unreadable contains "ad.groups[\"Enterprise Admins\"][].sam_account_name" if {
	some v1 in input.ad.groups["Enterprise Admins"]
	v := v1.sam_account_name
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups[\"Enterprise Admins\"][].sam_account_name" if {
	some v1 in input.ad.groups["Enterprise Admins"]
	not "sam_account_name" in object.keys(v1)
}

_unreadable contains "ad.groups[\"Enterprise Admins\"][].sid" if {
	some v1 in input.ad.groups["Enterprise Admins"]
	v := v1.sid
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups[\"Enterprise Admins\"][].sid" if {
	some v1 in input.ad.groups["Enterprise Admins"]
	trim_space(v1.sid) == ""
}

_unreadable contains "ad.groups[\"Enterprise Admins\"][].sid" if {
	some v1 in input.ad.groups["Enterprise Admins"]
	not "sid" in object.keys(v1)
}

_unreadable contains "ad.groups[\"Pre-Windows 2000 Compatible Access\"][]" if {
	some v1 in input.ad.groups["Pre-Windows 2000 Compatible Access"]
	not type_name(v1) in {"object"}
}

_unreadable contains "ad.groups[\"Pre-Windows 2000 Compatible Access\"][].sid" if {
	some v1 in input.ad.groups["Pre-Windows 2000 Compatible Access"]
	v := v1.sid
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups[\"Pre-Windows 2000 Compatible Access\"][].sid" if {
	some v1 in input.ad.groups["Pre-Windows 2000 Compatible Access"]
	trim_space(v1.sid) == ""
}

_unreadable contains "ad.groups[\"Pre-Windows 2000 Compatible Access\"][].sid" if {
	some v1 in input.ad.groups["Pre-Windows 2000 Compatible Access"]
	not "sid" in object.keys(v1)
}

_unreadable contains "ad.groups[\"Protected Users\"][]" if {
	some v1 in input.ad.groups["Protected Users"]
	not type_name(v1) in {"object"}
}

_unreadable contains "ad.groups[\"Schema Admins\"][]" if {
	some v1 in input.ad.groups["Schema Admins"]
	not type_name(v1) in {"object"}
}

_unreadable contains "ad.groups[\"Schema Admins\"][]" if {
	some v1 in input.ad.groups["Schema Admins"]
	count(object.keys(v1) & {"domain", "object_class", "sam_account_name", "sid"}) == 0
}

_unreadable contains "ad.groups[\"Schema Admins\"][].object_class" if {
	some v1 in input.ad.groups["Schema Admins"]
	v := v1.object_class
	is_string(v)
	not v in {"computer", "foreignSecurityPrincipal", "group", "inetOrgPerson", "msDS-DelegatedManagedServiceAccount", "msDS-GroupManagedServiceAccount", "msDS-ManagedServiceAccount", "user"}
}

_unreadable contains "ad.groups[]" if {
	some v1 in input.ad.groups
	not type_name(v1) in {"array"}
}

_unreadable contains "ad.groups[][]" if {
	some v1 in input.ad.groups
	some v2 in v1
	not type_name(v2) in {"object"}
}

_unreadable contains "ad.groups[][].object_class" if {
	some v1 in input.ad.groups
	some v2 in v1
	v := v2.object_class
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups[][].object_class" if {
	some v1 in input.ad.groups
	some v2 in v1
	trim_space(v2.object_class) == ""
}

_unreadable contains "ad.groups[][].object_class" if {
	some v1 in input.ad.groups
	some v2 in v1
	v := v2.object_class
	is_string(v)
	not v in {"computer", "foreignSecurityPrincipal", "group", "inetOrgPerson", "msDS-DelegatedManagedServiceAccount", "msDS-GroupManagedServiceAccount", "msDS-ManagedServiceAccount", "user"}
}

_unreadable contains "ad.groups[][].object_class" if {
	some v1 in input.ad.groups
	some v2 in v1
	not "object_class" in object.keys(v2)
}

_unreadable contains "ad.groups[][].sid" if {
	some v1 in input.ad.groups
	some v2 in v1
	v := v2.sid
	not type_name(v) in {"string"}
}

_unreadable contains "ad.groups[][].sid" if {
	some v1 in input.ad.groups
	some v2 in v1
	trim_space(v2.sid) == ""
}

_unreadable contains "ad.groups[][].sid" if {
	some v1 in input.ad.groups
	some v2 in v1
	not "sid" in object.keys(v2)
}

_unreadable contains "ad.sites" if {
	v := input.ad.sites
	not type_name(v) in {"array"}
}

_unreadable contains "ad.sites[]" if {
	some v1 in input.ad.sites
	not type_name(v1) in {"object"}
}

_unreadable contains "ad.trusts" if {
	v := input.ad.trusts
	not type_name(v) in {"array"}
}

_unreadable contains "ad.trusts[]" if {
	some v1 in input.ad.trusts
	not type_name(v1) in {"object"}
}

_unreadable contains "ad.trusts[]" if {
	some v1 in input.ad.trusts
	count(v1) == 0
}

_unreadable contains "ad.trusts[].direction" if {
	some v1 in input.ad.trusts
	v := v1.direction
	not type_name(v) in {"string"}
}

_unreadable contains "ad.trusts[].direction" if {
	some v1 in input.ad.trusts
	trim_space(v1.direction) == ""
}

_unreadable contains "ad.trusts[].direction" if {
	some v1 in input.ad.trusts
	v := v1.direction
	is_string(v)
	not v in {"BiDirectional", "Disabled", "Inbound", "Outbound"}
}

_unreadable contains "ad.trusts[].direction" if {
	some v1 in input.ad.trusts
	not "direction" in object.keys(v1)
}

_unreadable contains "ad.trusts[].name" if {
	some v1 in input.ad.trusts
	v := v1.name
	not type_name(v) in {"string"}
}

_unreadable contains "ad.trusts[].name" if {
	some v1 in input.ad.trusts
	not "name" in object.keys(v1)
}

_unreadable contains "ad.trusts[].trust_type" if {
	some v1 in input.ad.trusts
	v := v1.trust_type
	not type_name(v) in {"string"}
}

_unreadable contains "ad.trusts[].trust_type" if {
	some v1 in input.ad.trusts
	trim_space(v1.trust_type) == ""
}

_unreadable contains "ad.trusts[].trust_type" if {
	some v1 in input.ad.trusts
	v := v1.trust_type
	is_string(v)
	not v in {"CrossLink", "External", "Forest", "Kerberos", "ParentChild", "Realm", "Shortcut", "TreeRoot"}
}

_unreadable contains "ad.trusts[].trust_type" if {
	some v1 in input.ad.trusts
	not "trust_type" in object.keys(v1)
}

_unreadable contains "collection_status" if {
	v := input.collection_status
	not type_name(v) in {"object"}
}

_unreadable contains "collection_status.domain_controllers" if {
	v := input.collection_status.domain_controllers
	not type_name(v) in {"string"}
}

_unreadable contains "collection_status.sites" if {
	v := input.collection_status.sites
	not type_name(v) in {"string"}
}

_unreadable contains "collection_status.trusts" if {
	v := input.collection_status.trusts
	not type_name(v) in {"string"}
}

# the rules that read each of those places
_readers := {
	"ad": {"AD.0001", "AD.0002", "AD.0003", "AD.0004", "AD.0005", "AD.0008", "AD.0013", "AD.0016", "AD.0017", "AD.0018", "AD.0160", "AD.0190", "AD.0200", "AD.0205", "AD.0220", "AD.0240", "AD.0270", "DS00.1140_AD", "DS00.3200_AD", "DS00.3230_AD", "DS00.4140_AD", "DS00.6120_AD", "DS00.6140_AD", "DS00.7100_AD"},
	"ad.designations": {"AD.0001", "AD.0002", "AD.0003", "AD.0004", "AD.0005", "AD.0013", "AD.0017", "AD.0240", "DS00.1140_AD", "DS00.3200_AD", "DS00.4140_AD", "DS00.6120_AD", "DS00.6140_AD"},
	"ad.designations.availability_categorization": {"DS00.6120_AD", "DS00.6140_AD"},
	"ad.designations.availability_exclusion": {"AD.0017"},
	"ad.designations.documented_members[\"Group Policy Creator Owners\"]": {"AD.0240"},
	"ad.designations.documented_members[\"Group Policy Creator Owners\"][]": {"AD.0240"},
	"ad.designations.documented_members[\"Incoming Forest Trust Builders\"]": {"AD.0240"},
	"ad.designations.documented_members[\"Incoming Forest Trust Builders\"][]": {"AD.0240"},
	"ad.designations.same_org_forest_domains": {"DS00.3200_AD"},
	"ad.designations.same_org_forest_domains[]": {"DS00.3200_AD"},
	"ad.designations.service_accounts": {"AD.0017"},
	"ad.designations.service_accounts[]": {"AD.0017"},
	"ad.domain.dns_root": {"AD.0017"},
	"ad.domain.domain_mode": {"AD.0016", "AD.0017", "AD.0160"},
	"ad.domain_controllers": {"AD.0270", "DS00.6140_AD"},
	"ad.domain_controllers[]": {"AD.0270", "DS00.6140_AD"},
	"ad.forest_domains": {"DS00.3200_AD"},
	"ad.forest_domains[]": {"DS00.3200_AD"},
	"ad.groups.Administrators": {"AD.0017"},
	"ad.groups.Administrators[]": {"AD.0017"},
	"ad.groups.Administrators[].domain": {"AD.0017"},
	"ad.groups.Administrators[].object_class": {"AD.0017"},
	"ad.groups.Administrators[].sam_account_name": {"AD.0017"},
	"ad.groups.Administrators[].sid": {"AD.0017"},
	"ad.groups[\"Account Operators\"][]": {"AD.0017"},
	"ad.groups[\"Account Operators\"][].object_class": {"AD.0017"},
	"ad.groups[\"Backup Operators\"]": {"AD.0017"},
	"ad.groups[\"Backup Operators\"][]": {"AD.0017"},
	"ad.groups[\"Backup Operators\"][].domain": {"AD.0017"},
	"ad.groups[\"Backup Operators\"][].object_class": {"AD.0017"},
	"ad.groups[\"Backup Operators\"][].sam_account_name": {"AD.0017"},
	"ad.groups[\"Domain Admins\"]": {"AD.0002", "AD.0017", "DS00.3200_AD"},
	"ad.groups[\"Domain Admins\"][]": {"AD.0002", "AD.0017", "DS00.3200_AD"},
	"ad.groups[\"Domain Admins\"][].domain": {"AD.0017", "DS00.3200_AD"},
	"ad.groups[\"Domain Admins\"][].object_class": {"AD.0002", "AD.0017"},
	"ad.groups[\"Domain Admins\"][].sam_account_name": {"AD.0017"},
	"ad.groups[\"Domain Admins\"][].sid": {"AD.0002", "AD.0017"},
	"ad.groups[\"Enterprise Admins\"]": {"AD.0001", "AD.0017", "DS00.3200_AD"},
	"ad.groups[\"Enterprise Admins\"][]": {"AD.0001", "AD.0017", "DS00.3200_AD"},
	"ad.groups[\"Enterprise Admins\"][].domain": {"AD.0017", "DS00.3200_AD"},
	"ad.groups[\"Enterprise Admins\"][].object_class": {"AD.0001", "AD.0017"},
	"ad.groups[\"Enterprise Admins\"][].sam_account_name": {"AD.0017"},
	"ad.groups[\"Enterprise Admins\"][].sid": {"AD.0001", "AD.0017"},
	"ad.groups[\"Pre-Windows 2000 Compatible Access\"]": {"AD.0220"},
	"ad.groups[\"Pre-Windows 2000 Compatible Access\"][]": {"AD.0220"},
	"ad.groups[\"Pre-Windows 2000 Compatible Access\"][].sid": {"AD.0220"},
	"ad.groups[\"Protected Users\"][]": {"AD.0017"},
	"ad.groups[\"Schema Admins\"][]": {"AD.0017", "DS00.3200_AD"},
	"ad.groups[\"Schema Admins\"][].object_class": {"AD.0017"},
	"ad.groups[]": {"AD.0001", "AD.0002", "AD.0003", "AD.0004", "AD.0005", "AD.0017"},
	"ad.groups[][]": {"AD.0001", "AD.0002", "AD.0003", "AD.0004", "AD.0005", "AD.0017"},
	"ad.groups[][].object_class": {"AD.0001", "AD.0002", "AD.0003", "AD.0004", "AD.0005", "AD.0017"},
	"ad.groups[][].sid": {"AD.0001", "AD.0002", "AD.0003", "AD.0004", "AD.0017"},
	"ad.sites": {"DS00.3230_AD"},
	"ad.sites[]": {"DS00.3230_AD"},
	"ad.trusts": {"AD.0190", "AD.0200", "DS00.7100_AD"},
	"ad.trusts[]": {"AD.0190", "AD.0200", "DS00.7100_AD"},
	"ad.trusts[].direction": {"AD.0190", "AD.0200", "DS00.7100_AD"},
	"ad.trusts[].name": {"AD.0190", "AD.0200", "DS00.7100_AD"},
	"ad.trusts[].trust_type": {"AD.0190", "AD.0200", "DS00.7100_AD"},
	"collection_status": {"AD.0008", "AD.0018", "AD.0190", "AD.0200", "AD.0270", "DS00.3230_AD", "DS00.6140_AD", "DS00.7100_AD"},
	"collection_status.domain_controllers": {"AD.0270", "DS00.6140_AD"},
	"collection_status.sites": {"DS00.3230_AD"},
	"collection_status.trusts": {"AD.0190", "AD.0200", "DS00.7100_AD"},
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
		finding_r_ad_0001,
		finding_r_ad_0002,
		finding_r_ad_0003,
		finding_r_ad_0004,
		finding_r_ad_0005,
		finding_r_ad_0008,
		finding_r_ad_0009,
		finding_r_ad_0013,
		finding_r_ad_0015,
		finding_r_ad_0016,
		finding_r_ad_0017,
		finding_r_ad_0018,
		finding_r_ad_0151,
		finding_r_ad_0160,
		finding_r_ad_0170,
		finding_r_ad_0180,
		finding_r_ad_0181,
		finding_r_ad_0190,
		finding_r_ad_0200,
		finding_r_ad_0205,
		finding_r_ad_0220,
		finding_r_ad_0240,
		finding_r_ad_0260,
		finding_r_ad_0270,
		finding_r_ad_au_0001,
		finding_r_ad_au_0002,
		finding_r_ad_au_0003,
		finding_r_ds00_0160_ad,
		finding_r_ds00_1120_ad,
		finding_r_ds00_1140_ad,
		finding_r_ds00_3200_ad,
		finding_r_ds00_3230_ad,
		finding_r_ds00_4140_ad,
		finding_r_ds00_6120_ad,
		finding_r_ds00_6140_ad,
		finding_r_ds00_7100_ad,
	]
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
