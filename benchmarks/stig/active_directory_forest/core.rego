# METADATA
# title: "DISA STIG — Active Directory Forest Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_active_directory_forest
#   source: disa
#   domains: [windows, identity]
#   coverage:
#     checks: 7
#     cited: 7
#     density: section
#     basis: role
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.active_directory_forest.core

# DISA STIG — Active Directory Forest Security Technical Implementation Guide
# V3R2 | Release: 2 Benchmark Date: 02 Jul 2025
# 7 rules — every rule in the catalog (3 CAT I): 3 machine-checked,
# 2 machine-checked plus an attestation, 2 attestation-only (DISA's check is a
# documentation review or human judgment); 3 carry the check's Not Applicable clause.
# IDs/severities/titles verified against the DISA XCCDF on 2026-12-05
# (tools/stig_generators/gen_windows_services.py; regenerate, don't hand-edit).
# FAIL-CLOSED: a rule whose evidence is absent is Open with detail
# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until
# input.attest.<key> is true; Not_Applicable only on an explicit fact. Input contract:
#   Active Directory Forest input contract (one evaluation per forest, on a forest-root domain controller;
#   facts from microsoft.ad modules / the ActiveDirectory PowerShell module via ansible.windows.win_powershell):
#     input.ad_forest.schema_admins             : Get-ADGroupMember "Schema Admins" -> [{name, sid, object_class}]
#     input.ad_forest.directory_service         : the CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration
#                                                 object (Get-ADObject -Properties dsHeuristics) as an object;
#                                                 .dsHeuristics is absent / null when the attribute is not defined
#     input.ad_forest.host_is_root_pdc_emulator : bool, this DC holds the forest-root PDC Emulator role
#                                                 (Get-ADDomain -Identity <root>).PDCEmulator == this host
#     input.w32time.type / input.w32time.ntp_server : "W32tm /query /configuration" NtpClient Type and NtpServer
#                                                 (NtpServer as printed: "tick.example.mil,0x9 tock.example.mil,0x9")
#     input.ad_forest.approved_time_sources     : the organization's list of external DoD time sources (host names)
#     input.ad_forest.schema_acl                : Get-Acl "AD:CN=Schema,CN=Configuration,<root>" .Access ->
#                                                 [{identity ("CONTOSO\Schema Admins"), access_type ("Allow"|"Deny"),
#                                                   rights ("ReadProperty, GenericExecute"), object_type (the ACE's
#                                                   ObjectType resolved to the extended right's display name, or
#                                                   its rightsGuid; null for an ACE without one)}]
#     input.adcs.installed                      : bool, AD CS Certification Authority role installed (win_feature ADCS-Cert-Authority)
#     input.adcs.templates                      : published certificate templates [{name, enrollee_supplies_subject (bool,
#                                                 CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT), manual_approval_required (bool,
#                                                 CT_FLAG_PEND_ALL_REQUESTS)}]
#     input.collection_status.<query>           : "ok" when a list query (adcs_templates) ran to completion
#     input.attest.<key>                        : organizational attestations (see each rule)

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

# ── forest helpers ─────────────────────────────────────────────────────────────────────────────
# dsHeuristics: a finding only when the attribute is defined and its 7th character is "2"
_ds_heuristics_ok(ds) if {
	is_object(ds)
	object.get(ds, "dsHeuristics", null) == null
	some v in ds
	v != null
}

_ds_heuristics_ok(ds) if {
	is_string(ds.dsHeuristics)
	count(ds.dsHeuristics) < 7
}

_ds_heuristics_ok(ds) if {
	is_string(ds.dsHeuristics)
	count(ds.dsHeuristics) >= 7
	substring(ds.dsHeuristics, 6, 1) != "2"
}

# NtpServer "a,0x9 b,0x8" -> {"a", "b"}
_ntp_servers(s) := {lower(split(p, ",")[0]) | some p in split(trim_space(s), " "); trim_space(p) != ""} if is_string(s)

# Schema object permissions "at least as restrictive as" the check lists. Deny entries only restrict.
_schema_read := {"GenericRead", "ReadProperty", "ListChildren", "ListObject", "ReadControl"}

_schema_ace_ok(a) if a.access_type == "Deny"

_schema_ace_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) in {"system"}
}

_schema_ace_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) == "authenticated users"
	every r in _rights(a.rights) {
		r in _schema_read
	}
}

# replication extended rights are ExtendedRight entries whose object_type names the right (display name or
# rightsGuid). An ExtendedRight with no object_type grants EVERY extended right (Change Schema Master
# included), so it is not "at least as restrictive". Read is permitted as well.
_xr := {
	"replicating directory changes": "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
	"replicating directory changes all": "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
	"replicating directory changes in filtered set": "89e95b76-444d-4c62-991a-0facbeda640c",
	"manage replication topology": "1131f6ac-9c07-11d1-f79f-00c04fc2dcd2",
	"replication synchronization": "1131f6ab-9c07-11d1-f79f-00c04fc2dcd2",
}

_xr_allowed := {
	"enterprise read-only domain controllers": {
		"replicating directory changes", "replicating directory changes all",
		"replicating directory changes in filtered set",
	},
	"administrators": object.keys(_xr),
	"enterprise domain controllers": object.keys(_xr),
}

_xr_named(a, who) if {
	is_string(a.object_type)
	some n in _xr_allowed[who]
	lower(trim_space(a.object_type)) in {n, _xr[n]}
}

_schema_ace_ok(a) if {
	a.access_type == "Allow"
	who := _short(a.identity)
	who in object.keys(_xr_allowed)
	every r in _rights(a.rights) {
		r in (_schema_read | {"ExtendedRight"})
	}
	_xr_ok(a, who)
}

_xr_ok(a, _) if not "ExtendedRight" in _rights(a.rights)

_xr_ok(a, who) if _xr_named(a, who)

# Schema Admins: all except Full Control, Delete and Delete subtree
_schema_ace_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) == "schema admins"
	count(_rights(a.rights) & {"GenericAll", "Delete", "DeleteTree"}) == 0
}

# a template that lets the requester supply the subject must require manual (CA manager) approval
_template_ok(t) if t.enrollee_supplies_subject == false

_template_ok(t) if {
	t.enrollee_supplies_subject == true
	t.manual_approval_required == true
}

# AD.0017 | V-243502 | CAT II | machine+attestation
missing_r_ad_0017 := [concat(".", p) | some p in [["ad_forest", "schema_admins"]]; not _collected(p)]

default r_ad_0017 := false

r_ad_0017 if {
	count(missing_r_ad_0017) == 0
	is_array(input.ad_forest.schema_admins)
	count(input.ad_forest.schema_admins) == 0
}

r_ad_0017 if {
	count(missing_r_ad_0017) == 0
	input.attest.schema_change_in_progress == true
}

default na_r_ad_0017 := false

status_r_ad_0017 := "Not_Applicable" if na_r_ad_0017

status_r_ad_0017 := "Not_a_Finding" if {
	not na_r_ad_0017
	r_ad_0017
}

status_r_ad_0017 := "Open" if {
	not na_r_ad_0017
	not r_ad_0017
}

detail_r_ad_0017 := "AD.0017: Not_Applicable — " if na_r_ad_0017

detail_r_ad_0017 := "AD.0017: Not_a_Finding" if {
	not na_r_ad_0017
	r_ad_0017
}

detail_r_ad_0017 := sprintf("%s: evidence missing — %s not collected", ["AD.0017", concat(", ", missing_r_ad_0017)]) if {
	not na_r_ad_0017
	count(missing_r_ad_0017) > 0
}

detail_r_ad_0017 := "AD.0017: check failed — Schema Admins must have no members when schema changes are not being made (or input.attest.schema_change_in_progress: a schema change is being made now and each Schema Admins member was verified necessary with the ISSO)" if {
	not na_r_ad_0017
	count(missing_r_ad_0017) == 0
	not r_ad_0017
}

finding_r_ad_0017 := {
	"vuln_id": "V-243502",
	"stig_id": "AD.0017",
	"severity": "CAT II",
	"rule_title": "Membership to the Schema Admins group must be limited.",
	"check_type": "machine+attestation",
	"status": status_r_ad_0017,
	"detail": detail_r_ad_0017,
}

# AD.0230 | V-243503 | CAT II | machine
missing_r_ad_0230 := [concat(".", p) | some p in [["ad_forest", "directory_service"]]; not _collected(p)]

default r_ad_0230 := false

r_ad_0230 if {
	count(missing_r_ad_0230) == 0
	_ds_heuristics_ok(input.ad_forest.directory_service)
}

default na_r_ad_0230 := false

status_r_ad_0230 := "Not_Applicable" if na_r_ad_0230

status_r_ad_0230 := "Not_a_Finding" if {
	not na_r_ad_0230
	r_ad_0230
}

status_r_ad_0230 := "Open" if {
	not na_r_ad_0230
	not r_ad_0230
}

detail_r_ad_0230 := "AD.0230: Not_Applicable — " if na_r_ad_0230

detail_r_ad_0230 := "AD.0230: Not_a_Finding" if {
	not na_r_ad_0230
	r_ad_0230
}

detail_r_ad_0230 := sprintf("%s: evidence missing — %s not collected", ["AD.0230", concat(", ", missing_r_ad_0230)]) if {
	not na_r_ad_0230
	count(missing_r_ad_0230) > 0
}

detail_r_ad_0230 := "AD.0230: check failed — dsHeuristics, if defined, must not have \"2\" as its 7th character (anonymous access above rootDSE)" if {
	not na_r_ad_0230
	count(missing_r_ad_0230) == 0
	not r_ad_0230
}

finding_r_ad_0230 := {
	"vuln_id": "V-243503",
	"stig_id": "AD.0230",
	"severity": "CAT II",
	"rule_title": "Anonymous Access to AD forest data above the rootDSE level must be disabled.",
	"check_type": "machine",
	"status": status_r_ad_0230,
	"detail": detail_r_ad_0230,
}

# AD.0295 | V-243504 | CAT II | machine+attestation
missing_r_ad_0295 := [concat(".", p) | some p in [["w32time", "type"], ["w32time", "ntp_server"], ["ad_forest", "approved_time_sources"], ["ad_forest", "host_is_root_pdc_emulator"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_ad_0295 := [concat(".", p) | some p in [["ad_forest", "host_is_root_pdc_emulator"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_ad_0295 if {
	count([p | some p in [["ad_forest", "host_is_root_pdc_emulator"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_ad_0295) == 0
}

default r_ad_0295 := false

r_ad_0295 if {
	count(missing_r_ad_0295) == 0
	count(untyped_r_ad_0295) == 0
	input.w32time.type == "NTP"
	count(_ntp_servers(input.w32time.ntp_server)) > 0
	every s in _ntp_servers(input.w32time.ntp_server) {
		s in {lower(a) | some a in input.ad_forest.approved_time_sources}
	}
}

r_ad_0295 if {
	count(missing_r_ad_0295) == 0
	count(untyped_r_ad_0295) == 0
	input.attest.alternate_time_sync_tool_dod_source == true
}

default na_r_ad_0295 := false

na_r_ad_0295 if {
	selectors_ok_r_ad_0295
	input.ad_forest.host_is_root_pdc_emulator == false
}

status_r_ad_0295 := "Not_Applicable" if na_r_ad_0295

status_r_ad_0295 := "Not_a_Finding" if {
	not na_r_ad_0295
	r_ad_0295
}

status_r_ad_0295 := "Open" if {
	not na_r_ad_0295
	not r_ad_0295
}

detail_r_ad_0295 := "AD.0295: Not_Applicable — this domain controller does not hold the forest-root PDC Emulator role" if na_r_ad_0295

detail_r_ad_0295 := "AD.0295: Not_a_Finding" if {
	not na_r_ad_0295
	r_ad_0295
}

detail_r_ad_0295 := sprintf("%s: evidence missing — %s not collected", ["AD.0295", concat(", ", missing_r_ad_0295)]) if {
	not na_r_ad_0295
	count(missing_r_ad_0295) > 0
}

detail_r_ad_0295 := sprintf("%s: evidence invalid — %s must be boolean true or false", ["AD.0295", concat(", ", untyped_r_ad_0295)]) if {
	not na_r_ad_0295
	count(missing_r_ad_0295) == 0
	count(untyped_r_ad_0295) > 0
}

detail_r_ad_0295 := "AD.0295: check failed — forest-root PDC Emulator: NtpClient Type must be \"NTP\" and every NtpServer an approved external DoD time source (or input.attest.alternate_time_sync_tool_dod_source: an alternate time synchronization tool is enabled and synchronizes with an external DoD time source)" if {
	not na_r_ad_0295
	count(missing_r_ad_0295) == 0
	count(untyped_r_ad_0295) == 0
	not r_ad_0295
}

finding_r_ad_0295 := {
	"vuln_id": "V-243504",
	"stig_id": "AD.0295",
	"severity": "CAT II",
	"rule_title": "The Windows Time Service on the forest root PDC Emulator must be configured to acquire its time from an external time source.",
	"check_type": "machine+attestation",
	"status": status_r_ad_0295,
	"detail": detail_r_ad_0295,
}

# AD.3145_AD | V-269098 | CAT I | machine
missing_r_ad_3145_ad := [concat(".", p) | some p in [["adcs", "templates"], ["adcs", "installed"], ["collection_status", "adcs_templates"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_ad_3145_ad := [concat(".", p) | some p in [["adcs", "installed"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_ad_3145_ad if {
	count([p | some p in [["adcs", "installed"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_ad_3145_ad) == 0
}

default r_ad_3145_ad := false

r_ad_3145_ad if {
	count(missing_r_ad_3145_ad) == 0
	count(untyped_r_ad_3145_ad) == 0
	is_array(input.adcs.templates)
	input.collection_status.adcs_templates == "ok"
	every t in input.adcs.templates {
		_template_ok(t)
	}
}

default na_r_ad_3145_ad := false

na_r_ad_3145_ad if {
	selectors_ok_r_ad_3145_ad
	input.adcs.installed == false
}

status_r_ad_3145_ad := "Not_Applicable" if na_r_ad_3145_ad

status_r_ad_3145_ad := "Not_a_Finding" if {
	not na_r_ad_3145_ad
	r_ad_3145_ad
}

status_r_ad_3145_ad := "Open" if {
	not na_r_ad_3145_ad
	not r_ad_3145_ad
}

detail_r_ad_3145_ad := "AD.3145_AD: Not_Applicable — AD CS is not installed" if na_r_ad_3145_ad

detail_r_ad_3145_ad := "AD.3145_AD: Not_a_Finding" if {
	not na_r_ad_3145_ad
	r_ad_3145_ad
}

detail_r_ad_3145_ad := sprintf("%s: evidence missing — %s not collected", ["AD.3145_AD", concat(", ", missing_r_ad_3145_ad)]) if {
	not na_r_ad_3145_ad
	count(missing_r_ad_3145_ad) > 0
}

detail_r_ad_3145_ad := sprintf("%s: evidence invalid — %s must be boolean true or false", ["AD.3145_AD", concat(", ", untyped_r_ad_3145_ad)]) if {
	not na_r_ad_3145_ad
	count(missing_r_ad_3145_ad) == 0
	count(untyped_r_ad_3145_ad) > 0
}

detail_r_ad_3145_ad := "AD.3145_AD: check failed — every certificate template that lets the requester supply the subject name must require CA certificate manager approval" if {
	not na_r_ad_3145_ad
	count(missing_r_ad_3145_ad) == 0
	count(untyped_r_ad_3145_ad) == 0
	not r_ad_3145_ad
}

finding_r_ad_3145_ad := {
	"vuln_id": "V-269098",
	"stig_id": "AD.3145_AD",
	"severity": "CAT I",
	"rule_title": "Windows Server hosting Active Directory Certificate Services (AD CS) must enforce Certificate Authority (CA) certificate management approval for certificate requests.",
	"check_type": "machine",
	"status": status_r_ad_3145_ad,
	"detail": detail_r_ad_3145_ad,
}

# AD.3150_AD | V-269099 | CAT I | attestation
missing_r_ad_3150_ad := [concat(".", p) | some p in [["adcs", "installed"]]; not _collected(p)]

# the yes/no facts the Not Applicable clause reads: only boolean true / false is an answer, and the
# clause applies only when every one of them is one
untyped_r_ad_3150_ad := [concat(".", p) | some p in [["adcs", "installed"]]; _collected(p); not is_boolean(object.get(input, p, null))]

selectors_ok_r_ad_3150_ad if {
	count([p | some p in [["adcs", "installed"]]; not is_boolean(object.get(input, p, null))]) == 0
	count(untyped_r_ad_3150_ad) == 0
}

default r_ad_3150_ad := false

r_ad_3150_ad if {
	count(missing_r_ad_3150_ad) == 0
	count(untyped_r_ad_3150_ad) == 0
	input.attest.adcs_managed_from_tier0_paw == true
}

default na_r_ad_3150_ad := false

na_r_ad_3150_ad if {
	selectors_ok_r_ad_3150_ad
	input.adcs.installed == false
}

status_r_ad_3150_ad := "Not_Applicable" if na_r_ad_3150_ad

status_r_ad_3150_ad := "Not_a_Finding" if {
	not na_r_ad_3150_ad
	r_ad_3150_ad
}

status_r_ad_3150_ad := "Open" if {
	not na_r_ad_3150_ad
	not r_ad_3150_ad
}

detail_r_ad_3150_ad := "AD.3150_AD: Not_Applicable — AD CS is not installed" if na_r_ad_3150_ad

detail_r_ad_3150_ad := "AD.3150_AD: Not_a_Finding" if {
	not na_r_ad_3150_ad
	r_ad_3150_ad
}

detail_r_ad_3150_ad := sprintf("%s: evidence missing — %s not collected", ["AD.3150_AD", concat(", ", missing_r_ad_3150_ad)]) if {
	not na_r_ad_3150_ad
	count(missing_r_ad_3150_ad) > 0
}

detail_r_ad_3150_ad := sprintf("%s: evidence invalid — %s must be boolean true or false", ["AD.3150_AD", concat(", ", untyped_r_ad_3150_ad)]) if {
	not na_r_ad_3150_ad
	count(missing_r_ad_3150_ad) == 0
	count(untyped_r_ad_3150_ad) > 0
}

detail_r_ad_3150_ad := "AD.3150_AD: not attested — input.attest.adcs_managed_from_tier0_paw must be true (one or more tier 0 PAWs are set aside for AD CS management with a dedicated AD CS admin account)" if {
	not na_r_ad_3150_ad
	count(missing_r_ad_3150_ad) == 0
	count(untyped_r_ad_3150_ad) == 0
	not r_ad_3150_ad
}

finding_r_ad_3150_ad := {
	"vuln_id": "V-269099",
	"stig_id": "AD.3150_AD",
	"severity": "CAT I",
	"rule_title": "Windows Server running Active Directory Certificate Services (AD CS) must be managed by a PAW tier 0.",
	"check_type": "attestation",
	"status": status_r_ad_3150_ad,
	"detail": detail_r_ad_3150_ad,
}

# DS00.0100_AD | V-243505 | CAT III | attestation
missing_r_ds00_0100_ad := []

default r_ds00_0100_ad := false

r_ds00_0100_ad if {
	count(missing_r_ds00_0100_ad) == 0
	input.attest.schema_changes_configuration_managed == true
}

default na_r_ds00_0100_ad := false

status_r_ds00_0100_ad := "Not_Applicable" if na_r_ds00_0100_ad

status_r_ds00_0100_ad := "Not_a_Finding" if {
	not na_r_ds00_0100_ad
	r_ds00_0100_ad
}

status_r_ds00_0100_ad := "Open" if {
	not na_r_ds00_0100_ad
	not r_ds00_0100_ad
}

detail_r_ds00_0100_ad := "DS00.0100_AD: Not_Applicable — " if na_r_ds00_0100_ad

detail_r_ds00_0100_ad := "DS00.0100_AD: Not_a_Finding" if {
	not na_r_ds00_0100_ad
	r_ds00_0100_ad
}

detail_r_ds00_0100_ad := sprintf("%s: evidence missing — %s not collected", ["DS00.0100_AD", concat(", ", missing_r_ds00_0100_ad)]) if {
	not na_r_ds00_0100_ad
	count(missing_r_ds00_0100_ad) > 0
}

detail_r_ds00_0100_ad := "DS00.0100_AD: not attested — input.attest.schema_changes_configuration_managed must be true (a local policy requires AD schema changes to go through a configuration management process)" if {
	not na_r_ds00_0100_ad
	count(missing_r_ds00_0100_ad) == 0
	not r_ds00_0100_ad
}

finding_r_ds00_0100_ad := {
	"vuln_id": "V-243505",
	"stig_id": "DS00.0100_AD",
	"severity": "CAT III",
	"rule_title": "Changes to the AD schema must be subject to a documented configuration management process.",
	"check_type": "attestation",
	"status": status_r_ds00_0100_ad,
	"detail": detail_r_ds00_0100_ad,
}

# DS00.3140_AD | V-243506 | CAT I | machine
missing_r_ds00_3140_ad := [concat(".", p) | some p in [["ad_forest", "schema_acl"]]; not _collected(p)]

default r_ds00_3140_ad := false

r_ds00_3140_ad if {
	count(missing_r_ds00_3140_ad) == 0
	is_array(input.ad_forest.schema_acl)
	count(input.ad_forest.schema_acl) > 0
	every a in input.ad_forest.schema_acl {
		_schema_ace_ok(a)
	}
}

default na_r_ds00_3140_ad := false

status_r_ds00_3140_ad := "Not_Applicable" if na_r_ds00_3140_ad

status_r_ds00_3140_ad := "Not_a_Finding" if {
	not na_r_ds00_3140_ad
	r_ds00_3140_ad
}

status_r_ds00_3140_ad := "Open" if {
	not na_r_ds00_3140_ad
	not r_ds00_3140_ad
}

detail_r_ds00_3140_ad := "DS00.3140_AD: Not_Applicable — " if na_r_ds00_3140_ad

detail_r_ds00_3140_ad := "DS00.3140_AD: Not_a_Finding" if {
	not na_r_ds00_3140_ad
	r_ds00_3140_ad
}

detail_r_ds00_3140_ad := sprintf("%s: evidence missing — %s not collected", ["DS00.3140_AD", concat(", ", missing_r_ds00_3140_ad)]) if {
	not na_r_ds00_3140_ad
	count(missing_r_ds00_3140_ad) > 0
}

detail_r_ds00_3140_ad := "DS00.3140_AD: check failed — every Allow entry on the Schema object must be one of the principals and rights the check lists" if {
	not na_r_ds00_3140_ad
	count(missing_r_ds00_3140_ad) == 0
	not r_ds00_3140_ad
}

finding_r_ds00_3140_ad := {
	"vuln_id": "V-243506",
	"stig_id": "DS00.3140_AD",
	"severity": "CAT I",
	"rule_title": "Update access to the directory schema must be restricted to appropriate accounts.",
	"check_type": "machine",
	"status": status_r_ds00_3140_ad,
	"detail": detail_r_ds00_3140_ad,
}

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "ad_forest.approved_time_sources[]" if {
	some v1 in input.ad_forest.approved_time_sources
	not type_name(v1) in {"string"}
}

_unreadable contains "ad_forest.approved_time_sources[]" if {
	some v1 in input.ad_forest.approved_time_sources
	trim_space(v1) == ""
}

_unreadable contains "ad_forest.directory_service.dsHeuristics" if {
	v := input.ad_forest.directory_service.dsHeuristics
	not type_name(v) in {"number", "string"}
}

_unreadable contains "ad_forest.schema_acl[].rights" if {
	some v1 in input.ad_forest.schema_acl
	v := v1.rights
	is_string(v)
	some w in split(v, ",")
	not trim_space(w) in {"AccessSystemSecurity", "CreateChild", "Delete", "DeleteChild", "DeleteTree", "ExtendedRight", "GenericAll", "GenericExecute", "GenericRead", "GenericWrite", "ListChildren", "ListObject", "ReadControl", "ReadProperty", "Self", "Synchronize", "WriteDacl", "WriteOwner", "WriteProperty"}
}

# the rules that read each of those places
_readers := {
	"ad_forest.approved_time_sources[]": {"AD.0295"},
	"ad_forest.directory_service.dsHeuristics": {"AD.0230"},
	"ad_forest.schema_acl[].rights": {"DS00.3140_AD"},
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
		finding_r_ad_0017,
		finding_r_ad_0230,
		finding_r_ad_0295,
		finding_r_ad_3145_ad,
		finding_r_ad_3150_ad,
		finding_r_ds00_0100_ad,
		finding_r_ds00_3140_ad,
	]
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
