# METADATA
# title: "NIST SP 800-171 Rev 3 - Physical Protection (PE) Requirements"
# custom:
#   class: compliance
#   framework: nist_sp_800_171
#   source: nist
#   domains: [us-federal, security-controls]
#   coverage:
#     checks: 13
#     cited: 4
#     expected: 4
#     found: 4
#     scope: module
#     density: full
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package nist.sp800_171.physical_protection

import rego.v1

# NIST SP 800-171 Rev 3 - Physical Protection (PE) Requirements
#
# Ids are NIST SP 800-171 Rev 3 element identifiers from the NIST CPRT export
# (https://csrc.nist.gov/extensions/nudp/services/json/nudp/framework/version/SP_800_171_3_0_0/export/json?element=all, sha256 19d18ef88700e468..., retrieved 2026-10-13).
# The fact checks below were written against the Rev 2 statements; each is re-keyed to the Rev 3
# requirement that carries its Rev 2 slot. A Rev 2 slot withdrawn in Rev 3 with "Incorporated into"
# is keyed to the incorporating requirement(s); one withdrawn as "Addressed by", recategorized as
# NCO, technology-specific or for consistency with SP 800-53 is retired: its rule is kept for lineage
# but it emits no violation and is not a Rev 3 control. Rev 3 status per requirement (attestation
# plus these facts) is computed by nist_800_171_main.rego (package nist_800_171.main).
# Family: 03.10 Physical Protection — Protecting Controlled Unclassified Information (CUI)

# 03.10.01 Physical Access Authorizations (Rev 2 3.10.1): Limit physical access to organizational systems to authorized individuals
default physical_access_limited := false

physical_access_limited if {
	input.nist_800_171.physical_protection.access.authorized_individuals_only == true
	input.nist_800_171.physical_protection.access.access_controls_implemented == true
	input.nist_800_171.physical_protection.access.access_list_maintained == true
}

# 03.10.02 Monitoring Physical Access (Rev 2 3.10.2): Protect and monitor the physical facility and support infrastructure for
#          organizational systems
default facility_monitoring := false

facility_monitoring if {
	input.nist_800_171.physical_protection.monitoring.facility_monitored == true
	input.nist_800_171.physical_protection.monitoring.support_infrastructure_monitored == true
	input.nist_800_171.physical_protection.monitoring.monitoring_continuous == true
}

# 03.10.07 (Rev 2 3.10.3, withdrawn in Rev 3: Incorporated into 03.10.07.): Escort visitors and monitor visitor activity
default visitor_escort := false

visitor_escort if {
	input.nist_800_171.physical_protection.visitors.escort_required == true
	input.nist_800_171.physical_protection.visitors.activity_monitored == true
	input.nist_800_171.physical_protection.visitors.visitor_log_maintained == true
}

# Organization-defined parameters (threshold review 2026-12-04). NIST SP 800-171 Rev 3 leaves these values to
# the organization ("[Assignment: organization-defined ...]", SP 800-171A ODP statements "... is defined";
# NIST CPRT export cited above). The organization's value is read from input.nist_800_171.org_defined.<name>.
# When a name is absent, the library default below applies: it is the number this module compared against
# before 2026-12-16 and is NOT a figure from SP 800-171. A value that is supplied but is not a number above
# zero does not pass (0 and negative values stand for "never" or "no limit" on most platforms).
_odp_defaults := {
	"physical_access_log_retention_days": 90, # 03.10.07.b: "Maintain physical access audit logs for entry or exit points." (no period stated)
}

_odp_supplied(name) := object.get(input, ["nist_800_171", "org_defined", name], null)

_odp(name) := _odp_defaults[name] if _odp_supplied(name) == null

_odp(name) := v if {
	v := _odp_supplied(name)
	is_number(v)
	v > 0
}

_odp_text(name) := sprintf("%v (library default, not a figure from SP 800-171; set input.nist_800_171.org_defined.%s)", [_odp_defaults[name], name]) if _odp_supplied(name) == null

_odp_text(name) := sprintf("%v (organization-defined, input.nist_800_171.org_defined.%s)", [_odp(name), name]) if {
	_odp_supplied(name) != null
	_odp(name)
}

_odp_text(name) := sprintf("not usable: input.nist_800_171.org_defined.%s is %s, and it must be a number above zero", [name, json.marshal(_odp_supplied(name))]) if {
	_odp_supplied(name) != null
	not _odp(name)
}

# 03.10.07 (Rev 2 3.10.4, withdrawn in Rev 3: Incorporated into 03.10.07.): Maintain audit logs of physical access
default physical_access_logs := false

physical_access_logs if {
	input.nist_800_171.physical_protection.access_logs.logs_maintained == true
	input.nist_800_171.physical_protection.access_logs.covers_all_entry_points == true
	is_number(input.nist_800_171.physical_protection.access_logs.retention_period_days)
	input.nist_800_171.physical_protection.access_logs.retention_period_days >= _odp("physical_access_log_retention_days")
	input.nist_800_171.physical_protection.access_logs.reviewed_periodically == true
}

# 03.10.07 (Rev 2 3.10.5, withdrawn in Rev 3: Incorporated into 03.10.07.): Control and manage physical access devices such as keys, locks, combinations,
#          and card readers
default physical_access_devices_managed := false

physical_access_devices_managed if {
	input.nist_800_171.physical_protection.access_devices.inventory_maintained == true
	input.nist_800_171.physical_protection.access_devices.issuance_tracked == true
	input.nist_800_171.physical_protection.access_devices.revocation_procedures == true
	input.nist_800_171.physical_protection.access_devices.periodic_audit == true
}

# 03.10.06 Alternate Work Site (Rev 2 3.10.6): Enforce safeguarding measures for CUI at alternate work sites
default alternate_work_site_safeguards := false

alternate_work_site_safeguards if {
	input.nist_800_171.physical_protection.alternate_sites.safeguards_defined == true
	input.nist_800_171.physical_protection.alternate_sites.safeguards_enforced == true
	input.nist_800_171.physical_protection.alternate_sites.includes_remote_work == true
}

# Violations set
violations contains msg if {
	not physical_access_limited
	msg := "NIST SP 800-171 03.10.01: Physical access to organizational systems must be limited to authorized individuals with maintained access lists"
}

violations contains msg if {
	not facility_monitoring
	msg := "NIST SP 800-171 03.10.02: Physical facilities and support infrastructure for organizational systems must be continuously protected and monitored"
}

violations contains msg if {
	not visitor_escort
	msg := "NIST SP 800-171 03.10.07 (Rev 2 3.10.3, withdrawn in Rev 3: Incorporated into 03.10.07.): Visitors must be escorted and their activity monitored, with visitor logs maintained"
}

violations contains msg if {
	not physical_access_logs
	msg := sprintf("NIST SP 800-171 03.10.07 (Rev 2 3.10.4, withdrawn in Rev 3: Incorporated into 03.10.07.): Audit logs of physical access must be maintained for all entry points and reviewed periodically. 03.10.07.b names no retention period: this check needs logs retained at least %s days", [_odp_text("physical_access_log_retention_days")])
}

violations contains msg if {
	not physical_access_devices_managed
	msg := "NIST SP 800-171 03.10.07 (Rev 2 3.10.5, withdrawn in Rev 3: Incorporated into 03.10.07.): Physical access devices (keys, cards, PINs) must be inventoried, tracked, with revocation procedures and periodic audits"
}

violations contains msg if {
	not alternate_work_site_safeguards
	msg := "NIST SP 800-171 03.10.06: Safeguarding measures for CUI must be defined and enforced at alternate work sites including remote work locations"
}

# Compliance aggregation
default compliant := false

compliant if count(violations) == 0

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "input.nist_800_171.org_defined"

_op_limits := {"physical_access_log_retention_days": "min"}

_op_spec := {name: {"default": d, "limit": _op_limits[name]} | some name, d in _odp_defaults}

_op_block_not_object := type_name(block) if {
	block := object.get(input, ["nist_800_171", "org_defined"], {})
	not is_object(block)
}

_op_raw(name) := _odp_supplied(name)

default _op_applied(_) := null

_op_applied(name) := _odp(name)

_op_source(name) := "organization" if {
	_op_raw(name) != null
	_op_applied(name) == _op_raw(name)
} else := "not usable" if {
	_op_raw(name) != null
	_op_applied(name) == null
} else := "library default" if {
	_op_applied(name) != null
} else := "not supplied"

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "max"
	_op_applied(name) > _op_spec[name].default
}

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "min"
	_op_applied(name) < _op_spec[name].default
}

_op_notice(name) := sprintf("%s.%s is %v, looser than this library's default of %v; the organization set it", [_op_path, name, _op_applied(name), _op_spec[name].default])

_op_notice_part(name) := {"looser_than_default": true, "notice": _op_notice(name)} if {
	_op_looser(name)
} else := {"looser_than_default": false}

organization_parameters := [object.union(
	{
		"name": name,
		"path": sprintf("%s.%s", [_op_path, name]),
		"value": _op_applied(name),
		"library_default": _op_spec[name].default,
		"source": _op_source(name),
		"limit": _op_spec[name].limit,
	},
	_op_notice_part(name),
) |
	some name in sort(object.keys(_op_spec))
]

parameter_notices := [_op_notice(name) |
	some name in sort(object.keys(_op_spec))
	_op_looser(name)
]

violations contains msg if {
	t := _op_block_not_object
	msg := sprintf("NIST SP 800-171 organization-defined parameters: input.nist_800_171.org_defined is not an object (got %s); this library's defaults apply", [t])
}

compliance_report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"family": "03.10 Physical Protection",
	"standard": "NIST SP 800-171 Rev 3",
	"total_controls": 4,
	"violations": violations,
	"compliant": compliant,
	"controls": {
		"03.10.01_physical_access_limited": physical_access_limited,
		"03.10.02_facility_monitoring": facility_monitoring,
		"03.10.07_visitor_escort": visitor_escort,
		"03.10.07_physical_access_logs": physical_access_logs,
		"03.10.07_physical_access_devices_managed": physical_access_devices_managed,
		"03.10.06_alternate_work_site_safeguards": alternate_work_site_safeguards,
	},
}
