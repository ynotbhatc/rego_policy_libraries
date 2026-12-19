# METADATA
# title: "Digital Sovereignty — Data Residency"
# custom:
#   class: compliance
#   framework: digital_sovereignty
#   source: aac
#   domains: [sovereignty, data-residency]
#   coverage:
#     checks: 25
#     cited: 14
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: report
#     guard: self
#     as_of: v2.4.2
package digital_sovereignty.data_residency

import rego.v1

import data.digital_sovereignty.evidence as ev

# Digital Sovereignty — Data Residency
# Ensures regulated data physically resides within approved jurisdictions,
# backups and DR remain in-country, and cross-border transfers are controlled.
#
# Input schema:
#   input.approved_jurisdictions[]        — ISO 3166-1 alpha-2 country codes
#   input.approved_cloud_regions[]        — e.g. ["eu-west-1", "eu-central-1"]
#   input.cloud_resources[]               — storage, databases, object buckets
#     .resource_id, .resource_type
#     .provider, .region, .country
#     .data_classification                — public | internal | sensitive | restricted | sovereign
#     .stores_regulated_data              — bool, required on every resource (absent or not a boolean: DR-001)
#   input.backup_configurations[]
#     .resource_id, .backup_region, .backup_country
#     .offsite_country
#   input.dr_configurations[]
#     .resource_id, .dr_region, .dr_country
#   input.data_flows[]                    — required as a list, [] when there are none (absent: DR-008)
#     .flow_id, .source_country, .destination_country
#     .data_classification, .transfer_mechanism_documented
#   input.metadata_storage
#     .location_country, .in_approved_jurisdiction
#   input.telemetry_and_logs
#     .location_country, .in_approved_jurisdiction
#     .vendor_access_to_logs             — bool

# =============================================================================
# DATA RESIDENCY — PRIMARY STORAGE
# =============================================================================

# NOTE (undefined trap): `not x.field in list` is compiled with the field
# reference hoisted outside the negation, so an ABSENT field makes the whole
# body undefined and the offender is silently skipped. Fields are read with
# object.get() (absent -> "", never an approved value), and the approved lists
# default to [] when missing (fail closed).
#
# The input document, or an empty object when the query carries no input document at all (`input` is then
# undefined and every read of it would leave the report undefined).
default _input := {}

_input := input if is_object(input)

# A section that must be a list reads as [] when it is absent or is not a list (null, a string): count() and
# iteration stay defined, and section_declared() below reports the section as evidence missing.
_list(name) := v if {
	v := object.get(_input, name, [])
	is_array(v)
} else := []

approved := _list("approved_jurisdictions")

approved_regions := _list("approved_cloud_regions")

resources := _list("cloud_resources")

backups := _list("backup_configurations")

dr_configs := _list("dr_configurations")

flows := _list("data_flows")

regulated_classes := {"sensitive", "restricted", "sovereign"}

# Evidence sections (decisions 2026-10-19): a per-control boolean may only report
# true when its input section was declared (an empty list is a declaration of none).
# An absent section is not read as "zero offenders".
section_declared(name) if is_array(object.get(_input, name, null))

# Every resource states whether it stores regulated data, as a boolean. A resource whose stores_regulated_data
# is absent or not a boolean ("true", "false", 1, null) cannot be read as "not regulated": it is reported under
# DR-001 and neither DR-001 nor DR-011 passes while one exists.
unclassified_resources contains r if {
	some r in resources
	not is_boolean(object.get(r, "stores_regulated_data", null))
}

_regulated_flag_problem(keys, v) := "evidence missing — stores_regulated_data not collected" if {
	not "stores_regulated_data" in keys
} else := sprintf("evidence invalid — stores_regulated_data is not a boolean (got %s)", [type_name(v)])

# A recorded value as text for a finding: a number or null where a name belongs must not make the finding vanish
# (concat on a non-string is an error).
_txt(x) := x if is_string(x)

_txt(x) := sprintf("%v", [x]) if not is_string(x)

# All resources storing regulated or sensitive data must be in approved regions
region_offenders contains r if {
	some r in resources
	r.stores_regulated_data == true
	not object.get(r, "region", "") in approved_regions
}

default regulated_data_in_approved_regions := false

regulated_data_in_approved_regions if {
	section_declared("cloud_resources")
	count(unclassified_resources) == 0
	count(region_offenders) == 0
}

# All resources storing regulated data must be in approved jurisdictions
country_offenders contains r if {
	some r in resources
	r.stores_regulated_data == true
	not object.get(r, "country", "") in approved
}

default regulated_data_in_approved_jurisdictions := false

regulated_data_in_approved_jurisdictions if {
	section_declared("cloud_resources")
	count(unclassified_resources) == 0
	count(country_offenders) == 0
}

# Sovereign/restricted data must not be placed in public cloud at all
public_cloud_offenders contains r if {
	some r in resources
	ev.strict(r, "data_classification")
	not object.get(r, "infrastructure_type", null) in {"on_prem", "private_cloud", "sovereign_cloud"}
}

default sovereign_data_not_in_public_cloud := false

sovereign_data_not_in_public_cloud if {
	section_declared("cloud_resources")
	count(public_cloud_offenders) == 0
}

# =============================================================================
# DATA RESIDENCY — BACKUPS
# =============================================================================

# A backup/DR entry is in scope when it belongs to a regulated resource OR when
# its resource_id matches no known resource at all (orphan or mistyped id): an
# entry that cannot be tied to a resource is not assumed to be harmless.
known_resource_ids := {r.resource_id | some r in resources; r.resource_id}

regulated_target(entry) if {
	some r in resources
	r.resource_id == entry.resource_id
	r.stores_regulated_data == true
}

regulated_target(entry) if {
	not object.get(entry, "resource_id", null) in known_resource_ids
}

# Backups of regulated data must stay in approved jurisdictions
backup_offenders contains b if {
	some b in backups
	regulated_target(b)
	not object.get(b, "backup_country", "") in approved
}

default backups_in_approved_jurisdictions := false

backups_in_approved_jurisdictions if {
	section_declared("backup_configurations")
	count(backup_offenders) == 0
}

# Offsite backups must also remain in approved jurisdictions (offsite_country is
# optional: only a recorded offsite country is checked)
offsite_offenders contains b if {
	some b in backups
	regulated_target(b)
	b.offsite_country
	not b.offsite_country in approved
}

default offsite_backups_in_jurisdiction := false

offsite_backups_in_jurisdiction if {
	section_declared("backup_configurations")
	count(offsite_offenders) == 0
}

# =============================================================================
# DATA RESIDENCY — DISASTER RECOVERY
# =============================================================================

# DR replicas of regulated data must stay in approved jurisdictions
dr_offenders contains dr if {
	some dr in dr_configs
	regulated_target(dr)
	not object.get(dr, "dr_country", "") in approved
}

default dr_in_approved_jurisdictions := false

dr_in_approved_jurisdictions if {
	section_declared("dr_configurations")
	count(dr_offenders) == 0
}

# =============================================================================
# DATA RESIDENCY — METADATA AND TELEMETRY
# =============================================================================

# Metadata (indexes, manifests, tags) must stay in jurisdiction
metadata_in_jurisdiction if {
	input.metadata_storage.in_approved_jurisdiction == true
	input.metadata_storage.location_country in approved
}

# Logs and telemetry must stay in jurisdiction
telemetry_in_jurisdiction if {
	input.telemetry_and_logs.in_approved_jurisdiction == true
	input.telemetry_and_logs.location_country in approved
}

# Vendor must not have access to logs containing regulated data
no_vendor_log_access if {
	input.telemetry_and_logs.vendor_access_to_logs == false
}

# =============================================================================
# CROSS-BORDER DATA TRANSFERS
# =============================================================================

# All cross-border transfers must have a documented legal mechanism. A flow
# with an unrecorded source or destination is not assumed to be domestic.
transfer_offenders contains f if {
	some f in flows
	object.get(f, "source_country", "unknown source") != object.get(f, "destination_country", "unknown destination")
	ev.regulated(f, "data_classification")
	not f.transfer_mechanism_documented == true
}

default cross_border_transfers_controlled := false

cross_border_transfers_controlled if {
	section_declared("data_flows")
	count(transfer_offenders) == 0
}

# No regulated data flows to non-approved countries
unapproved_flow_offenders contains f if {
	some f in flows
	ev.regulated(f, "data_classification")
	not object.get(f, "destination_country", "") in approved
}

default no_regulated_data_to_unapproved_countries := false

no_regulated_data_to_unapproved_countries if {
	section_declared("data_flows")
	count(unapproved_flow_offenders) == 0
}

# Data flows are inventoried
data_flow_inventory_maintained if {
	input.data_flow_inventory.maintained == true
	input.data_flow_inventory.last_review_date
	review_ns := time.parse_rfc3339_ns(input.data_flow_inventory.last_review_date)

	# a date later than the evaluation time is not evidence that it was done: it gave a negative age and passed until 2026-12-16
	age_days := (time.now_ns() - review_ns) / (((24 * 60) * 60) * 1000000000)
	age_days >= 0
	age_days <= 365
}

# =============================================================================
# VIOLATIONS
# =============================================================================

violations contains v if {
	some r in region_offenders
	v := {
		"domain": "data_residency",
		"control": "DR-001",
		"severity": "critical",
		"resource_id": object.get(r, "resource_id", "unknown"),
		"description": concat("", ["Regulated data stored in unapproved region (or region not recorded): ", _txt(object.get(r, "region", "unknown")), " (", _txt(object.get(r, "country", "unknown")), ")"]),
		"remediation": "Migrate resource to an approved cloud region within the approved jurisdiction",
	}
}

violations contains v if {
	some r in country_offenders
	v := {
		"domain": "data_residency",
		"control": "DR-011",
		"severity": "critical",
		"resource_id": object.get(r, "resource_id", "unknown"),
		"description": concat("", ["Regulated data stored in unapproved jurisdiction (or country not recorded): ", _txt(object.get(r, "country", "unknown"))]),
		"remediation": "Migrate resource to an approved jurisdiction",
	}
}

violations contains v if {
	count(offsite_offenders) > 0
	v := {
		"domain": "data_residency",
		"control": "DR-012",
		"severity": "critical",
		"description": "One or more offsite backups of regulated data reside outside approved jurisdictions",
		"remediation": "Reconfigure offsite backup destinations to approved jurisdictions only",
	}
}

violations contains v if {
	some r in public_cloud_offenders
	v := {
		"domain": "data_residency",
		"control": "DR-002",
		"severity": "critical",
		"resource_id": object.get(r, "resource_id", "unknown"),
		"description": concat("", ["Sovereign/restricted data stored in public cloud: ", _txt(object.get(r, "resource_id", "unknown"))]),
		"remediation": "Move sovereign/restricted data to on-premises or sovereign cloud infrastructure",
	}
}

violations contains v if {
	count(backup_offenders) > 0
	v := {
		"domain": "data_residency",
		"control": "DR-003",
		"severity": "critical",
		"description": "One or more backups of regulated data reside outside approved jurisdictions",
		"remediation": "Reconfigure backup destinations to approved jurisdictions only",
	}
}

violations contains v if {
	count(dr_offenders) > 0
	v := {
		"domain": "data_residency",
		"control": "DR-004",
		"severity": "critical",
		"description": "One or more DR replicas of regulated data reside outside approved jurisdictions",
		"remediation": "Reconfigure DR replication targets to approved jurisdictions only",
	}
}

violations contains v if {
	not metadata_in_jurisdiction
	v := {
		"domain": "data_residency",
		"control": "DR-005",
		"severity": "high",
		"description": concat("", ["Metadata stored outside approved jurisdiction (or location not recorded): ", _txt(object.get(_input, ["metadata_storage", "location_country"], "unknown"))]),
		"remediation": "Move metadata storage (indexes, manifests, tags) to approved jurisdiction",
	}
}

violations contains v if {
	not telemetry_in_jurisdiction
	v := {
		"domain": "data_residency",
		"control": "DR-006",
		"severity": "high",
		"description": concat("", ["Telemetry/logs stored outside approved jurisdiction (or location not recorded): ", _txt(object.get(_input, ["telemetry_and_logs", "location_country"], "unknown"))]),
		"remediation": "Configure log forwarding to store logs within approved jurisdiction",
	}
}

violations contains v if {
	not no_vendor_log_access
	v := {
		"domain": "data_residency",
		"control": "DR-007",
		"severity": "high",
		"description": "Cloud/software vendor has access to logs that may contain regulated data",
		"remediation": "Disable vendor log access or implement log scrubbing before vendor access",
	}
}

violations contains v if {
	some f in transfer_offenders
	v := {
		"domain": "data_residency",
		"control": "DR-008",
		"severity": "high",
		"flow_id": object.get(f, "flow_id", "unknown"),
		"description": concat("", ["Cross-border data transfer without documented legal mechanism: ", _txt(object.get(f, "source_country", "unknown")), " → ", _txt(object.get(f, "destination_country", "unknown"))]),
		"remediation": "Document legal transfer mechanism (SCCs, adequacy decision, BCRs) for this data flow",
	}
}

violations contains v if {
	some f in unapproved_flow_offenders
	v := {
		"domain": "data_residency",
		"control": "DR-009",
		"severity": "critical",
		"flow_id": object.get(f, "flow_id", "unknown"),
		"description": concat("", ["Regulated data flowing to unapproved country: ", _txt(object.get(f, "destination_country", "unknown"))]),
		"remediation": "Block or reroute data flow to prevent transfer to unapproved jurisdiction",
	}
}

violations contains v if {
	not data_flow_inventory_maintained
	v := {
		"domain": "data_residency",
		"control": "DR-010",
		"severity": "medium",
		"description": "Data flow inventory not maintained or not reviewed within 12 months",
		"remediation": "Maintain and annually review a complete inventory of all regulated data flows",
	}
}

violations contains v if {
	some r in resources
	flag := object.get(r, "stores_regulated_data", null)
	not is_boolean(flag)
	v := {
		"domain": "data_residency",
		"control": "DR-001",
		"severity": "high",
		"resource_id": object.get(r, "resource_id", "unknown"),
		"description": sprintf("DR-001: %s for resource %v; whether it stores regulated data is not known", [_regulated_flag_problem(object.keys(r), flag), object.get(r, "resource_id", "unknown")]),
		"remediation": "Record stores_regulated_data as true or false for every cloud resource",
	}
}

violations contains v if {
	some section, control in {"cloud_resources": "DR-001", "backup_configurations": "DR-003", "dr_configurations": "DR-004", "data_flows": "DR-008"}
	not section_declared(section)
	v := {
		"domain": "data_residency",
		"control": control,
		"severity": "high",
		"description": sprintf("%s: evidence missing — %s not declared", [control, section]),
		"remediation": sprintf("Provide %s (an empty list when there is none) so residency can be assessed", [section]),
	}
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

_selectors := {
	"cloud_resources": {
		"data_classification": {"allowed": ev.classes, "controls": ["DR-002"]},
		"infrastructure_type": {"allowed": {"on_prem", "private_cloud", "sovereign_cloud", "public_cloud"}, "controls": ["DR-002"]},
	},
	"data_flows": {"data_classification": {"allowed": ev.classes, "controls": ["DR-008", "DR-009"]}},
}

# Row selectors that are missing, null or of the wrong type: evidence findings, one per control that reads the selector.
_evidence_findings contains v if {
	some section, fields in _selectors
	rows := object.get(_input, section, null)
	is_array(rows)
	some i, row in rows
	some field, spec in fields
	msg := ev.problem(row, field, spec.allowed)
	some control in spec.controls
	v := {
		"domain": "data_residency",
		"control": control,
		"severity": "high",
		"description": sprintf("%s: %s in %s[%d]", [control, msg, section, i]),
		"remediation": sprintf("Record %s on every %s row so the row can be assessed; an unrecorded or unrecognised value is read as the strictest case", [field, section]),
	}
}

violations contains v if some v in _evidence_findings

_row_sections := {"backup_configurations": ["DR-003", "DR-012"], "dr_configurations": ["DR-004"]}

# A row that is not an object cannot be assessed: evidence invalid, never skipped.
_evidence_findings contains v if {
	some section, controls in _row_sections
	rows := object.get(_input, section, null)
	is_array(rows)
	some i, row in rows
	not is_object(row)
	some control in controls
	v := {
		"domain": "data_residency",
		"control": control,
		"severity": "high",
		"description": sprintf("%s: evidence invalid — %s[%d] is not an object", [control, section, i]),
		"remediation": sprintf("Send every %s row as an object", [section]),
	}
}

default compliant := false

compliant if {
	count(_evidence_findings) == 0
	regulated_data_in_approved_regions
	regulated_data_in_approved_jurisdictions
	sovereign_data_not_in_public_cloud
	backups_in_approved_jurisdictions
	offsite_backups_in_jurisdiction
	dr_in_approved_jurisdictions
	metadata_in_jurisdiction
	telemetry_in_jurisdiction
	no_vendor_log_access
	cross_border_transfers_controlled
	no_regulated_data_to_unapproved_countries
	data_flow_inventory_maintained
}

_controls_without_evidence := {v.control | some v in _evidence_findings}

# A control whose evidence is missing or unreadable is not met, whatever its predicate says of the other rows.
_reported(id, _) := false if split(id, "_")[0] in _controls_without_evidence

else := _predicates[id]

_predicates := {
	"DR-001_regulated_data_in_approved_regions": regulated_data_in_approved_regions,
	"DR-002_sovereign_data_not_in_public_cloud": sovereign_data_not_in_public_cloud,
	"DR-003_backups_in_jurisdiction": backups_in_approved_jurisdictions,
	"DR-004_dr_in_jurisdiction": dr_in_approved_jurisdictions,
	"DR-005_metadata_in_jurisdiction": metadata_in_jurisdiction,
	"DR-006_telemetry_in_jurisdiction": telemetry_in_jurisdiction,
	"DR-007_no_vendor_log_access": no_vendor_log_access,
	"DR-008_cross_border_transfers_controlled": cross_border_transfers_controlled,
	"DR-009_no_regulated_data_to_unapproved": no_regulated_data_to_unapproved_countries,
	"DR-010_data_flow_inventory": data_flow_inventory_maintained,
	"DR-011_regulated_data_in_approved_jurisdictions": regulated_data_in_approved_jurisdictions,
	"DR-012_offsite_backups_in_jurisdiction": offsite_backups_in_jurisdiction,
}

report := {
	"domain": "Data Residency",
	"compliant": compliant,
	"controls": {id: _reported(id, ok) | some id, ok in _predicates},
	"resource_summary": {
		"total_resources": count(resources),
		"regulated_resources": count([r | some r in resources; r.stores_regulated_data == true]),
		"in_approved_regions": count([r | some r in resources; r.stores_regulated_data == true; r.region in approved_regions]),
	},
	"violations": violations,
	"violation_count": count(violations),
}

# Defaults for control rules — ensure report never collapses to {} on absent facts
default data_flow_inventory_maintained := false

default metadata_in_jurisdiction := false

default no_vendor_log_access := false

default telemetry_in_jurisdiction := false
