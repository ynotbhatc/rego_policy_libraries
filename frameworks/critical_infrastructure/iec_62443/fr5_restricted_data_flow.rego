# METADATA
# title: "IEC 62443-3-3 FR 5 — Restricted Data Flow (RDF)"
# custom:
#   class: ot
#   framework: iec_62443
#   source: iec
#   domains: [ot, industrial]
#   coverage:
#     checks: 27
#     cited: 5
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package iec_62443.fr5

import rego.v1

# The input document, or {} when there is none: with no input document at all `input` is undefined, and an
# object.get(input, ...) inside the report would leave the whole report undefined instead of not compliant.
default _input := {}

_input := input if is_object(input)

# =============================================================================
# IEC 62443-3-3:2013 FR 5 — Restricted Data Flow (RDF)
#
# Edition: IEC 62443-3-3:2013 (edition 1.0, System security requirements and
# security levels). SR and RE numbers below are that edition's.
#
# Purpose: Restrict and control the flow of information within and between
# IACS zones and conduits, and between the IACS and external networks.
# The zone and conduit model is the cornerstone of IEC 62443 network architecture.
#
# Security Requirements (SRs):
#   SR 5.1 — Network segmentation
#   SR 5.2 — Zone boundary protection
#   SR 5.3 — General purpose person-to-person communication restrictions
#   SR 5.4 — Application partitioning
#
# Input shape:
#   input.target_sl                             - int (1–4)
#   input.zones[]
#     .name                                     - string
#     .security_level_defined                   - bool
#     .security_level                           - int
#     .type                                     - "it" | "ot" | "dmz" | "external", or a common name of one
#                                                 ("enterprise", "control"); optional when the zone name is such
#                                                 a word (then it is inferred from the name)
#     .assets_inventoried                       - bool
#   input.conduits[]
#     .source_zone                              - string
#     .dest_zone                                - string
#     .firewall_or_dmz                          - bool
#     .unidirectional_gateway                   - bool
#     .encrypted                                - bool
#     .traffic_filtered                         - bool
#   input.network
#     .it_ot_segmentation                       - bool
#     .direct_internet_connectivity_to_ics      - bool
#     .dmz_implemented                          - bool
#     .network_inventory_documented             - bool
#     .wireless_policy_documented               - bool
# =============================================================================

default compliant := false

# The Security Level target is 1, 2, 3 or 4. Any other number (0, -1, 1.5) switched the level dependent requirements
# off without a finding.
_target_sl_problem := "not provided" if {
	not is_number(object.get(_input, "target_sl", null))
} else := sprintf("is %v, not 1, 2, 3 or 4", [_input.target_sl]) if {
	not _input.target_sl in {1, 2, 3, 4}
}

# Every entry of an evidence list, as an object that holds the label the findings print. An entry that is not an
# object (null, text, a nested list) becomes an object without facts: each requirement that reads the list then finds
# its fact missing, and the finding names the entry, instead of the entry being skipped. The other entries and the
# requirements that do not read the list are judged as usual.
_rows(list, label) := [_row(i, r, label) | some i, r in list]

_row(i, r, label) := r if {
	is_object(r)
	object.get(r, label, null) != null
} else := object.union({label: "<unnamed>"}, r) if {
	is_object(r)
} else := {label: sprintf("<entry %v: not an object, got %s>", [i, type_name(r)])}

_ics_systems_rows := _rows(input.ics_systems, "name")

# Only a stated "medium" ("moderate") or "low", in any letter case, takes a row out of the high-criticality requirements:
# null or another word is judged as high. (The same rule in FR 5, FR 7 and part 3-2.)
_high_criticality(row) if {
	"criticality" in object.keys(row)
	not _lower_criticality(row.criticality)
}

_lower_criticality(v) if {
	is_string(v)
	lower(trim_space(v)) in {"medium", "moderate", "low"}
}

# A system that does not state it is judged as high as well: it is part of the documented input.
_high_criticality(row) if not "criticality" in object.keys(row)

_zones_rows := _rows(input.zones, "name")

_conduits_rows := [object.union({"dest_zone": "<no dest_zone>"}, c) | some c in _rows(input.conduits, "source_zone")]

# Zone classes for the IT/OT boundary check. The words are matched without letter case, blanks and hyphens, so
# "Corporate-IT", "OT" and "scada" work. A zone's type decides; when it states none, its name does.
dmz_zone_names := {"dmz", "industrial_dmz", "ot_dmz", "it_ot_dmz", "idmz"}

it_zone_names := {"corporate_it", "it", "enterprise", "corporate", "business", "office"}

ot_zone_names := {
	"ics_control", "ot", "ics", "iacs", "control", "scada", "process", "ot_control", "control_system", "dcs", "plc",
	"field", "supervisory", "manufacturing", "production", "substation", "safety", "sis",
}

external_zone_names := {"external", "internet", "vendor", "remote", "third_party", "cloud"}

_norm(name) := replace(replace(lower(trim_space(name)), " ", "_"), "-", "_") if is_string(name)

_word_class(word) := "it" if _norm(word) in it_zone_names

_word_class(word) := "ot" if _norm(word) in ot_zone_names

_word_class(word) := "dmz" if _norm(word) in dmz_zone_names

_word_class(word) := "external" if _norm(word) in external_zone_names

# The listed zones that state a type, by their real name. Two zones may share a name: both are judged.
_typed_zones := [z |
	some z in input.zones
	is_object(z)
	_norm(z.name) != ""
	"type" in object.keys(z)
]

# Every class the end of a conduit can have: the types of the zones of that name, else the class of the name itself. An
# end without a name, and a type that is no word of the lists above, give "unknown".
zone_classes(name) := {"unknown"} if {
	not _named(name)
} else := {_type_class(z) | some z in _typed_zones; _norm(z.name) == _norm(name)} if {
	some z in _typed_zones
	_norm(z.name) == _norm(name)
} else := {_word_class(name)} if {
	_word_class(name)
} else := {"unknown"}

_named(name) if {
	is_string(name)
	_norm(name) != ""
}

_type_class(z) := _word_class(z.type) if {
	_word_class(z.type)
} else := "unknown"

# The type may be left out when the name is a common one. A type that is sent must be one of the words above: "another
# word" was no IT and no OT zone, and a boundary to it was never judged.
violations contains msg if {
	some zone in _zones_rows
	some field, value in zone
	field == "type"
	not _word_class(value)
	msg := sprintf("IEC 62443 SR 5.2 (RDF): evidence invalid - type of zone '%v' is %s, not a zone type this module knows (it, ot, dmz, external or a common name of one), so the boundaries of the zone cannot be decided.", [object.get(zone, "name", "<unnamed>"), json.marshal(value)])
}

# ---------------------------------------------------------------------------
# SR 5.1 — Network segmentation
# Segment the IACS network into zones and define conduits between zones.
# ---------------------------------------------------------------------------

violations contains msg if {
	not _zones_collected
	msg := "IEC 62443 SR 5.1 (RDF): No network zones defined. IEC 62443 requires the IACS to be segmented into security zones with clearly defined boundaries."
}

violations contains msg if {
	not input.network.it_ot_segmentation == true
	finding := "IEC 62443 SR 5.1 (RDF): IT and OT networks are not segmented. Industrial control systems must be isolated from corporate IT networks to prevent lateral movement."
	msg := concat("", [finding, _ev_input("network.it_ot_segmentation")])
}

violations contains msg if {
	not input.network.network_inventory_documented == true
	finding := "IEC 62443 SR 5.1 (RDF): Network inventory is not documented. A complete inventory of all IACS network assets and their zone assignments is required."
	msg := concat("", [finding, _ev_input("network.network_inventory_documented")])
}

violations contains msg if {
	input.network.direct_internet_connectivity_to_ics == true
	msg := "IEC 62443 SR 5.1 (RDF): ICS systems have direct Internet connectivity. IACS must never be directly accessible from the Internet — air-gap or multi-layer DMZ is required."
}

# SR 5.1 RE 1 (SL 2+): Independence of security zones
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not _three_zones_defined
	msg := sprintf(
		"IEC 62443 SR 5.1 RE 1 SL%v (RDF): Insufficient zone segmentation. At Security Level 2+, at minimum three distinct zones are required: corporate IT, DMZ, and OT/ICS control.",
		[input.target_sl],
	)
}

# ---------------------------------------------------------------------------
# SR 5.2 — Zone boundary protection
# Protect zone boundaries through security controls on all conduits.
# ---------------------------------------------------------------------------

violations contains msg if {
	some zone in _zones_rows
	not zone.security_level_defined == true
	finding := sprintf(
		"IEC 62443 SR 5.2 (RDF): Zone '%v' does not have a defined security level. Every zone must have an assigned Security Level (SL) target and capability documented.",
		[zone.name],
	)
	msg := concat("", [finding, _ev_item(zone, "security_level_defined")])
}

violations contains msg if {
	some conduit in _conduits_rows
	not conduit.firewall_or_dmz == true
	finding := sprintf(
		"IEC 62443 SR 5.2 (RDF): Conduit between zones '%v' and '%v' has no firewall or DMZ. Every zone boundary must be protected by a firewall or equivalent boundary control.",
		[conduit.source_zone, conduit.dest_zone],
	)
	msg := concat("", [finding, _ev_item(conduit, "firewall_or_dmz")])
}

violations contains msg if {
	some conduit in _conduits_rows
	not conduit.traffic_filtered == true
	finding := sprintf(
		"IEC 62443 SR 5.2 (RDF): Conduit between zones '%v' and '%v' does not filter traffic. Only explicitly authorized traffic flows must be permitted across zone boundaries.",
		[conduit.source_zone, conduit.dest_zone],
	)
	msg := concat("", [finding, _ev_item(conduit, "traffic_filtered")])
}

# IT/OT boundary requires unidirectional gateway at SL 3+, whichever end is the source. A conduit is not an IT/OT boundary
# only when the class of both ends is known: an end nobody can class could be one, so without the gateway it is a
# finding.
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 3
	some conduit in input.conduits
	is_object(conduit)
	not conduit.unidirectional_gateway == true
	some end in ["source_zone", "dest_zone"]
	zone := object.get(conduit, end, null)
	"unknown" in zone_classes(zone)
	msg := sprintf(
		"IEC 62443 SR 5.2 RE 1 SL%v (RDF): evidence missing - %s %s of the conduit between '%v' and '%v' is not a common IT, OT, DMZ or external zone name and input.zones states no readable type for it, so an IT/OT boundary without a unidirectional gateway cannot be ruled out.",
		[input.target_sl, end, json.marshal(zone), object.get(conduit, "source_zone", "<unnamed>"), object.get(conduit, "dest_zone", "<no dest_zone>")],
	)
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 3
	some conduit in input.conduits
	is_object(conduit)
	source := zone_classes(object.get(conduit, "source_zone", null))
	dest := zone_classes(object.get(conduit, "dest_zone", null))
	_it_ot_boundary(source, dest)
	not conduit.unidirectional_gateway == true
	finding := sprintf(
		"IEC 62443 SR 5.2 RE 1 SL%v (RDF): The IT/OT boundary between corporate and ICS control zones lacks a unidirectional gateway (data diode). Required at Security Level 3+ for critical infrastructure.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_item(conduit, "unidirectional_gateway")])
}

violations contains msg if {
	not input.network.dmz_implemented == true
	finding := "IEC 62443 SR 5.2 (RDF): No DMZ is implemented between corporate IT and OT networks. A DMZ with controlled ingress/egress is required to isolate IACS from external networks."
	msg := concat("", [finding, _ev_input("network.dmz_implemented")])
}

_it_ot_boundary(a, b) if {
	"it" in a
	"ot" in b
}

_it_ot_boundary(a, b) if {
	"ot" in a
	"it" in b
}

# SR 5.2 RE 2 (SL 3+): Encrypted zone-to-zone communications
violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 3
	some conduit in _conduits_rows
	not conduit.encrypted == true
	finding := sprintf(
		"IEC 62443 SR 5.2 RE 2 SL%v (RDF): Conduit between zones '%v' and '%v' is not encrypted. All inter-zone IACS communications must be encrypted at Security Level 3+.",
		[input.target_sl, conduit.source_zone, conduit.dest_zone],
	)
	msg := concat("", [finding, _ev_item(conduit, "encrypted")])
}

# ---------------------------------------------------------------------------
# SR 5.3 — General purpose person-to-person communication restrictions
# Restrict general-purpose communication (email, chat) within IACS zones.
# ---------------------------------------------------------------------------

violations contains msg if {
	some zone in _zones_rows
	is_number(zone.security_level)
	zone.security_level >= 2
	zone.general_purpose_comms_unrestricted == true
	msg := sprintf(
		"IEC 62443 SR 5.3 (RDF): Zone '%v' (SL %v) permits unrestricted general-purpose communications (email, instant messaging). These must be restricted or prohibited within high-security IACS zones.",
		[zone.name, zone.security_level],
	)
}

violations contains msg if {
	some zone in _zones_rows
	zone.general_purpose_comms_unrestricted == true
	not object.get(zone, "security_level", null) in {1, 2, 3, 4}
	msg := sprintf(
		"IEC 62443 SR 5.3 (RDF): evidence missing - zone '%v' permits unrestricted general-purpose communications and has no numeric security_level from 1 to 4, so the restriction cannot be evaluated.",
		[object.get(zone, "name", "<unnamed>")],
	)
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	not input.network.general_purpose_comms_policy == true
	finding := sprintf(
		"IEC 62443 SR 5.3 SL%v (RDF): No policy governing general-purpose communications within IACS zones. Permitted communication types must be explicitly defined and restricted.",
		[input.target_sl],
	)
	msg := concat("", [finding, _ev_input("network.general_purpose_comms_policy")])
}

# ---------------------------------------------------------------------------
# SR 5.4 — Application partitioning
# Separate IACS applications from non-IACS applications.
# ---------------------------------------------------------------------------

violations contains msg if {
	some system in _ics_systems_rows
	not system.application_partitioning == true
	finding := sprintf(
		"IEC 62443 SR 5.4 (RDF): ICS system '%v' does not partition IACS applications from general-purpose applications. Business applications must not run on the same platform as control applications.",
		[system.name],
	)
	msg := concat("", [finding, _ev_item(system, "application_partitioning")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 2
	some system in _ics_systems_rows
	not system.virtualization_isolation == true
	system.uses_shared_platform == true
	finding := sprintf(
		"IEC 62443 SR 5.4 RE 1 SL%v (RDF): ICS system '%v' uses a shared platform without virtualization isolation. Hypervisor-based isolation is required when IACS and non-IACS workloads share hardware at SL 2+.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "virtualization_isolation")])
}

violations contains msg if {
	is_number(input.target_sl)
	input.target_sl >= 3
	some system in _ics_systems_rows
	not system.dedicated_hardware == true
	_high_criticality(system)
	finding := sprintf(
		"IEC 62443 SR 5.4 RE 2 SL%v (RDF): High-criticality ICS system '%v' does not run on dedicated hardware. Physical hardware separation from non-IACS workloads is required for high-criticality systems at SL 3+.",
		[input.target_sl, system.name],
	)
	msg := concat("", [finding, _ev_item(system, "dedicated_hardware")])
}

# ---------------------------------------------------------------------------
# Compliance Aggregation
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Evidence missing: a requirement with no evidence cannot be reported as passing
# (semantic review 2026-11-13)
# ---------------------------------------------------------------------------

violations contains "IEC 62443 SR 5.4 (RDF): evidence missing — input.ics_systems not collected, so this requirement cannot be verified" if {
	not _ics_systems_collected
}

violations contains "IEC 62443 SR 5.3 (RDF): evidence missing — input.network not collected, so this requirement cannot be verified" if {
	not input.network
}

# SL-dependent requirements are gated on target_sl. Without a number they
# silently never run, so its absence is itself a violation.
violations contains sprintf("IEC 62443 FR 5 (RDF): evidence missing - input.target_sl %s; Security Level dependent requirements cannot be evaluated", [_target_sl_problem])

violations contains sprintf("IEC 62443 SR 5.3 (RDF): evidence missing - input.target_sl %s; Security Level dependent requirements cannot be evaluated", [_target_sl_problem])

compliant if count(violations) == 0

# Findings per system security requirement: the messages that carry the requirement's id (an enhancement such as
# "SR x.y RE 1" is a finding of its SR). A requirement passes when it has none. passing_srs and the per-requirement
# results of iec_62443_main (control_results) both read this one map, so they cannot disagree.
_sr_text := {
	"SR 5.1": "SR 5.1",
	"SR 5.2": "SR 5.2",
	"SR 5.3": "SR 5.3",
	"SR 5.4": "SR 5.4",
}

sr_findings := {sr: {v | some v in violations; contains(v, text)} | some sr, text in _sr_text}

fr5_passing_srs := count([sr | some sr, f in sr_findings; count(f) == 0])

compliance_report := {
	"foundational_requirement": "FR 5",
	"title": "Restricted Data Flow (RDF)",
	"standard": "IEC 62443-3-3",
	"target_sl": object.get(_input, ["target_sl"], 0),
	"total_srs": 4,
	"passing_srs": fr5_passing_srs,
	"compliant": compliant,
	"violations": violations,
}

# ---------------------------------------------------------------------------
# Facts that decide whether a requirement applies, or that fail it when true,
# must be stated as booleans. "Does not apply" is the boolean false; an absent
# fact, null or a string such as "false" is an evidence problem and a finding.
# Rows: [fact, requirement, lowest target SL at which the fact is read].
# ---------------------------------------------------------------------------

_stated_system_facts := [["uses_shared_platform", "SR 5.4 RE 1", 2]]

_sl_at_least(n) if n <= 1

_sl_at_least(n) if {
	is_number(input.target_sl)
	input.target_sl >= n
}

violations contains msg if {
	some [fact, requirement, min_sl] in _stated_system_facts
	_sl_at_least(min_sl)
	some system in _ics_systems_rows
	not is_boolean(object.get(system, fact, null))
	msg := sprintf(
		"IEC 62443 %s (RDF): ICS system '%v' does not state %s as true or false, so the requirement cannot be decided.%s",
		[requirement, object.get(system, "name", "<unnamed>"), fact, _ev_item(system, fact)],
	)
}

violations contains msg if {
	some zone in _zones_rows
	not is_boolean(object.get(zone, "general_purpose_comms_unrestricted", null))
	msg := sprintf(
		"IEC 62443 SR 5.3 (RDF): zone '%v' does not state general_purpose_comms_unrestricted as true or false, so the requirement cannot be decided.%s",
		[object.get(zone, "name", "<unnamed>"), _ev_item(zone, "general_purpose_comms_unrestricted")],
	)
}

violations contains msg if {
	not is_boolean(object.get(_facts, ["network", "direct_internet_connectivity_to_ics"], null))
	msg := concat("", ["IEC 62443 SR 5.1 (RDF): input.network.direct_internet_connectivity_to_ics is not stated as true or false, so direct Internet connectivity of the IACS cannot be ruled out.", _ev_input("network.direct_internet_connectivity_to_ics")])
}

# An inventory is evidence only as a non-empty array: null, a string or an empty list is "not collected".
_ics_systems_collected if {
	is_array(input.ics_systems)
	count(input.ics_systems) > 0
}

# The zone inventory is evidence only as a non-empty array (null or a string is "not collected").
_zones_collected if {
	is_array(input.zones)
	count(input.zones) > 0
}

_three_zones_defined if {
	is_array(input.zones)
	count(input.zones) >= 3
}

# SR 5.2 is decided per conduit: without the conduit inventory the zone boundaries cannot be verified.
violations contains "IEC 62443 SR 5.2 (RDF): evidence missing - input.conduits not collected (absent, not an array or empty), so zone boundary protection cannot be verified" if {
	not _conduits_collected
}

_conduits_collected if {
	is_array(input.conduits)
	count(input.conduits) > 0
}

# ---------------------------------------------------------------------------
# Evidence rule: only the boolean true passes a yes/no fact. A fact that is
# absent, null or not a boolean fails its check, and the finding names the
# evidence problem.
# ---------------------------------------------------------------------------

default _facts := {}

_facts := _input

_evidence_note(value, name) := "" if {
	is_boolean(value)
} else := sprintf(" (evidence missing: %s not collected)", [name]) if {
	value == null
} else := sprintf(" (evidence invalid: %s is not a boolean, got %s)", [name, type_name(value)])

_ev_input(path) := _evidence_note(object.get(_facts, split(path, "."), null), concat(".", ["input", path]))

_ev_item(item, path) := _evidence_note(object.get(item, split(path, "."), null), path) if {
	is_object(item)
} else := sprintf(" (evidence invalid: item is not an object, got %s; %s not collected)", [type_name(item), path])
