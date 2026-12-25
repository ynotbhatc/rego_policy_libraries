package iec_62443_unreadable_rows_test

import rego.v1

# Regrade 2026-12-20, H7: an entry of an inventory that is not an object (null, text) made every per-system finding
# undefined, because its message reads system.name. ics_systems [null] was compliant, 55 of 55. An unreadable entry
# now fails each requirement that reads the list, and only those.
_fx := data.iec_62443_evidence_rule_test.all_pass

_report(doc) := r if r := data.iec_62443.main.compliance_report with input as doc

_ids(r) := {id |
	some v in r.violations
	some id in regex.find_n(`SR [0-9.]+|ZCR [0-9]|62443-2-3`, v, 1)
}

# list -> requirements that read its entries
_readers := {
	"ics_systems": {
		"SR 1.1", "SR 1.2", "SR 1.3", "SR 1.4", "SR 1.5", "SR 1.6", "SR 1.7", "SR 1.10", "SR 1.11", "SR 1.12", "SR 1.13",
		"SR 2.1", "SR 2.2", "SR 2.3", "SR 2.4", "SR 2.5", "SR 2.6", "SR 2.7", "SR 2.8", "SR 2.12",
		"SR 3.1", "SR 3.2", "SR 3.3", "SR 3.4", "SR 3.5", "SR 3.6", "SR 3.7", "SR 3.8", "SR 3.9",
		"SR 4.1", "SR 4.2", "SR 4.3", "SR 5.4", "SR 6.1",
		"SR 7.1", "SR 7.2", "SR 7.3", "SR 7.4", "SR 7.5", "SR 7.6", "SR 7.7", "SR 7.8", "62443-2-3",
	},
	"zones": {"SR 5.2", "SR 5.3", "ZCR 5"},
	"conduits": {"SR 5.2"},
}

test_unreadable_entry_fails_the_requirements_that_read_the_list if {
	_report(_fx).compliant == true
	every list, want in _readers {
		every bad in [null, "plc-02", {}] {
			r := _report(object.union(_fx, {list: array.concat(_fx[list], [bad])}))
			r.compliant == false
			_ids(r) == want
			r.passed_controls + r.failed_controls == 55
		}
	}
}

test_only_unreadable_entries_is_not_compliant if {
	every list, want in _readers {
		r := _report(object.union(_fx, {list: [null]}))
		r.compliant == false
		want - _ids(r) == set()
	}
}

# Security Level target: 0, a negative number or a fraction switched the level dependent requirements off.
test_target_sl_outside_1_to_4 if {
	every sl in [0, -1, 1.5, 5, "3", null] {
		r := _report(object.union(_fx, {"target_sl": sl}))
		r.compliant == false
	}
	every sl in [1, 2, 3, 4] {
		_report(object.union(_fx, {"target_sl": sl})).compliant == true
	}
}

# A criticality that is not stated as "medium" or "low" is judged as high.
test_unstated_criticality_is_high if {
	base := object.remove(_fx.ics_systems[0], ["criticality", "dedicated_hardware"])
	every c, n in {"low": set(), "medium": set(), " Medium": set(), "moderate": set(), "high": {"SR 5.4"}, "High": {"SR 5.4"}, "unknown": {"SR 5.4"}} {
		r := _report(object.union(_fx, {"ics_systems": [object.union(base, {"criticality": c})]}))
		_ids(r) == n
	}
	_ids(_report(object.union(_fx, {"ics_systems": [base]}))) == {"SR 5.4"}
}

# A conduit end whose zone class is not known could be an IT/OT boundary.
_one_conduit(source, zones) := object.union(_fx, {
	"zones": array.concat(_fx.zones, zones),
	"conduits": [object.union(object.remove(_fx.conduits[0], ["unidirectional_gateway"]), {"source_zone": source})],
})

test_zone_class_of_a_conduit_end if {
	every doc in [
		_one_conduit(null, []),
		_one_conduit("plant-7", []),
		_one_conduit("corporate_it", []),
	] {
		_ids(_report(doc)) == {"SR 5.2"}
	}
	_report(_one_conduit("dmz", [])).compliant == true
}

test_limits_where_zero_or_less_is_no_limit if {
	every path, values in {
		"backups/backup_frequency_days": [0, -1],
		"monitoring/mean_time_to_detect_hours": [-1],
		"patch_management/max_patch_delay_days": [-1],
	} {
		every v in values {
			_report(json.patch(_fx, [{"op": "replace", "path": path, "value": v}])).compliant == false
		}
	}
	_report(json.patch(_fx, [{"op": "replace", "path": "ics_systems/0/concurrent_session_limit", "value": -1}])).compliant == false
}

test_report_is_defined_without_an_input_document if {
	data.iec_62443_main.iec_62443_compliance_report.compliant == false
}

test_zone_type_is_a_text if {
	every bad in [null, 1, ["ot"]] {
		_ids(_report(json.patch(_fx, [{"op": "add", "path": "zones/1/type", "value": bad}]))) == {"SR 5.2"}
	}
}

_gateway_ids(zones, conduit) := _ids(_report(object.union(_fx, {
	"zones": zones,
	"conduits": [object.union({"firewall_or_dmz": true, "traffic_filtered": true, "encrypted": true}, conduit)],
})))

_zone(name) := object.union(object.remove(_fx.zones[0], ["name", "type"]), {"name": name})

_three := [_zone("corporate_it"), _zone("dmz"), _zone("ics_control")]

# Zones and conduits without a name are not each other's: the label printed for them joined them, and two such zones of
# different type ended the evaluation (the report was lost).
test_nameless_zones_and_conduits if {
	nameless := object.remove(_fx.zones[0], ["name", "type"])
	zones := array.concat(_three, [object.union(nameless, {"type": "it"}), object.union(nameless, {"type": "ot"})])
	_gateway_ids(zones, {"dest_zone": "dmz"}) == {"SR 5.2"}
	_gateway_ids(zones, {"source_zone": "", "dest_zone": "dmz"}) == {"SR 5.2"}
	_gateway_ids(zones, {"source_zone": "corporate_it", "dest_zone": "dmz"}) == set()
}

test_zones_that_share_a_name if {
	zones := array.concat(_three, [object.union(_zone("plant"), {"type": "it"}), object.union(_zone("plant"), {"type": "ot"})])
	_gateway_ids(zones, {"source_zone": "corporate_it", "dest_zone": "plant"}) == {"SR 5.2"}
	_gateway_ids(zones, {"source_zone": "dmz", "dest_zone": "plant"}) == set()
}

# "enterprise" and "control" are an IT and an OT zone; another word is a finding; the direction does not matter.
test_zone_types_in_other_words if {
	a := object.union(_zone("z-a"), {"type": "Enterprise"})
	b := object.union(_zone("z-b"), {"type": "control"})
	c := object.union(_zone("z-c"), {"type": "vendor"})
	zones := array.concat(_three, [a, b, c])
	_gateway_ids(zones, {"source_zone": "z-a", "dest_zone": "z-b"}) == {"SR 5.2"}
	_gateway_ids(zones, {"source_zone": "z-b", "dest_zone": "z-a"}) == {"SR 5.2"}
	_gateway_ids(zones, {"source_zone": "z-c", "dest_zone": "z-b"}) == set()
	_gateway_ids(array.concat(zones, [object.union(_zone("z-d"), {"type": "zzz"})]), {"source_zone": "corporate_it", "dest_zone": "dmz"}) == {"SR 5.2"}
}

test_zone_levels_and_criticality if {
	every level in [0, 5, 1.5] {
		"ZCR 5" in _ids(_report(json.patch(_fx, [{"op": "replace", "path": "zones/0/security_level", "value": level}])))
	}
	every c, want in {"High": {"ZCR 5"}, "severe": {"ZCR 5"}, "Moderate": set(), "low": set()} {
		_ids(_report(json.patch(_fx, [{"op": "replace", "path": "zones/0/security_level", "value": 1}, {"op": "add", "path": "zones/0/criticality", "value": c}]))) == want
	}
}

# A zone that does not state its criticality is judged as high, as a system is: SL 1 then fails ZCR 5.
test_part3_zone_without_criticality_is_high if {
	sl1 := [v | some v in data.iec_62443.part3_2.violations; contains(v, "ZCR 5: High-criticality zone 'Z'")] with input as {"zones": [{"name": "Z", "security_level": 1, "security_level_defined": true}]}
	count(sl1) == 1
	sl2 := [v | some v in data.iec_62443.part3_2.violations; contains(v, "ZCR 5: High-criticality zone 'Z'")] with input as {"zones": [{"name": "Z", "security_level": 2, "security_level_defined": true}]}
	count(sl2) == 0
	low := [v | some v in data.iec_62443.part3_2.violations; contains(v, "ZCR 5: High-criticality zone 'Z'")] with input as {"zones": [{"name": "Z", "criticality": "Low", "security_level": 1, "security_level_defined": true}]}
	count(low) == 0
}
