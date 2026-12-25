package nerc_cip.cip_002_ratings_test

import rego.v1

import data.nerc_cip.cip_002 as c

# Moved here from nerc_cip.main (validation 2026-12-25): a record outside the inventory that rates a system high or
# medium, which the inventory does not hold as high or medium, is a CIP-002 R1 finding.

base := data.nerc_cip.cip_002_test.base

test_consistent_records_pass if {
	i := object.union(base, {"insm": {"systems": [{"system_id": "S1", "impact_categorization": "high"}]}})
	c.ratings_consistent with input as i
	c.compliant with input as base
}

test_record_rating_an_unlisted_or_low_system_fails if {
	every inv in [
		[{"system_id": "S1", "system_name": "EMS", "functional_obligations": ["x"], "cyber_assets": ["a"], "impact_categorization": "low"}],
		base.bes_cyber_systems,
	] {
		i := object.union(base, {
			"bes_cyber_systems": inv,
			"insm": {"systems": [{"system_id": "S1", "impact_categorization": "high"}, {"system_id": "S9", "impact_level": "medium"}]},
		})
		not c.ratings_consistent with input as i
		not c.compliant with input as i
		some v in c.violations with input as i
		v.requirement == "R1"
		contains(v.description, "S9")
	}
}

# An EACMS row names its BES Cyber System as associated_bes_system_id; its own system_id is the EACMS's.
test_eacms_row_names_the_associated_system if {
	i := object.union(base, {"electronic_access_control_systems": [{"system_id": "EACMS-1", "associated_bes_system_id": "S1", "impact_categorization": "high", "classification_rationale": "r"}]})
	c.ratings_consistent with input as i
}

test_unreadable_inventory_is_not_consistent if {
	every inv in [[], [{"system_id": null, "impact_categorization": "high"}], [{"system_id": "S1"}]] {
		not c.ratings_consistent with input as object.union(base, {"bes_cyber_systems": inv})
	}
	not c.ratings_consistent with input as {}
}
