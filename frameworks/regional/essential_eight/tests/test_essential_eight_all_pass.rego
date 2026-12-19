# All-pass fixture for essential_eight.main: every requirement of the eight strategies attested true
# (Maturity Level 3, the cumulative top). The attestation map of each strategy is derived from that
# strategy's own requirements table, so a requirement added to a module is attested here too.
package essential_eight.all_pass_test

import data.essential_eight.main
import rego.v1

_tables := {
	"application_control": data.essential_eight.application_control.requirements,
	"patch_applications": data.essential_eight.patch_applications.requirements,
	"office_macros": data.essential_eight.office_macros.requirements,
	"user_application_hardening": data.essential_eight.user_application_hardening.requirements,
	"restrict_admin_privileges": data.essential_eight.restrict_admin_privileges.requirements,
	"patch_operating_systems": data.essential_eight.patch_operating_systems.requirements,
	"multi_factor_authentication": data.essential_eight.multi_factor_authentication.requirements,
	"regular_backups": data.essential_eight.regular_backups.requirements,
}

all_pass_e8 := {"essential_eight": {strategy: {"requirements": {id: true | some id, _ in table}} |
	some strategy, table in _tables
}}

test_all_pass_e8_is_compliant if {
	r := main.compliance_report with input as all_pass_e8
	r.compliant == true
	r.violations == []
	r.violation_count == 0
	r.total_controls > 0
	r.requirements_met == r.total_requirements
	r.overall_maturity_level == 3
}

test_all_pass_e8_unattested_requirement_names_the_control if {
	doc := json.patch(all_pass_e8, [{"op": "remove", "path": "/essential_eight/application_control/requirements/AC-ML1-1"}])
	r := main.compliance_report with input as doc
	r.compliant == false
	some v in r.violations
	contains(v, "AC-ML1-1")
}

test_all_pass_e8_string_attestation_names_the_control if {
	doc := json.patch(all_pass_e8, [{"op": "replace", "path": "/essential_eight/regular_backups/requirements/RB-ML1-1", "value": "true"}])
	r := main.compliance_report with input as doc
	r.compliant == false
	some v in r.violations
	contains(v, "RB-ML1-1")
}

test_all_pass_e8_null_strategy_names_the_strategy if {
	doc := object.union(all_pass_e8, {"essential_eight": object.union(all_pass_e8.essential_eight, {"office_macros": null})})
	r := main.compliance_report with input as doc
	r.compliant == false
	some v in r.violations
	contains(v, "Office")
}
