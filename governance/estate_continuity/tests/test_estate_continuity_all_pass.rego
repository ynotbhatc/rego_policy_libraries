# All-pass fixture for estate_continuity.main: one active host and one host retired under a complete decommission
# record, with every field the policy reads present. Ages are hours, as the collector supplies them.
# Used by scripts/gen_input_schemas.py (typed schema) and scripts/check_bad_input_fails.py (mutations).
package estate_continuity.main_test

import rego.v1

all_pass_input := {
	"config": {
		"freshness_hours": 26,
		"stale_after_hours": 52,
		"stopped_in_scope": true,
	},
	"hosts": [
		# active: evaluated within freshness_hours
		{
			"name": "web-01",
			"in_inventory": true,
			"provider": "aws_ec2",
			"provider_state": "running",
			"hours_since_evaluated": 3,
			"last_attempt": {"outcome": "ok"},
		},
		# late (advisory): evaluated between freshness_hours and stale_after_hours
		{
			"name": "web-02",
			"in_inventory": true,
			"provider": "aws_ec2",
			"provider_state": "running",
			"hours_since_evaluated": 30,
			"last_attempt": {"outcome": "ok"},
		},
		# new (advisory): never evaluated, first seen within stale_after_hours
		{
			"name": "web-03",
			"in_inventory": true,
			"provider": "aws_ec2",
			"provider_state": "running",
			"hours_since_first_seen": 10,
		},
		# retired: complete decommission record, gone from the provider, last answered before the retirement
		{
			"name": "app-07",
			"in_inventory": false,
			"provider": "aws_ec2",
			"provider_state": "terminated",
			"last_attempt": {"outcome": "ok", "hours_ago": 60},
			"retirement": {"declared": true, "ref": "CHG0012", "by": "ops-lead", "hours_ago": 30},
		},
	],
}

test_all_pass_is_compliant if {
	r := data.estate_continuity.main.compliance_report with input as all_pass_input
	r.compliant == true
	count(r.violations) == 0
	r.violation_count == 0
	r.total_controls == 4
	r.states.active == 1
	r.states.late == 1
	r.states.new == 1
	r.states.retired == 1
}

test_all_pass_stale_unreachable_host_fails_and_is_named if {
	host := object.union(all_pass_input.hosts[0], {"hours_since_evaluated": 100, "last_attempt": {"outcome": "unreachable", "hours_ago": 1}})
	inp := object.union(all_pass_input, {"hosts": [host, all_pass_input.hosts[1], all_pass_input.hosts[2], all_pass_input.hosts[3]]})
	r := data.estate_continuity.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "web-01")
}

test_all_pass_missing_in_inventory_fails_and_is_named if {
	host := object.remove(all_pass_input.hosts[0], ["in_inventory"])
	inp := object.union(all_pass_input, {"hosts": [host, all_pass_input.hosts[1], all_pass_input.hosts[2], all_pass_input.hosts[3]]})
	r := data.estate_continuity.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "web-01")
}

test_all_pass_retirement_without_reference_fails_and_is_named if {
	host := object.union(all_pass_input.hosts[3], {"retirement": {"ref": ""}})
	inp := object.union(all_pass_input, {"hosts": [all_pass_input.hosts[0], all_pass_input.hosts[1], all_pass_input.hosts[2], host]})
	r := data.estate_continuity.main.compliance_report with input as inp
	r.compliant == false
	some m in r.violations
	contains(m, "app-07")
}

test_all_pass_hosts_missing_fails if {
	inp := object.remove(all_pass_input, ["hosts"])
	r := data.estate_continuity.main.compliance_report with input as inp
	r.compliant == false
}
