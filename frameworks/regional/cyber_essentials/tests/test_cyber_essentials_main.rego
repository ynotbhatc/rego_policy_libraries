# Tests for the UK Cyber Essentials master orchestrator.
package cyber_essentials.main_test

import rego.v1

import data.cyber_essentials.main

_themes := {
	"scope": data.cyber_essentials.scope.requirements,
	"firewalls": data.cyber_essentials.firewalls.requirements,
	"secure_configuration": data.cyber_essentials.secure_configuration.requirements,
	"security_update_management": data.cyber_essentials.security_update_management.requirements,
	"user_access_control": data.cyber_essentials.user_access_control.requirements,
	"malware_protection": data.cyber_essentials.malware_protection.requirements,
}

# Fully-attested input built from every theme's own requirement set.
all_true := {"cyber_essentials": {theme: {"requirements": {id: true | some id, _ in reqs}} |
	some theme, reqs in _themes
}}

test_empty_input_all_gaps if {
	r := main.compliance_report with input as {}
	r.themes_evaluated == 5
	count(r.control_themes) == 5
	r.total_requirements > 0
	r.violation_count == r.total_requirements
	r.requirements_met == 0
	r.compliant == false
}

test_fully_attested_is_compliant if {
	r := main.compliance_report with input as all_true
	r.violation_count == 0
	r.compliant == true
	r.requirements_met == r.total_requirements
}

# A non-object requirements payload must not shrink total_requirements —
# every id stays counted (as unmet) and the report stays self-consistent.
test_malformed_attestation_keeps_totals if {
	expected := sum([count(reqs) | some reqs in _themes])
	malformed := {"cyber_essentials": {"user_access_control": {"requirements": "all attested"}}}
	r := main.compliance_report with input as malformed
	r.total_requirements == expected
	r.requirements_met == 0
	r.violation_count == expected
	r.compliant == false
}

# A truthy-but-not-true attestation ("yes", 1) is unmet, and the two counters
# (requirements_met from the orchestrator, violation_count from the modules)
# stay in agreement — pins the == true contract on both paths.
test_truthy_attestation_not_met if {
	truthy := json.patch(all_true, [{"op": "replace", "path": "/cyber_essentials/firewalls/requirements/FW-1", "value": "yes"}])
	r := main.compliance_report with input as truthy
	r.requirements_met == r.total_requirements - 1
	r.violation_count == 1
	r.compliant == false
}

test_single_theme_gap_propagates if {
	# fully attested, then drop one Firewalls requirement
	dropped := json.patch(all_true, [{"op": "remove", "path": "/cyber_essentials/firewalls/requirements/FW-1"}])
	r := main.compliance_report with input as dropped
	r.violation_count == 1
	r.requirements_met == r.total_requirements - 1
	r.compliant == false
	r.control_themes.Firewalls.compliant == false
}

# Contract (#287, #324): the report carries a numeric total_controls, equal
# to the framework's own total, with and without input.
test_report_carries_numeric_total_controls if {
	r := main.compliance_report with input as {}
	is_number(r.total_controls)
	r.total_controls > 0
	r.total_controls == r.total_requirements
}

# ── Requirements for IT Infrastructure v3.3 (audit 2026-12-28) ──────────────────────────────────────────────────
test_report_names_v3_3_and_counts_35 if {
	r := main.compliance_report with input as {}
	r.requirements_version == "3.3"
	contains(r.framework, "v3.3")
	not contains(r.framework, "Willow")
	r.total_requirements == 35
	r.failed_controls == 35
}

# Every requirement gates the verdict: false, missing or a non-boolean value is exactly one gap.
test_every_requirement_gates_the_verdict if {
	every theme, reqs in _themes {
		every id, _ in reqs {
			path := ["cyber_essentials", theme, "requirements", id]
			every inp in [
				json.remove(all_true, [path]),
				json.patch(all_true, [{"op": "replace", "path": path, "value": false}]),
				json.patch(all_true, [{"op": "replace", "path": path, "value": "true"}]),
			] {
				r := main.compliance_report with input as inp
				r.compliant == false
				r.violation_count == 1
				r.failed_controls == 1
				contains(r.violations[0], sprintf(" %s: ", [id]))
			}
		}
	}
}

# v3.3: cloud services cannot be excluded from scope. All five themes met does not make up for it.
test_excluded_cloud_service_fails_with_every_theme_met if {
	inp := json.patch(all_true, [{"op": "replace", "path": "/cyber_essentials/scope/requirements/SCP-3", "value": false}])
	r := main.compliance_report with input as inp
	r.compliant == false
	r.scope == {"requirements": 4, "gaps": 1, "compliant": false}
	r.themes_evaluated == 5
	every _, t in r.control_themes {
		t.compliant == true
	}
}

# A caller that still sends the Willow-era input (29 ids, no scope block) is told what is missing.
test_willow_era_input_is_not_compliant if {
	inp := json.remove(all_true, [
		["cyber_essentials", "scope"],
		["cyber_essentials", "secure_configuration", "requirements", "SC-7"],
		["cyber_essentials", "user_access_control", "requirements", "UA-9"],
	])
	r := main.compliance_report with input as inp
	r.compliant == false
	r.requirements_met == 29
	r.violation_count == 6
}
