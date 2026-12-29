# Tests for the Rev 3 duty review of nist_800_171.main (audit 2026-12-14, finding H1): a Rev 2 fact check may
# decide a Rev 3 requirement only where it tests the same duty. These tests keep a Rev 2 sentence from being put
# back under a Rev 3 id that means something else, and keep the partial-coverage marker in step with the catalog.
package nist_800_171.rev3_duty_test

import rego.v1

import data.nist_800_171.main
import data.nist_800_171.main_test._green

# Corrected ids decided by a check written against the Rev 3 statements.
#   new        the fact object the Rev 3 check reads
#   old        the fact object of the Rev 2 check that used to decide the id
#   rev2       that Rev 2 check
#   rev3_text  words of the Rev 3 requirement the finding must carry (lower case)
#   rev2_text  words of the Rev 2 sentence that must no longer appear under the id (lower case)
_corrected := {
	"03.01.01": {
		"pkg": "access_control",
		"new": ["nist_800_171", "access_control", "account_management"],
		"old": ["cui_access", "user_authorization"],
		"rev2": "3.1.1",
		"rev3_text": "define the types of system accounts allowed and prohibited",
		"rev2_text": "limit system access to authorized users",
	},
	"03.01.02": {
		"pkg": "access_control",
		"new": ["nist_800_171", "access_control", "access_enforcement"],
		"old": ["cui_access", "transaction_limits"],
		"rev2": "3.1.2",
		"rev3_text": "enforce approved authorizations for logical access to cui and system resources",
		"rev2_text": "types of transactions and functions",
	},
	"03.03.02": {
		"pkg": "audit_accountability",
		"new": ["nist_800_171", "audit_accountability", "record_content"],
		"old": ["nist_800_171", "audit_accountability", "user_tracing"],
		"rev2": "3.3.2",
		"rev3_text": "what type of event occurred",
		"rev2_text": "uniquely trace",
	},
	"03.03.07": {
		"pkg": "audit_accountability",
		"new": ["nist_800_171", "audit_accountability", "time_stamps"],
		"old": ["nist_800_171", "audit_accountability", "time_sync"],
		"rev2": "3.3.7",
		"rev3_text": "use internal system clocks to generate time stamps for audit records",
		"rev2_text": "synchronized",
	},
	"03.04.08": {
		"pkg": "configuration_management",
		"new": ["nist_800_171", "configuration_management", "authorized_software"],
		"old": ["nist_800_171", "configuration_management", "software_policy"],
		"rev2": "3.4.8",
		"rev3_text": "implement a deny-all, allow-by-exception policy for the execution of authorized software programs",
		"rev2_text": "deny-by-exception",
	},
	"03.05.01": {
		"pkg": "identification_authentication",
		"new": ["nist_800_171", "identification_authentication", "user_identification"],
		"old": ["nist_800_171", "identification_authentication", "identification"],
		"rev2": "3.5.1",
		"rev3_text": "uniquely identify and authenticate system users, and associate that unique identification with processes acting on behalf of those users",
		"rev2_text": "users, processes, and devices must be uniquely identified",
	},
	"03.05.02": {
		"pkg": "identification_authentication",
		"new": ["nist_800_171", "identification_authentication", "device_identification"],
		"old": ["nist_800_171", "identification_authentication", "authentication"],
		"rev2": "3.5.2",
		"rev3_text": "devices or types of devices before establishing a system connection",
		"rev2_text": "before granting access",
	},
	"03.05.05": {
		"pkg": "identification_authentication",
		"new": ["nist_800_171", "identification_authentication", "identifier_assignment"],
		"old": ["nist_800_171", "identification_authentication", "identifier_mgmt"],
		"rev2": "3.5.5",
		"rev3_text": "prevent the reuse of identifiers",
		"rev2_text": "35 days",
	},
}

_findings_for(r, id) := [lower(v) | some v in r.violations; startswith(v, sprintf("NIST SP 800-171 %v ", [id]))]

_family_findings_for(vs, id) := [lower(v) | some v in vs; startswith(v, sprintf("NIST SP 800-171 %v", [id]))]

test_counts_facts_attested_partial_superseded if {
	count(main.fact_checks) == 79
	count(main.partial_coverage) == 28
	count(main.superseded_rev2_checks) == 8
	count(main.retired_rev2_checks) == 11
	r := main.compliance_report with input as _green
	r.requirements_fact_evaluated == 79
	r.requirements_fact_full == 51
	r.requirements_fact_partial == 28
	r.requirements_attested == 18
	r.requirements_satisfied_on_partial_facts == 28
	count(r.superseded_rev2_checks) == 8
}

test_the_corrected_table_is_the_superseded_table if {
	{c.rev2 | some _, c in _corrected} == object.keys(main.superseded_rev2_checks)
	every id, c in _corrected {
		main.superseded_rev2_checks[c.rev2].rev3_slot == id
		main.superseded_rev2_checks[c.rev2].pkg == c.pkg
	}
}

# The guard against a later edit: no entry of fact_checks may name a superseded Rev 2 rule or its Rev 2 number.
test_no_superseded_rev2_rule_decides_any_requirement if {
	superseded_rules := {[s.pkg, s.rule] | some _, s in main.superseded_rev2_checks}
	count({id | some id, checks in main.fact_checks; some c in checks; [c.pkg, c.rule] in superseded_rules}) == 0
	count({id | some id, checks in main.fact_checks; some c in checks; main.superseded_rev2_checks[c.rev2]}) == 0
}

test_superseded_rules_exist_and_are_true_on_green if {
	every _, s in main.superseded_rev2_checks {
		data.nist.sp800_171[s.pkg][s.rule] == true with input as _green
		data.nist.sp800_171[s.pkg][s.rule] == false with input as {}
	}
}

test_every_corrected_id_has_a_rev3_check_with_rev3_words if {
	every id, c in _corrected {
		rev3 := [x | some x in main.fact_checks[id]; x.rev3 == id]
		count(rev3) == 1
		rev3[0].pkg == c.pkg
		contains(lower(rev3[0].requires), c.rev3_text)
		not contains(lower(rev3[0].requires), c.rev2_text)
	}
}

# every check is labelled one way only, and a Rev 3-written check carries its own requirement's id
test_every_check_is_rev2_or_rev3_written if {
	every id, checks in main.fact_checks {
		every c in checks {
			count({k | some k in ["rev2", "rev3"]; c[k]}) == 1
			object.get(c, "rev3", id) == id
		}
	}
	count({id | some id, checks in main.fact_checks; some c in checks; c.rev3}) == 9
}

# The old Rev 2 fact alone no longer satisfies the id: Rev 2 facts all true, the Rev 3 facts absent.
test_rev2_fact_alone_does_not_satisfy_a_corrected_id if {
	every id, c in _corrected {
		r := main.compliance_report with input as json.remove(_green, [c.new])
		r.compliant == false
		r.requirements[id].satisfied == false
		r.requirements[id].basis == "facts"
		id in r.requirements[id].fact_checks_failed
		r.requirements_satisfied == 96
	}
}

# The same with an attestation added: an attestation does not stand in for the Rev 3 facts.
test_rev2_fact_and_attestation_do_not_satisfy_a_corrected_id if {
	every id, c in _corrected {
		inp := json.patch(json.remove(_green, [c.new]), [{"op": "add", "path": ["nist_sp_800_171", "requirements", id], "value": true}])
		r := main.compliance_report with input as inp
		r.requirements[id].satisfied == false
	}
}

# The finding is the Rev 3 sentence under the Rev 3 id only: no Rev 2 number, no Rev 2 sentence.
test_finding_text_of_a_corrected_id_is_the_rev3_sentence if {
	every id, c in _corrected {
		r := main.compliance_report with input as json.remove(_green, [c.new])
		found := _findings_for(r, id)
		count(found) == 1
		contains(found[0], lower(main.requirements[id].title))
		contains(found[0], c.rev3_text)
		not contains(found[0], c.rev2_text)
		not contains(found[0], "rev 2")
		not contains(found[0], concat("", [c.rev2, " "]))
	}
}

test_family_module_finding_of_a_corrected_id_is_the_rev3_sentence if {
	every id, c in _corrected {
		vs := data.nist.sp800_171[c.pkg].violations with input as json.remove(_green, [c.new])
		found := _family_findings_for(vs, id)
		count(found) == 1
		contains(found[0], c.rev3_text)
		not contains(found[0], c.rev2_text)
		not contains(found[0], "rev 2")
		count(vs) == 1
	}
}

# The superseded Rev 2 facts decide nothing: absent or false, the report stays compliant.
test_superseded_rev2_fact_gates_nothing if {
	every _, c in _corrected {
		r := main.compliance_report with input as json.remove(_green, [c.old])
		r.compliant == true
		r.requirements_satisfied == 97
		fam := data.nist.sp800_171[c.pkg].compliance_report with input as json.remove(_green, [c.old])
		fam.compliant == true
	}
}

test_all_rev3_facts_present_and_green_passes_each_corrected_id if {
	r := main.compliance_report with input as _green
	every id, _ in _corrected {
		r.requirements[id].satisfied == true
		r.requirements[id].coverage == "full"
		r.requirements[id].not_checked == []
	}
}

# ── 03.04.08: deny-all, allow-by-exception. A blacklist never satisfies it. ────────────────────────────────────
_sw := ["nist_800_171", "configuration_management", "authorized_software"]

_blacklist := ["nist_800_171", "configuration_management", "software_policy", "deny_by_exception_implemented"]

test_03_04_08_blacklist_true_without_allow_by_exception_fails if {
	inp := json.patch(_green, [{"op": "replace", "path": array.concat(_sw, ["deny_all_allow_by_exception_implemented"]), "value": false}])
	object.get(inp, _blacklist, null) == true
	r := main.compliance_report with input as inp
	r.compliant == false
	r.requirements["03.04.08"].satisfied == false
	r.requirements["03.04.08"].fact_checks_failed == ["03.04.08"]
	found := _findings_for(r, "03.04.08")
	count(found) == 1
	contains(found[0], "deny-all, allow-by-exception")
}

test_03_04_08_allow_by_exception_passes_whatever_the_blacklist_fact_says if {
	every v in [false, true] {
		r := main.compliance_report with input as json.patch(_green, [{"op": "replace", "path": _blacklist, "value": v}])
		r.requirements["03.04.08"].satisfied == true
		r.compliant == true
	}
	r2 := main.compliance_report with input as json.remove(_green, [["nist_800_171", "configuration_management", "software_policy"]])
	r2.requirements["03.04.08"].satisfied == true
}

test_03_04_08_each_rev3_part_is_required if {
	every k in ["authorized_software_identified", "deny_all_allow_by_exception_implemented", "list_reviewed_and_updated"] {
		every bad in [false, "true", null] {
			r := main.compliance_report with input as json.patch(_green, [{"op": "replace", "path": array.concat(_sw, [k]), "value": bad}])
			r.requirements["03.04.08"].satisfied == false
		}
	}
}

test_03_04_08_still_carries_rev2_3_4_7_incorporated_by_nist if {
	inp := json.patch(_green, [{"op": "replace", "path": ["nist_800_171", "configuration_management", "nonessential", "programs_restricted"], "value": false}])
	r := main.compliance_report with input as inp
	r.requirements["03.04.08"].fact_checks_failed == ["3.4.7"]
	r.requirements["03.04.06"].fact_checks_failed == ["3.4.7"]
}

# ── 03.05.03: MFA for privileged and non-privileged accounts, local and network (audit 2026-12-28) ──────────────
_mfa := ["nist_800_171", "identification_authentication", "mfa"]

_mfa_facts := {"privileged_local_mfa", "privileged_network_mfa", "non_privileged_local_mfa", "non_privileged_network_mfa"}

test_03_05_03_passes_with_all_four_facts_and_reads_full if {
	object.keys(object.get(_green, _mfa, {})) == _mfa_facts
	r := main.compliance_report with input as _green
	row := r.requirements["03.05.03"]
	row.satisfied == true
	row.basis == "facts"
	row.coverage == "full"
	row.not_checked == []
	r.compliant == true
}

test_03_05_03_each_fact_is_required_and_read_strictly if {
	broken := [json.patch(_green, [{"op": "replace", "path": array.concat(_mfa, [k]), "value": bad}]) | some k in _mfa_facts; some bad in [false, "true", 1, null]]
	missing := [json.remove(_green, [array.concat(_mfa, [k])]) | some k in _mfa_facts]
	count(broken) == 16
	count(missing) == 4
	every inp in array.concat(broken, missing) {
		r := main.compliance_report with input as inp
		r.compliant == false
		r.requirements["03.05.03"].satisfied == false
		r.requirements["03.05.03"].fact_checks_failed == ["03.05.03"]
		r.requirements_satisfied == 96
	}
}

# What a caller that still sends the Rev 2 facts gets: the Rev 2 rule passes, the Rev 3 requirement does not.
test_03_05_03_rev2_facts_alone_pass_rev2_and_fail_rev3 if {
	inp := json.remove(_green, [array.concat(_mfa, ["non_privileged_local_mfa"])])
	fam := data.nist.sp800_171.identification_authentication.compliance_report with input as inp
	fam.superseded_rev2_checks["rev2_3.5.3_multifactor_authentication"] == true
	fam.controls["03.05.03_multifactor_authentication"] == false
	fam.compliant == false
	found := _family_findings_for(fam.violations, "03.05.03")
	count(found) == 1
	contains(found[0], "local access and network access alike")

	r := main.compliance_report with input as inp
	in_main := _findings_for(r, "03.05.03")
	count(in_main) == 1
	contains(in_main[0], "privileged and non-privileged accounts")
	not contains(in_main[0], "rev 2")
}

test_03_05_03_attestation_does_not_replace_the_missing_fact if {
	inp := json.patch(json.remove(_green, [array.concat(_mfa, ["non_privileged_local_mfa"])]), [{"op": "add", "path": ["nist_sp_800_171", "requirements", "03.05.03"], "value": true}])
	r := main.compliance_report with input as inp
	r.requirements["03.05.03"].satisfied == false
}

test_03_05_03_empty_input_is_a_finding if {
	r := main.compliance_report with input as {}
	r.requirements["03.05.03"].satisfied == false
	count(_findings_for(r, "03.05.03")) == 1
	fam := data.nist.sp800_171.identification_authentication.compliance_report with input as {}
	count(_family_findings_for(fam.violations, "03.05.03")) == 1
}

# ── 03.03.01 / 03.03.03: keyed by duty, not by slot ────────────────────────────────────────────────────────────
test_event_type_review_decides_03_03_01_not_03_03_03 if {
	inp := json.patch(_green, [{"op": "replace", "path": ["nist_800_171", "audit_accountability", "event_review", "periodic_review_performed"], "value": false}])
	r := main.compliance_report with input as inp
	r.requirements["03.03.01"].satisfied == false
	r.requirements["03.03.01"].fact_checks_failed == ["3.3.3"]
	r.requirements["03.03.03"].satisfied == true
	r.requirements_satisfied == 96
	vs := data.nist.sp800_171.audit_accountability.violations with input as inp
	found := _family_findings_for(vs, "03.03.01")
	count(found) == 1
	contains(found[0], "review and update the event types selected for logging")
	count(_family_findings_for(vs, "03.03.03")) == 0
}

test_generating_and_retaining_records_decides_03_03_03_not_03_03_01 if {
	inp := json.patch(_green, [{"op": "replace", "path": ["nist_800_171", "audit_accountability", "audit_logs", "retention_period_days"], "value": 30}])
	r := main.compliance_report with input as inp
	r.requirements["03.03.03"].satisfied == false
	r.requirements["03.03.03"].fact_checks_failed == ["3.3.1"]
	r.requirements["03.03.01"].satisfied == true
	r.requirements_satisfied == 96
	vs := data.nist.sp800_171.audit_accountability.violations with input as inp
	found := _family_findings_for(vs, "03.03.03")
	count(found) == 1
	contains(found[0], "retain audit records")
	count(_family_findings_for(vs, "03.03.01")) == 0
}

# ── Each new Rev 3 fact is required, and only the boolean true passes ──────────────────────────────────────────
test_every_rev3_fact_is_required_and_read_strictly if {
	every id, c in _corrected {
		facts := object.get(_green, c.new, {})
		count(facts) >= 3
		rule := [x.rule | some x in main.fact_checks[id]; x.rev3 == id][0]
		data.nist.sp800_171[c.pkg][rule] == true with input as _green
		every k, _ in facts {
			every bad in [false, "true", 1, null] {
				data.nist.sp800_171[c.pkg][rule] == false with input as json.patch(_green, [{"op": "replace", "path": array.concat(c.new, [k]), "value": bad}])
			}
			data.nist.sp800_171[c.pkg][rule] == false with input as json.remove(_green, [array.concat(c.new, [k])])
		}
	}
}

# ── Partial coverage marker ────────────────────────────────────────────────────────────────────────────────────
test_partial_coverage_names_fact_decided_requirements_and_real_statements if {
	every id, parts in main.partial_coverage {
		main.fact_checks[id]
		count(parts) > 0
		every part in parts {
			statement := split(part, ": ")[0]
			_ = main.requirements[id].statements[statement]
		}
	}
}

test_a_requirement_with_a_rev3_written_check_only_is_not_partial if {
	rev3_only := {id | some id, checks in main.fact_checks; count([c | some c in checks; c.rev2]) == 0}
	count(rev3_only) == 8
	count({id | some id in rev3_only; main.partial_coverage[id]}) == 0
}

test_rows_say_full_partial_or_attested if {
	r := main.compliance_report with input as _green
	every _, row in r.requirements {
		row.coverage in {"full", "partial", "attested"}
		is_array(row.not_checked)
	}
	{id | some id, row in r.requirements; row.coverage == "partial"} == object.keys(main.partial_coverage)
	{id | some id, row in r.requirements; row.coverage == "attested"} == {id | some id, row in r.requirements; row.basis == "attestation"}
	every id, row in r.requirements {
		row.not_checked == object.get(main.partial_coverage, id, [])
	}
	r.requirements["03.01.05"].coverage == "partial"
	r.requirements["03.01.05"].satisfied == true
	r.requirements["03.01.05"].not_checked == ["SR-03.01.05.c", "SR-03.01.05.d"]
	r.requirements["03.01.03"].coverage == "full"
	r.requirements["03.17.01"].coverage == "attested"
	r.requirements["03.17.01"].not_checked == []
}

test_coverage_marker_is_present_on_empty_input_and_nothing_is_satisfied if {
	r := main.compliance_report with input as {}
	r.compliant == false
	r.requirements_satisfied == 0
	r.requirements_satisfied_on_partial_facts == 0
	r.requirements["03.01.05"].coverage == "partial"
	r.requirements["03.01.05"].satisfied == false
	r.requirements["03.01.01"].coverage == "full"
	r.requirements["03.01.01"].satisfied == false
}

test_a_failed_partial_check_still_fails_its_requirement if {
	inp := json.patch(_green, [{"op": "replace", "path": ["cui_access", "least_privilege", "minimum_necessary_access"], "value": false}])
	r := main.compliance_report with input as inp
	r.compliant == false
	r.requirements["03.01.05"].satisfied == false
	r.requirements["03.01.05"].coverage == "partial"
	r.requirements_satisfied_on_partial_facts == 27
}
