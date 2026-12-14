# METADATA
# title: "PQC readiness — cryptographic inventory evidence for PCI DSS 12.3.3, DORA and 23 NYCRR Part 500"
# custom:
#   class: compliance
#   framework: pqc
#   source: aac
#   domains: [financial, cryptography]
#   coverage:
#     checks: 9
#     cited: 6
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: orchestrator
#     as_of: v2.6.0
package pqc.regulation_evidence

import rego.v1

# One cryptographic inventory, reported against the financial-services regulations that ask for one.
#
# Three regulations bear on that the cryptography in use is inventoried, that the inventory is kept current,
# and that there is a plan to change cryptography when it weakens. The PQC readiness module already reads that
# evidence (input.pqc.*), so the three framework modules read the same input instead of asking for it again:
#
#   pci_dss.main   PCI DSS v4.0.1 requirement 12.3.3 (check cryptographic_suites_reviewed of requirement 12)
#   dora.main      Regulation (EU) 2022/2554 Art.8(4), Art.8(6); evidence toward Art.9(4)(d) and Delegated
#                  Regulation (EU) 2024/1774 Art.6(1)-(3), Art.7(1)-(2); Art.6(4) (the three optional checks of
#                  dora.crypto_inventory, evaluated only when input.pqc is supplied)
#   ny_dfs.main    23 NYCRR 500.15(a) only (one optional cryptographic inventory evidence check; it is
#                  evaluated only when input.pqc is supplied). 500.13(a) is an inventory of information
#                  systems, not of algorithms, and does not read input.pqc.
#
# This package states the three evidence facts once and, for each of those controls, whether the PQC evidence
# it needs is there. It is a view for the PQC report (pqc.main.compliance_report.regulation_evidence): the
# verdict on each control is the framework module's, which evaluates the same facts itself and so does not
# depend on this package being loaded. tests/pqc_regulation_evidence pins the two to each other.
#
# Beside the 800-53 spine (crosswalk/): the PQC report has a readiness lane there (crosswalk/pqc_readiness.rego)
# that reaches every framework joined to SP 800-53. No publisher issues a PCI DSS, DORA or Part 500 map to
# SP 800-53, so that lane cannot reach these three; their modules read the evidence directly and say so in
# their findings.
#
# Evidence facts (input.pqc.*):
#   inventory_listed                     crypto_inventory is a non-empty list and every row states asset,
#                                        algorithm and usage
#   inventory_reviewed_within_12_months  inventory.reviewed_date (YYYY-MM-DD) is on or before assessment_date
#                                        and not more than 12 calendar months before it
#   migration_plan_attested              inventory.migration_plan_exists is the boolean true
# Fail closed: a fact that is absent, null or of the wrong type is not met. The policy never reads the clock.

default inventory_listed := false

inventory_listed if {
	rows := input.pqc.crypto_inventory
	is_array(rows)
	count(rows) > 0
	every row in rows {
		_nonblank(row.asset)
		_nonblank(row.algorithm)
		_nonblank(row.usage)
	}
}

default inventory_reviewed_within_12_months := false

inventory_reviewed_within_12_months if {
	_is_date(input.pqc.inventory.reviewed_date)
	_is_date(input.pqc.assessment_date)
	reviewed := time.parse_ns("2006-01-02", input.pqc.inventory.reviewed_date)
	assessed := time.parse_ns("2006-01-02", input.pqc.assessment_date)
	reviewed <= assessed
	time.add_date(reviewed, 0, 12, 0) >= assessed
}

default migration_plan_attested := false

migration_plan_attested if input.pqc.inventory.migration_plan_exists == true

_nonblank(v) if {
	is_string(v)
	trim_space(v) != ""
}

_is_date(v) if {
	is_string(v)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`, v)
	time.parse_ns("2006-01-02", v) > 0
}

evidence := {
	"inventory_listed": inventory_listed,
	"inventory_reviewed_within_12_months": inventory_reviewed_within_12_months,
	"migration_plan_attested": migration_plan_attested,
}

# The controls that read this evidence. `requires` names the evidence facts; `also_requires` names input the
# framework module reads beside them; `entrypoint` is where the verdict is.
_controls := [
	{
		"framework_key": "pci_dss",
		"control": "12.3.3",
		"citation": "PCI DSS v4.0.1 requirement 12.3.3",
		"entrypoint": "pci_dss.main.compliance_report (requirement 12, check cryptographic_suites_reviewed)",
		"requires": ["inventory_listed", "inventory_reviewed_within_12_months", "migration_plan_attested"],
		"also_requires": ["input.pci.cryptography_review.industry_trends_monitored"],
	},
	{
		"framework_key": "dora",
		"control": "Art.8(4), Art.8(6)",
		"citation": "Regulation (EU) 2022/2554 Art.8(4), Art.8(6)",
		"entrypoint": "dora.main.compliance_report (dora.crypto_inventory; optional, not evaluated when input.pqc is absent)",
		"requires": ["inventory_listed", "inventory_reviewed_within_12_months"],
		"also_requires": [],
	},
	{
		"framework_key": "dora",
		"control": "Art.9(4)(d); RTS Art.6(1)-(3), Art.7(1)-(2)",
		"citation": "Evidence toward Regulation (EU) 2022/2554 Art.9(4)(d); Delegated Regulation (EU) 2024/1774 Art.6(1)-(3), Art.7(1)-(2); not proof of key protection, an encryption policy or key lifecycle management",
		"entrypoint": "dora.main.compliance_report (dora.crypto_inventory; optional, not evaluated when input.pqc is absent)",
		"requires": ["inventory_listed"],
		"also_requires": [],
	},
	{
		"framework_key": "dora",
		"control": "RTS Art.6(4); Art.7",
		"citation": "Delegated Regulation (EU) 2024/1774 Art.6(4); Regulation (EU) 2022/2554 Art.7 is context only",
		"entrypoint": "dora.main.compliance_report (dora.crypto_inventory; optional, not evaluated when input.pqc is absent)",
		"requires": ["inventory_listed", "migration_plan_attested"],
		"also_requires": [],
	},
	{
		"framework_key": "ny_dfs",
		"control": "500.15(a)",
		"citation": "23 NYCRR 500.15(a)",
		"entrypoint": "ny_dfs.main.compliance_report (optional evidence toward 500.15(a); not evaluated when input.pqc is absent)",
		"requires": ["inventory_listed", "migration_plan_attested"],
		"also_requires": [],
	},
]

controls := [object.union(c, {"evidence_met": met, "evidence_not_met": missing}) |
	some c in _controls
	missing := [fact | some fact in c.requires; object.get(evidence, fact, false) == false]
	met := count(missing) == 0
]

default all_evidence_met := false

all_evidence_met if {
	every c in controls {
		c.evidence_met == true
	}
}

compliance_report := {
	"title": "Cryptographic inventory evidence for PCI DSS 12.3.3, DORA and 23 NYCRR Part 500",
	"evidence": evidence,
	"controls": controls,
	"controls_reading_this_evidence": count(controls),
	"controls_with_evidence_met": count([c | some c in controls; c.evidence_met == true]),
	"all_evidence_met": all_evidence_met,
	"note": "evidence_met states only that the PQC evidence a control reads is present and current; the verdict on the control is in the framework's own report (entrypoint)",
}
