# METADATA
# title: "NIST SSDF (SP 800-218 v1.1) — Practice Group: Protect the Software (PS)"
# custom:
#   class: compliance
#   framework: nist_ssdf
#   source: nist
#   domains: [us-federal, secure-development]
#   coverage:
#     checks: 7
#     cited: 4
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package nist_ssdf.ps

# NIST SSDF (SP 800-218 v1.1) — Practice Group: Protect the Software (PS)
#
# Protects all components of the software from tampering and unauthorized access.
#
# Input contract (source-control / release posture — booleans):
#   input.source_control.access_controlled
#   input.source_control.branch_protection
#   input.source_control.change_tracking            (supporting fact, see below)
#   input.provenance.integrity_verification
#   input.signing.artifacts_signed                  (supporting fact)
#   input.release_management.releases_archived
#   input.release_management.sbom_generated
#   input.provenance.present
#
# Two names come from the supply-chain contract the SLSA overlay and gate read (benchmarks/supply_chain/README.md,
# issue #447), so one collected document serves both: signing.artifacts_signed and provenance.present. Until
# 2026-12-29 this module read them as provenance.artifacts_signed and release_management.provenance_recorded. There is
# no period in which both names count: an input that still carries a retired name gets an "evidence invalid" finding on
# the task it supported, whatever its value. The contract has no yes/no fact for provenance.integrity_verification
# (hashes or signatures offered to consumers) or release_management.sbom_generated, so those names stay. No SSDF task
# here reads build.hosted.
#
# Evidence rule (bad input never passes, issue #301): a check passes only on the boolean true. The two
# supporting facts do not decide a check when they are true, false or absent (SP 800-218 names signing as an example of
# how to meet PS.2.1, not as a further condition). PS.3.2 is about provenance data, so provenance.present decides it
# together with the SBOM (issue #447; until 2026-12-29 it was a supporting fact), but a supporting fact sent
# with the wrong type (the string "true", null, 1) is a collection error and fails the check it supports:
# the verdict never rests on mistyped evidence.
#
# OPA endpoint: POST /v1/data/nist_ssdf/ps/compliance_report

import rego.v1

default compliant := false

# One check per SP 800-218 task (1:1 with the standard's task IDs).
controls_evaluated := 4

# ── PS.1  Protect All Forms of Code from Unauthorized Access and Tampering ─────

violations contains msg if {
	not code_protected
	not _mistyped(["source_control", "change_tracking"])
	msg := "PS.1.1: Code is not protected from unauthorized access/tampering (require least-privilege repo access AND protected branches)"
}

violations contains msg if {
	_mistyped(["source_control", "change_tracking"])
	msg := sprintf("PS.1.1: Code protection cannot be attested — %s", [_invalid(["source_control", "change_tracking"])])
}

_absent := "__absent__"

_mistyped(path) if {
	value := object.get(input, path, _absent)
	value != _absent
	not is_boolean(value)
}

_invalid(path) := sprintf("evidence invalid: input.%s is not a boolean (got %s)", [concat(".", path), type_name(object.get(input, path, null))])

_sent(path) if object.get(input, path, _absent) != _absent

_not_a_section(key) := sprintf("evidence invalid: input.%s is not an object (got %s)", [key, type_name(value)]) if {
	value := object.get(input, key, {})
	not is_object(value)
}

_renamed(old, new) := sprintf("evidence invalid: input.%s was renamed input.%s", [concat(".", old), concat(".", new)])

# What is wrong with the supporting fact of a check: a retired name first, then a wrong type. Undefined when nothing is.
_signing_problem := _renamed(["provenance", "artifacts_signed"], ["signing", "artifacts_signed"]) if {
	_sent(["provenance", "artifacts_signed"])
} else := _invalid(["signing", "artifacts_signed"]) if {
	_mistyped(["signing", "artifacts_signed"])
} else := _not_a_section("signing")

_provenance_problem := _renamed(["release_management", "provenance_recorded"], ["provenance", "present"]) if {
	_sent(["release_management", "provenance_recorded"])
} else := _invalid(["provenance", "present"]) if {
	_mistyped(["provenance", "present"])
}

provenance_data_kept if {
	input.release_management.sbom_generated == true
	input.provenance.present == true
}

code_protected if {
	input.source_control.access_controlled == true
	input.source_control.branch_protection == true
}

# ── PS.2  Provide a Mechanism for Verifying Software Release Integrity ─────────

violations contains msg if {
	not input.provenance.integrity_verification == true
	not _signing_problem
	msg := "PS.2.1: No mechanism (hashes/signatures) is provided for consumers to verify release integrity"
}

violations contains msg if {
	msg := sprintf("PS.2.1: Release integrity verification cannot be attested — %s", [_signing_problem])
}

# ── PS.3  Archive and Protect Each Software Release ────────────────────────────

violations contains msg if {
	not input.release_management.releases_archived == true
	msg := "PS.3.1: Software releases and their build inputs are not archived and protected"
}

violations contains msg if {
	not provenance_data_kept
	not _provenance_problem
	msg := "PS.3.2: Provenance data is not kept for each release (require an SBOM AND verified provenance for the released artifact, input.provenance.present)"
}

violations contains msg if {
	msg := sprintf("PS.3.2: Release provenance data cannot be attested — %s", [_provenance_problem])
}

# ── Aggregate ─────────────────────────────────────────────────────────────────

compliant if {
	count(violations) == 0
}

compliance_report := {
	"practice_group": "PS — Protect the Software",
	"controls_evaluated": controls_evaluated,
	"violations": violations,
	"violation_count": count(violations),
	"compliant": compliant,
}
