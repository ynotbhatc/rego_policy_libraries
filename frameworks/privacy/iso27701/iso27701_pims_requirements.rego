# METADATA
# title: "Iso27701 Pims Requirements"
# custom:
#   class: compliance
#   framework: iso27701
#   source: iso
#   domains: [privacy, isms]
#   coverage:
#     checks: 0
#     cited: 0
#     density: unrecognised
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package iso27701.pims_requirements

import rego.v1

# View over data.iso27701.main: the per-control results of ISO/IEC 27701:2025 clauses 4-10 (PIMS requirements) and Annex A Table A.3 (shared security controls).
# Every control is evaluated once, in iso27701_main.rego; this package keeps its earlier name and its
# violations / compliant / compliance_report rules for callers that read one area.

violations := data.iso27701.main.module_reports.pims_requirements.violations

default compliant := false

compliant if data.iso27701.main.module_reports.pims_requirements.compliant == true

compliance_report := data.iso27701.main.module_reports.pims_requirements
