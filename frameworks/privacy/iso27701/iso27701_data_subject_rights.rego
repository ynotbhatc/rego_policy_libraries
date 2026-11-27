# METADATA
# title: "Iso27701 Data Subject Rights"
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
package iso27701.data_subject_rights

import rego.v1

# View over data.iso27701.main: the per-control results of obligations to PII principals in ISO/IEC 27701:2025: A.1.3.2-A.1.3.11 (controllers) and A.2.3.2 (processors).
# Every control is evaluated once, in iso27701_main.rego; this package keeps its earlier name and its
# violations / compliant / compliance_report rules for callers that read one area.

violations := data.iso27701.main.module_reports.data_subject_rights.violations

default compliant := false

compliant if data.iso27701.main.module_reports.data_subject_rights.compliant == true

compliance_report := data.iso27701.main.module_reports.data_subject_rights
