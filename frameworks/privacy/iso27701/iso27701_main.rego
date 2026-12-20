# METADATA
# title: "ISO/IEC 27701:2025 - 108 items (30 clause rows, 78 Annex A controls): ids from public sources, titles in the library's own wording"
# custom:
#   class: compliance
#   framework: iso27701
#   source: iso
#   domains: [privacy, isms]
#   coverage:
#     checks: 110
#     cited: 110
#     expected: 108
#     found: 108
#     scope: directory
#     density: full
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package iso27701.main

import rego.v1

# ISO/IEC 27701:2025 (second edition, 2025-10): Privacy Information Management System as a STANDALONE management
# system standard (it no longer extends ISO/IEC 27001 and 27002; certification does not need a 27001 certificate).
# Edition used: 2025, the current edition. One result for each of 108 items: 30 clause 4-10 requirement rows
# (ids "C.<clause>") and the 78 Annex A controls (Table A.1 PII controllers 31, A.2 PII processors 18, A.3 shared
# security controls 29).
#
# HOW THE CONTROL LIST WAS BUILT. READ BEFORE RELYING ON IT.
# - Nobody working on this library has bought ISO/IEC 27701:2025. The ids come from public pages only; the
#   standard's text, titles and requirement wording are NOT carried. Titles below are this library's own short
#   labels. A holder of the standard can check or supply what is marked UNVERIFIED (bring your own licence).
# - The generated index (iso27701_index.rego, from scripts/iso27701_2025_index.json, urls and fetch dates there)
#   records, for every id, a source grade: publisher_preview (shown in the publisher's own free preview),
#   corroborated (two or more independent public sources) or single_source. The 2019 id each row corresponds to is
#   kept as legacy_id_2019 with its own grade. A test proves the ids below equal that index.
#
# Sources (fetched 2026-11-27, ordinary public requests; iso.org, the ISO online browsing platform, ANSI webstore
# and BSI previews answered 403 to scripted requests and were not worked around):
#   1. VDE Verlag free preview of ISO/IEC 27701:2025 (publisher preview): edition "Second edition 2025-10",
#      foreword (cancels and replaces ISO/IEC 27701:2019; "redrafted as a stand-alone management system standard"),
#      table of contents: clauses 4-10 to the third level, clause 11 "Further information on annexes", Annex A
#      (normative) controls for PII controllers and PII processors, Annex B (normative) implementation guidance,
#      Annex C mapping to ISO/IEC 29100, Annex D mapping to the GDPR, Annex E mapping to ISO/IEC 27018 and 29151,
#      Annex F correspondence with ISO/IEC 27701:2019.
#      https://assets.vde-verlag.de/iec-normen/preview-pdf/info_isoiec27701%7Bed2.0%7Den.pdf
#   2. UKAS template F659 (accreditation body): 2019 to 2025 clause correspondence, Annex B guidance numbering
#      B.1.x.y (controllers, 31), B.2.x.y (processors, 18), B.3.x (shared, 29) and the Table A.1/A.2/A.3 names.
#   3. isms.online and docs.modulos.ai: the Annex A ids A.1.x.y, A.2.x.y, A.3.x, counts 31/18/29, and that each
#      Annex B clause carries the number of its Annex A control.
#   The Annex A ids are therefore "corroborated" (three independent public sources agree), not publisher preview.
#
# Roles: clause rows and Table A.3 apply to both roles; Table A.1 to PII controllers; Table A.2 to PII processors.
#
# UNVERIFIED (nothing below is in the publisher preview; a licence holder can settle each):
#   - The Annex A ids, their count (78) and the role split come from vendor and accreditation-body pages. That the
#     Annex A number equals the Annex B number is stated by vendor pages and matches the UKAS Annex B list.
#   - Whether Annex A also carries objective rows (the guidance has B.1.2.1, B.1.3.1 ... objective headings); they
#     are not controls here and not counted.
#   - The wording of every requirement. Clause rows are checked as attestations against this library's own label of
#     the clause title; sub-requirements inside a clause are not separately assessed.
#   - The 2019 correspondence (legacy_id_2019): UKAS F659 rows (single_source), title-matched against both
#     publisher previews for the clause rows; the pairs 7.3.10 to A.1.3.11, 7.4.5 to A.1.4.6, 7.2.8 and 8.2.6 to
#     A.1.2.9 and A.2.2.7 are also stated by isms.online (corroborated). UKAS pairs 2019 5.8.1 with 2025 10.1 on one
#     row but the titles cross; here 5.8.1 (nonconformity) maps to C.10.2 and 5.8.2 (continual improvement) to
#     C.10.1 by title. UKAS lists C.6.2 and C.6.3 as new; C.6.2 is title-matched to 2019 5.4.2.
#   - Three 2019 ids have no counterpart in the UKAS correspondence and are dropped: 6.3.2.2, 6.12.1.1, 6.14.2.1
#     (listed in iso27701_index.legacy_2019_dropped). The five ids the 2019 compilation could not confirm are
#     resolved: 6.15.2.2 and 6.15.2.3 map to A.3.16, the other three are dropped.
#   - Climate change considerations are said to be new (UKAS bulletin; isms.online places them in clause 4); no
#     clause row asserts them.
#   - Annexes C, D and E (29100, GDPR, 27018/29151 mappings) are not carried.
#   - Transition dates differ between sources (see README and the report); none is asserted by this module.
#
# Input contract (everything under input.iso27701):
#   role: "controller" | "processor" | "both" (REQUIRED, explicit). Table A.1 applies to controller and both,
#       Table A.2 to processor and both; clause rows and Table A.3 always apply. Missing or invalid: a finding
#       names the field, both roles are assessed, and the result is never compliant. This replaces
#       scope.pii_controller / scope.pii_processor, which are no longer read (a finding names them if present).
#   evidence.<area>.<fact>
#       System facts for the 7 technical controls (evidence_spec below; limits are this library's defaults,
#       not values from the standard). A fact that is absent or of the wrong type is evidence_missing,
#       never a pass. A pass covers the technical facts only.
#   attestations["<control id>"] = {attested: true, by: "<name>", date: "<date>"}
#       Evidence for the 101 organisational items, keyed by the 2025 id ("C.6.1.2", "A.1.2.2", "A.3.3"). attested:
#       false fails the control; any other entry without attested == true, by and date is not_attested; no entry is
#       evidence_missing. 2019 ids are NOT accepted (clean break: one 2019 id can map to several 2025 rows and
#       several 2019 ids to one); a finding names the 2025 id(s) that replace an old key.
#   Legacy booleans (pims_requirements.*, pii_controller.*, pii_processor.*, data_subject_rights.*), the input
#       paths of the module before the 2019 rebuild, are still read for the control each one evidences
#       (legacy_inputs below, retargeted to the 2025 ids). A control passes on them only when every mapped field is
#       == true; any mapped field that is false fails the control, whatever its attestation says.
#
# Report contract: total_controls = items in scope; failed_controls = items in scope that do not pass;
# control_results lists every item in scope in clause then Annex order with status pass | fail | evidence_missing |
# not_attested (the vocabulary of nist_800_53.main and tisax.main), basis evidence | attestation, source_grade and
# legacy_id_2019. edition "2025", current_edition "2025", edition_current true.
# A compliant result means every item in scope passed here.
#
# OPA endpoint: POST http://<host>:8182/v1/data/iso27701/main/compliance_report

edition := "2025"

current_edition := "2025"

# The "title" of each row is this library's descriptive wording. It is not the title ISO/IEC 27701:2025 gives the
# clause or control: the standard's text is licensed and is not reproduced here.
controls := {
	"C.4.1": {"group": "clauses", "ref": "Clause 4.1", "title": "Organisational context covers privacy and the PII controller or processor role"},
	"C.4.2": {"group": "clauses", "ref": "Clause 4.2", "title": "Interested parties with a stake in PII processing and their requirements"},
	"C.4.3": {"group": "clauses", "ref": "Clause 4.3", "title": "Management system scope covers the processing of PII"},
	"C.4.4": {"group": "clauses", "ref": "Clause 4.4", "title": "Management system run and improved as a privacy information management system"},
	"C.5.1": {"group": "clauses", "ref": "Clause 5.1", "title": "Top management commitment extends to privacy"},
	"C.5.2": {"group": "clauses", "ref": "Clause 5.2", "title": "Policy set covers privacy as well as security"},
	"C.5.3": {"group": "clauses", "ref": "Clause 5.3", "title": "Roles, responsibilities and authorities for privacy assigned"},
	"C.6.1.1": {"group": "clauses", "ref": "Clause 6.1.1", "title": "Risks and opportunities for the PIMS identified and addressed"},
	"C.6.1.2": {"group": "clauses", "ref": "Clause 6.1.2", "title": "Risk assessment covers privacy risks, including risks to PII principals"},
	"C.6.1.3": {"group": "clauses", "ref": "Clause 6.1.3", "title": "Risk treatment and statement of applicability cover the PIMS controls"},
	"C.6.2": {"group": "clauses", "ref": "Clause 6.2", "title": "Privacy objectives set and planned"},
	"C.6.3": {"group": "clauses", "ref": "Clause 6.3", "title": "Changes to the PIMS planned before they are made"},
	"C.7.1": {"group": "clauses", "ref": "Clause 7.1", "title": "Resources for the PIMS provided"},
	"C.7.2": {"group": "clauses", "ref": "Clause 7.2", "title": "Competence of people affecting privacy"},
	"C.7.3": {"group": "clauses", "ref": "Clause 7.3", "title": "Awareness of the privacy policy and of one's part in it"},
	"C.7.4": {"group": "clauses", "ref": "Clause 7.4", "title": "Internal and external communication on privacy"},
	"C.7.5.1": {"group": "clauses", "ref": "Clause 7.5.1", "title": "Documented information the PIMS needs is in place"},
	"C.7.5.2": {"group": "clauses", "ref": "Clause 7.5.2", "title": "Documented information created and updated under control"},
	"C.7.5.3": {"group": "clauses", "ref": "Clause 7.5.3", "title": "Documented information protected and its use controlled"},
	"C.8.1": {"group": "clauses", "ref": "Clause 8.1", "title": "Operational planning and control, including changes affecting PII"},
	"C.8.2": {"group": "clauses", "ref": "Clause 8.2", "title": "Privacy risk assessments carried out at planned intervals"},
	"C.8.3": {"group": "clauses", "ref": "Clause 8.3", "title": "Privacy risk treatment plan carried out"},
	"C.9.1": {"group": "clauses", "ref": "Clause 9.1", "title": "Privacy performance monitored, measured and evaluated"},
	"C.9.2.1": {"group": "clauses", "ref": "Clause 9.2.1", "title": "Internal audits of the PIMS carried out at planned intervals"},
	"C.9.2.2": {"group": "clauses", "ref": "Clause 9.2.2", "title": "Internal audit programme defined and followed"},
	"C.9.3.1": {"group": "clauses", "ref": "Clause 9.3.1", "title": "Management reviews of the PIMS held at planned intervals"},
	"C.9.3.2": {"group": "clauses", "ref": "Clause 9.3.2", "title": "Management review takes the required inputs into account"},
	"C.9.3.3": {"group": "clauses", "ref": "Clause 9.3.3", "title": "Management review results recorded and acted on"},
	"C.10.1": {"group": "clauses", "ref": "Clause 10.1", "title": "PIMS continually improved"},
	"C.10.2": {"group": "clauses", "ref": "Clause 10.2", "title": "Nonconformities corrected, including privacy ones"},
	"A.1.2.2": {"group": "table_a1", "ref": "Annex A A.1.2.2", "title": "Purposes of processing identified and documented"},
	"A.1.2.3": {"group": "table_a1", "ref": "Annex A A.1.2.3", "title": "Lawful basis identified for each purpose"},
	"A.1.2.4": {"group": "table_a1", "ref": "Annex A A.1.2.4", "title": "When and how consent is sought decided"},
	"A.1.2.5": {"group": "table_a1", "ref": "Annex A A.1.2.5", "title": "Consent obtained and kept on record"},
	"A.1.2.6": {"group": "table_a1", "ref": "Annex A A.1.2.6", "title": "Privacy impact assessment for new or changed processing"},
	"A.1.2.7": {"group": "table_a1", "ref": "Annex A A.1.2.7", "title": "Processor contracts carry the required terms"},
	"A.1.2.8": {"group": "table_a1", "ref": "Annex A A.1.2.8", "title": "Joint controller roles agreed"},
	"A.1.2.9": {"group": "table_a1", "ref": "Annex A A.1.2.9", "title": "Records of PII processing kept"},
	"A.1.3.2": {"group": "table_a1", "ref": "Annex A A.1.3.2", "title": "Obligations to PII principals determined and met"},
	"A.1.3.3": {"group": "table_a1", "ref": "Annex A A.1.3.3", "title": "Information owed to PII principals determined"},
	"A.1.3.4": {"group": "table_a1", "ref": "Annex A A.1.3.4", "title": "Clear information given to PII principals"},
	"A.1.3.5": {"group": "table_a1", "ref": "Annex A A.1.3.5", "title": "Way to change or withdraw consent provided"},
	"A.1.3.6": {"group": "table_a1", "ref": "Annex A A.1.3.6", "title": "Way to object to processing provided"},
	"A.1.3.7": {"group": "table_a1", "ref": "Annex A A.1.3.7", "title": "Access, correction and erasure handled"},
	"A.1.3.8": {"group": "table_a1", "ref": "Annex A A.1.3.8", "title": "Third parties told of corrections, erasures and objections"},
	"A.1.3.9": {"group": "table_a1", "ref": "Annex A A.1.3.9", "title": "Copy of their PII given to principals on request"},
	"A.1.3.10": {"group": "table_a1", "ref": "Annex A A.1.3.10", "title": "Requests from PII principals handled on time"},
	"A.1.3.11": {"group": "table_a1", "ref": "Annex A A.1.3.11", "title": "Automated decisions about principals addressed"},
	"A.1.4.2": {"group": "table_a1", "ref": "Annex A A.1.4.2", "title": "Collection limited to what the purpose needs"},
	"A.1.4.3": {"group": "table_a1", "ref": "Annex A A.1.4.3", "title": "Processing limited to the stated purposes"},
	"A.1.4.4": {"group": "table_a1", "ref": "Annex A A.1.4.4", "title": "PII kept accurate and of adequate quality"},
	"A.1.4.5": {"group": "table_a1", "ref": "Annex A A.1.4.5", "title": "Minimisation objectives set and met"},
	"A.1.4.6": {"group": "table_a1", "ref": "Annex A A.1.4.6", "title": "PII de-identified or deleted when processing ends"},
	"A.1.4.7": {"group": "table_a1", "ref": "Annex A A.1.4.7", "title": "Temporary files holding PII removed"},
	"A.1.4.8": {"group": "table_a1", "ref": "Annex A A.1.4.8", "title": "PII kept no longer than needed"},
	"A.1.4.9": {"group": "table_a1", "ref": "Annex A A.1.4.9", "title": "PII disposed of by documented means"},
	"A.1.4.10": {"group": "table_a1", "ref": "Annex A A.1.4.10", "title": "PII protected in transmission"},
	"A.1.5.2": {"group": "table_a1", "ref": "Annex A A.1.5.2", "title": "Basis for cross-border transfer identified"},
	"A.1.5.3": {"group": "table_a1", "ref": "Annex A A.1.5.3", "title": "Destinations of transfers listed"},
	"A.1.5.4": {"group": "table_a1", "ref": "Annex A A.1.5.4", "title": "Transfers of PII recorded"},
	"A.1.5.5": {"group": "table_a1", "ref": "Annex A A.1.5.5", "title": "Disclosures of PII to third parties recorded"},
	"A.2.2.2": {"group": "table_a2", "ref": "Annex A A.2.2.2", "title": "Customer contract covers the processor's support duties"},
	"A.2.2.3": {"group": "table_a2", "ref": "Annex A A.2.2.3", "title": "PII processed only for the customer's purposes"},
	"A.2.2.4": {"group": "table_a2", "ref": "Annex A A.2.2.4", "title": "No marketing use without the principal's consent"},
	"A.2.2.5": {"group": "table_a2", "ref": "Annex A A.2.2.5", "title": "Customer told when an instruction would break the law"},
	"A.2.2.6": {"group": "table_a2", "ref": "Annex A A.2.2.6", "title": "Customer given what it needs to show its own compliance"},
	"A.2.2.7": {"group": "table_a2", "ref": "Annex A A.2.2.7", "title": "Records of processing done for the customer kept"},
	"A.2.3.2": {"group": "table_a2", "ref": "Annex A A.2.3.2", "title": "Customer helped to meet its obligations to principals"},
	"A.2.4.2": {"group": "table_a2", "ref": "Annex A A.2.4.2", "title": "Temporary files holding PII removed"},
	"A.2.4.3": {"group": "table_a2", "ref": "Annex A A.2.4.3", "title": "PII returned, transferred or disposed of at contract end"},
	"A.2.4.4": {"group": "table_a2", "ref": "Annex A A.2.4.4", "title": "PII protected in transmission"},
	"A.2.5.2": {"group": "table_a2", "ref": "Annex A A.2.5.2", "title": "Customer told of the basis for cross-border transfers"},
	"A.2.5.3": {"group": "table_a2", "ref": "Annex A A.2.5.3", "title": "Customer told of transfer destinations"},
	"A.2.5.4": {"group": "table_a2", "ref": "Annex A A.2.5.4", "title": "Disclosures to third parties recorded"},
	"A.2.5.5": {"group": "table_a2", "ref": "Annex A A.2.5.5", "title": "Customer told of disclosure requests"},
	"A.2.5.6": {"group": "table_a2", "ref": "Annex A A.2.5.6", "title": "Only legally binding disclosures made"},
	"A.2.5.7": {"group": "table_a2", "ref": "Annex A A.2.5.7", "title": "Subcontractors used disclosed to the customer"},
	"A.2.5.8": {"group": "table_a2", "ref": "Annex A A.2.5.8", "title": "Subcontractors engaged only as the contract allows"},
	"A.2.5.9": {"group": "table_a2", "ref": "Annex A A.2.5.9", "title": "Customer told before a subcontractor changes"},
	"A.3.3": {"group": "table_a3", "ref": "Annex A A.3.3", "title": "Security policies address PII protection"},
	"A.3.4": {"group": "table_a3", "ref": "Annex A A.3.4", "title": "Privacy roles and a privacy point of contact named"},
	"A.3.5": {"group": "table_a3", "ref": "Annex A A.3.5", "title": "Information classification takes PII into account"},
	"A.3.6": {"group": "table_a3", "ref": "Annex A A.3.6", "title": "People can recognise PII through labelling"},
	"A.3.7": {"group": "table_a3", "ref": "Annex A A.3.7", "title": "Transfer rules cover PII"},
	"A.3.8": {"group": "table_a3", "ref": "Annex A A.3.8", "title": "User registration and removal on systems processing PII"},
	"A.3.9": {"group": "table_a3", "ref": "Annex A A.3.9", "title": "Access to PII provisioned under control"},
	"A.3.10": {"group": "table_a3", "ref": "Annex A A.3.10", "title": "Supplier agreements carry PII protection terms"},
	"A.3.11": {"group": "table_a3", "ref": "Annex A A.3.11", "title": "Incident responsibilities cover PII breaches"},
	"A.3.12": {"group": "table_a3", "ref": "Annex A A.3.12", "title": "PII breaches responded to, recorded and notified"},
	"A.3.13": {"group": "table_a3", "ref": "Annex A A.3.13", "title": "Privacy laws and contract terms that apply are identified"},
	"A.3.14": {"group": "table_a3", "ref": "Annex A A.3.14", "title": "Records of PII processing protected and retained"},
	"A.3.15": {"group": "table_a3", "ref": "Annex A A.3.15", "title": "Independent review covers privacy"},
	"A.3.16": {"group": "table_a3", "ref": "Annex A A.3.16", "title": "Compliance with privacy and security policies, rules and standards reviewed, including technical review"},
	"A.3.17": {"group": "table_a3", "ref": "Annex A A.3.17", "title": "Awareness and training cover privacy and breach consequences"},
	"A.3.18": {"group": "table_a3", "ref": "Annex A A.3.18", "title": "People with access to PII bound to confidentiality"},
	"A.3.19": {"group": "table_a3", "ref": "Annex A A.3.19", "title": "Clear desk and clear screen extend to PII"},
	"A.3.20": {"group": "table_a3", "ref": "Annex A A.3.20", "title": "Storage media holding PII controlled, disposed of and moved under control"},
	"A.3.21": {"group": "table_a3", "ref": "Annex A A.3.21", "title": "Equipment holding PII wiped before disposal or reuse"},
	"A.3.22": {"group": "table_a3", "ref": "Annex A A.3.22", "title": "Mobile device rules cover PII"},
	"A.3.23": {"group": "table_a3", "ref": "Annex A A.3.23", "title": "Secure authentication to systems processing PII"},
	"A.3.24": {"group": "table_a3", "ref": "Annex A A.3.24", "title": "Backups holding PII protected and restorable"},
	"A.3.25": {"group": "table_a3", "ref": "Annex A A.3.25", "title": "Processing of PII logged and the logs that hold PII protected"},
	"A.3.26": {"group": "table_a3", "ref": "Annex A A.3.26", "title": "Cryptography protects PII"},
	"A.3.27": {"group": "table_a3", "ref": "Annex A A.3.27", "title": "Secure development rules address privacy"},
	"A.3.28": {"group": "table_a3", "ref": "Annex A A.3.28", "title": "PII sent over public networks protected"},
	"A.3.29": {"group": "table_a3", "ref": "Annex A A.3.29", "title": "Systems engineered with privacy by design and by default"},
	"A.3.30": {"group": "table_a3", "ref": "Annex A A.3.30", "title": "Outsourced development held to the same privacy rules"},
	"A.3.31": {"group": "table_a3", "ref": "Annex A A.3.31", "title": "PII not used as test data without protection"},
}

standard_total := 108 # items in the list above (tested): 30 clause rows + 31 + 18 + 29 Annex A controls

groups := {
	"clauses": "Clauses 4-10: PIMS requirements (standalone)",
	"table_a1": "Annex A Table A.1: controls for PII controllers",
	"table_a2": "Annex A Table A.2: controls for PII processors",
	"table_a3": "Annex A Table A.3: security controls for PII controllers and PII processors",
}

# What a pass needs, in this library's own words, per group (organisational controls).
_group_need := {
	"clauses": "the requirement is met within the privacy information management system",
	"table_a1": "the controller control is implemented and kept current",
	"table_a2": "the processor control is implemented and kept current",
	"table_a3": "the security control is in place with the PII protection the PIMS needs",
}

# Facts for the technical controls, read from input.iso27701.evidence.<fact>. Tests: true / false (boolean),
# zero (number == 0), max / min (number <= / >= limit).
evidence_spec := {
	"A.3.8": [
		{"fact": "accounts.shared_accounts", "test": "zero"},
		{"fact": "accounts.dormant_enabled_accounts", "test": "zero"},
	],
	"A.3.23": [
		{"fact": "authentication.mfa_for_pii_systems", "test": "true"},
		{"fact": "authentication.failed_login_lockout", "test": "true"},
	],
	"A.3.26": [
		{"fact": "encryption.pii_at_rest_encrypted", "test": "true"},
		{"fact": "crypto.weak_algorithms_permitted", "test": "false"},
	],
	"A.3.24": [
		{"fact": "backup.configured", "test": "true"},
		{"fact": "backup.encrypted", "test": "true"},
		{"fact": "backup.last_success_age_days", "test": "max", "limit": 7, "odp": "backup_max_age_days"},
	],
	# 2019 6.9.4.1 and 6.9.4.2 are one control in 2025: it passes only when all four facts do.
	"A.3.25": [
		{"fact": "logging.audit_daemon_active", "test": "true"},
		{"fact": "logging.pii_access_logged", "test": "true"},
		{"fact": "logging.central_forwarding", "test": "true"},
		{"fact": "logging.log_access_restricted", "test": "true"},
	],
	"A.1.4.10": [
		{"fact": "transport.tls_min_version", "test": "min", "limit": 1.2, "odp": "tls_min_version", "below": 2},
		{"fact": "transport.cleartext_services_enabled", "test": "zero"},
	],
	"A.2.4.4": [
		{"fact": "transport.tls_min_version", "test": "min", "limit": 1.2, "odp": "tls_min_version", "below": 2},
		{"fact": "transport.cleartext_services_enabled", "test": "zero"},
	],
}

legacy_inputs := {
	"C.4.1": ["pims_requirements.context.privacy_factors_identified", "pims_requirements.context.internal_privacy_factors_documented"],
	"C.4.2": ["pims_requirements.interested_parties.stakeholders_identified", "pims_requirements.interested_parties.dpa_requirements_documented"],
	"C.4.3": ["pims_requirements.scope.pii_processing_covered", "pims_requirements.scope.third_party_interfaces_in_scope"],
	"C.5.1": ["pims_requirements.leadership.executive_sponsor_designated"],
	"C.7.1": ["pims_requirements.leadership.privacy_resources_allocated"],
	"C.5.2": ["pims_requirements.privacy_policy.approved_by_top_management", "pims_requirements.privacy_policy.reviewed_annually"],
	"C.6.1.2": ["pims_requirements.risk.privacy_risk_assessment_conducted"],
	"C.6.1.3": ["pims_requirements.risk.risk_treatment_documented"],
	"A.1.2.6": ["pims_requirements.risk.dpias_for_high_risk"],
	"C.6.2": ["pims_requirements.objectives.established_and_measurable", "pims_requirements.objectives.communicated"],
	"C.8.1": ["pims_requirements.planning_changes.privacy_impact_assessed"],
	"A.1.2.2": ["pii_controller.collection_conditions.purposes_documented"],
	"A.1.2.3": ["pii_controller.collection_conditions.lawful_basis_per_purpose"],
	"A.1.2.4": ["pii_controller.collection_conditions.consent_timing_defined"],
	"A.1.2.5": ["pii_controller.collection_conditions.consent_obtained_and_recorded"],
	"A.1.2.7": ["pii_controller.collection_conditions.processor_contracts_include_dpo"],
	"A.1.2.8": ["pii_controller.collection_conditions.joint_controllership_documented"],
	"A.1.3.2": ["pii_controller.pii_principal_obligations.obligations_determined"],
	"A.1.3.4": ["pii_controller.collection_conditions.privacy_notices_provided", "pii_controller.pii_principal_obligations.notice_at_collection"],
	"A.1.3.5": ["pii_controller.pii_principal_obligations.consent_modification_mechanism"],
	"A.1.3.6": ["data_subject_rights.objection.opt_out_mechanism", "data_subject_rights.objection.direct_marketing_always_honored"],
	"A.1.3.7": ["pii_controller.pii_principal_obligations.access_mechanism", "pii_controller.pii_principal_obligations.erasure_mechanism", "data_subject_rights.access.process_defined", "data_subject_rights.rectification.process_defined", "data_subject_rights.erasure.technical_deletion_capability", "data_subject_rights.erasure.backups_addressed", "data_subject_rights.restriction.flag_based_mechanism"],
	"A.1.3.8": ["data_subject_rights.rectification.propagated_to_processors"],
	"A.1.3.9": ["pii_controller.pii_principal_obligations.portability_mechanism", "data_subject_rights.portability.machine_readable_format", "data_subject_rights.portability.direct_transfer_supported"],
	"A.1.3.10": ["pii_controller.pii_principal_obligations.complaints_handled", "data_subject_rights.access.thirty_day_sla"],
	"A.1.3.11": ["pii_controller.pii_principal_obligations.automated_decision_safeguards", "data_subject_rights.automated_decisions.human_review_available"],
	"A.1.4.2": ["pii_controller.privacy_by_design.collection_limited"],
	"A.1.4.3": ["pii_controller.privacy_by_design.processing_limited"],
	"A.1.4.4": ["pii_controller.privacy_by_design.accuracy_maintained"],
	"A.1.4.5": ["pii_controller.privacy_by_design.minimization_goals_defined"],
	"A.1.4.6": ["pii_controller.privacy_by_design.deidentification_and_deletion"],
	"A.1.4.7": ["pii_controller.privacy_by_design.temporary_files_disposed"],
	"A.1.4.8": ["pii_controller.privacy_by_design.retention_schedule_enforced"],
	"A.1.5.2": ["pii_controller.pii_sharing.transfer_basis_established"],
	"A.1.5.3": ["pii_controller.pii_sharing.transfer_destinations_documented"],
	"A.1.5.5": ["pii_controller.pii_sharing.disclosure_records_maintained"],
	"A.2.2.2": ["pii_processor.collection_conditions.customer_instructions_documented"],
	"A.2.2.3": ["pii_processor.collection_conditions.purposes_limited_to_customer"],
	"A.2.2.4": ["pii_processor.collection_conditions.marketing_use_prohibited"],
	"A.2.5.8": ["pii_processor.collection_conditions.subprocessor_equivalent_obligations"],
	"A.2.3.2": ["pii_processor.pii_principal_obligations.principal_rights_mechanism"],
	"A.2.2.7": ["pii_processor.pii_principal_obligations.records_traceable"],
	"A.2.4.2": ["pii_processor.privacy_by_design.temporary_files_documented_and_disposed"],
	"A.2.4.3": ["pii_processor.privacy_by_design.return_transfer_disposal_on_termination"],
	"A.2.5.6": ["pii_processor.pii_sharing.third_party_disclosure_basis"],
	"A.2.5.5": ["pii_processor.pii_sharing.binding_disclosure_info_to_customer"],
	"A.2.5.7": ["pii_processor.pii_sharing.subprocessor_disclosures_documented"],
	"A.2.5.2": ["pii_processor.pii_sharing.jurisdictional_transfer_notification"],
}

# ── Input ────────────────────────────────────────────────────────────────────

_in := input.iso27701 if is_object(input.iso27701)

else := {}

_obj(x) := x if is_object(x)

else := {}

_scope := _obj(object.get(_in, "scope", {}))

_idx := _obj(data.iso27701.index.INDEX)

# The role the assessment is run for. A missing or invalid value assesses both roles and is a finding.
_role_declared := object.get(_in, "role", null)

_role_norm := lower(trim_space(_role_declared)) if is_string(_role_declared)

default _role_valid := false

_role_valid if _role_norm in {"controller", "processor", "both"}

_role := _role_norm if _role_valid

else := "both"

_evidence := _obj(object.get(_in, "evidence", {}))

_attestations := _obj(object.get(_in, "attestations", {}))

_group_in_scope(g) if g in {"clauses", "table_a3"}

_group_in_scope("table_a1") if _role in {"controller", "both"}

_group_in_scope("table_a2") if _role in {"processor", "both"}

groups_in_scope := sort([g | some g, _ in groups; _group_in_scope(g)])

groups_not_in_scope := sort([g | some g, _ in groups; not _group_in_scope(g)])

applicable := {id | some id, c in controls; _group_in_scope(c.group)}

_basis(id) := "evidence" if {
	evidence_spec[id]
} else := "attestation"

# ── Technical controls ───────────────────────────────────────────────────────

_fact(f) := object.get(_evidence, split(f.fact, "."), null)

_typed(f) if {
	f.test in {"true", "false"}
	is_boolean(_fact(f))
}

_typed(f) if {
	f.test in {"zero", "max", "min"}
	is_number(_fact(f))
}

_meets(f) if {
	f.test == "true"
	_fact(f) == true
}

_meets(f) if {
	f.test == "false"
	_fact(f) == false
}

_meets(f) if {
	f.test == "zero"
	v := _fact(f)
	is_number(v)
	v == 0
}

# Limits (threshold review 2026-12-04). The numbers in evidence_spec are this library's defaults, not values
# from ISO/IEC 27701. A limit that names an "odp" is replaced by the organization's own value when
# input.iso27701.org_defined.<odp> is sent (backup_max_age_days, tls_min_version); a value that is sent but is
# not a number above zero makes the fact fail. A "max" fact is an age and must be zero or more; a "min" fact
# with "below" must stay under it (a TLS version is 1.x: the number 3 would be SSL 3 and passed `>= 1.2`).
_limit_supplied(f) := object.get(input, ["iso27701", "org_defined", f.odp], null)

_limit(f) := f.limit if not f.odp

_limit(f) := f.limit if _limit_supplied(f) == null

_limit(f) := v if {
	v := _limit_supplied(f)
	is_number(v)
	v > 0
}

_limit_basis(f) := "library default, not a value from ISO/IEC 27701" if not f.odp

_limit_basis(f) := sprintf("library default, not a value from ISO/IEC 27701; set input.iso27701.org_defined.%s", [f.odp]) if _limit_supplied(f) == null

_limit_basis(f) := sprintf("organization-defined, input.iso27701.org_defined.%s", [f.odp]) if {
	_limit_supplied(f) != null
	_limit(f)
}

_under_ceiling(f, _) if not f.below

_under_ceiling(f, v) if v < f.below

_meets(f) if {
	f.test == "max"
	v := _fact(f)
	is_number(v)
	v >= 0
	v <= _limit(f)
}

_meets(f) if {
	f.test == "min"
	v := _fact(f)
	is_number(v)
	v >= _limit(f)
	_under_ceiling(f, v)
}

_want := {"true": "true", "false": "false", "zero": "0"}

_wanted(f) := _want[f.test]

_wanted(f) := sprintf("from 0 to at most %v (%s)", [_limit(f), _limit_basis(f)]) if {
	f.test == "max"
	_limit(f)
}

_wanted(f) := sprintf("at least %v (%s)", [_limit(f), _limit_basis(f)]) if {
	f.test == "min"
	_limit(f)
	not f.below
}

_wanted(f) := sprintf("at least %v and below %v (%s)", [_limit(f), f.below, _limit_basis(f)]) if {
	f.test == "min"
	_limit(f)
	f.below
}

_wanted(f) := sprintf("a usable limit: input.iso27701.org_defined.%s is %s and must be a number above zero", [f.odp, json.marshal(_limit_supplied(f))]) if {
	f.test in {"max", "min"}
	not _limit(f)
}

_missing_facts(id) := sort([concat("", ["input.iso27701.evidence.", f.fact]) |
	some f in evidence_spec[id]
	not _typed(f)
])

_failed_facts(id) := sort([sprintf("input.iso27701.evidence.%v is %v, required %v", [f.fact, _fact(f), _wanted(f)]) |
	some f in evidence_spec[id]
	_typed(f)
	not _meets(f)
])

# ── Organisational controls ──────────────────────────────────────────────────

_att(id) := object.get(_attestations, id, null)

_signed(a) if {
	is_object(a)
	a.attested == true
	is_string(a.by)
	trim_space(a.by) != ""
	is_string(a.date)
	trim_space(a.date) != ""
}

_refused(a) if {
	is_object(a)
	a.attested == false
}

_legacy_values(id) := [object.get(_in, split(p, "."), null) | some p in object.get(legacy_inputs, id, [])]

_legacy_false(id) := sort([concat("", ["input.iso27701.", p]) |
	some p in object.get(legacy_inputs, id, [])
	object.get(_in, split(p, "."), null) == false
])

_legacy_all_true(id) if {
	vals := _legacy_values(id)
	count(vals) > 0
	every v in vals {
		v == true
	}
}

_att_path(id) := sprintf("input.iso27701.attestations[%q]", [id])

# ── Status per control ───────────────────────────────────────────────────────

_status(id) := "fail" if {
	_basis(id) == "evidence"
	count(_failed_facts(id)) > 0
} else := "evidence_missing" if {
	_basis(id) == "evidence"
	count(_missing_facts(id)) > 0
} else := "pass" if {
	_basis(id) == "evidence"
} else := "fail" if {
	_refused(_att(id))
} else := "fail" if {
	count(_legacy_false(id)) > 0
} else := "pass" if {
	_signed(_att(id))
} else := "pass" if {
	_legacy_all_true(id)
} else := "not_attested" if {
	_att(id) != null
} else := "evidence_missing"

_status_of[id] := _status(id) if some id in applicable

_detail(id) := concat("", ["fail: ", concat("; ", _failed_facts(id))]) if {
	_basis(id) == "evidence"
	_status_of[id] == "fail"
}

_detail(id) := sprintf("evidence missing: not collected or not of the expected type: %v", [concat(", ", _missing_facts(id))]) if {
	_basis(id) == "evidence"
	_status_of[id] == "evidence_missing"
}

_detail(id) := sprintf("fail: %v has attested false", [_att_path(id)]) if {
	_basis(id) == "attestation"
	_status_of[id] == "fail"
	_refused(_att(id))
}

_detail(id) := sprintf("fail: legacy input %v is false", [concat(", ", _legacy_false(id))]) if {
	_basis(id) == "attestation"
	_status_of[id] == "fail"
	not _refused(_att(id))
}

_detail(id) := sprintf("not attested: %v must be {attested: true, by: <name>, date: <date>}", [_att_path(id)]) if {
	_basis(id) == "attestation"
	_status_of[id] == "not_attested"
}

_detail(id) := sprintf("evidence missing: no attestation at %v; pass needs {attested: true, by, date} showing %v", [_att_path(id), _group_need[controls[id].group]]) if {
	_basis(id) == "attestation"
	_status_of[id] == "evidence_missing"
}

_finding(id) := sprintf("ISO 27701 %v (%v): %v", [id, controls[id].title, _detail(id)])

_control_messages := {_finding(id) | some id, st in _status_of; st != "pass"}

# Input problems that are not controls but still block a compliant result.
_input_notes contains sprintf("ISO 27701 input: attestation key %q is not a control id in this list", [k]) if {
	some k, _ in _attestations
	not controls[k]
	not data.iso27701.index.legacy_to_2025[k]
	not data.iso27701.index.legacy_2019_dropped[k]
}

# A 2019 id is not accepted: one 2019 id can map to several 2025 rows and several 2019 ids to one.
_input_notes contains sprintf("ISO 27701 input: attestation key %q is an ISO/IEC 27701:2019 id and is not read; attest the 2025 id(s) %v instead", [k, concat(", ", data.iso27701.index.legacy_to_2025[k])]) if {
	some k, _ in _attestations
	not controls[k]
	data.iso27701.index.legacy_to_2025[k]
}

_input_notes contains sprintf("ISO 27701 input: attestation key %q is an ISO/IEC 27701:2019 id with no 2025 counterpart and is not read", [k]) if {
	some k, _ in _attestations
	not controls[k]
	data.iso27701.index.legacy_2019_dropped[k]
}

_input_notes contains "ISO 27701 input: input.iso27701.role is missing; set \"controller\", \"processor\" or \"both\" (both roles are assessed until it is)" if {
	object.get(_in, "role", null) == null
}

_input_notes contains sprintf("ISO 27701 input: input.iso27701.role is not a string (got %v); set \"controller\", \"processor\" or \"both\" (both roles are assessed until it is)", [type_name(_role_declared)]) if {
	_role_declared != null
	not is_string(_role_declared)
}

_input_notes contains sprintf("ISO 27701 input: input.iso27701.role is %q, not \"controller\", \"processor\" or \"both\" (both roles are assessed until it is)", [_role_declared]) if {
	is_string(_role_declared)
	not _role_valid
}

_input_notes contains "ISO 27701 input: input.iso27701.scope.pii_controller and scope.pii_processor are no longer read; set input.iso27701.role" if {
	some k in ["pii_controller", "pii_processor"]
	k in object.keys(_scope)
}

_input_notes contains "ISO 27701 input: the generated control index (iso27701.index) is not loaded or does not match the control list" if {
	not _index_matches
}

_index_matches if {
	count(_idx) == standard_total
	every id, _ in controls {
		_idx[id]
	}
}

_input_notes contains "ISO 27701 input: input.iso27701 is missing or not an object; no control can be evaluated" if {
	not is_object(object.get(input, "iso27701", null))
}

violations := sort([v | some v in (_control_messages | _input_notes)])

# ── Report ───────────────────────────────────────────────────────────────────

# Clause rows ("C.4.1") before Annex A rows ("A.1.2.2"); numeric within each.
_num_key(id) := array.concat([_rank(id)], [to_number(x) | some x in array.slice(split(id, "."), 1, 10)])

_rank(id) := 0 if startswith(id, "C.")

else := 1

_order := [pair[1] | some pair in sort([[_num_key(id), id] | some id in applicable])]

control_results := [{
	"id": id,
	"title": controls[id].title,
	"group": controls[id].group,
	"ref": controls[id].ref,
	"basis": _basis(id),
	"table": object.get(_idx, [id, "table"], null),
	"role": object.get(_idx, [id, "role"], null),
	"source_grade": object.get(_idx, [id, "source_grade"], null),
	"legacy_id_2019": object.get(_idx, [id, "legacy_id_2019"], []),
	"legacy_grade": object.get(_idx, [id, "legacy_grade"], null),
	"status": _status_of[id],
	"findings": [_finding(id) | _status_of[id] != "pass"],
} |
	some id in _order
]

control_result_counts := {s: count([id | some id, st in _status_of; st == s]) | some s in ["pass", "fail", "evidence_missing", "not_attested"]}

failed_control_ids := [id | some id in _order; _status_of[id] != "pass"]

group_results[g] := {
	"title": groups[g],
	"in_scope": _group_in_scope(g),
	"controls": count(ids),
	"evidence_based": count([id | some id in ids; _basis(id) == "evidence"]),
	"attestation_based": count([id | some id in ids; _basis(id) == "attestation"]),
	"passed": count([id | some id in ids; object.get(_status_of, id, "") == "pass"]),
	"not_passed": count([id | some id in ids; _group_in_scope(g); object.get(_status_of, id, "") != "pass"]),
} if {
	some g, _ in groups
	ids := [id | some id, c in controls; c.group == g]
}

# The four area packages kept from the earlier layout, as views over control_results.
_module_ids := {
	"pims_requirements": {id | some id in applicable; controls[id].group in {"clauses", "table_a3"}},
	"pii_controller": {id | some id in applicable; controls[id].group == "table_a1"},
	"pii_processor": {id | some id in applicable; controls[id].group == "table_a2"},
	"data_subject_rights": {id | some id in applicable; _is_rights(id)},
}

_is_rights(id) if startswith(id, "A.1.3.")

_is_rights("A.2.3.2")

_module_ok(ids) if {
	count(ids) > 0
	every id in ids {
		_status_of[id] == "pass"
	}
} else := false

module_reports[m] := {
	"standard": "ISO/IEC 27701:2025",
	"domain": _module_domain[m],
	"in_scope": count(ids) > 0,
	"compliant": _module_ok(ids),
	"total_controls": count(ids),
	"failed_controls": count([id | some id in ids; _status_of[id] != "pass"]),
	"violation_count": count(msgs),
	"violations": msgs,
} if {
	some m, ids in _module_ids
	msgs := sort([_finding(id) | some id in ids; _status_of[id] != "pass"])
}

_module_domain := {
	"pims_requirements": "Clauses 4-10 and Table A.3: PIMS requirements and shared security controls",
	"pii_controller": "Annex A Table A.1: PII controllers",
	"pii_processor": "Annex A Table A.2: PII processors",
	"data_subject_rights": "Obligations to PII principals (A.1.3.2-A.1.3.11, A.2.3.2)",
}

default overall_compliant := false

overall_compliant if {
	count(applicable) > 0
	count(violations) == 0
}

default compliant := false

compliant := overall_compliant

modules_passing := count([m | some m, r in module_reports; r.compliant == true])

_grade_counts := {g: count([id | some id, r in _idx; r.source_grade == g]) | some g in ["publisher_preview", "corroborated", "single_source"]}

_unverified := [
	"Annex A ids, their count (78) and the role split come from vendor and accreditation-body pages, not the publisher preview",
	"wording of every requirement; clause rows are attested against this library's own label of the clause title",
	"2019 to 2025 correspondence (legacy_id_2019) rests on one accreditation-body template plus title matching",
	"whether Annex A carries objective rows besides the 78 controls",
	"Annexes C, D and E (29100, GDPR, 27018 and 29151 mappings) are not carried",
]

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "input.iso27701.org_defined"

_op_spec := {
	"backup_max_age_days": {"default": 7, "limit": "max"},
	"tls_min_version": {"default": 1.2, "limit": "min"},
}

_op_block_not_object := type_name(block) if {
	block := object.get(input, ["iso27701", "org_defined"], {})
	not is_object(block)
}

_op_raw(name) := object.get(input, ["iso27701", "org_defined", name], null)

default _op_applied(_) := null

_op_applied(name) := _limit({"limit": _op_spec[name].default, "odp": name})

_op_source(name) := "organization" if {
	_op_raw(name) != null
	_op_applied(name) == _op_raw(name)
} else := "not usable" if {
	_op_raw(name) != null
	_op_applied(name) == null
} else := "library default" if {
	_op_applied(name) != null
} else := "not supplied"

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "max"
	_op_applied(name) > _op_spec[name].default
}

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "min"
	_op_applied(name) < _op_spec[name].default
}

_op_notice(name) := sprintf("%s.%s is %v, looser than this library's default of %v; the organization set it", [_op_path, name, _op_applied(name), _op_spec[name].default])

_op_notice_part(name) := {"looser_than_default": true, "notice": _op_notice(name)} if {
	_op_looser(name)
} else := {"looser_than_default": false}

organization_parameters := [object.union(
	{
		"name": name,
		"path": sprintf("%s.%s", [_op_path, name]),
		"value": _op_applied(name),
		"library_default": _op_spec[name].default,
		"source": _op_source(name),
		"limit": _op_spec[name].limit,
	},
	_op_notice_part(name),
) |
	some name in sort(object.keys(_op_spec))
]

parameter_notices := [_op_notice(name) |
	some name in sort(object.keys(_op_spec))
	_op_looser(name)
]

_input_notes contains msg if {
	t := _op_block_not_object
	msg := sprintf("ISO 27701 input: input.iso27701.org_defined is not an object (got %s); this library's default limits apply", [t])
}

# A finding that names no control (an unknown attestation key, an input-contract error) still makes the report non-compliant, so at
# least one control is then failed and passed is what remains. With nothing applicable there is no control to fail.
_failed_floor := min([1, count(violations), count(applicable)])

failed_controls := max([count(failed_control_ids), _failed_floor])

passed_controls := count(applicable) - failed_controls

compliance_report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"framework": "ISO/IEC 27701 Privacy Information Management System",
	"framework_key": "iso27701",
	"standard": "ISO/IEC 27701:2025 — Privacy Information Management System (standalone)",
	"edition": edition,
	"current_edition": current_edition,
	"edition_current": edition == current_edition,
	"legacy_edition": "2019",
	"control_list_basis": "Ids from public pages only (publisher preview, an accreditation body, two vendor pages); no ISO text; not checked against the purchased standard. See source_grade_counts and unverified. A holder of the standard can supply or check what is unverified.",
	"unverified": _unverified,
	"source_grade_counts": _grade_counts,
	"role": _role_declared,
	"role_assessed": _role,
	"role_valid": _role_valid,
	"legacy_attestation_ids_accepted": false,
	"legacy_fact_paths_accepted": true,
	"standard_total": 108, # literal so the coverage stamp reads it; equals standard_total (tested)
	"groups_in_scope": groups_in_scope,
	"groups_not_in_scope": groups_not_in_scope,
	"group_results": group_results,
	"compliant": overall_compliant,
	"overall_compliant": overall_compliant,
	"total_controls": count(applicable),
	"failed_controls": failed_controls,
	"passed_controls": passed_controls,
	"failed_control_ids": failed_control_ids,
	"control_results": control_results,
	"control_result_counts": control_result_counts,
	"violations": violations,
	"violation_count": count(violations),
	"modules_passing": modules_passing,
	"modules_total": 4,
	"modules": {m: {"compliant": r.compliant, "details": r} | some m, r in module_reports},
}
