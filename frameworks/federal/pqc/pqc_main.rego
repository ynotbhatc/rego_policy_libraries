# Post-Quantum Cryptography (PQC) Readiness — v1.2
#
# This module reflects its sources as they were read on its version date
# (v1.2: 2026-12-10) and is revised as they change. The post-quantum
# standards are still moving (FIPS for FN-DSA and HQC, SP 800-131A Rev. 3,
# the CNSA 2.0 documents); see "Open points" at the end of this header.
#
# Sources (all verified 2026-10-06):
#   FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) — final Aug 2024
#   NIST SP 800-208 (LMS/XMSS stateful hash-based signatures, firmware signing)
#   NIST IR 8545 (Mar 2025): HQC selected as the KEM alternative to ML-KEM
#   NIST SP 800-131A Rev. 2 (Table 1): TDEA encryption disallowed after 2023;
#     Tables 2, 4, 5: RSA/DSA/DH < 2048 bits and ECC < 224 bits disallowed
#   NIST SP 800-57 Part 1 Rev. 5 Table 2: 112-bit strength = RSA/FFC 2048,
#     ECC 224–255
#   FIPS 140-3: applies to federal agencies (and their contractors) that use
#     cryptography to protect sensitive information (federal/nss profiles)
#   Algorithm vocabulary re-verified 2026-11-17 against the IR 8547 final PDF
#   (https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf, Tables 2–8,
#   §2.1) and https://csrc.nist.gov/projects/post-quantum-cryptography
#   NIST IR 8547 (Transition to PQC Standards — FINAL 2026-10-27, verified
#     2026-11-06; cited as the Nov 2024 initial public draft until then):
#     quantum-vulnerable public-key algorithms (Tables 2 and 4) deprecated
#     after 2030 and disallowed after 2035
#   EO 14412 "Securing the Nation Against Advanced Cryptographic Attacks"
#     (2026-06-22, 91 FR 38483,
#     https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf)
#     Sec. 4(b)(ii)-(iii): "transition all HVAs and high impact systems to
#     use PQC for key establishment by December 31, 2030" and "for digital
#     signatures by December 31, 2031" (the order names no algorithm);
#     Sec. 4(b)(iv): "develop and submit ... a plan to accomplish this
#     directive"; Sec. 6(c): a proposed FAR rule "to require covered
#     contractors to comply by December 31, 2030, with NIST's FIPS"
#   OMB M-26-15 "Execution of the Migration to Post-Quantum Cryptography"
#     (2026-06-24, https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf).
#     The memorandum body has four numbered sections (1 Overview,
#     2 Background, 3 Required Agency Actions, 4 Coordination and Support)
#     and two appendices. The places this module cites, by the memorandum's
#     own headings:
#       body 3.C.5 "Making Use of Automation": "Agencies should use
#         automation when feasible and appropriate to achieve a comprehensive
#         and continuously updated understanding of their cryptographic
#         posture."
#       Appendix A "Technical Implementation Guidance", section 4 "The Role
#         of TLS 1.3 in PQC Migration": "agencies must support Transport
#         Layer Security (TLS) protocol version 1.3 or a successor version as
#         soon as practicable, but not later than January 2, 2030."
#       Appendix A section 6 "Leveraging Automation for Discovery and
#         Enforcement": "The foundation of the migration plan is a dynamic,
#         continuously updated inventory of all cryptographic assets. This
#         inventory should be created and maintained through automated tools
#         wherever possible"
#       Appendix A section 7 "Integrating PQC into a Zero Trust
#         Architecture", Networks: infrastructure that terminates TLS or
#         IPsec "must be configured to support PQC-capable key exchanges
#         that utilize NIST PQC algorithms."
#   National security systems are outside both documents, so neither is cited
#     under profile nss: OMB M-26-15 section 1, "This memorandum does not
#     apply to national security systems."; EO 14412 Sec. 4(b)(i), "review
#     their inventory of HVAs and high impact systems, excluding National
#     Security Systems". See the profile table below for what nss evaluates.
#   NSA CNSA 2.0 (National Security Systems): ML-KEM-1024, ML-DSA-87,
#     AES-256, SHA-384/512, LMS, XMSS; CNSA 1.0: RSA/DH >= 3072, ECDH/ECDSA
#     P-384, SHA-384, AES-256 — both lists re-verified 2026-12-03 against
#     NSA advisory PP-26-4956 (December 2026), Appendix Tables I and II
#     (CNSS Policy 15), and NSA's draft-becker-cnsa2-tls-profile-06 §3.
#     Dates, from the NSA CNSA 2.0 FAQ Ver. 2.2 (PP-26-3194, October 2026,
#     "Timeframe", read 2026-12-03), which reports CNSSP 15: CNSA 2.0
#     algorithms required in all new NSS acquisitions by 2027-01-01; NSS
#     equipment and services that cannot support CNSA 2.0 phased out by
#     2030-12-31; CNSA 2.0 algorithms mandated for use by 2031-12-31
#     (NSM-10 goal 2035). The same FAQ: SLH-DSA "is not part of CNSA";
#     HashML-DSA is not allowed "at the present time"; a hybrid is "CNSA
#     2.0 compliant" only as the solution NSA identified
#     Stateful hash-based signatures under CNSA 2.0 are single-tree LMS and
#     XMSS only: the multi-tree HSS and XMSS^MT of SP 800-208 are not in the
#     suite, so an HSS or XMSS^MT row is a data.cnsa_suite_algorithms finding
#     under nss. Checked 2026-12-09 against published descriptions of the
#     CNSA 2.0 FAQ v2.0 (April 2024) and v2.1 (December 2024):
#     https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/ and
#     https://www.wolfssl.com/cnsa-2-0-update-part-3-lms-and-xmss-2/, and
#     against NSA's draft-becker-cnsa2-tls-profile-06 section 3, which lists
#     "LMS, and XMSS". NSA's own PDFs, FAQ Ver. 2.2 included, could not be
#     opened on that date (media.defense.gov returned HTTP 403), so Ver. 2.2
#     was not available to check this point.
#   Re-verified 2026-12-09 against the documents: IR 8547 final (Tables 2, 4,
#     8, §3.2, §4.1.3), EO 14412 Sec. 4(b) and 6(c), OMB M-26-15 section 1,
#     body 3.C.5 and Appendix A sections 4, 6 and 7
#   NIST CSWP 39-upd1 chapter 5 (cswp39_crypto_agility.rego holds the rows),
#     the source of the inventory and plan findings outside profile federal:
#     "Inventory the use of cryptography for data protection across the
#     organization ..." (row 5-d); "Develop a prioritized list of assets to be
#     mitigated based on the data collected in the previous steps." (5-h);
#     "These steps are continuously repeated to mitigate evolving
#     cryptographic risks ..." (5-k). CSWP 39 is a considerations paper: these
#     are its recommendations, not requirements.
#
# Spine context (crosswalk/pqc_readiness.rego, docs/SPINE.md): this report
# can be placed in input.reports of the crosswalk as it is. The post-quantum
# readiness lane then shows, beside each 800-53 control a finding concerns
# (SC-8, SC-12, SC-13, SC-28, CM-8, RA-3 and others), whether what the control
# protects is ready, for every framework that inherits the control. It never
# changes the control's own verdict: SP 800-53 Rev. 5 does not require
# post-quantum algorithms. This module does not read the crosswalk, and no
# benchmark result counts towards readiness. The ISO 27001 cryptography module's
# `quantum_resistance_planned` (frameworks/management/iso27001/) is the
# shallow self-attestation hook; this module is the deep, algorithm-level
# assessment behind it.
#
# Query: POST /v1/data/pqc/main/compliance_report
#
# The report carries `control_results` (one row per control, passes included: pass | fail | evidence_missing |
# not_attested | not_applicable) and `control_result_counts`; see "Per-control results" above the report.
#
# The report also carries `crypto_agility_cswp39`, the NIST CSWP 39
# crypto-agility practice view (cswp39_crypto_agility.rego, input
# input.pqc.cswp39.*), as a separate section with its own compliant flag.
#
# The report also carries `regulation_evidence` (pqc_regulation_evidence.rego):
# whether the inventory evidence here meets what PCI DSS v4.0.1 12.3.3, DORA
# and 23 NYCRR Part 500 ask of a cryptographic inventory. Those frameworks'
# own modules read the same input.pqc facts; see README.md in this directory.
#
# Fail-closed: every boolean fact must be affirmatively true, and the
# crypto_inventory must be present, a non-empty array, and every row must
# classify. Empty input yields the 7 base boolean violations plus "evidence
# missing — input.pqc.crypto_inventory not collected" and "evidence missing
# — input.pqc.profile not collected" (profile-gated sections require the
# profile).
#
# Input contract — input.pqc.*
#
#   profile                      — REQUIRED: "general" | "federal" | "nss"
#                                  (absent or null is a finding)
#     general : inventory, algorithm, and agility checks only (14
#               controls). Findings cite NIST IR 8547 and NIST CSWP 39;
#               nothing is labelled EO 14412 or OMB M-26-15, which bind
#               federal agencies only.
#     federal : civilian federal systems. + the EO 14412 / OMB M-26-15
#               checks (federal.*, data.inventory_context, the EO dates in
#               data.deadline_passed) and data.nist_approved_only (21)
#     nss     : national security systems. The general set +
#               data.nist_approved_only + the CNSA checks, including the
#               inventory itself against the CNSA 2.0 and 1.0 algorithm
#               lists (20). The EO 14412 / OMB M-26-15 checks are NOT
#               evaluated: federal.* is not read, data.inventory_context is
#               out of scope, no finding carries either label and `deadlines`
#               lists neither document's dates. Both documents exclude
#               national security systems (quoted under Sources), and no NSS
#               source this library could read states those five attested
#               checks for NSS, so they are dropped from this profile rather
#               than re-cited. Until 2026-12-09 this profile included every
#               federal check (26 controls).
#     One more control in any profile when host evidence is supplied, and one
#     more when shield input is supplied (data.shielded_exception, added 2026-12-26),
#     and one more when a library inventory is supplied or required
#     (data.library_pqc_capability, added 2026-12-26).
#
#   inventory.*                  — source: CBOM/discovery tooling + program records
#     complete                     bool — automated cryptographic inventory
#                                  covers systems, protocols, libraries, certs
#     refreshed_within_year        bool
#     hndl_data_identified         bool — long-confidentiality-lifetime data
#                                  flagged for harvest-now-decrypt-later risk
#     migration_plan_exists        bool — prioritized, milestoned plan
#     reviewed_date                "YYYY-MM-DD" — the date the inventory was last
#                                  reviewed. Not read by this module's own
#                                  controls (refreshed_within_year is); read,
#                                  with assessment_date, by the regulation
#                                  evidence view and by the PCI DSS 12.3.3,
#                                  DORA and 23 NYCRR Part 500 checks that take
#                                  this inventory as evidence (README.md)
#
#   crypto_inventory             — REQUIRED, non-empty list of asset records
#                                  (missing / non-array / empty are findings):
#     [ { "asset":              "<name>",
#         "algorithm":          "RSA-2048" | "ECDSA-P256" | "ML-KEM-768" | ...
#                               single token; case and separators are
#                               ignored; see the vocabulary below — a name
#                               it does not fully recognise is a finding,
#         "usage":              "key_establishment" | "signature" |
#                               "symmetric" | "hashing",
#         "pqc_migration_planned": bool    # consulted for quantum-vulnerable
#                                          # and 112-bit legacy algorithms;
#                                          # must be the boolean true to count
#       }, ... ]
#     Each row is classified quantum_vulnerable | post_quantum | hybrid |
#     hybrid_non_nist | post_quantum_non_nist | symmetric_or_hash |
#     symmetric_non_nist | unrecognised (report: inventory_classification).
#
# What `compliant` means, and what it does not: a quantum-vulnerable row with
# a recorded migration plan is permitted during the transition (IR 8547
# §4.1.1–4.1.2), so an inventory that is entirely classical but planned is
# compliant. How far the migration has actually gone is reported beside it,
# from the same rows and with no extra input:
#   readiness_state      "migrated" (compliant and migration_complete) |
#                        "in_transition" (compliant, quantum-vulnerable rows
#                        remain under a plan) | "not_compliant"
#   migration_complete   true only when no row is quantum-vulnerable,
#                        unrecognised, or post-quantum without NIST approval
#   migration_progress   counts of public-key rows by state, the percentage
#                        migrated, and the same split per usage
#   inventory_classification[].migration_state
#                        migrated | hybrid_deployed |
#                        post_quantum_not_nist_approved | shielded_exception |
#                        planned | not_planned | not_applicable | unrecognised
#                        (shielded_exception, and the shielded_exception count
#                        in migration_progress, only when shield input is
#                        supplied; such a row also carries `shield`)
#
# What the asset counts count (v1.2). Only a NIST-approved post-quantum
# algorithm is credited; a pre-standard, not-yet-published or non-NIST name is
# reported in a class and a count of its own and is never in a "pqc" figure.
#   inventory_assets_total          rows supplied
#   inventory_assets_pqc            rows protected by an approved post-quantum
#                                   algorithm: inventory_assets_post_quantum +
#                                   inventory_assets_hybrid
#   inventory_assets_post_quantum   post-quantum only: ML-KEM, ML-DSA, SLH-DSA,
#                                   LMS/HSS, XMSS/XMSS^MT (class post_quantum)
#   inventory_assets_hybrid         a classical algorithm combined with an
#                                   approved post-quantum one, such as
#                                   X25519MLKEM768 (class hybrid). IR 8547 §3.2:
#                                   "NIST will accommodate the use of a hybrid
#                                   key-establishment mode and dual signatures
#                                   in FIPS 140 validation when suitably
#                                   combined with a NIST-approved scheme."
#   inventory_assets_post_quantum_not_nist_approved
#                                   every row whose post-quantum part is not an
#                                   approved algorithm, alone or in a hybrid:
#                                   classes post_quantum_not_nist_approved
#                                   (Kyber, Dilithium, SPHINCS+, FN-DSA/Falcon,
#                                   HQC), hybrid_not_nist_approved
#                                   (X25519Kyber768Draft00),
#                                   post_quantum_non_nist (sntrup761) and
#                                   hybrid_non_nist (sntrup761x25519)
#   inventory_assets_quantum_vulnerable   classical public-key rows
#   migration_progress.percent_migrated   migrated + hybrid_deployed over the
#                                   public-key rows (unchanged since v1.1);
#                                   percent_post_quantum and percent_hybrid
#                                   give the two parts
#
#     Optional context on a row (v1.1). Each is checked for type when present;
#     under the federal profile a public-key row must state protocol and
#     criticality, because the EO 14412 dates apply to high-value and
#     high-impact systems and cannot be evaluated without them:
#         "protocol":            "tls" | "ssh" | "ike" | "x509" |
#                                "code_signing" | "s_mime" | "other"
#         "criticality":         "hva" | "high" | "moderate" | "low"
#         "data_lifetime_years": number — how long the protected data must
#                                stay confidential
#         "system":              "<system identifier>"
#         "library":             "<library or vendor>"
#         "client_offered_pqc":  bool — on a measured TLS row: the probe
#                                offered a post-quantum group, so a classical
#                                result is the endpoint's choice
#     Shield context on a row (added 2026-12-26), written by the collector beside each row
#     a shield covers; it never changes the row's algorithm or plan:
#         "shielded_by":         "<gateway listener>" (non-empty)
#         "shield_status":       "active" | "expired" — the collector's reading;
#                                not trusted alone, the expiry is re-checked
#         "shield_expires":      "YYYY-MM-DD" — active through this date
#         "shield_owner":        "<owner>" (non-empty)
#
#   shielded_components          — optional (added 2026-12-26); the shield records the
#                                  gateway role published, one per shield:
#     [ { "component", "shielded_by", "owner": non-empty strings,
#         "expires": "YYYY-MM-DD", "status": "active" | "expired",
#         "component_pqc": false, "matched_rows": whole number (the rows
#         carrying its shielded_by), plus assets, inside_leg_* and reference
#         (carried, not judged) }, ... ]
#     A quantum-vulnerable row whose shield is accepted (owner, expiry not
#     before assessment_date, status active, a record) is migration_state
#     shielded_exception: a time-bound exception, never migrated and never a
#     pass (see "Shielded components" above the report).
#
#   library_inventory            — optional (added 2026-12-26): cryptographic
#                                  libraries read from SBOMs, one record each
#                                  (shape and rules: "Cryptographic libraries
#                                  from SBOMs" above the report)
#
#   input.system_info.required_sections — optional (AAC collector): when it
#                                  lists "libraries", library_inventory is
#                                  required and its absence is a finding
#
#   assessment_date              — "YYYY-MM-DD", the date the facts were
#                                  collected. REQUIRED under federal and nss;
#                                  the policy never reads the clock, so the
#                                  same evidence always gives the same result.
#                                  Deadlines are evaluated against it (control
#                                  data.deadline_passed): a plan stops
#                                  clearing a row once its date has passed.
#
#   host.*                       — optional; source: the host collector
#     When the block is supplied, control host.pqc_not_disabled is in scope
#     and crypto_policy is required.
#     crypto_policy                string — system-wide policy as printed by
#                                  update-crypto-policies --show. A NO-PQ
#                                  subpolicy (RHEL 10.1 and later, where
#                                  post-quantum algorithms are on by default)
#                                  is a finding in every profile
#     pqc_capable                  bool — the platform's cryptographic
#                                  library can do ML-KEM (reported only)
#     openssl_version              string (reported only)
#
#   agility.*                    — source: architecture review
#     algorithms_replaceable       bool — crypto swappable without redesign
#     library_inventory_maintained bool — when absent or null, met instead by
#                                  a complete, current library_inventory
#                                  (added 2026-12-26)
#     vendor_roadmaps_tracked      bool
#
#   federal.*                    — profile "federal" only (not read under nss);
#                                  program records
#     key_establishment_migration_on_track   bool — PQC key establishment
#                                            by 2030-12-31
#     signature_migration_on_track           bool — PQC signatures by 2031-12-31
#     tls_endpoints_support_pqc_kem          bool — hybrid acceptable
#                                            (M-26-15 Appendix A §7)
#     tls_1_3_supported                      bool — TLS 1.3 or successor on
#                                            every endpoint (M-26-15
#                                            Appendix A §4, not later than
#                                            2030-01-02)
#     contractor_fips_pqc_required           bool — FIPS PQC flowed to vendors
#
#   nss.*                        — profile "nss" only; program records
#     sw_fw_signing_cnsa             bool — ML-DSA-87 / LMS / XMSS signing
#     acquisitions_require_cnsa      bool — CNSA 2.0 in new procurements
#     network_equipment_on_track     bool — VPN/router and other equipment
#                                    that cannot support CNSA 2.0 phased
#                                    out by 2030-12-31
#     symmetric_cnsa_compliant       bool — AES-256, SHA-384/512 only
#
# Open points, to revisit as the standards settle (recorded 2026-12-10; the
# behaviour named is the current one and was left as it is):
#   - P-521 under CNSA 1.0 (settled 2026-12-25): CNSS Policy 15 (October 2016)
#     Table II names curve P-384 only for ECDH and ECDSA, so P-521 (and IKE
#     group 21) is not a CNSA 1.0 suite algorithm and is reported under nss. The
#     advisory's inventory wording that also names P-521 could not be opened and
#     does not add a curve to the suite.
#   - CNSA 2.0 dates: 2031-12-31 is applied to every nss row; the 2022
#     advisory's per-category dates (some at 2033) are not modelled. Which
#     FAQ version first carried which date was not established.
#   - X25519 / X448: classified quantum-vulnerable and not flagged by
#     data.nist_approved_only. SP 800-186 specifies Curve25519 and Curve448;
#     whether SP 800-56A approves key agreement on them was not settled here.
#   - ElGamal and ECIES: not flagged by data.nist_approved_only; neither is a
#     NIST scheme, but no sentence was found that says so in terms.
#   - DSA used only to verify earlier signatures is reported like DSA that
#     signs; an input to tell the two apart does not exist.
#   - criticality has no value for "any other system with highly-sensitive
#     data" (OMB M-26-15 §3.C.2), which the memorandum prioritises beside
#     high impact systems and HVAs.
#   - The input schema (schemas/input/pqc/) omits fields the module reads
#     through an alias (host.pqc_capable, host.openssl_version, four row
#     fields, the CSWP 39 flags).
#   - Hybrids under nss are reported as not judged on the strength of an
#     Internet-Draft for TLS; replace with the CNSA 2.0 text when readable.

# METADATA
# title: "Post-Quantum Cryptography (PQC) Readiness — v1.2"
# custom:
#   class: compliance
#   framework: pqc
#   source: nist
#   domains: [us-federal, cryptography]
#   coverage:
#     checks: 33
#     cited: 29
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package pqc.main

import rego.v1

import data.pqc.cswp39
import data.pqc.regulation_evidence

default compliant := false

compliant if {
	count(violations) == 0
}

# ── Algorithm classification ─────────────────────────────────────────────────
#
# Every inventory algorithm is normalised (anything after '@' dropped, as in
# OpenSSH's "@openssh.com" suffixes; upper-cased; every non-alphanumeric
# removed, so "ML-KEM-768", "ml_kem_768" and "MLKEM768" are one spelling) and
# then tokenised against the vocabulary below. The WHOLE normalised name must
# be consumed by known tokens and must contain at least one algorithm token;
# otherwise the asset is UNRECOGNISED and reported by name. This is what keeps
# a substring from deciding the class: "RSA2048PLANNED" leaves "PLANNED"
# unconsumed and is unrecognised, and "SLH-DSA" / "ML-DSA" / "FN-DSA" are
# consumed as whole PQC tokens before "DSA" can ever be tried at that position.
#
# The tokenizer is one alternation, leftmost-first (RE2), so ORDER MATTERS:
# a longer token must precede any shorter token that is its prefix
# (SHA512224 before SHA512, SHA3224 before SHA3, DESEDE before DES, ...).
# No alternative can match the empty string.
#
# Token classes, and the source for each:
#   pq          FIPS-approved post-quantum: ML-KEM-512/768/1024 (FIPS 203),
#               ML-DSA-44/65/87 incl. HashML-DSA (FIPS 204), SLH-DSA
#               SHA2/SHAKE-128/192/256 s/f incl. HashSLH-DSA (FIPS 205) — there
#               is no "HashML-KEM", so that spelling is unrecognised — LMS/HSS and XMSS/XMSS^MT
#               (SP 800-208) — NIST IR 8547 Tables 3 and 5. All four are
#               NIST-approved; CNSA 2.0 takes only single-tree LMS and XMSS,
#               so HSS and XMSS^MT fail the CNSA suite check under nss
#   pq_pre      pre-standard names of the same schemes: CRYSTALS-KYBER
#               (Kyber512/768/1024), CRYSTALS-Dilithium (Dilithium2/3/5),
#               SPHINCS+ — IR 8547 §2.1: FIPS 203/204/205 are "derived from"
#               these submissions. Quantum-resistant, but not the FIPS
#               algorithm (round-3 Dilithium is not wire-identical to ML-DSA);
#               reported in their own count, not a violation
#   pq_pending  selected for standardisation, FIPS not yet published:
#               FN-DSA / FALCON (IR 8547 §2.1.1: "NIST is developing a FIPS
#               that specifies a digital signature algorithm derived from
#               FALCON"; the report does not name or number it, "FN-DSA" and
#               "FIPS 206" are the names NIST uses elsewhere) and HQC (NIST IR
#               8545, March 2025; IR 8547 §4.1.2: approved once published).
#               Reported in their own count, not a violation
#   qv          quantum-vulnerable public-key (Shor). The families NIST lists
#               in IR 8547 Tables 2 and 4: ECDSA, EdDSA (Ed25519/Ed448) and
#               RSA signatures (incl. RSASSA-PSS); finite-field DH and MQV
#               (FFDHE/MODP, incl. OpenSSH "diffie-hellman-*"), elliptic-curve
#               DH and MQV (ECDH, ECMQV), and RSA key establishment
#               (RSAES-OAEP, rsaEncryption). The rest are not named in IR 8547
#               and are classified by this library as vulnerable to Shor's
#               algorithm, because each rests on integer factorisation or a
#               discrete logarithm: DSA, X25519/X448, ElGamal, ECIES, and
#               ECDH/ECDSA on curves outside SP 800-186 (Brainpool, secp256k1)
#   sym         AES-128/192/256, Ascon-AEAD128 — IR 8547 §4.1.3 / Tables 6–7:
#               ≥128-bit approved symmetric primitives meet Category 1+
#   hash        SHA-256, SHA-512/256, SHA-384, SHA-512, SHA3-256/384/512,
#               SHAKE128/256, Ascon-Hash256/XOF128 — IR 8547 Table 8; KMAC128/256
#               (NIST SP 800-185)
#   legacy112   112-bit-security approved hashes: SHA-224, SHA-512/224,
#               SHA3-224 (Table 8: collision category <1) — IR 8547 §4.1.3:
#               112-bit symmetric standards "will be disallowed in 2030"
#   tdea        TDEA / Triple DES — NIST SP 800-131A Rev. 2 Table 1: two-key
#               encryption disallowed, three-key encryption disallowed after
#               2023, decryption legacy use only (not a migration-plan item)
#               SHA-1 is DEPRECATED NOW and DISALLOWED AFTER 2030, not
#               disallowed today (Table 8 note 4: "currently deprecated for
#               all remaining technical applications and will be disallowed
#               for use in FIPS-validated cryptographic modules after 2030").
#               It is reported under control data.disallowed_symmetric_or_hash
#               all the same: that id is part of the report contract (stored
#               results and the 800-53 lane map key on it), so it keeps its
#               name and the message states the status precisely.
#   sha1        SHA-1 (also HMAC-SHA1-96 and a bare "SHA", which is how TLS
#               suite names and IKE configurations write it) — IR 8547 Table 8 note 4: deprecated for all remaining
#               applications, disallowed in FIPS-validated modules after 2030
#   not_approved MD5, MD4, MD2, DES, RC4, RC2 — not NIST-approved primitives
#   pq_non_nist post-quantum, NOT a NIST scheme: sntrup761 (Streamlined NTRU
#               Prime, OpenSSH's sntrup761x25519-sha512 hybrid)
#   sym_non_nist symmetric ciphers / MACs that are widely deployed but not
#               NIST-approved: ChaCha20(-Poly1305), Poly1305, Camellia, ARIA,
#               UMAC-64/128 — not quantum-vulnerable at these key sizes
#   neutral     modes, encodings and naming filler that are never an algorithm
#               on their own (GCM, HMAC, PSS, WITH, TLS, DRAFT00, SK, ...)
#
# UNRECOGNISED means the classifier cannot tell what the name is (a typo, an
# annotation glued on, a scheme outside this vocabulary such as Classic
# McEliece or FrodoKEM, or a Diffie-Hellman group number the IANA IKEv2 registry
# does not assign to a MODP, ECP, Brainpool or Curve25519/448 group): a finding
# in every profile.
#
# "Not NIST-approved" (token classes pq_pre, pq_pending, pq_non_nist,
# sym_non_nist) is NOT the same as unrecognised and is profile-dependent:
#   general  reported (inventory_assets_not_nist_approved, per-row
#            not_nist_approved) but not a violation — the general profile's
#            sources (FIPS 203–205, SP 800-208, IR 8547) define the
#            transition, they do not require that only NIST algorithms be used
#   federal  violation (control data.nist_approved_only): FIPS 140-3 "is
#            applicable to all Federal agencies that use cryptographic-based
#            security systems to protect sensitive information" (and to
#            contractors operating systems for them) — only approved
#            algorithms protect sensitive information in an approved mode
#            (https://csrc.nist.gov/pubs/fips/140-3/final)
#   nss      violation, same control: CNSA 2.0 limits NSS to ML-KEM-1024,
#            ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512 — a non-NIST
#            algorithm is outside it by definition
# A hybrid whose PQC part is approved (X25519MLKEM768) is not "not NIST-
# approved": IR 8547 §3.2 — "NIST will accommodate the use of a hybrid
# key-establishment mode and dual signatures in FIPS 140 validation when
# suitably combined with a NIST-approved scheme."
#
# Classical public-key algorithms and NIST approval (v1.2, sources read
# 2026-12-10). One family is added to "not NIST-approved"; two are checked
# and deliberately not added:
#   DSA        not NIST-approved for new signatures. FIPS 186-5
#              (https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf),
#              Introduction: "The Digital Signature Algorithm (DSA) is no
#              longer specified in this standard and may only be used to
#              verify previously generated digital signatures."; Appendix on
#              revisions: "DSA is no longer approved for digital signature
#              generation." A DSA row (DSA, DSA-2048, ssh-dss) therefore
#              fails data.nist_approved_only under federal and nss and is
#              reported in the other profiles. An inventory row does not say
#              whether the key signs or only verifies old signatures, so a
#              verification-only use is reported too; the message says so.
#   Brainpool  NOT flagged. SP 800-186
#              (https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf),
#              Introduction: "the Brainpool curves specified in [RFC_5639].
#              These curves are allowed to be used for interoperability
#              reasons (i.e., to accommodate inclusion in FIPS-validated
#              products)."
#   secp256k1  NOT flagged. Same place: "This curve is allowed to be used for
#              blockchain-related applications." The row does not state its
#              application, so the allowance is taken as given.
_tokens := [
	# post-quantum, FIPS-approved
	["pq", `MLKEM(?:1024|768|512)?`],
	["pq", `(?:HASH)?MLDSA(?:44|65|87)?`],
	["pq", `(?:HASH)?SLHDSA(?:SHA2|SHAKE)?(?:128|192|256)?(?:S|F)?`],
	["pq", `LMOTS(?:SHA256|SHAKE256)?(?:N\d+)?(?:W\d+)?`],
	["pq", `(?:HSS|LMS)(?:SHA256|SHAKE256)?(?:M\d+)?(?:H\d+)?(?:W\d+)?`],
	["pq", `XMSS(?:MT)?(?:SHA2|SHAKE256|SHAKE)?\d*`],
	# post-quantum, pre-standard names
	["pq_pre", `(?:CRYSTALS)?KYBER(?:1024|768|512)?(?:90S)?`],
	["pq_pre", `(?:CRYSTALS)?DILITHIUM(?:2|3|5)?(?:AES)?`],
	["pq_pre", `SPHINCS(?:PLUS)?(?:SHA2|SHA256|SHAKE256|SHAKE|HARAKA)?(?:128|192|256)?(?:S|F)?(?:SIMPLE|ROBUST)?`],
	# post-quantum, selected but FIPS not yet published
	["pq_pending", `FNDSA(?:1024|512)?`],
	["pq_pending", `FALCON(?:1024|512)?`],
	["pq_pending", `HQC(?:128|192|256)?`],
	# post-quantum component that is NOT a NIST scheme: Streamlined NTRU Prime
	# (OpenSSH sntrup761x25519-sha512, hybrid with X25519)
	["pq_non_nist", `SNTRUP761`],
	# quantum-vulnerable public-key
	["qv", `RSAENCRYPTION`],
	["qv", `RSA(?:SSA|ES)?\d*`],
	["qv", `DSAENCRYPTION`],
	["qv", `ECDSA`],
	["qv", `ECDHE?`],
	["qv", `ECMQV`],
	["qv", `ECIES`],
	["qv", `ECC\d*`],
	["qv", `ECPUBLICKEY`],
	# IKE names for the NIST random ECP groups (RFC 5903 / RFC 5114; IANA IKEv2 Transform Type 4: 19 = 256-bit,
	# 20 = 384-bit, 21 = 521-bit, 25 = 192-bit, 26 = 224-bit random ECP group), as strongSwan and others print them
	["qv", `ECP(?:192|224|256|384|521)`],
	["qv", `EDDSA`],
	["qv", `ED25519(?:PH|CTX)?`],
	["qv", `ED448(?:PH)?`],
	["qv", `X25519`],
	["qv", `X448`],
	["qv", `CURVE25519`],
	["qv", `CURVE448`],
	["qv", `(?:DIFFIEHELLMAN|(?:FF)?DHE?)(?:GROUPEXCHANGE|GROUP)?\d*`],
	["qv", `MODP\d*`],
	["qv", `MQV`],
	["qv", `ELGAMAL\d*`],
	["qv", `DSA\d*`],
	["qv", `DSS`],
	["qv", `SECP\d+[RK]\d`],
	["qv", `SECT\d+[RK]\d`],
	["qv", `(?:NIST)?P(?:192|224|256|384|521)`],
	["qv", `PRIME(?:192|239|256)V\d`],
	["qv", `BRAINPOOLP\d+[RT]\d`],
	# symmetric
	["sym", `AES(?:128|192|256)?`],
	["sym", `ASCONAEAD128`],
	["hash", `ASCONHASH256`],
	["hash", `ASCONC?XOF128`],
	["tdea", `TRIPLEDES`],
	["tdea", `3DES`],
	["tdea", `TDEA`],
	["tdea", `TDES`],
	["tdea", `DESEDE3?`],
	["not_approved", `DES`],
	["not_approved", `RC4`],
	["not_approved", `ARCFOUR`],
	["not_approved", `RC2`],
	["not_approved", `MD5(?:96)?`],
	["not_approved", `MD4`],
	["not_approved", `MD2`],
	# hashes (longest first)
	["legacy112", `SHA512224`],
	["hash", `SHA512256`],
	["hash", `SHA512`],
	["hash", `SHA384`],
	["hash", `SHA256(?:192)?`],
	["hash", `SHA2(?:256|384|512)`],
	["legacy112", `SHA224`],
	["legacy112", `SHA3224`],
	["hash", `SHA3(?:256|384|512)`],
	["hash", `SHAKE(?:128|256)`],
	# KMAC128 / KMAC256 (NIST SP 800-185): a keyed function built on SHAKE, an algorithm in its own right
	["hash", `KMAC(?:128|256)`],
	["sha1", `SHA1(?:96)?`],
	# widely deployed symmetric ciphers / MACs that are not NIST-approved
	# (OpenSSH chacha20-poly1305@openssh.com, umac-64/128; TLS
	# CHACHA20-POLY1305; Camellia, ARIA). 128-bit-or-more keys/tags, so not
	# quantum-vulnerable; not in FIPS 197 / SP 800-38* / FIPS 198-1.
	["sym_non_nist", `XCHACHA20(?:POLY1305)?`],
	["sym_non_nist", `CHACHA20(?:POLY1305)?`],
	["sym_non_nist", `POLY1305`],
	["sym_non_nist", `CAMELLIA(?:128|192|256)?`],
	["sym_non_nist", `ARIA(?:128|192|256)?`],
	["sym_non_nist", `UMAC(?:64|128)`],
	# neutral filler — never an algorithm on its own
	["neutral", `SHA2`],
	["neutral", `SHA3`],
	# A bare "SHA" is SHA-1: TLS cipher suite names end in _SHA for HMAC-SHA-1 (RFC 5246 Appendix A.5), and
	# IKE/IPsec configurations write "sha" for it. Must stay after every longer SHA token above.
	["sha1", `SHA`],
	["neutral", `GCMSIV`],
	# AES-GCM with its tag length in octets, as IKE/ESP transforms are written (aes256gcm16; RFC 4106)
	["neutral", `GCM(?:16|12|8)?`],
	["neutral", `CCM`],
	["neutral", `CBC`],
	["neutral", `CTR`],
	["neutral", `XTS`],
	["neutral", `CFB\d*`],
	["neutral", `OFB`],
	["neutral", `SIV`],
	["neutral", `KWP`],
	["neutral", `KW`],
	["neutral", `CMAC`],
	["neutral", `GMAC`],
	["neutral", `HMAC`],
	["neutral", `HKDF`],
	["neutral", `PBKDF2`],
	["neutral", `PSS`],
	["neutral", `OAEP`],
	["neutral", `PKCS1(?:V15)?`],
	["neutral", `WITH`],
	["neutral", `ENCRYPTION`],
	["neutral", `TLS(?:13|12)?`],
	["neutral", `DRAFT\d*`],
	["neutral", `SK`],
	# OpenSSH key-type and certificate naming: "ssh-ed25519", "ssh-rsa", "ssh-dss",
	# "ssh-ed25519-cert-v01@openssh.com". "ssh-rsa" as a key type is RSA; the row carries no size.
	["neutral", `SSH`],
	# X.509 host keys in SSH (x509v3-ssh-rsa, x509v3-ecdsa-sha2-nistp384; RFC 6187), ESP and PRF transform prefixes
	["neutral", `X509V3`],
	["neutral", `ESP`],
	["neutral", `PRF`],
	["neutral", `CERTV\d+`],
	["neutral", `ID`],
	["neutral", `ETM`],
	["neutral", `UNKNOWN`],
]

_token_re := concat("|", [sprintf("(?:%s)", [t[1]]) | some t in _tokens])

_norm(alg) := regex.replace(upper(split(alg, "@")[0]), `[^A-Z0-9]`, "")

_token_class(tok) := _tokens[i][0] if {
	i := min({j | some j, t in _tokens; regex.match(sprintf("^(?:%s)$", [t[1]]), tok)})
}

# Set of token classes found in an algorithm name.
_classes(alg) := {_token_class(tok) | some tok in regex.find_n(_token_re, _norm(alg), -1)}

_pq_classes := {"pq", "pq_pre", "pq_pending"}

_not_nist_classes := {"pq_pre", "pq_pending", "pq_non_nist", "sym_non_nist"}

_recognised(alg) if {
	n := _norm(alg)
	n != ""
	regex.replace(n, _token_re, "") == ""
	count(_classes(alg) - {"neutral"}) > 0
	not _unknown_dh_group(alg)
}

# One class per asset: quantum_vulnerable | post_quantum | hybrid |
# post_quantum_not_nist_approved | hybrid_not_nist_approved |
# hybrid_non_nist | post_quantum_non_nist | symmetric_or_hash |
# symmetric_non_nist | unrecognised. A hybrid has a post-quantum and a
# quantum-vulnerable component (e.g. X25519MLKEM768); IR 8547 §3.2 accepts
# a hybrid when it is suitably combined with a NIST-approved scheme.
# post_quantum and hybrid are given only when the post-quantum part is a
# NIST-approved algorithm (token class pq). A pre-standard name (Kyber,
# Dilithium, SPHINCS+) or one whose FIPS is not published (FN-DSA/Falcon, HQC)
# is post_quantum_not_nist_approved, or hybrid_not_nist_approved when combined
# with a classical algorithm: IR 8547 §2.1 says the FIPS are "derived from"
# those submissions, not that they are the same algorithm, and §4.1.2 that HQC
# will be approved "after publication". A hybrid whose only post-quantum part
# is a non-NIST scheme (sntrup761x25519) is hybrid_non_nist.
_asset_class(alg) := "unrecognised" if {
	not _recognised(alg)
} else := "hybrid_non_nist" if {
	c := _classes(alg)
	"pq_non_nist" in c
	"qv" in c
	count(c & _pq_classes) == 0
} else := "post_quantum_non_nist" if {
	c := _classes(alg)
	"pq_non_nist" in c
	count(c & _pq_classes) == 0
} else := "hybrid" if {
	c := _classes(alg)
	"qv" in c
	"pq" in c
} else := "hybrid_not_nist_approved" if {
	c := _classes(alg)
	"qv" in c
	count(c & _pq_classes) > 0
} else := "post_quantum" if {
	"pq" in _classes(alg)
} else := "post_quantum_not_nist_approved" if {
	count(_classes(alg) & _pq_classes) > 0
} else := "quantum_vulnerable" if {
	"qv" in _classes(alg)
} else := "symmetric_non_nist" if {
	"sym_non_nist" in _classes(alg)
} else := "symmetric_or_hash"

# Contains a primitive that is identifiable but not NIST-approved. A hybrid
# with an approved PQC part is exempt (IR 8547 §3.2).
_not_nist_approved(alg) if {
	_recognised(alg)
	count(_classes(alg) & _not_nist_classes) > 0
	not _asset_class(alg) == "hybrid"
}

_not_nist_approved(alg) if {
	_asset_class(alg) == "hybrid"
	"sym_non_nist" in _classes(alg)
}

# DSA: FIPS 186-5 no longer approves it for signature generation (quoted above the vocabulary).
_not_nist_approved(alg) if {
	_recognised(alg)
	some tok in regex.find_n(_token_re, _norm(alg), -1)
	regex.match(`^(?:DSA\d*|DSS|DSAENCRYPTION)$`, tok)
}

# ── Public-key size (classical security strength) ───────────────────────────
#
# NIST SP 800-57 Part 1 Rev. 5 Table 2: 112-bit security = RSA k = 2048,
# FFC (DSA/DH/MQV) L = 2048, ECC f = 224–255. NIST SP 800-131A Rev. 2
# Table 2 (signature generation: RSA len(n) < 2048, ECDSA len(n) < 224, DSA
# L < 2048 disallowed), Table 4 (DH/MQV: len(p) < 2048 or EC len(n) < 224
# disallowed) and Table 5 (RSA key agreement/transport len(n) < 2048
# disallowed). Sizes are read from the name; a name without one (RSA-unknown,
# ECDSA, ECDH) yields no size ("not collected"), never a guess.
_ifc_min := 2048

_ffc_min := 2048

_ecc_min := 224

# A Diffie-Hellman name that carries a group number, not a modulus size: "DH-group14", OpenSSH
# "diffie-hellman-group14-sha256", and the short form "DH14" (one or two digits; no finite-field modulus is
# under 100 bits, so a number below 100 after DH is a group number). The numbers are the IANA "Transform Type 4 -
# Key Exchange Method Transform IDs" registry of IKEv2
# (https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml#ikev2-parameters-8, read 2026-12-09):
#   MODP groups (RFC 7296, RFC 3526, RFC 5114): 1 = 768-bit, 2 = 1024-bit, 5 = 1536-bit, 14 = 2048-bit,
#     15 = 3072-bit, 16 = 4096-bit, 17 = 6144-bit, 18 = 8192-bit, 22 = 1024-bit with 160-bit subgroup,
#     23 and 24 = 2048-bit with 224- and 256-bit subgroups
#   elliptic-curve groups: 19, 20, 21 = 256-, 384-, 521-bit random ECP (RFC 5903); 25, 26 = 192-, 224-bit random
#     ECP (RFC 5114); 27 to 30 = brainpoolP224r1, P256r1, P384r1, P512r1 (RFC 6954); 31 = Curve25519,
#     32 = Curve448 (RFC 8031)
# Any other number (unassigned, reserved, GOST 33 and 34, ML-KEM 35 to 37, which are not Diffie-Hellman groups)
# makes the name UNRECOGNISED: it is reported, never sized and never passed.
_dh_group_modp_bits := {"1": 768, "2": 1024, "5": 1536, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192, "22": 1024, "23": 2048, "24": 2048}

_dh_group_ecc_bits := {"19": 256, "20": 384, "21": 521, "25": 192, "26": 224, "27": 224, "28": 256, "29": 384, "30": 512, "31": 255, "32": 448}

_dh_prefix := `(?:DIFFIEHELLMAN|(?:FF)?DHE?)`

# The group number of a Diffie-Hellman token, as a string: the digits after GROUP, or one or two digits directly
# after the name. Undefined for a token that carries a modulus size (DH-2048, ffdhe3072) or no number.
_dh_group(tok) := regex.find_all_string_submatch_n(sprintf(`^%sGROUP(\d+)$`, [_dh_prefix]), tok, 1)[0][1]

_dh_group(tok) := regex.find_all_string_submatch_n(sprintf(`^%s(\d{1,2})$`, [_dh_prefix]), tok, 1)[0][1]

_dh_group_known(g) if _dh_group_modp_bits[g]

_dh_group_known(g) if _dh_group_ecc_bits[g]

_unknown_dh_group(alg) if {
	some tok in regex.find_n(_token_re, _norm(alg), -1)
	g := _dh_group(tok)
	not _dh_group_known(g)
}

_num(pat, tok) := to_number(regex.find_all_string_submatch_n(pat, tok, 1)[0][1])

_tok_size(tok) := {"family": "IFC", "bits": _num(`^RSA(?:SSA|ES)?(\d+)$`, tok)} if regex.match(`^RSA(?:SSA|ES)?\d+$`, tok)

_tok_size(tok) := {"family": "FFC", "bits": _num(`^DSA(\d+)$`, tok)} if regex.match(`^DSA\d+$`, tok)

_tok_size(tok) := {"family": "FFC", "bits": _num(`^(?:DIFFIEHELLMAN|(?:FF)?DHE?)(\d{3,})$`, tok)} if regex.match(`^(?:DIFFIEHELLMAN|(?:FF)?DHE?)\d{3,}$`, tok)

_tok_size(tok) := {"family": "FFC", "bits": _dh_group_modp_bits[_dh_group(tok)]}

_tok_size(tok) := {"family": "ECC", "bits": _dh_group_ecc_bits[_dh_group(tok)]}

_tok_size(tok) := {"family": "FFC", "bits": _num(`^MODP(\d+)$`, tok)} if regex.match(`^MODP\d+$`, tok)

_tok_size(tok) := {"family": "FFC", "bits": _num(`^ELGAMAL(\d+)$`, tok)} if regex.match(`^ELGAMAL\d+$`, tok)

_tok_size(tok) := {"family": "ECC", "bits": _num(`^SEC[PT](\d+)[RK]\d$`, tok)} if regex.match(`^SEC[PT]\d+[RK]\d$`, tok)

_tok_size(tok) := {"family": "ECC", "bits": _num(`^(?:NIST)?P(\d+)$`, tok)} if regex.match(`^(?:NIST)?P\d+$`, tok)

_tok_size(tok) := {"family": "ECC", "bits": _num(`^PRIME(\d+)V\d$`, tok)} if regex.match(`^PRIME\d+V\d$`, tok)

_tok_size(tok) := {"family": "ECC", "bits": _num(`^BRAINPOOLP(\d+)[RT]\d$`, tok)} if regex.match(`^BRAINPOOLP\d+[RT]\d$`, tok)

_tok_size(tok) := {"family": "ECC", "bits": _num(`^ECC(\d+)$`, tok)} if regex.match(`^ECC\d+$`, tok)

_tok_size(tok) := {"family": "ECC", "bits": _num(`^ECP(\d+)$`, tok)} if regex.match(`^ECP\d+$`, tok)

_tok_size(tok) := {"family": "ECC", "bits": 255} if tok in {"X25519", "ED25519", "ED25519PH", "ED25519CTX", "CURVE25519"}

_tok_size(tok) := {"family": "ECC", "bits": 448} if tok in {"X448", "ED448", "ED448PH", "CURVE448"}

_key_sizes(alg) := {sz |
	some tok in regex.find_n(_token_re, _norm(alg), -1)
	_token_class(tok) == "qv"
	sz := _tok_size(tok)
}

_family_min := {"IFC": _ifc_min, "FFC": _ffc_min, "ECC": _ecc_min}

# Only a purely quantum-vulnerable asset: a hybrid's classical part may be
# weaker because the approved PQC input carries it (IR 8547 §3.2).
_undersized(alg) if {
	_asset_class(alg) == "quantum_vulnerable"
	some sz in _key_sizes(alg)
	sz.bits < _family_min[sz.family]
}

_public_key_bits(alg) := sort([sz.bits | some sz in _key_sizes(alg)]) if {
	"qv" in _classes(alg)
	count(_key_sizes(alg)) > 0
} else := "not collected" if {
	_recognised(alg)
	"qv" in _classes(alg)
} else := "not applicable"

# Protected by an approved post-quantum algorithm, alone or in a hybrid. A row that also names a
# pre-standard, pending or non-NIST primitive is not credited.
_is_pqc(alg) if {
	_asset_class(alg) in {"post_quantum", "hybrid"}
	not _not_nist_approved(alg)
}

_size_not_collected(alg) if _public_key_bits(alg) == "not collected"

_is_vulnerable(alg) if _asset_class(alg) == "quantum_vulnerable"

_has_class(alg, cls) if {
	_recognised(alg)
	cls in _classes(alg)
}

# Profile gates. The EO 14412 / OMB M-26-15 checks apply to "federal" only
# (_eo_omb_profile): both documents exclude national security systems. The
# NIST-approved-only control and the required assessment date apply to
# "federal" and "nss" (_federal_profile). CNSA checks apply to "nss" only.
# The profile must be stated: an absent
# or null profile is a finding (the report still shows the general set, which
# is all that could be evaluated), and so is an unrecognized one, so neither a
# missing field nor a typo like "NSS" can silently skip the federal/CNSA
# sections.
_federal_profile if input.pqc.profile in {"federal", "nss"}

_eo_omb_profile if input.pqc.profile == "federal"

_nss_profile if input.pqc.profile == "nss"

# A crypto_inventory row the data-driven checks can actually evaluate.
# Malformed rows are flagged (fail-closed) rather than silently skipped.
# The algorithm must be a single token — free text like
# "RSA-2048 (ML-KEM planned)" would otherwise substring-match a PQC marker
# and reclassify a vulnerable asset as protected.
_valid_item(item) if {
	is_string(item.asset)
	is_string(item.algorithm)
	not contains(item.algorithm, " ")
	item.usage in {"key_establishment", "signature", "symmetric", "hashing"}
}

_profile_raw := object.get(input, ["pqc", "profile"], null)

_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": "PQC Evidence missing — input.pqc.profile not collected: state general, federal or nss (only the general checks were evaluated; the federal and CNSA 2.0 checks were NOT)"} if {
	_profile_raw == null
}

_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": msg} if {
	profile := _profile_raw
	profile != null
	not profile in {"general", "federal", "nss"}
	msg := sprintf(
		"PQC Input Contract: unrecognized profile %v — must be one of general, federal, nss (profile-gated checks were NOT evaluated)",
		[profile],
	)
}

# Every finding carries the control it fails, so failed_controls is counted
# per control rather than per message.
violations := {f.msg | some f in _findings}

# ── Inventory & prioritization ───────────────────────────────────────────────
#
# The three inventory and plan findings are labelled by profile. Under "federal" they cite OMB M-26-15 and
# EO 14412. Everywhere else (general, nss, and a profile that is absent or not recognised) they cite NIST CSWP 39
# chapter 5, whose sentences are quoted in the header: neither federal document binds an organisation outside the
# civilian federal government, and both exclude national security systems. Automation of the inventory is a
# recommendation in both sources ("should"), so no profile reports the lack of it as a failed requirement.

_findings contains {"control": "inventory.complete", "msg": msg} if {
	not input.pqc.inventory.complete == true
	_eo_omb_profile
	msg := "PQC OMB M-26-15 Appendix A §6: Cryptographic inventory (systems, protocols, libraries, certificates) is not complete — the memorandum calls a continuously updated inventory of all cryptographic assets the foundation of the migration plan and says it should be created and maintained through automated tools wherever possible"
}

_findings contains {"control": "inventory.complete", "msg": msg} if {
	not input.pqc.inventory.complete == true
	not _eo_omb_profile
	msg := "PQC NIST CSWP 39 §5: Cryptographic inventory (systems, protocols, libraries, certificates) is not complete — the paper's strategic plan starts from an inventory of the use of cryptography across the organization"
}

_findings contains {"control": "inventory.refreshed_within_year", "msg": msg} if {
	not input.pqc.inventory.refreshed_within_year == true
	_eo_omb_profile
	msg := "PQC OMB M-26-15 §3.C.5 and Appendix A §6 (continuously updated inventory): Cryptographic inventory has not been refreshed within the last year — the memorandum asks for a continuously updated inventory; one year is the outer limit this module accepts"
}

_findings contains {"control": "inventory.refreshed_within_year", "msg": msg} if {
	not input.pqc.inventory.refreshed_within_year == true
	not _eo_omb_profile
	msg := "PQC NIST CSWP 39 §5 (steps continuously repeated): Cryptographic inventory has not been refreshed within the last year — the paper has the inventory steps continuously repeated; one year is the outer limit this module accepts"
}

_findings contains {"control": "inventory.hndl_data_identified", "msg": msg} if {
	not input.pqc.inventory.hndl_data_identified == true
	msg := "PQC NIST IR 8547: Data with long confidentiality lifetimes has not been identified for harvest-now-decrypt-later risk prioritization"
}

_findings contains {"control": "inventory.migration_plan_exists", "msg": msg} if {
	not input.pqc.inventory.migration_plan_exists == true
	_eo_omb_profile
	msg := "PQC EO 14412 Sec. 4(b)(iv) / OMB M-26-15 §3.B: No prioritized, milestoned PQC migration plan exists"
}

_findings contains {"control": "inventory.migration_plan_exists", "msg": msg} if {
	not input.pqc.inventory.migration_plan_exists == true
	not _eo_omb_profile
	msg := "PQC NIST CSWP 39 §5: No prioritized, milestoned PQC migration plan exists — the paper's strategic plan asks for a prioritized list of assets to be mitigated and an implementation strategy"
}

# ── Algorithm usage (NIST IR 8547 / FIPS 203-205) — data-driven ─────────────

# The inventory is the evidence every data-driven rule iterates, so its
# absence must be a finding, not an empty loop. Three distinct cases, exactly
# one of which can fire:
#   missing (or null)  → evidence missing
#   not an array       → input contract
#   empty array        → no cryptographic asset assessed. An explicitly empty
#     inventory is never accepted: this module's own inventory.complete fact
#     asserts the inventory covers systems, protocols, libraries and
#     certificates; OMB M-26-15 (Appendix A §6) makes that inventory the
#     foundation of a federal agency's migration plan; NIST CSWP 39 §5
#     ("Inventory the use of cryptography ... across the organization")
#     makes it the first data step for any organisation. Any system in scope of a PQC assessment
#     uses public-key cryptography somewhere (TLS, SSH, code signing), so an
#     empty list means the collection did not happen. A scope that genuinely
#     uses no cryptography is out of scope for this assessment, not compliant.
_inv_raw := object.get(input, ["pqc", "crypto_inventory"], null)

# The rows every data-driven rule iterates: only ever an array, so an object
# here cannot be iterated as if its values were rows.
default _inv_rows := []

_inv_rows := _inv_raw if is_array(_inv_raw)

_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": msg} if {
	_inv_raw == null
	msg := "PQC Evidence missing — input.pqc.crypto_inventory not collected (no cryptographic asset was classified; the data-driven algorithm checks were NOT evaluated)"
}

_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": msg} if {
	_inv_raw != null
	not is_array(_inv_raw)
	msg := "PQC Input Contract: crypto_inventory must be an array of asset records (data-driven algorithm checks were NOT evaluated)"
}

_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": msg} if {
	_inv_raw == []
	msg := "PQC Evidence missing — input.pqc.crypto_inventory is empty: no cryptographic asset was assessed (an inventory that lists no TLS, SSH, certificate or signing algorithm means collection did not happen)"
}

_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": msg} if {
	some i, item in _inv_rows
	not _valid_item(item)
	msg := sprintf(
		"PQC Input Contract: crypto_inventory[%v] is malformed — asset, algorithm (single token), and a valid usage (key_establishment|signature|symmetric|hashing) are required",
		[i],
	)
}

# pqc_migration_planned is a yes/no fact: when a row carries it, it must be a boolean. A string such as
# "true" or "no" is a collection error on any row, including a post-quantum row where the flag is not
# consulted, so it is reported rather than ignored. (Leaving the flag out, or null, on a row that does
# not need it is not an error; on a row that needs it the migration findings below already fire.)
_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": msg} if {
	some i, item in _inv_rows
	is_object(item)
	value := object.get(item, "pqc_migration_planned", null)
	value != null
	not is_boolean(value)
	msg := sprintf(
		"PQC Input Contract: evidence invalid — crypto_inventory[%v].pqc_migration_planned is not a boolean (got %v)",
		[i, type_name(value)],
	)
}

# A post-quantum scheme does one job: ML-KEM (and Kyber, HQC, sntrup761) establishes keys; ML-DSA, SLH-DSA,
# LMS, XMSS (and Dilithium, SPHINCS+, FN-DSA/Falcon) sign. A row that files one under another usage is a
# collection error and is reported; a hybrid is judged on each post-quantum part it names.
_pq_role(tok) := "key_establishment" if regex.match(`^(?:MLKEM|(?:CRYSTALS)?KYBER|HQC|SNTRUP)`, tok)

_pq_role(tok) := "signature" if regex.match(`^(?:(?:HASH)?MLDSA|(?:HASH)?SLHDSA|LMOTS|HSS|LMS|XMSS|(?:CRYSTALS)?DILITHIUM|SPHINCS|FNDSA|FALCON)`, tok)

_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": msg} if {
	some i, item in _inv_rows
	_valid_item(item)
	_recognised(item.algorithm)
	some tok in regex.find_n(_token_re, _norm(item.algorithm), -1)
	role := _pq_role(tok)
	usage := object.get(item, "usage", "not stated")
	usage != role
	msg := sprintf(
		"PQC Input Contract: evidence invalid — crypto_inventory[%v] files '%s' under usage %s, but its post-quantum part is a %s scheme",
		[i, item.algorithm, usage, role],
	)
}

# Every well-formed row must classify. An algorithm name the vocabulary does
# not fully consume is reported by asset — never silently passed.
_findings contains {"control": "data.unrecognised_algorithm", "msg": msg} if {
	some item in _inv_rows
	_valid_item(item)
	_asset_class(item.algorithm) == "unrecognised"
	msg := sprintf(
		"PQC Unrecognised algorithm: asset '%s' uses '%s', which is not in the vocabulary this module assesses (FIPS 203/204/205, SP 800-208, NIST IR 8547 Tables 2–8, and the public-key algorithms this library classifies as vulnerable to Shor's algorithm) — it was NOT classified as quantum-vulnerable or post-quantum; correct the name or classify the asset manually",
		[item.asset, item.algorithm],
	)
}

# Quantum-vulnerable public-key algorithm, whatever usage the row declares
# (an RSA key filed under "symmetric" is still RSA). IR 8547 §4.1.1–4.1.2:
# organisations may continue using these while they migrate, so a recorded
# migration (`== true`, not bare truthiness: the string "no" must not count)
# clears the finding. Hybrids are not quantum-vulnerable.
_findings contains {"control": "data.quantum_vulnerable_migration", "msg": msg} if {
	some item in _inv_rows
	_valid_item(item)
	_is_vulnerable(item.algorithm)
	not item.pqc_migration_planned == true
	msg := sprintf(
		"PQC NIST IR 8547: Asset '%s' uses quantum-vulnerable algorithm '%s' for %s with no PQC migration planned (deprecated after 2030, disallowed after 2035)",
		[item.asset, item.algorithm, item.usage],
	)
}

# Below 112 bits of classical security: already disallowed, so a PQC
# migration plan does not clear it (SP 800-131A Rev. 2 Tables 2, 4, 5).
_findings contains {"control": "data.undersized_public_key", "msg": msg} if {
	some item in _inv_rows
	_valid_item(item)
	_undersized(item.algorithm)
	msg := sprintf(
		"PQC NIST SP 800-131A Rev. 2: Asset '%s' uses '%s', a public-key size below 112 bits of classical security (RSA/DSA/DH under 2048 bits, ECC under 224 bits), which is already disallowed — a PQC migration plan does not clear it",
		[item.asset, item.algorithm],
	)
}

# Federal and NSS profiles only — see the profile table above the vocabulary.
_findings contains {"control": "data.nist_approved_only", "msg": msg} if {
	_federal_profile
	some item in _inv_rows
	_valid_item(item)
	_not_nist_approved(item.algorithm)
	msg := sprintf(
		"PQC FIPS 140-3 (profile %v): Asset '%s' uses '%s' (%s), which contains an algorithm that is not NIST-approved (pre-standard, not-yet-published or non-NIST scheme, or DSA, which FIPS 186-5 no longer approves for signature generation and permits only for verifying earlier signatures) — federal and NSS systems protecting sensitive information must use approved algorithms",
		[input.pqc.profile, item.asset, item.algorithm, _asset_class(item.algorithm)],
	)
}

# 112-bit-security hashes (SHA-224, SHA-512/224, SHA3-224): IR 8547 §4.1.3
# — "will be disallowed in 2030"; same migration treatment as vulnerable
# public-key algorithms.
_findings contains {"control": "data.legacy_112_bit_hash", "msg": msg} if {
	some item in _inv_rows
	_valid_item(item)
	_has_class(item.algorithm, "legacy112")
	not item.pqc_migration_planned == true
	msg := sprintf(
		"PQC NIST IR 8547 §4.1.3: Asset '%s' uses '%s', a 112-bit-security hash (SHA-224, SHA-512/224 or SHA3-224) that will be disallowed in 2030, with no migration planned",
		[item.asset, item.algorithm],
	)
}

# TDEA is already past its disallowance date for encryption, so a migration
# plan does not clear it. NIST SP 800-131A Rev. 2 Table 1.
_findings contains {"control": "data.disallowed_symmetric_or_hash", "msg": msg} if {
	some item in _inv_rows
	_valid_item(item)
	_has_class(item.algorithm, "tdea")
	msg := sprintf(
		"PQC NIST SP 800-131A Rev. 2: Asset '%s' uses TDEA ('%s'); TDEA encryption is disallowed (three-key after 2023) and decryption is permitted only for legacy use",
		[item.asset, item.algorithm],
	)
}

# SHA-1, in any usage (a "sha1WithRSAEncryption" or "DH-group14-sha1" row
# uses SHA-1 too). IR 8547 Table 8 note 4.
_findings contains {"control": "data.disallowed_symmetric_or_hash", "msg": msg} if {
	some item in _inv_rows
	_valid_item(item)
	_has_class(item.algorithm, "sha1")
	msg := sprintf(
		"PQC NIST IR 8547 Table 8 note 4: Asset '%s' uses SHA-1 ('%s'), which is deprecated now for all remaining applications and will be disallowed in FIPS-validated cryptographic modules after 2030 — it is not yet disallowed; plan its removal",
		[item.asset, item.algorithm],
	)
}

_findings contains {"control": "data.disallowed_symmetric_or_hash", "msg": msg} if {
	some item in _inv_rows
	_valid_item(item)
	_has_class(item.algorithm, "not_approved")
	msg := sprintf(
		"PQC NIST-approved algorithms: Asset '%s' uses '%s', which contains a primitive that is not NIST-approved for any use (MD5, MD4, MD2, DES, RC4 or RC2)",
		[item.asset, item.algorithm],
	)
}

# ── Crypto-agility ───────────────────────────────────────────────────────────

_findings contains {"control": "agility.algorithms_replaceable", "msg": msg} if {
	not input.pqc.agility.algorithms_replaceable == true
	msg := "PQC Crypto-Agility: Cryptographic algorithms cannot be replaced without application redesign"
}

# Not attested (absent or null), the control is met by evidence instead: a complete, current library inventory
# (see "Cryptographic libraries" below). An attested false, or a value of another type, is not overridden.
_findings contains {"control": "agility.library_inventory_maintained", "msg": msg} if {
	not input.pqc.agility.library_inventory_maintained == true
	not _library_inventory_evidence
	msg := "PQC Crypto-Agility: No maintained inventory of cryptographic libraries and their PQC support status"
}

_findings contains {"control": "agility.vendor_roadmaps_tracked", "msg": msg} if {
	not input.pqc.agility.vendor_roadmaps_tracked == true
	msg := "PQC Crypto-Agility: Vendor PQC roadmaps and FIPS 140-3 PQC validation status are not tracked"
}

# ── Federal timeline (EO 14412 / OMB M-26-15) — profile federal only ────────
#
# Not evaluated under nss: OMB M-26-15 "does not apply to national security systems" and EO 14412 Sec. 4(b)(i)
# excludes them (both quoted in the header). The order names no algorithm ("use PQC for key establishment",
# "use PQC for digital signatures"), so the messages give the FIPS algorithms as examples only.

_findings contains {"control": "federal.key_establishment_migration_on_track", "msg": msg} if {
	_eo_omb_profile
	not input.pqc.federal.key_establishment_migration_on_track == true
	msg := "PQC EO 14412 Sec. 4(b)(ii): Migration of high-value/high-impact systems to PQC key establishment (for example ML-KEM, FIPS 203) is not on track for 2030-12-31"
}

_findings contains {"control": "federal.signature_migration_on_track", "msg": msg} if {
	_eo_omb_profile
	not input.pqc.federal.signature_migration_on_track == true
	msg := "PQC EO 14412 Sec. 4(b)(iii): Migration of high-value/high-impact systems to PQC digital signatures (for example ML-DSA or SLH-DSA, FIPS 204/205) is not on track for 2031-12-31"
}

_findings contains {"control": "federal.tls_endpoints_support_pqc_kem", "msg": msg} if {
	_eo_omb_profile
	not input.pqc.federal.tls_endpoints_support_pqc_kem == true
	msg := "PQC OMB M-26-15 Appendix A §7: TLS endpoints do not support PQC key establishment (hybrid ML-KEM groups acceptable)"
}

# OMB M-26-15 Appendix A §4 ("The Role of TLS 1.3 in PQC Migration"): "agencies must support Transport Layer
# Security (TLS) protocol version 1.3 or a successor version as soon as practicable, but not later than
# January 2, 2030." (The memorandum body's own section 4 is "Coordination and Support".)
_findings contains {"control": "federal.tls_1_3_supported", "msg": msg} if {
	_eo_omb_profile
	not input.pqc.federal.tls_1_3_supported == true
	msg := "PQC OMB M-26-15 Appendix A §4: TLS endpoints do not all support TLS 1.3 or a successor version (required as soon as practicable, not later than 2030-01-02)"
}

_findings contains {"control": "federal.contractor_fips_pqc_required", "msg": msg} if {
	_eo_omb_profile
	not input.pqc.federal.contractor_fips_pqc_required == true
	msg := "PQC EO 14412 Sec. 6(c): FIPS PQC requirements are not flowed down to covered contractors and vendors (the order directs a proposed FAR rule requiring covered contractors to comply by 2030-12-31)"
}

# ── CNSA 2.0 (NSS) — profile nss only ────────────────────────────────────────

_findings contains {"control": "nss.sw_fw_signing_cnsa", "msg": msg} if {
	_nss_profile
	not input.pqc.nss.sw_fw_signing_cnsa == true
	msg := "PQC CNSA 2.0: Software/firmware signing does not use ML-DSA-87, LMS, or XMSS (SP 800-208)"
}

_findings contains {"control": "nss.acquisitions_require_cnsa", "msg": msg} if {
	_nss_profile
	not input.pqc.nss.acquisitions_require_cnsa == true
	msg := "PQC CNSA 2.0 (CNSSP 15): New NSS acquisitions do not require CNSA 2.0 algorithms (required in all new acquisitions by 2027-01-01)"
}

_findings contains {"control": "nss.network_equipment_on_track", "msg": msg} if {
	_nss_profile
	not input.pqc.nss.network_equipment_on_track == true
	msg := "PQC CNSA 2.0 (CNSSP 15): VPN/router/network equipment is not on track — NSS equipment and services that cannot support CNSA 2.0 must be phased out by 2030-12-31, and CNSA 2.0 algorithms are mandated for use by 2031-12-31"
}

_findings contains {"control": "nss.symmetric_cnsa_compliant", "msg": msg} if {
	_nss_profile
	not input.pqc.nss.symmetric_cnsa_compliant == true
	msg := "PQC CNSA 2.0: Symmetric/hash usage is not restricted to AES-256 and SHA-384/SHA-512"
}

# The CNSA suites, checked against the inventory itself. Source: NSA Cybersecurity Advisory "Immediate
# Actions to Push Toward Post-Quantum" (PP-26-4956, December 2026, Ver 1.0), Appendix:
#   Table I, CNSA 2.0 algorithms from CNSS Policy 15 (March 2025): AES with 256-bit keys; ML-KEM-1024;
#     ML-DSA-87; SHA-384 or SHA-512; LMS and XMSS for signing firmware and software ("All parameters
#     approved"). SHA3-384 / SHA3-512 are allowed "for internal hardware functionality only", which an
#     inventory row cannot show, so they are reported.
#   Table II, CNSA 1.0 algorithms from CNSS Policy 15 (October 2016): AES-256; ECDH and ECDSA on curve
#     P-384; SHA-384; DH, RSA key establishment and RSA signatures with a minimum 3072-bit modulus. The
#     advisory's inventory step names what is outside both suites: "DSA, elliptic curves other than P-384
#     or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups".
# The same CNSA 2.0 list is in NSA's draft-becker-cnsa2-tls-profile-06 §3 ("SHA-384, SHA-512, AES-256, LMS, and
# XMSS", read 2026-12-09); draft-jenkins-cnsa2-pkix-profile-08 §4 adds "HashML-DSA is not permitted".
# LMS and XMSS here are the single-tree schemes: HSS and XMSS^MT are reported (see _cnsa_token).
# Every algorithm a row names must be in one of the two suites. A size, curve or parameter set the name does
# not carry (RSA, ECDSA, ML-KEM, AES) cannot be confirmed and is reported the same way. A classical CNSA 1.0
# row still needs its migration plan (finding above); this control only says whether the algorithm is one
# an NSS may run today. A hybrid is never a pass under nss (v1.2): this module cannot tell whether the
# combination is one NSA has identified, so the row is reported as NOT JUDGED against CNSA 2.0, whatever its
# parts are. The rule it is held against is NSA's draft-becker-cnsa2-tls-profile-06 section 7.2 ("CNSA 2.0
# requires the use of ML-KEM-1024 for key establishment in TLS.") and 7.2.1 ("Any algorithm other than
# ML-KEM-1024 offered by the client MUST NOT be accepted by a CNSA TLS server establishing a CNSA-compliant
# connection."), https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-06.txt, read 2026-12-09. It is
# an Internet-Draft and covers TLS; for other protocols the finding says the same thing for the same reason
# (no readable NSA source says a hybrid is CNSA 2.0), which is the fail-closed reading.
_cnsa_token(tok) if regex.match(`^(?:MLKEM1024|MLDSA87|AES256|SHA384|SHA512|SHA2384|SHA2512)$`, tok)

# Stateful hash-based signatures: single-tree LMS (with its LM-OTS one-time scheme) and XMSS only. The multi-tree
# HSS and XMSS^MT of SP 800-208 are not CNSA 2.0 (sources and what could not be opened: see the header), so
# their tokens are not CNSA tokens and the row is reported.
_cnsa_token(tok) if {
	regex.match(`^(?:LMOTS|LMS|XMSS)`, tok)
	not regex.match(`^XMSSMT`, tok)
}

# CNSA 1.0 by size: RSA and finite-field DH at 3072 bits or more.
_cnsa_token(tok) if {
	sz := _tok_size(tok)
	sz.family in {"IFC", "FFC"}
	is_number(sz.bits)
	sz.bits >= 3072
	not regex.match(`^(?:DSA|ELGAMAL)`, tok)
}

# CNSA 1.0 curve: P-384 only (CNSS Policy 15, Table II: "ECDH ... Curve P-384", "ECDSA ... Curve P-384").
# P-521 is not in the suite (2026-12-25 validation).
_cnsa_curve(tok) if regex.match(`^(?:SECP384R1|(?:NIST)?P384|ECP384)$`, tok)

# IKE group 20 is the 384-bit random ECP group (IANA registry, see _dh_group above); group 21 (521-bit) is not CNSA.
_cnsa_curve(tok) if _dh_group(tok) == "20"

_cnsa_token(tok) if _cnsa_curve(tok)

# ECDSA / ECDH name the scheme, not the curve: they are in the suite when the row also names a CNSA curve.
_cnsa_ec_scheme(tok) if regex.match(`^(?:ECDSA|ECDHE?|ECPUBLICKEY)$`, tok)

_outside_cnsa(alg) := {tok |
	_recognised(alg)
	toks := regex.find_n(_token_re, _norm(alg), -1)
	some tok in toks
	_token_class(tok) in {"pq", "sym", "hash", "legacy112", "qv"}
	not _cnsa_token(tok)
	not _ec_scheme_on_cnsa_curve(tok, toks)
}

_ec_scheme_on_cnsa_curve(tok, toks) if {
	_cnsa_ec_scheme(tok)
	some other in toks
	_cnsa_curve(other)
}

_findings contains {"control": "data.cnsa_suite_algorithms", "msg": msg} if {
	_nss_profile
	some item in _inv_rows
	_valid_item(item)
	outside := _outside_cnsa(item.algorithm)
	count(outside) > 0
	msg := sprintf(
		"PQC CNSA (CNSS Policy 15): Asset '%s' uses '%s'; %s is in neither CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384, SHA-512, single-tree LMS and XMSS) nor CNSA 1.0 (RSA and DH of 3072 bits or more, ECDH and ECDSA on P-384), or does not state the size, curve or parameter set that would show it is",
		[item.asset, item.algorithm, concat(", ", sort(outside))],
	)
}

_findings contains {"control": "data.cnsa_suite_algorithms", "msg": msg} if {
	_nss_profile
	some item in _inv_rows
	_valid_item(item)
	startswith(_asset_class(item.algorithm), "hybrid")
	msg := sprintf(
		"PQC CNSA 2.0: Asset '%s' uses the hybrid '%s', which is not judged against CNSA 2.0 and is not a pass — NSA's draft-becker-cnsa2-tls-profile-06 §7.2 requires ML-KEM-1024 for key establishment in TLS and §7.2.1 says any algorithm other than ML-KEM-1024 must not be accepted on a CNSA-compliant connection; confirm with NSA guidance that this combination is permitted, or use the CNSA 2.0 algorithm alone",
		[item.asset, item.algorithm],
	)
}

# ── Inventory context, assessment date, deadlines, host evidence (v1.1) ─────

_protocols := {"tls", "ssh", "ike", "x509", "code_signing", "s_mime", "other"}

_criticalities := {"hva", "high", "moderate", "low"}

_row_enums := {"protocol": _protocols, "criticality": _criticalities}

_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": msg} if {
	some i, item in _inv_rows
	is_object(item)
	some field, allowed in _row_enums
	value := object.get(item, field, null)
	value != null
	count({value} & allowed) == 0
	msg := sprintf(
		"PQC Input Contract: evidence invalid — crypto_inventory[%v].%s is %v; it must be one of %s",
		[i, field, value, concat("|", sort(allowed))],
	)
}

_row_types := {"data_lifetime_years": "number", "system": "string", "library": "string", "client_offered_pqc": "boolean"}

_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": msg} if {
	some i, item in _inv_rows
	is_object(item)
	some field, want in _row_types
	value := object.get(item, field, null)
	value != null
	type_name(value) != want
	msg := sprintf(
		"PQC Input Contract: evidence invalid — crypto_inventory[%v].%s is not a %s (got %v)",
		[i, field, want, type_name(value)],
	)
}

_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": msg} if {
	some i, item in _inv_rows
	is_object(item)
	is_number(item.data_lifetime_years)
	item.data_lifetime_years < 0
	msg := sprintf("PQC Input Contract: evidence invalid — crypto_inventory[%v].data_lifetime_years is negative", [i])
}

# Federal only: the EO 14412 dates fall on high-value and high-impact systems, key establishment first.
# A public-key row that does not say what protocol it serves and how critical its system is cannot be
# placed against those dates, so it is reported. Not evaluated under nss, where those dates do not apply.
_findings contains {"control": "data.inventory_context", "msg": msg} if {
	_eo_omb_profile
	some item in _public_key_rows
	missing := [field | some field in ["protocol", "criticality"]; object.get(item, field, null) == null]
	count(missing) > 0
	msg := sprintf(
		"PQC EO 14412 (profile %v): Asset '%s' ('%s') does not state %s — the 2030-12-31 key-establishment and 2031-12-31 signature dates apply to high-value and high-impact systems and were NOT evaluated for this row",
		[input.pqc.profile, item.asset, item.algorithm, concat(" or ", missing)],
	)
}

# The assessment date is supplied with the evidence. The policy does not read the clock.
_date_raw := object.get(input, ["pqc", "assessment_date"], null)

_date_valid if {
	is_string(_date_raw)
	regex.match(`^\d{4}-\d{2}-\d{2}$`, _date_raw)
	time.parse_ns("2006-01-02", _date_raw) > 0
}

_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": msg} if {
	_federal_profile
	_date_raw == null
	msg := "PQC Evidence missing — input.pqc.assessment_date not collected (YYYY-MM-DD): the deadline checks were NOT evaluated"
}

_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": msg} if {
	_date_raw != null
	not _date_valid
	msg := sprintf("PQC Input Contract: evidence invalid — assessment_date %v is not a YYYY-MM-DD date (the deadline checks were NOT evaluated)", [_date_raw])
}

# ISO dates compare as strings. "After 2030" in the sources is the day after 2030-12-31.
_after(deadline) if {
	_date_valid
	_date_raw > deadline
}

_critical(item) if item.criticality in {"hva", "high"}

# NIST IR 8547 Tables 2 and 4: quantum-vulnerable public-key algorithms are disallowed after 2035. A plan
# no longer clears the row.
_findings contains {"control": "data.deadline_passed", "msg": msg} if {
	_after("2035-12-31")
	some item in _valid_rows
	_is_vulnerable(item.algorithm)
	msg := sprintf(
		"PQC NIST IR 8547: Asset '%s' still uses quantum-vulnerable algorithm '%s' on %s; these algorithms are disallowed after 2035 and a migration plan does not clear it",
		[item.asset, item.algorithm, _date_raw],
	)
}

# IR 8547 §4.1.3: 112-bit hashes are disallowed from 2030.
_findings contains {"control": "data.deadline_passed", "msg": msg} if {
	_after("2030-12-31")
	some item in _valid_rows
	_has_class(item.algorithm, "legacy112")
	msg := sprintf(
		"PQC NIST IR 8547 §4.1.3: Asset '%s' still uses the 112-bit-security hash '%s' on %s; it is disallowed after 2030 and a migration plan does not clear it",
		[item.asset, item.algorithm, _date_raw],
	)
}

# EO 14412 / OMB M-26-15: high-value and high-impact systems, key establishment by 2030-12-31 and digital
# signatures by 2031-12-31. Profile federal only.
_federal_deadline := {"key_establishment": "2030-12-31", "signature": "2031-12-31"}

_findings contains {"control": "data.deadline_passed", "msg": msg} if {
	_eo_omb_profile
	some item in _valid_rows
	_is_vulnerable(item.algorithm)
	_critical(item)
	deadline := _federal_deadline[item.usage]
	_after(deadline)
	msg := sprintf(
		"PQC EO 14412 (profile %v): Asset '%s' on a %s system still uses quantum-vulnerable '%s' for %s on %s, after the %s date; a migration plan does not clear it",
		[input.pqc.profile, item.asset, item.criticality, item.algorithm, item.usage, _date_raw, deadline],
	)
}

# CNSSP 15 as reported in the NSA CNSA 2.0 FAQ Ver. 2.2: CNSA 2.0 algorithms mandated for use by 2031-12-31.
# A generic outer bound for every nss row (2026-12-25 validation): NSA's CNSA 2.0 timeline sets earlier exclusive-use
# dates by category (software and firmware signing, traditional networking equipment: 2030) and later ones (web
# browsers and servers, cloud services, operating systems: 2033). Those are not modelled: a row carries no category.
_findings contains {"control": "data.deadline_passed", "msg": msg} if {
	_nss_profile
	_after("2031-12-31")
	some item in _valid_rows
	_is_vulnerable(item.algorithm)
	msg := sprintf(
		"PQC CNSA 2.0 (CNSSP 15): Asset '%s' still uses the classical algorithm '%s' on %s; CNSA 2.0 algorithms are mandated for use by 2031-12-31",
		[item.asset, item.algorithm, _date_raw],
	)
}

_deadline_table := [
	{"date": "2027-01-01", "applies_to": "nss", "what": "CNSA 2.0 algorithms required in all new NSS acquisitions (attested: nss.acquisitions_require_cnsa)"},
	{"date": "2030-01-02", "applies_to": "federal", "what": "TLS 1.3 or a successor on every endpoint (attested: federal.tls_1_3_supported)"},
	{"date": "2030-12-31", "applies_to": "federal", "what": "post-quantum key establishment on high-value and high-impact systems"},
	{"date": "2030-12-31", "applies_to": "all", "what": "112-bit-security hashes disallowed; quantum-vulnerable public-key algorithms deprecated"},
	{"date": "2031-12-31", "applies_to": "federal", "what": "post-quantum digital signatures on high-value and high-impact systems"},
	{"date": "2031-12-31", "applies_to": "nss", "what": "CNSA 2.0 algorithms mandated for use"},
	{"date": "2035-12-31", "applies_to": "all", "what": "quantum-vulnerable public-key algorithms disallowed"},
]

_deadline_applies(d) if d.applies_to == "all"

# The EO 14412 / OMB M-26-15 dates are listed for profile federal only.
_deadline_applies(d) if {
	d.applies_to == "federal"
	_eo_omb_profile
}

_deadline_applies(d) if {
	d.applies_to == "nss"
	_nss_profile
}

_deadline_status(d) := "not evaluated" if {
	not _date_valid
} else := "passed" if {
	_date_raw > d.date
} else := "ahead"

_days_remaining(d) := "not evaluated" if {
	not _date_valid
} else := round((time.parse_ns("2006-01-02", d.date) - time.parse_ns("2006-01-02", _date_raw)) / 86400000000000)

_deadlines := [object.union(d, {"status": _deadline_status(d), "days_remaining": _days_remaining(d)}) |
	some d in _deadline_table
	_deadline_applies(d)
]

default _assessment_date := "not supplied"

_assessment_date := _date_raw if _date_valid

# Harvest-now-decrypt-later order for the rows still to migrate. Key establishment comes first because
# traffic recorded today can be decrypted later; a signature cannot be forged backwards in time.
#   1  key establishment on a high-value or high-impact system, or protecting data that must stay
#      confidential past 2030-12-31 (assessment year + data_lifetime_years > 2030)
#   2  any other key establishment
#   3  signatures and everything else
_long_lived(item) if {
	_date_valid
	is_number(item.data_lifetime_years)
	to_number(substring(_date_raw, 0, 4)) + item.data_lifetime_years > 2030
}

_priority(item) := 1 if {
	_is_vulnerable(item.algorithm)
	item.usage == "key_establishment"
	_critical(item)
} else := 1 if {
	_is_vulnerable(item.algorithm)
	item.usage == "key_establishment"
	_long_lived(item)
} else := 2 if {
	_is_vulnerable(item.algorithm)
	item.usage == "key_establishment"
} else := 3 if {
	_is_vulnerable(item.algorithm)
} else := "not applicable"

_priority_assets(tier) := sort([item.asset | some item in _valid_rows; _priority(item) == tier])

_migration_priority := {
	"tier_1_key_establishment_critical_or_long_lived": count(_priority_assets(1)),
	"tier_2_key_establishment": count(_priority_assets(2)),
	"tier_3_signature_and_other": count(_priority_assets(3)),
	"tier_1_assets": _priority_assets(1),
}

# Measured TLS key establishment: rows the collector filed with protocol "tls". Under federal a
# classical result from a probe that offered a post-quantum group is evidence against the endpoint,
# whatever federal.tls_endpoints_support_pqc_kem attests. (Under nss the same row is already a
# data.cnsa_suite_algorithms finding unless it is in a CNSA suite.)
_tls_rows := [item | some item in _valid_rows; item.protocol == "tls"; item.usage == "key_establishment"]

_findings contains {"control": "federal.tls_endpoints_support_pqc_kem", "msg": msg} if {
	_eo_omb_profile
	some item in _tls_rows
	_is_vulnerable(item.algorithm)
	item.client_offered_pqc == true
	msg := sprintf(
		"PQC OMB M-26-15 Appendix A §7: measured — TLS endpoint '%s' negotiated the classical group '%s' with a client that offered a post-quantum group",
		[item.asset, item.algorithm],
	)
}

_tls_measured := {
	"endpoints": count(_tls_rows),
	"post_quantum_or_hybrid": count([item | some item in _tls_rows; _is_pqc(item.algorithm)]),
	"quantum_vulnerable": count([item | some item in _tls_rows; _is_vulnerable(item.algorithm)]),
}

# Host evidence. RHEL 10.1 and later enable post-quantum algorithms in every predefined system-wide
# cryptographic policy; the NO-PQ subpolicy switches them off (Red Hat Enterprise Linux 10, Security
# hardening, "Using system-wide cryptographic policies"). A host that has opted out is a finding.
_host := object.get(input, ["pqc", "host"], {})

_host_supplied if object.get(input, ["pqc", "host"], null) != null

_findings contains {"control": "host.pqc_not_disabled", "msg": msg} if {
	_host_supplied
	not is_string(object.get(_host, "crypto_policy", null))
	msg := "PQC Evidence missing — input.pqc.host.crypto_policy not collected (whether post-quantum algorithms are switched off on this host was NOT evaluated)"
}

_host_types := {"crypto_policy": "string", "pqc_capable": "boolean", "openssl_version": "string"}

_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": msg} if {
	is_object(_host)
	some field, want in _host_types
	value := object.get(_host, field, null)
	value != null
	type_name(value) != want
	msg := sprintf("PQC Input Contract: evidence invalid — host.%s is not a %s (got %v)", [field, want, type_name(value)])
}

_findings contains {"control": "data.input_contract_and_inventory_evidence", "msg": "PQC Input Contract: evidence invalid — host must be an object"} if {
	not is_object(_host)
}

_findings contains {"control": "host.pqc_not_disabled", "msg": msg} if {
	is_string(_host.crypto_policy)
	"NO-PQ" in {upper(trim_space(part)) | some part in split(_host.crypto_policy, ":")}
	msg := sprintf(
		"PQC host evidence: the system-wide cryptographic policy is '%s' — the NO-PQ subpolicy switches post-quantum algorithms off on this host",
		[_host.crypto_policy],
	)
}

_host_report := {
	"crypto_policy": object.get(_host, "crypto_policy", "not collected"),
	"pqc_capable": object.get(_host, "pqc_capable", "not collected"),
	"openssl_version": object.get(_host, "openssl_version", "not collected"),
} if {
	is_object(_host)
} else := {"crypto_policy": "not collected", "pqc_capable": "not collected", "openssl_version": "not collected"}

# ── Shielded components (2026-12-26) ───────────────────────────────────────────
#
# A component that cannot change (a legacy appliance, an embedded controller) can be shielded: a PQC-capable
# gateway in front of it terminates hybrid TLS, and the leg from the gateway to the component keeps the
# component's own classical key exchange. The collector names the shield beside each row it covers
# (shielded_by, shield_status, shield_expires, shield_owner) and sends the shield records as
# input.pqc.shielded_components; it never changes the row's algorithm or its pqc_migration_planned.
#
# A shield is a time-bound exception, never a migration and never a pass:
#   - it clears no finding: every control reads the row as the quantum-vulnerable row it is;
#   - the row's migration_state is shielded_exception (not migrated, not hybrid_deployed, not planned), so it is
#     never in percent_migrated and migration_complete stays false;
#   - control data.shielded_exception, in scope only when shield input is supplied, has one finding per
#     shielded quantum-vulnerable row, so it is never a pass while a component sits behind a shield. Status
#     fail, the library's reading of an accepted, dated exception: like a POA&M item (cisa_ssdaf: "A POA&M does
#     not make the report compliant") or a TX-RAMP provisional status (a finding, never a pass), the requirement
#     is still not met by the component; the finding says it is an exception and until when.
# The exception holds only with an owner and an expiry, and the expiry is checked here against assessment_date:
# shield_status alone is not trusted. Active through the expiry date (the collector's rule). A missing owner, a
# missing or unparseable expiry, a missing assessment date, a past expiry, a shield_status of "expired", and a row
# with no matching record each stop the shield being accepted, and the finding says why.

_shield_fields := ["shielded_by", "shield_status", "shield_expires", "shield_owner"]

_shielded_row(item) if {
	is_object(item)
	some f in _shield_fields
	object.get(item, f, null) != null
}

_shield_records_raw := object.get(input, ["pqc", "shielded_components"], null)

_shield_supplied if _shield_records_raw != null

_shield_supplied if {
	some item in _inv_rows
	_shielded_row(item)
}

default _shield_records := []

_shield_records := _shield_records_raw if is_array(_shield_records_raw)

_text(x) if {
	is_string(x)
	trim_space(x) != ""
}

_iso_date(x) if {
	is_string(x)
	regex.match(`^\d{4}-\d{2}-\d{2}$`, x)
	time.parse_ns("2006-01-02", x) > 0
}

_record_for(by) := [rec |
	some rec in _shield_records
	is_object(rec)
	rec.shielded_by == by
]

# Why a row's shield is not accepted as an exception, before its expiry is compared.
_shield_problem_text := {
	"1_by": "shielded_by is missing or empty",
	"2_owner": "it has no owner (shield_owner)",
	"3_expires": "it has no expiry date (shield_expires must be YYYY-MM-DD)",
	"4_status": "shield_status is not active or expired",
	"5_record": "no input.pqc.shielded_components record names its shielded_by",
	"6_agrees": "its shield_expires or shield_owner differs from the record that names its shielded_by",
}

_shield_problems(item) := [_shield_problem_text[c] |
	some c in sort(object.keys(_shield_problem_text))
	_shield_bad(item, c)
]

_shield_bad(item, "1_by") if not _text(object.get(item, "shielded_by", null))

_shield_bad(item, "2_owner") if not _text(object.get(item, "shield_owner", null))

_shield_bad(item, "3_expires") if not _iso_date(object.get(item, "shield_expires", null))

_shield_bad(item, "4_status") if not object.get(item, "shield_status", null) in {"active", "expired"}

_shield_bad(item, "5_record") if _no_record(item)

_shield_bad(item, "6_agrees") if {
	by := object.get(item, "shielded_by", null)
	_text(by)
	recs := _record_for(by)
	count(recs) > 0
	not _record_agrees(item, recs)
}

_record_agrees(item, recs) if {
	some rec in recs
	object.get(rec, "expires", null) == object.get(item, "shield_expires", null)
	object.get(rec, "owner", null) == object.get(item, "shield_owner", null)
}

_no_record(item) if {
	by := object.get(item, "shielded_by", null)
	_text(by)
	count(_record_for(by)) == 0
}

_shield_state(item) := "not_accepted" if {
	count(_shield_problems(item)) > 0
} else := "not_checked" if {
	not _date_valid
} else := "expired" if {
	item.shield_expires < _date_raw
} else := "expired" if {
	item.shield_status == "expired"
} else := "active"

_shielded_vulnerable := [item |
	some item in _valid_rows
	_shielded_row(item)
	_is_vulnerable(item.algorithm)
]

_findings contains {"control": "data.shielded_exception", "msg": msg} if {
	some item in _shielded_vulnerable
	_shield_state(item) == "active"
	msg := sprintf(
		"PQC shielded component (time-bound exception, not a migration): Asset '%s' still uses quantum-vulnerable '%s' for %s; the PQC-capable gateway %s terminates hybrid TLS in front of it until %s (owner: %s). The component itself is not migrated and is not a pass: migrate or replace it before the exception expires",
		[item.asset, item.algorithm, item.usage, item.shielded_by, item.shield_expires, item.shield_owner],
	)
}

_findings contains {"control": "data.shielded_exception", "msg": msg} if {
	some item in _shielded_vulnerable
	_shield_state(item) == "expired"
	msg := sprintf(
		"PQC shielded component: the exception for asset '%s' ('%s', behind %s) expired on %s (assessment date %s, collector status %v) — it is no longer an accepted exception: migrate or replace the component, or renew the exception with a new expiry",
		[item.asset, item.algorithm, item.shielded_by, item.shield_expires, _date_raw, item.shield_status],
	)
}

_findings contains {"control": "data.shielded_exception", "msg": msg} if {
	some item in _shielded_vulnerable
	_shield_state(item) == "not_accepted"
	msg := sprintf(
		"PQC shielded component: the shield on asset '%s' ('%s') is not accepted as an exception — %s",
		[item.asset, item.algorithm, concat("; ", _shield_problems(item))],
	)
}

_findings contains {"control": "data.shielded_exception", "msg": msg} if {
	some item in _shielded_vulnerable
	_shield_state(item) == "not_checked"
	msg := sprintf(
		"PQC Evidence missing — input.pqc.assessment_date not collected (YYYY-MM-DD): the expiry of the shield on asset '%s' ('%s', behind %s) cannot be checked, so it is not accepted as an exception",
		[item.asset, item.algorithm, item.shielded_by],
	)
}

# A public-key row that names a shield but whose own algorithm is post-quantum or hybrid contradicts the shield
# (a shield exists because the component cannot do post-quantum; its record says component_pqc false). It is not
# credited as migrated: its migration_state is shielded_exception and it is not in the post-quantum counts.
_shielded_pq_row(item) if {
	_shielded_row(item)
	_asset_class(item.algorithm) in _pq_family_classes
}

_findings contains {"control": "data.shielded_exception", "msg": msg} if {
	some item in _valid_rows
	_shielded_pq_row(item)
	msg := sprintf(
		"PQC shielded component: asset '%s' names the shield %v, but its own algorithm '%s' is %s — a shield is for a component that cannot do post-quantum (its record says component_pqc false), so the row contradicts it and is not credited as migrated; correct the row or remove the shield",
		[item.asset, object.get(item, "shielded_by", "not stated"), item.algorithm, _asset_class(item.algorithm)],
	)
}

# The records themselves. A record is what the gateway published: it must name the component, the gateway
# listener, an owner and an expiry, must say the component is not PQC (component_pqc false: a shield never makes
# the component PQC), must agree with the rows on how many it covers, and must cover at least one row.
_findings contains {"control": "data.shielded_exception", "msg": "PQC Input Contract: evidence invalid — shielded_components must be an array of shield records"} if {
	_shield_records_raw != null
	not is_array(_shield_records_raw)
}

_record_problem_text := {
	"1_component": "component is missing or empty",
	"2_by": "shielded_by is missing or empty",
	"3_owner": "it has no owner",
	"4_expires": "it has no expiry date (expires must be YYYY-MM-DD)",
	"5_status": "status is not active or expired",
	"6_component_pqc": "component_pqc is not false (a shield never makes the component PQC)",
	"7_matched_rows": "matched_rows is not a whole number",
}

_record_problems(rec) := ["the record is not an object"] if {
	not is_object(rec)
} else := [_record_problem_text[c] |
	some c in sort(object.keys(_record_problem_text))
	_record_bad(rec, c)
]

_record_bad(rec, "1_component") if not _text(object.get(rec, "component", null))

_record_bad(rec, "2_by") if not _text(object.get(rec, "shielded_by", null))

_record_bad(rec, "3_owner") if not _text(object.get(rec, "owner", null))

_record_bad(rec, "4_expires") if not _iso_date(object.get(rec, "expires", null))

_record_bad(rec, "5_status") if not object.get(rec, "status", null) in {"active", "expired"}

_record_bad(rec, "6_component_pqc") if object.get(rec, "component_pqc", null) != false

_record_bad(rec, "7_matched_rows") if not _count_ok(object.get(rec, "matched_rows", null))

_count_ok(n) if {
	is_number(n)
	n >= 0
	n == floor(n)
}

_findings contains {"control": "data.shielded_exception", "msg": msg} if {
	some i, rec in _shield_records
	problems := _record_problems(rec)
	count(problems) > 0
	msg := sprintf("PQC Input Contract: evidence invalid — shielded_components[%v]: %s", [i, concat("; ", problems)])
}

_rows_shielded_by(by) := count([item | some item in _inv_rows; is_object(item); object.get(item, "shielded_by", null) == by])

_findings contains {"control": "data.shielded_exception", "msg": msg} if {
	some i, rec in _shield_records
	count(_record_problems(rec)) == 0
	n := _rows_shielded_by(rec.shielded_by)
	not n == rec.matched_rows
	msg := sprintf(
		"PQC Input Contract: evidence invalid — shielded_components[%v] (%s) says it covers %v rows; crypto_inventory has %v rows shielded by it",
		[i, rec.shielded_by, rec.matched_rows, n],
	)
}

_findings contains {"control": "data.shielded_exception", "msg": msg} if {
	some i, rec in _shield_records
	count(_record_problems(rec)) == 0
	_rows_shielded_by(rec.shielded_by) == 0
	msg := sprintf(
		"PQC shielded component: shielded_components[%v] (%s, component %s) covers no row of crypto_inventory — the shield protects nothing that was assessed; correct its assets or remove it",
		[i, rec.shielded_by, rec.component],
	)
}

# The record's own status is the collector's; the policy recomputes it and reports a disagreement.
_findings contains {"control": "data.shielded_exception", "msg": msg} if {
	_date_valid
	some i, rec in _shield_records
	count(_record_problems(rec)) == 0
	computed := _computed_status(rec.expires)
	not rec.status == computed
	msg := sprintf(
		"PQC Input Contract: evidence invalid — shielded_components[%v] (%s) says %s, but its expiry %s against the assessment date %s makes it %s",
		[i, rec.shielded_by, rec.status, rec.expires, _date_raw, computed],
	)
}

_computed_status(expires) := "expired" if expires < _date_raw

else := "active"

_shield_report_row(item) := {
	"asset": item.asset,
	"algorithm": item.algorithm,
	"shielded_by": object.get(item, "shielded_by", "not stated"),
	"owner": object.get(item, "shield_owner", "not stated"),
	"expires": object.get(item, "shield_expires", "not stated"),
	"state": _shield_state(item),
}

_shield_summary := {
	"rows": count(_shielded_vulnerable),
	"active": count([i | some i in _shielded_vulnerable; _shield_state(i) == "active"]),
	"expired": count([i | some i in _shielded_vulnerable; _shield_state(i) == "expired"]),
	"not_accepted": count([i | some i in _shielded_vulnerable; _shield_state(i) in {"not_accepted", "not_checked"}]),
	"records": count(_shield_records),
	"post_quantum_rows_named_shielded": count([i | some i in _valid_rows; _shielded_pq_row(i)]),
	"exceptions": [_shield_report_row(item) | some item in _shielded_vulnerable],
}

# ── Cryptographic libraries from SBOMs (2026-12-26) ──────────────────────────
#
# Cryptography built into an application's own libraries (a bundled OpenSSL, Bouncy Castle, the Go standard
# library, rustls) is read by the collector from the application's software bill of materials and sent as
# input.pqc.library_inventory, one record per library:
#   {asset, library, component, sbom, basis: non-empty strings; version, ecosystem: strings (may be empty);
#    pqc_capable: "capable" | "not_capable" | "unknown"; optional pqc_bound_version, purl: strings;
#    optional pqc_migration_planned: bool (must be the boolean true to count)}
# "capable" means the release makes a NIST-approved post-quantum algorithm (ML-KEM, ML-DSA, SLH-DSA) available to
# applications, as the collector's library table states with its source; it does not say a build enables it.
# When an SBOM source is set for a host, the collector adds "libraries" to input.system_info.required_sections.
#
# Control data.library_pqc_capability, in scope only when library_inventory is supplied or required:
#   - a not_capable library with no recorded migration plan is a finding (fail);
#   - an unknown library with no plan is reported as evidence missing: the SBOM cannot show whether this build
#     provides a post-quantum algorithm, so it is counted apart and never as capable (fail-closed, as an
#     unrecognised algorithm is); the control is then evidence_missing, not pass;
#   - libraries required and library_inventory absent is evidence missing, decisive like any other section the
#     collector did not deliver; a list that is not an array, and a malformed record, are findings, never skipped.
# agility.library_inventory_maintained (not attested) is met by a complete, current library inventory: the section
# was required, the list is an array with no malformed record, and assessment_date is a valid date. "Current" is
# what the policy can see: the inventory came with this dated assessment. The SBOM's own date does not reach the
# policy; the collector refuses one older than its limit (pqc_sbom_max_age_days, default 90).

_lib_raw := object.get(input, ["pqc", "library_inventory"], null)

default _lib_rows := []

_lib_rows := _lib_raw if is_array(_lib_raw)

_libraries_required if {
	sections := object.get(input, ["system_info", "required_sections"], null)
	is_array(sections)
	"libraries" in sections
}

_lib_supplied if _lib_raw != null

_lib_supplied if _libraries_required

_lib_capabilities := {"capable", "not_capable", "unknown"}

_lib_problem_text := {
	"1_object": "the record is not an object",
	"2_text": "asset, library, component, sbom and basis must be non-empty strings",
	"3_string": "version and ecosystem must be strings",
	"4_capable": "pqc_capable must be capable, not_capable or unknown",
	"5_optional": "pqc_bound_version and purl, when present, must be strings",
	"6_planned": "pqc_migration_planned, when present, must be a boolean",
}

_lib_problems(rec) := [_lib_problem_text[c] |
	some c in sort(object.keys(_lib_problem_text))
	_lib_bad(rec, c)
]

_lib_bad(rec, "1_object") if not is_object(rec)

_lib_bad(rec, "2_text") if {
	is_object(rec)
	some f in ["asset", "library", "component", "sbom", "basis"]
	not _text(object.get(rec, f, null))
}

_lib_bad(rec, "3_string") if {
	is_object(rec)
	some f in ["version", "ecosystem"]
	not is_string(object.get(rec, f, null))
}

_lib_bad(rec, "4_capable") if {
	is_object(rec)
	not object.get(rec, "pqc_capable", null) in _lib_capabilities
}

_lib_bad(rec, "5_optional") if {
	is_object(rec)
	some f in ["pqc_bound_version", "purl"]
	v := object.get(rec, f, null)
	v != null
	not is_string(v)
}

_lib_bad(rec, "6_planned") if {
	is_object(rec)
	v := object.get(rec, "pqc_migration_planned", null)
	v != null
	not is_boolean(v)
}

_lib_valid := [rec | some rec in _lib_rows; count(_lib_problems(rec)) == 0]

_lib_planned(rec) if rec.pqc_migration_planned == true

_lib_version(rec) := rec.version if rec.version != ""

else := "unversioned"

_lib_state(rec) := "capable" if {
	rec.pqc_capable == "capable"
} else := "not_capable_planned" if {
	rec.pqc_capable == "not_capable"
	_lib_planned(rec)
} else := "not_capable_not_planned" if {
	rec.pqc_capable == "not_capable"
} else := "unknown_planned" if {
	_lib_planned(rec)
} else := "unknown"

_findings contains {"control": "data.library_pqc_capability", "msg": msg} if {
	_libraries_required
	_lib_raw == null
	msg := "PQC Evidence missing — input.pqc.library_inventory not collected: system_info.required_sections names libraries (an SBOM source is set for this host), so the cryptographic libraries were NOT assessed"
}

_findings contains {"control": "data.library_pqc_capability", "msg": "PQC Input Contract: evidence invalid — library_inventory must be an array of library records (the cryptographic libraries were NOT assessed)"} if {
	_lib_raw != null
	not is_array(_lib_raw)
}

_findings contains {"control": "data.library_pqc_capability", "msg": msg} if {
	some i, rec in _lib_rows
	problems := _lib_problems(rec)
	count(problems) > 0
	msg := sprintf("PQC Input Contract: evidence invalid — library_inventory[%v]: %s", [i, concat("; ", problems)])
}

_findings contains {"control": "data.library_pqc_capability", "msg": msg} if {
	some rec in _lib_valid
	_lib_state(rec) == "not_capable_not_planned"
	msg := sprintf(
		"PQC cryptographic library: '%s' (%s %s, from SBOM %s) has no NIST-approved post-quantum algorithm in this release (%s; bound %s) and no migration is planned — upgrade or replace it, or record the plan (pqc_migration_planned)",
		[rec.asset, rec.library, _lib_version(rec), rec.sbom, rec.basis, object.get(rec, "pqc_bound_version", "not stated")],
	)
}

_findings contains {"control": "data.library_pqc_capability", "msg": msg} if {
	some rec in _lib_valid
	_lib_state(rec) == "unknown"
	msg := sprintf(
		"PQC Evidence missing — the post-quantum capability of cryptographic library '%s' (%s %s, from SBOM %s, basis %s) is unknown: the SBOM cannot show whether this build provides a NIST-approved post-quantum algorithm, so it is not counted as capable — establish it or record a migration plan (pqc_migration_planned)",
		[rec.asset, rec.library, _lib_version(rec), rec.sbom, rec.basis],
	)
}

_library_inventory_complete if {
	_libraries_required
	is_array(_lib_raw)
	count(_lib_valid) == count(_lib_raw)
	_date_valid
}

_library_inventory_evidence if {
	is_object(input)
	object.get(input, ["pqc", "agility", "library_inventory_maintained"], null) == null
	_library_inventory_complete
}

_lib_count(state) := count([rec | some rec in _lib_valid; _lib_state(rec) == state])

_library_summary := {
	"supplied": _lib_given,
	"required": _lib_required_flag,
	"complete_and_current": _lib_complete_flag,
	"total": count(_lib_rows),
	"malformed": count(_lib_rows) - count(_lib_valid),
	"capable": _lib_count("capable"),
	"not_capable": _lib_count("not_capable_planned") + _lib_count("not_capable_not_planned"),
	"not_capable_not_planned": _lib_count("not_capable_not_planned"),
	"unknown": _lib_count("unknown") + _lib_count("unknown_planned"),
	"unknown_not_planned": _lib_count("unknown"),
	"rows": [{
		"asset": rec.asset,
		"library": rec.library,
		"version": rec.version,
		"pqc_capable": rec.pqc_capable,
		"pqc_bound_version": object.get(rec, "pqc_bound_version", "not stated"),
		"basis": rec.basis,
		"state": _lib_state(rec),
	} |
		some rec in _lib_valid
	],
}

default _lib_given := false

_lib_given if _lib_raw != null

default _lib_required_flag := false

_lib_required_flag if _libraries_required

default _lib_complete_flag := false

_lib_complete_flag if _library_inventory_complete

# ── Report ───────────────────────────────────────────────────────────────────

# Inventory posture summary — how much of the supplied crypto inventory is
# already PQC vs vulnerable (informational, independent of violations).
# Guarded on is_array so a scalar here can never publish e.g. a string
# length as an asset count.
default _inventory_total := 0

_inventory_total := count(inv) if {
	inv := input.pqc.crypto_inventory
	is_array(inv)
}

# Posture counts consider only well-formed rows — a malformed row (flagged
# above) must not be counted as PQC-protected. inventory_assets_pqc counts
# rows protected by a NIST-approved post-quantum algorithm, alone
# (inventory_assets_post_quantum) or in a hybrid (inventory_assets_hybrid);
# the header says what every count holds.
_valid_rows := [item |
	some item in _inv_rows
	_valid_item(item)
]

# A row that names a shield is never credited as post-quantum (see "Shielded components").
_pqc_assets := [item | some item in _valid_rows; _is_pqc(item.algorithm); not _shielded_row(item)]

_vulnerable_assets := [item | some item in _valid_rows; _is_vulnerable(item.algorithm)]

_count_class(cls) := count([item | some item in _valid_rows; _asset_class(item.algorithm) == cls])

_count_token_class(cls) := count([item | some item in _valid_rows; _has_class(item.algorithm, cls)])

_inventory_classification := [object.union(
	{
		"asset": item.asset,
		"algorithm": item.algorithm,
		"class": _asset_class(item.algorithm),
		"not_nist_approved": _not_nist_approved_flag(item.algorithm),
		"public_key_bits": _public_key_bits(item.algorithm),
		"migration_state": _migration_state(item),
		"migration_priority": _priority(item),
	},
	_classification_shield(item),
) |
	some item in _valid_rows
]

# A row that names a shield carries it, with the state the policy gave it; other rows are unchanged.
_classification_shield(item) := {"shield": object.remove(_shield_report_row(item), ["asset", "algorithm"])} if {
	_shielded_row(item)
} else := object.union({}, {})

# ── Migration progress — derived from the classified rows ───────────────────
#
# `compliant` says the inventory is permitted today; these say how much of it
# has moved. A row counts as migrated only when its post-quantum part is
# NIST-approved; a pre-standard, pending or non-NIST post-quantum row is
# counted on its own so it is neither hidden nor credited.
_pq_family_classes := {
	"post_quantum", "hybrid", "post_quantum_not_nist_approved", "hybrid_not_nist_approved",
	"hybrid_non_nist", "post_quantum_non_nist",
}

_pq_not_approved_classes := {
	"post_quantum_not_nist_approved", "hybrid_not_nist_approved",
	"hybrid_non_nist", "post_quantum_non_nist",
}

_migration_state(item) := "unrecognised" if {
	_asset_class(item.algorithm) == "unrecognised"
} else := "shielded_exception" if {
	_shielded_pq_row(item)
} else := "post_quantum_not_nist_approved" if {
	_asset_class(item.algorithm) in _pq_family_classes
	_not_nist_approved(item.algorithm)
} else := "post_quantum_not_nist_approved" if {
	_asset_class(item.algorithm) in _pq_not_approved_classes
} else := "migrated" if {
	_asset_class(item.algorithm) == "post_quantum"
} else := "hybrid_deployed" if {
	_asset_class(item.algorithm) == "hybrid"
} else := "shielded_exception" if {
	_is_vulnerable(item.algorithm)
	_shielded_row(item)
	_shield_state(item) == "active"
} else := "planned" if {
	_is_vulnerable(item.algorithm)
	item.pqc_migration_planned == true
} else := "not_planned" if {
	_is_vulnerable(item.algorithm)
} else := "not_applicable"

_public_key_states := {"migrated", "hybrid_deployed", "post_quantum_not_nist_approved", "shielded_exception", "planned", "not_planned"}

_public_key_rows := [item | some item in _valid_rows; _migration_state(item) in _public_key_states]

_progress(rows) := object.union(_progress_base(rows), _progress_shield(rows))

# shielded_exception is a bucket of its own only when shield input is supplied, so a report without it keeps the
# keys it always had; the buckets add up to public_key_assets either way.
_progress_shield(rows) := {"shielded_exception": _n(rows, "shielded_exception")} if {
	_shield_supplied
} else := object.union({}, {})

_progress_base(rows) := {
	"public_key_assets": count(rows),
	"migrated": _n(rows, "migrated"),
	"hybrid_deployed": _n(rows, "hybrid_deployed"),
	"post_quantum_not_nist_approved": _n(rows, "post_quantum_not_nist_approved"),
	"planned": _n(rows, "planned"),
	"not_planned": _n(rows, "not_planned"),
	"percent_migrated": _percent(_n(rows, "migrated") + _n(rows, "hybrid_deployed"), count(rows)),
	"percent_post_quantum": _percent(_n(rows, "migrated"), count(rows)),
	"percent_hybrid": _percent(_n(rows, "hybrid_deployed"), count(rows)),
}

_n(rows, state) := count([item | some item in rows; _migration_state(item) == state])

# One decimal place; "not applicable" when there is no public-key row to measure.
_percent(_, total) := "not applicable" if total == 0

_percent(part, total) := round((part * 1000) / total) / 10 if total > 0

_usage_bucket(item) := item.usage if {
	item.usage in {"key_establishment", "signature"}
} else := "other"

_migration_progress := object.union(
	_progress(_public_key_rows),
	{"by_usage": {bucket: _progress([item | some item in _public_key_rows; _usage_bucket(item) == bucket]) |
		some bucket in {"key_establishment", "signature", "other"}
	}},
)

default _migration_complete := false

_migration_complete if {
	not _inventory_unusable
	count(_valid_rows) == count(_inv_rows)
	count(_vulnerable_assets) == 0
	_count_class("unrecognised") == 0
	_n(_valid_rows, "post_quantum_not_nist_approved") == 0
	_n(_valid_rows, "shielded_exception") == 0
}

default _readiness_state := "not_compliant"

_readiness_state := "migrated" if {
	compliant
	_migration_complete
}

_readiness_state := "in_transition" if {
	compliant
	not _migration_complete
}

_not_nist_approved_flag(alg) if _not_nist_approved(alg)

else := false

default _profile := "not stated"

_profile := _profile_raw if _profile_raw != null

# Controls evaluated for the active profile. general: 7 attested booleans +
# 7 data-driven controls = 14; federal: + 5 federal booleans, the
# inventory-context control and the NIST-approved-only control = 21; nss:
# the general 14 + the NIST-approved-only control + 4 CNSA booleans + the
# CNSA suite algorithm control = 20 (the six EO 14412 / OMB M-26-15 controls
# are not evaluated for a national security system). One more in any
# profile when host evidence is supplied.
_base_controls := {
	"inventory.complete", "inventory.refreshed_within_year",
	"inventory.hndl_data_identified", "inventory.migration_plan_exists",
	"agility.algorithms_replaceable", "agility.library_inventory_maintained",
	"agility.vendor_roadmaps_tracked",
	"data.input_contract_and_inventory_evidence", "data.unrecognised_algorithm",
	"data.quantum_vulnerable_migration", "data.undersized_public_key",
	"data.legacy_112_bit_hash", "data.disallowed_symmetric_or_hash",
	"data.deadline_passed",
}

_eo_omb_control_ids := {
	"federal.key_establishment_migration_on_track", "federal.signature_migration_on_track",
	"federal.tls_endpoints_support_pqc_kem", "federal.contractor_fips_pqc_required",
	"federal.tls_1_3_supported", "data.inventory_context",
}

_federal_control_ids := {"data.nist_approved_only"}

_nss_control_ids := {
	"nss.sw_fw_signing_cnsa", "nss.acquisitions_require_cnsa",
	"nss.network_equipment_on_track", "nss.symmetric_cnsa_compliant",
	"data.cnsa_suite_algorithms",
}

default _federal_set := set()

_federal_set := _federal_control_ids if _federal_profile

default _eo_omb_set := set()

_eo_omb_set := _eo_omb_control_ids if _eo_omb_profile

default _nss_set := set()

_nss_set := _nss_control_ids if _nss_profile

# The host control is in scope only when host evidence was supplied (an inventory from a CBOM or from many
# hosts carries none); when it is supplied, a missing crypto_policy is a finding.
default _host_set := set()

_host_set := {"host.pqc_not_disabled"} if _host_supplied

# The shield control is in scope only when shield input is supplied (rows that name a shield, or records).
default _shield_set := set()

_shield_set := {"data.shielded_exception"} if _shield_supplied

# The library control is in scope only when library_inventory is supplied or required.
default _library_set := set()

_library_set := {"data.library_pqc_capability"} if _lib_supplied

_controls := (((((_base_controls | _federal_set) | _eo_omb_set) | _nss_set) | _host_set) | _shield_set) | _library_set

_controls_evaluated := count(_controls)

# Without a usable inventory no data-driven control was evaluated, so every
# one of them counts as failed (not met), not only the evidence control.
_inventory_unusable if _inv_raw == null

_inventory_unusable if not is_array(_inv_raw)

_inventory_unusable if _inv_raw == []

# With no input document at all every rule that reads `input` is undefined and raises no finding, so nothing would
# be counted as failed. No document is no evidence: every control is failed.
default _input_supplied := false

_input_supplied if is_object(input)

_failed_control_ids := _controls if not _input_supplied

_failed_control_ids := {f.control | some f in _findings} | {c |
	_inventory_unusable
	some c in _controls
	startswith(c, "data.")
} if _input_supplied

# A report that is not compliant has at least one failed control (an input-contract finding that cites no
# evaluated control still counts); passed + failed = total_controls, and passed is 0 on empty input.
_failed_at_least := 0 if {
	compliant
} else := 1

_failed_controls := min([max([_controls_evaluated, 1]), max([count(_failed_control_ids & _controls), _failed_at_least])])

# ── Per-control results: every control's outcome, passes included ───────────
#
# control_results[i] = {id, status, basis, in_scope, profile, evidence, findings}, one row per control this
# module defines, in id order. CONTROL_INDEX is the static half: basis (evidence or attestation), the profiles
# that select the control (host.pqc_not_disabled is selected in every profile, and only when host evidence is
# supplied) and the input paths the decision reads. The status is read from the same findings the violations
# come from, so it agrees with failed_control_ids, failed_controls and the violations by construction:
#   not_applicable    the control is not in evaluated_control_ids (another profile, or no host evidence)
#   pass              in scope and no finding cites it
#   evidence_missing  every finding that cites it says the evidence was not collected ("PQC Evidence
#                     missing"); or it is a data-driven control and the inventory is missing, empty or not a
#                     list (no row was assessed); or there is no input document at all
#   not_attested      an attested control whose fact is absent, null or not a boolean, with no other finding
#   fail              every other in-scope control a finding cites (an attested false; a measured finding;
#                     malformed evidence)
# An attested fact is a program record, not collected evidence: with the inventory missing, empty or
# incomplete (the AAC collector then sends no row), the data-driven controls are evidence_missing and an
# attested true still reads pass, on basis attestation, as it is counted in passed_controls.

CONTROL_STATUSES := ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]

_all_profiles := ["general", "federal", "nss"]

CONTROL_INDEX := [
	{"id": "agility.algorithms_replaceable", "basis": "attestation", "profile": _all_profiles, "evidence": ["pqc.agility.algorithms_replaceable"]},
	{"id": "agility.library_inventory_maintained", "basis": "attestation", "profile": _all_profiles, "evidence": ["pqc.agility.library_inventory_maintained", "pqc.library_inventory", "system_info.required_sections", "pqc.assessment_date"]},
	{"id": "agility.vendor_roadmaps_tracked", "basis": "attestation", "profile": _all_profiles, "evidence": ["pqc.agility.vendor_roadmaps_tracked"]},
	{"id": "data.cnsa_suite_algorithms", "basis": "evidence", "profile": ["nss"], "evidence": ["pqc.crypto_inventory"]},
	{"id": "data.deadline_passed", "basis": "evidence", "profile": _all_profiles, "evidence": ["pqc.crypto_inventory", "pqc.assessment_date"]},
	{"id": "data.disallowed_symmetric_or_hash", "basis": "evidence", "profile": _all_profiles, "evidence": ["pqc.crypto_inventory"]},
	{"id": "data.input_contract_and_inventory_evidence", "basis": "evidence", "profile": _all_profiles, "evidence": ["pqc.profile", "pqc.crypto_inventory", "pqc.assessment_date", "pqc.host"]},
	{"id": "data.inventory_context", "basis": "evidence", "profile": ["federal"], "evidence": ["pqc.crypto_inventory"]},
	{"id": "data.legacy_112_bit_hash", "basis": "evidence", "profile": _all_profiles, "evidence": ["pqc.crypto_inventory"]},
	{"id": "data.library_pqc_capability", "basis": "evidence", "profile": _all_profiles, "evidence": ["pqc.library_inventory", "system_info.required_sections"]},
	{"id": "data.nist_approved_only", "basis": "evidence", "profile": ["federal", "nss"], "evidence": ["pqc.crypto_inventory"]},
	{"id": "data.quantum_vulnerable_migration", "basis": "evidence", "profile": _all_profiles, "evidence": ["pqc.crypto_inventory"]},
	{"id": "data.shielded_exception", "basis": "evidence", "profile": _all_profiles, "evidence": ["pqc.crypto_inventory", "pqc.shielded_components", "pqc.assessment_date"]},
	{"id": "data.undersized_public_key", "basis": "evidence", "profile": _all_profiles, "evidence": ["pqc.crypto_inventory"]},
	{"id": "data.unrecognised_algorithm", "basis": "evidence", "profile": _all_profiles, "evidence": ["pqc.crypto_inventory"]},
	{"id": "federal.contractor_fips_pqc_required", "basis": "attestation", "profile": ["federal"], "evidence": ["pqc.federal.contractor_fips_pqc_required"]},
	{"id": "federal.key_establishment_migration_on_track", "basis": "attestation", "profile": ["federal"], "evidence": ["pqc.federal.key_establishment_migration_on_track"]},
	{"id": "federal.signature_migration_on_track", "basis": "attestation", "profile": ["federal"], "evidence": ["pqc.federal.signature_migration_on_track"]},
	{"id": "federal.tls_1_3_supported", "basis": "attestation", "profile": ["federal"], "evidence": ["pqc.federal.tls_1_3_supported"]},
	{"id": "federal.tls_endpoints_support_pqc_kem", "basis": "attestation", "profile": ["federal"], "evidence": ["pqc.federal.tls_endpoints_support_pqc_kem", "pqc.crypto_inventory"]},
	{"id": "host.pqc_not_disabled", "basis": "evidence", "profile": _all_profiles, "evidence": ["pqc.host.crypto_policy"]},
	{"id": "inventory.complete", "basis": "attestation", "profile": _all_profiles, "evidence": ["pqc.inventory.complete"]},
	{"id": "inventory.hndl_data_identified", "basis": "attestation", "profile": _all_profiles, "evidence": ["pqc.inventory.hndl_data_identified"]},
	{"id": "inventory.migration_plan_exists", "basis": "attestation", "profile": _all_profiles, "evidence": ["pqc.inventory.migration_plan_exists"]},
	{"id": "inventory.refreshed_within_year", "basis": "attestation", "profile": _all_profiles, "evidence": ["pqc.inventory.refreshed_within_year"]},
	{"id": "nss.acquisitions_require_cnsa", "basis": "attestation", "profile": ["nss"], "evidence": ["pqc.nss.acquisitions_require_cnsa"]},
	{"id": "nss.network_equipment_on_track", "basis": "attestation", "profile": ["nss"], "evidence": ["pqc.nss.network_equipment_on_track"]},
	{"id": "nss.sw_fw_signing_cnsa", "basis": "attestation", "profile": ["nss"], "evidence": ["pqc.nss.sw_fw_signing_cnsa"]},
	{"id": "nss.symmetric_cnsa_compliant", "basis": "attestation", "profile": ["nss"], "evidence": ["pqc.nss.symmetric_cnsa_compliant"]},
]

_failing_ids := _failed_control_ids & _controls

# The findings that cite each control, grouped once.
_findings_by_control[c] contains f.msg if {
	some f in _findings
	c := f.control
}

_msgs_of(id) := object.get(_findings_by_control, id, set())

_evidence_missing_msg(msg) if startswith(msg, "PQC Evidence missing")

# An attested control's fact sits at pqc.<id> (inventory.complete is input.pqc.inventory.complete).
_attested_value(id) := object.get(input, array.concat(["pqc"], split(id, ".")), null) if {
	is_object(input)
} else := null

# Each attested control emits exactly one attestation finding for the active profile, and only when its fact is
# not true. A finding beside an attested true, or a second finding, is measured evidence
# (federal.tls_endpoints_support_pqc_kem: a probe that offered a post-quantum group).
_attested_status(id) := "fail" if {
	_attested_value(id) == false
} else := "fail" if {
	_attested_value(id) == true
} else := "fail" if {
	count(_msgs_of(id)) > 1
} else := "not_attested"

_evidence_status(_) := "evidence_missing" if {
	not _input_supplied
}

_evidence_status(id) := "evidence_missing" if {
	_input_supplied
	_no_rows_assessed(id)
}

_evidence_status(id) := s if {
	_input_supplied
	not _no_rows_assessed(id)
	msgs := _msgs_of(id)
	s := _status_from_msgs(msgs)
}

_no_rows_assessed(id) if {
	_inventory_unusable
	startswith(id, "data.")
	id != "data.input_contract_and_inventory_evidence"
}

_status_from_msgs(msgs) := "evidence_missing" if {
	count(msgs) > 0
	every msg in msgs {
		_evidence_missing_msg(msg)
	}
} else := "fail"

_control_status(e) := "not_applicable" if {
	count({e.id} & _controls) == 0
} else := "pass" if {
	count({e.id} & _failing_ids) == 0
} else := _attested_status(e.id) if {
	e.basis == "attestation"
} else := _evidence_status(e.id)

_row_findings("not_applicable", _) := []

_row_findings(s, id) := sort([m | some m in _msgs_of(id)]) if s != "not_applicable"

control_results := [r |
	some e in CONTROL_INDEX
	s := _control_status(e)
	r := object.union(e, {"status": s, "basis": _row_basis(e), "in_scope": s != "not_applicable", "findings": _row_findings(s, e.id)})
]

# agility.library_inventory_maintained met by a complete, current library inventory rather than an attestation.
_row_basis(e) := "evidence" if {
	e.id == "agility.library_inventory_maintained"
	_library_inventory_evidence
} else := e.basis

control_result_counts := {s: n |
	some s in CONTROL_STATUSES
	n := count([r | some r in control_results; r.status == s])
}

compliance_report := {
	"framework": "Post-Quantum Cryptography Readiness",
	# the name crosswalk/pqc_readiness.rego recognises this report by in input.reports
	"benchmark": "Post-Quantum Cryptography Readiness",
	"version": "1.2",
	"sources": [
		"FIPS 203/204/205 (Aug 2024)",
		"NIST SP 800-208",
		"NIST IR 8547 (final, 2026-10-27)",
		"NIST IR 8545 (HQC selection, Mar 2025)",
		"NIST SP 800-131A Rev. 2",
		"NIST SP 800-57 Part 1 Rev. 5",
		"FIPS 140-3 (federal/nss profiles)",
		"EO 14412 (2026-06-22)",
		"OMB M-26-15 (2026-06-24)",
		"NSA CNSA 2.0 and 1.0 (CNSS Policy 15; NSA FAQ Ver. 2.2, Oct 2026; NSA advisory PP-26-4956, Dec 2026)",
	],
	"profile": _profile,
	"controls_evaluated": _controls_evaluated,
	"total_controls": _controls_evaluated,
	"failed_controls": _failed_controls,
	"passed_controls": _controls_evaluated - _failed_controls,
	"failed_control_ids": sort([c | some c in (_failed_control_ids & _controls)]),
	"evaluated_control_ids": sort([c | some c in _controls]),
	"inventory_assets_total": _inventory_total,
	"inventory_assets_pqc": count(_pqc_assets),
	"inventory_assets_quantum_vulnerable": count(_vulnerable_assets),
	"inventory_assets_post_quantum": count([item | some item in _pqc_assets; _asset_class(item.algorithm) == "post_quantum"]),
	"inventory_assets_hybrid": count([item | some item in _pqc_assets; _asset_class(item.algorithm) == "hybrid"]),
	"inventory_assets_post_quantum_not_nist_approved": count([item | some item in _valid_rows; _asset_class(item.algorithm) in _pq_not_approved_classes]),
	"inventory_assets_hybrid_not_nist_approved": _count_class("hybrid_not_nist_approved"),
	"inventory_assets_symmetric_or_hash": _count_class("symmetric_or_hash"),
	"inventory_assets_unrecognised": _count_class("unrecognised"),
	"inventory_assets_pqc_pre_standard": _count_token_class("pq_pre"),
	"inventory_assets_pqc_pending_standard": _count_token_class("pq_pending"),
	"inventory_assets_hybrid_non_nist": _count_class("hybrid_non_nist"),
	"inventory_assets_post_quantum_non_nist": _count_class("post_quantum_non_nist"),
	"inventory_assets_symmetric_non_nist": _count_class("symmetric_non_nist"),
	"inventory_assets_not_nist_approved": count([item | some item in _valid_rows; _not_nist_approved(item.algorithm)]),
	"inventory_assets_undersized_public_key": count([item | some item in _valid_rows; _undersized(item.algorithm)]),
	"inventory_assets_public_key_size_not_collected": count([item | some item in _valid_rows; _size_not_collected(item.algorithm)]),
	"inventory_classification": _inventory_classification,
	"readiness_state": _readiness_state,
	"migration_complete": _migration_complete,
	"migration_progress": _migration_progress,
	"migration_priority": _migration_priority,
	"assessment_date": _assessment_date,
	"deadlines": _deadlines,
	"tls_key_establishment_measured": _tls_measured,
	"host": _host_report,
	# components behind a PQC gateway: time-bound exceptions, never migrated (see "Shielded components")
	"shielded_components": _shield_summary,
	# cryptographic libraries read from SBOMs, by PQC capability (see "Cryptographic libraries")
	"libraries": _library_summary,
	"violations": violations,
	"violation_count": count(violations),
	"compliant": compliant,
	# one row per control, passes included (see "Per-control results" above)
	"control_results": control_results,
	"control_result_counts": control_result_counts,
	# NIST CSWP 39 crypto-agility practices (cswp39_crypto_agility.rego):
	# reported and counted separately — not part of this report's
	# violations, compliant or controls_evaluated.
	"crypto_agility_cswp39": cswp39.compliance_report,
	# The same inventory as evidence for PCI DSS 12.3.3, DORA and 23 NYCRR Part 500
	# (pqc_regulation_evidence.rego): reported separately, as above — the verdicts
	# are in those frameworks' own reports.
	"regulation_evidence": regulation_evidence.compliance_report,
}
