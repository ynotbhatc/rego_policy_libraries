# Post-Quantum Cryptography (PQC) Readiness — v1.1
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
#     (2026-06-22) + OMB M-26-15: high-value/high-impact federal systems
#     migrate key establishment to PQC by 2030-12-31 and digital signatures
#     by 2031-12-31; FAR rule to bind covered contractors to FIPS PQC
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
#   Re-verified 2026-12-03 against the documents: IR 8547 final (Tables 2, 4,
#     8, §3.2, §4.1.3), EO 14412 Sec. 4(b) and 6(c), OMB M-26-15 §4 and §5
#
# Spine context (public crosswalk, docs/CONTROL_CORRELATION_PATTERN.md):
# PQC obligations land on the 800-53 cryptographic controls the spine
# already carries — SC-8, SC-12, SC-13, SC-28, IA-5 — so a PQC assessment
# here discharges the quantum-readiness dimension of those controls for
# every framework that inherits them. The ISO 27001 cryptography module's
# `quantum_resistance_planned` (frameworks/management/iso27001/) is the
# shallow self-attestation hook; this module is the deep, algorithm-level
# assessment behind it.
#
# Query: POST /v1/data/pqc/main/compliance_report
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
#     general : inventory, algorithm, and agility checks only
#     federal : + EO 14412 / OMB M-26-15 / NIST IR 8547 timeline checks
#     nss     : + all federal checks + CNSA 2.0 checks, including the
#               inventory itself against the CNSA 2.0 and 1.0 algorithm lists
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
#     symmetric_or_hash | unrecognised (report: inventory_classification).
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
#                        post_quantum_not_nist_approved | planned |
#                        not_planned | not_applicable | unrecognised
#
#     Optional context on a row (v1.1). Each is checked for type when present;
#     under the federal and nss profiles a public-key row must state protocol
#     and criticality, because the EO 14412 dates apply to high-value and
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
#     library_inventory_maintained bool
#     vendor_roadmaps_tracked      bool
#
#   federal.*                    — profile "federal"/"nss" only; program records
#     key_establishment_migration_on_track   bool — PQC KEM by 2030-12-31
#     signature_migration_on_track           bool — PQC signatures by 2031-12-31
#     tls_endpoints_support_pqc_kem          bool — hybrid acceptable
#     tls_1_3_supported                      bool — TLS 1.3 or successor on
#                                            every endpoint (M-26-15 §4,
#                                            not later than 2030-01-02)
#     contractor_fips_pqc_required           bool — FIPS PQC flowed to vendors
#
#   nss.*                        — profile "nss" only; program records
#     sw_fw_signing_cnsa             bool — ML-DSA-87 / LMS / XMSS signing
#     acquisitions_require_cnsa      bool — CNSA 2.0 in new procurements
#     network_equipment_on_track     bool — VPN/router and other equipment
#                                    that cannot support CNSA 2.0 phased
#                                    out by 2030-12-31
#     symmetric_cnsa_compliant       bool — AES-256, SHA-384/512 only

# METADATA
# title: "Post-Quantum Cryptography (PQC) Readiness — v1.1"
# custom:
#   class: compliance
#   framework: pqc
#   source: nist
#   domains: [us-federal, cryptography]
#   coverage:
#     checks: 29
#     cited: 27
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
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
#               (SP 800-208) — NIST IR 8547 Tables 3 and 5
#   pq_pre      pre-standard names of the same schemes: CRYSTALS-KYBER
#               (Kyber512/768/1024), CRYSTALS-Dilithium (Dilithium2/3/5),
#               SPHINCS+ — IR 8547 §2.1: FIPS 203/204/205 are "derived from"
#               these submissions. Quantum-resistant, but not the FIPS
#               algorithm (round-3 Dilithium is not wire-identical to ML-DSA);
#               reported in their own count, not a violation
#   pq_pending  selected for standardisation, FIPS not yet published:
#               FN-DSA / FALCON (IR 8547 §2.1.1: a FALCON-derived FIPS is under
#               development; NIST calls it FIPS 206 FN-DSA) and HQC (NIST IR
#               8545, March 2025; IR 8547 §4.1.2: approved once published).
#               Reported in their own count, not a violation
#   qv          quantum-vulnerable public-key (Shor): RSA (incl. RSASSA-PSS,
#               RSAES-OAEP, rsaEncryption), DSA, ECDSA, EdDSA/Ed25519/Ed448,
#               finite-field DH/FFDHE/MODP (incl. OpenSSH "diffie-hellman-*"), ECDH, MQV/ECMQV, X25519/X448,
#               ElGamal, ECIES and the named curves — IR 8547 Tables 2 and 4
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
# McEliece or FrodoKEM): a finding in every profile.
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
}

# One class per asset: quantum_vulnerable | post_quantum | hybrid |
# hybrid_non_nist | post_quantum_non_nist | symmetric_or_hash |
# symmetric_non_nist | unrecognised. A hybrid has a post-quantum and a
# quantum-vulnerable component (e.g. X25519MLKEM768); IR 8547 §3.2 accepts
# a hybrid when it is suitably combined with a NIST-approved scheme. A hybrid whose only
# post-quantum part is a non-NIST scheme (sntrup761x25519) is hybrid_non_nist.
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
	count(c & _pq_classes) > 0
} else := "post_quantum" if {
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
	c := _classes(alg)
	not "pq" in c
}

_not_nist_approved(alg) if {
	_asset_class(alg) == "hybrid"
	"sym_non_nist" in _classes(alg)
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

# Oakley/MODP group number → modulus bits (RFC 2409 §6, RFC 3526).
_dh_group_bits := {"1": 768, "2": 1024, "5": 1536, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}

_num(pat, tok) := to_number(regex.find_all_string_submatch_n(pat, tok, 1)[0][1])

_tok_size(tok) := {"family": "IFC", "bits": _num(`^RSA(?:SSA|ES)?(\d+)$`, tok)} if regex.match(`^RSA(?:SSA|ES)?\d+$`, tok)

_tok_size(tok) := {"family": "FFC", "bits": _num(`^DSA(\d+)$`, tok)} if regex.match(`^DSA\d+$`, tok)

_tok_size(tok) := {"family": "FFC", "bits": _num(`^(?:DIFFIEHELLMAN|(?:FF)?DHE?)(\d+)$`, tok)} if regex.match(`^(?:DIFFIEHELLMAN|(?:FF)?DHE?)\d+$`, tok)

_tok_size(tok) := {"family": "FFC", "bits": _dh_group_bits[g]} if {
	regex.match(`^(?:DIFFIEHELLMAN|(?:FF)?DHE?)GROUP\d+$`, tok)
	g := regex.find_all_string_submatch_n(`^(?:DIFFIEHELLMAN|(?:FF)?DHE?)GROUP(\d+)$`, tok, 1)[0][1]
}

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

_is_pqc(alg) if _asset_class(alg) in {"post_quantum", "hybrid"}

_size_not_collected(alg) if _public_key_bits(alg) == "not collected"

_is_vulnerable(alg) if _asset_class(alg) == "quantum_vulnerable"

_has_class(alg, cls) if {
	_recognised(alg)
	cls in _classes(alg)
}

# Profile gates — federal checks apply to "federal" and "nss";
# CNSA 2.0 checks apply to "nss" only. The profile must be stated: an absent
# or null profile is a finding (the report still shows the general set, which
# is all that could be evaluated), and so is an unrecognized one, so neither a
# missing field nor a typo like "NSS" can silently skip the federal/CNSA
# sections.
_federal_profile if input.pqc.profile in {"federal", "nss"}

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

# ── Inventory & prioritization (OMB M-26-15) ─────────────────────────────────

_findings contains {"control": "inventory.complete", "msg": msg} if {
	not input.pqc.inventory.complete == true
	msg := "PQC OMB M-26-15: Automated cryptographic inventory (systems, protocols, libraries, certificates) is not complete"
}

_findings contains {"control": "inventory.refreshed_within_year", "msg": msg} if {
	not input.pqc.inventory.refreshed_within_year == true
	msg := "PQC OMB M-26-15 §5 (continuously updated inventory): Cryptographic inventory has not been refreshed within the last year — the memorandum asks for a continuously updated inventory; one year is the outer limit this module accepts"
}

_findings contains {"control": "inventory.hndl_data_identified", "msg": msg} if {
	not input.pqc.inventory.hndl_data_identified == true
	msg := "PQC NIST IR 8547: Data with long confidentiality lifetimes has not been identified for harvest-now-decrypt-later risk prioritization"
}

_findings contains {"control": "inventory.migration_plan_exists", "msg": msg} if {
	not input.pqc.inventory.migration_plan_exists == true
	msg := "PQC EO 14412: No prioritized, milestoned PQC migration plan exists"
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
#     certificates; EO 14412 / OMB M-26-15 require that inventory; NIST CSWP
#     39 §5 ("Inventory the use of cryptography ... across the organization")
#     makes it the first data step. Any system in scope of a PQC assessment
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
		"PQC Unrecognised algorithm: asset '%s' uses '%s', which is not in the NIST vocabulary this module assesses (FIPS 203/204/205, SP 800-208, NIST IR 8547 Tables 2–8) — it was NOT classified as quantum-vulnerable or post-quantum; correct the name or classify the asset manually",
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
		"PQC FIPS 140-3 (profile %v): Asset '%s' uses '%s' (%s), which contains an algorithm that is not NIST-approved (pre-standard, not-yet-published or non-NIST scheme) — federal and NSS systems protecting sensitive information must use approved algorithms",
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
		"PQC NIST IR 8547 Table 8: Asset '%s' uses SHA-1 ('%s'), which is deprecated for all remaining applications and disallowed in FIPS-validated cryptographic modules after 2030",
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

_findings contains {"control": "agility.library_inventory_maintained", "msg": msg} if {
	not input.pqc.agility.library_inventory_maintained == true
	msg := "PQC Crypto-Agility: No maintained inventory of cryptographic libraries and their PQC support status"
}

_findings contains {"control": "agility.vendor_roadmaps_tracked", "msg": msg} if {
	not input.pqc.agility.vendor_roadmaps_tracked == true
	msg := "PQC Crypto-Agility: Vendor PQC roadmaps and FIPS 140-3 PQC validation status are not tracked"
}

# ── Federal timeline (EO 14412 / OMB M-26-15) — profile federal or nss ──────

_findings contains {"control": "federal.key_establishment_migration_on_track", "msg": msg} if {
	_federal_profile
	not input.pqc.federal.key_establishment_migration_on_track == true
	msg := "PQC EO 14412: Key-establishment migration to ML-KEM (FIPS 203) for high-value/high-impact systems is not on track for 2030-12-31"
}

_findings contains {"control": "federal.signature_migration_on_track", "msg": msg} if {
	_federal_profile
	not input.pqc.federal.signature_migration_on_track == true
	msg := "PQC EO 14412: Digital-signature migration to ML-DSA/SLH-DSA (FIPS 204/205) for high-value/high-impact systems is not on track for 2031-12-31"
}

_findings contains {"control": "federal.tls_endpoints_support_pqc_kem", "msg": msg} if {
	_federal_profile
	not input.pqc.federal.tls_endpoints_support_pqc_kem == true
	msg := "PQC OMB M-26-15: TLS endpoints do not support PQC key establishment (hybrid ML-KEM groups acceptable)"
}

# OMB M-26-15 §4: "agencies must support Transport Layer Security (TLS) protocol version 1.3 or a successor
# version as soon as practicable, but not later than January 2, 2030."
_findings contains {"control": "federal.tls_1_3_supported", "msg": msg} if {
	_federal_profile
	not input.pqc.federal.tls_1_3_supported == true
	msg := "PQC OMB M-26-15 §4: TLS endpoints do not all support TLS 1.3 or a successor version (required as soon as practicable, not later than 2030-01-02)"
}

_findings contains {"control": "federal.contractor_fips_pqc_required", "msg": msg} if {
	_federal_profile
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
# The same CNSA 2.0 list is in NSA's draft-becker-cnsa2-tls-profile-06 §3; draft-jenkins-cnsa2-pkix-profile-08
# §4 adds "HashML-DSA is not permitted".
# Every algorithm a row names must be in one of the two suites. A size, curve or parameter set the name does
# not carry (RSA, ECDSA, ML-KEM, AES) cannot be confirmed and is reported the same way. A classical CNSA 1.0
# row still needs its migration plan (finding above); this control only says whether the algorithm is one
# an NSS may run today. A hybrid passes when each part is in a suite; whether the way the parts are combined
# is the solution NSA identified (FAQ Ver. 2.2, "Hybrids and composites") is not judged here.
_cnsa_token(tok) if regex.match(`^(?:MLKEM1024|MLDSA87|AES256|SHA384|SHA512|SHA2384|SHA2512)$`, tok)

_cnsa_token(tok) if regex.match(`^(?:LMOTS|HSS|LMS|XMSS)`, tok)

# CNSA 1.0 by size: RSA and finite-field DH at 3072 bits or more.
_cnsa_token(tok) if {
	sz := _tok_size(tok)
	sz.family in {"IFC", "FFC"}
	is_number(sz.bits)
	sz.bits >= 3072
	not regex.match(`^(?:DSA|ELGAMAL)`, tok)
}

# CNSA 1.0 curves: P-384, and P-521 as the advisory accepts it.
_cnsa_curve(tok) if regex.match(`^(?:SECP(?:384|521)R1|(?:NIST)?P(?:384|521)|ECP(?:384|521))$`, tok)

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
		"PQC CNSA (CNSS Policy 15): Asset '%s' uses '%s'; %s is in neither CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384, SHA-512, LMS, XMSS) nor CNSA 1.0 (RSA and DH of 3072 bits or more, ECDH and ECDSA on P-384), or does not state the size, curve or parameter set that would show it is",
		[item.asset, item.algorithm, concat(", ", sort(outside))],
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

# Federal and NSS: the EO 14412 dates fall on high-value and high-impact systems, key establishment first.
# A public-key row that does not say what protocol it serves and how critical its system is cannot be
# placed against those dates, so it is reported.
_findings contains {"control": "data.inventory_context", "msg": msg} if {
	_federal_profile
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
# signatures by 2031-12-31.
_federal_deadline := {"key_establishment": "2030-12-31", "signature": "2031-12-31"}

_findings contains {"control": "data.deadline_passed", "msg": msg} if {
	_federal_profile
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

_deadline_applies(d) if {
	d.applies_to == "federal"
	_federal_profile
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

# Measured TLS key establishment: rows the collector filed with protocol "tls". Under federal and nss a
# classical result from a probe that offered a post-quantum group is evidence against the endpoint,
# whatever federal.tls_endpoints_support_pqc_kem attests.
_tls_rows := [item | some item in _valid_rows; item.protocol == "tls"; item.usage == "key_establishment"]

_findings contains {"control": "federal.tls_endpoints_support_pqc_kem", "msg": msg} if {
	_federal_profile
	some item in _tls_rows
	_is_vulnerable(item.algorithm)
	item.client_offered_pqc == true
	msg := sprintf(
		"PQC OMB M-26-15: measured — TLS endpoint '%s' negotiated the classical group '%s' with a client that offered a post-quantum group",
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
# post-quantum AND hybrid assets (both HNDL-protected).
_valid_rows := [item |
	some item in _inv_rows
	_valid_item(item)
]

_pqc_assets := [item | some item in _valid_rows; _is_pqc(item.algorithm)]

_vulnerable_assets := [item | some item in _valid_rows; _is_vulnerable(item.algorithm)]

_count_class(cls) := count([item | some item in _valid_rows; _asset_class(item.algorithm) == cls])

_count_token_class(cls) := count([item | some item in _valid_rows; _has_class(item.algorithm, cls)])

_inventory_classification := [{
	"asset": item.asset,
	"algorithm": item.algorithm,
	"class": _asset_class(item.algorithm),
	"not_nist_approved": _not_nist_approved_flag(item.algorithm),
	"public_key_bits": _public_key_bits(item.algorithm),
	"migration_state": _migration_state(item),
	"migration_priority": _priority(item),
} |
	some item in _valid_rows
]

# ── Migration progress — derived from the classified rows ───────────────────
#
# `compliant` says the inventory is permitted today; these say how much of it
# has moved. A row counts as migrated only when its post-quantum part is
# NIST-approved; a pre-standard, pending or non-NIST post-quantum row is
# counted on its own so it is neither hidden nor credited.
_pq_family_classes := {"post_quantum", "hybrid", "hybrid_non_nist", "post_quantum_non_nist"}

_migration_state(item) := "unrecognised" if {
	_asset_class(item.algorithm) == "unrecognised"
} else := "post_quantum_not_nist_approved" if {
	_asset_class(item.algorithm) in _pq_family_classes
	_not_nist_approved(item.algorithm)
} else := "migrated" if {
	_asset_class(item.algorithm) == "post_quantum"
} else := "hybrid_deployed" if {
	_asset_class(item.algorithm) == "hybrid"
} else := "planned" if {
	_is_vulnerable(item.algorithm)
	item.pqc_migration_planned == true
} else := "not_planned" if {
	_is_vulnerable(item.algorithm)
} else := "not_applicable"

_public_key_states := {"migrated", "hybrid_deployed", "post_quantum_not_nist_approved", "planned", "not_planned"}

_public_key_rows := [item | some item in _valid_rows; _migration_state(item) in _public_key_states]

_progress(rows) := {
	"public_key_assets": count(rows),
	"migrated": _n(rows, "migrated"),
	"hybrid_deployed": _n(rows, "hybrid_deployed"),
	"post_quantum_not_nist_approved": _n(rows, "post_quantum_not_nist_approved"),
	"planned": _n(rows, "planned"),
	"not_planned": _n(rows, "not_planned"),
	"percent_migrated": _percent(_n(rows, "migrated") + _n(rows, "hybrid_deployed"), count(rows)),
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
# NIST-approved-only control and the inventory-context control = 21; nss:
# + 4 CNSA booleans + the CNSA suite algorithm control = 26. One more in any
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

_federal_control_ids := {
	"federal.key_establishment_migration_on_track", "federal.signature_migration_on_track",
	"federal.tls_endpoints_support_pqc_kem", "federal.contractor_fips_pqc_required",
	"federal.tls_1_3_supported", "data.nist_approved_only", "data.inventory_context",
}

_nss_control_ids := {
	"nss.sw_fw_signing_cnsa", "nss.acquisitions_require_cnsa",
	"nss.network_equipment_on_track", "nss.symmetric_cnsa_compliant",
	"data.cnsa_suite_algorithms",
}

default _federal_set := set()

_federal_set := _federal_control_ids if _federal_profile

default _nss_set := set()

_nss_set := _nss_control_ids if _nss_profile

# The host control is in scope only when host evidence was supplied (an inventory from a CBOM or from many
# hosts carries none); when it is supplied, a missing crypto_policy is a finding.
default _host_set := set()

_host_set := {"host.pqc_not_disabled"} if _host_supplied

_controls := ((_base_controls | _federal_set) | _nss_set) | _host_set

_controls_evaluated := count(_controls)

# Without a usable inventory no data-driven control was evaluated, so every
# one of them counts as failed (not met), not only the evidence control.
_inventory_unusable if _inv_raw == null

_inventory_unusable if not is_array(_inv_raw)

_inventory_unusable if _inv_raw == []

_failed_control_ids := {f.control | some f in _findings} | {c |
	_inventory_unusable
	some c in _controls
	startswith(c, "data.")
}

_failed_controls := count(_failed_control_ids & _controls)

compliance_report := {
	"framework": "Post-Quantum Cryptography Readiness",
	"version": "1.1",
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
	"failed_control_ids": sort([c | some c in (_failed_control_ids & _controls)]),
	"inventory_assets_total": _inventory_total,
	"inventory_assets_pqc": count(_pqc_assets),
	"inventory_assets_quantum_vulnerable": count(_vulnerable_assets),
	"inventory_assets_hybrid": _count_class("hybrid"),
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
	"violations": violations,
	"violation_count": count(violations),
	"compliant": compliant,
	# NIST CSWP 39 crypto-agility practices (cswp39_crypto_agility.rego):
	# reported and counted separately — not part of this report's
	# violations, compliant or controls_evaluated.
	"crypto_agility_cswp39": cswp39.compliance_report,
	# The same inventory as evidence for PCI DSS 12.3.3, DORA and 23 NYCRR Part 500
	# (pqc_regulation_evidence.rego): reported separately, as above — the verdicts
	# are in those frameworks' own reports.
	"regulation_evidence": regulation_evidence.compliance_report,
}
