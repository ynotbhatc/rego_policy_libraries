---
id: POL-SC
title: System and Communications Protection Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [SC]
review_cycle_months: 12
scope: Boundary protection, transmission and storage protection, cryptography and network segmentation.
statements:
  - {id: SCP-01, spine: [SC-1], parameters: [policy review]}
  - {id: SCP-02, spine: [SC-2], parameters: []}
  - {id: SCP-03, spine: [SC-3], parameters: []}
  - {id: SCP-04, spine: [SC-4], parameters: []}
  - {id: SCP-05, spine: [SC-39], parameters: []}
  - {id: SCP-06, spine: [SC-24], parameters: []}
  - {id: SCP-07, spine: [SC-5], parameters: []}
  - {id: SCP-08, spine: [SC-5], parameters: []}
  - {id: SCP-09, spine: [SC-5], parameters: []}
  - {id: SCP-10, spine: [SC-7], parameters: []}
  - {id: SCP-11, spine: [SC-7], parameters: []}
  - {id: SCP-12, spine: [SC-7], parameters: []}
  - {id: SCP-13, spine: [SC-7], parameters: []}
  - {id: SCP-14, spine: [SC-7, AC-4], parameters: []}
  - {id: SCP-15, spine: [SC-7], parameters: []}
  - {id: SCP-16, spine: [SC-7], parameters: [boundary exception review]}
  - {id: SCP-17, spine: [SC-7], parameters: []}
  - {id: SCP-18, spine: [SC-7], parameters: []}
  - {id: SCP-19, spine: [SC-7], parameters: []}
  - {id: SCP-20, spine: [SC-7], parameters: []}
  - {id: SCP-21, spine: [SC-7], parameters: []}
  - {id: SCP-22, spine: [SC-7], parameters: []}
  - {id: SCP-23, spine: [SC-10], parameters: [network disconnect]}
  - {id: SCP-24, spine: [SC-8], parameters: []}
  - {id: SCP-25, spine: [SC-8, SC-13], parameters: [minimum tls version]}
  - {id: SCP-26, spine: [SC-8, SC-13], parameters: []}
  - {id: SCP-27, spine: [SC-8, SC-13], parameters: [secure shell ciphers]}
  - {id: SCP-28, spine: [SC-8, SC-13], parameters: [secure shell message authentication]}
  - {id: SCP-29, spine: [SC-8], parameters: [secure shell rekey data, secure shell rekey time]}
  - {id: SCP-30, spine: [SC-23], parameters: []}
  - {id: SCP-31, spine: [SC-23, SC-17], parameters: []}
  - {id: SCP-32, spine: [SC-13], parameters: []}
  - {id: SCP-33, spine: [SC-13], parameters: [cryptographic module standard]}
  - {id: SCP-34, spine: [SC-13], parameters: [minimum rsa key]}
  - {id: SCP-35, spine: [SC-13], parameters: [minimum elliptic curve key]}
  - {id: SCP-36, spine: [SC-13], parameters: [minimum hash]}
  - {id: SCP-37, spine: [SC-13], parameters: []}
  - {id: SCP-38, spine: [SC-13], parameters: []}
  - {id: SCP-39, spine: [SC-13], parameters: []}
  - {id: SCP-40, spine: [SC-13], parameters: [cryptographic inventory review]}
  - {id: SCP-41, spine: [SC-13], parameters: []}
  - {id: SCP-42, spine: [SC-13], parameters: []}
  - {id: SCP-43, spine: [SC-13], parameters: []}
  - {id: SCP-44, spine: [SC-13, SC-8], parameters: [tls transition target date]}
  - {id: SCP-45, spine: [SC-13, SC-12], parameters: [post-quantum key establishment target date]}
  - {id: SCP-46, spine: [SC-13], parameters: [post-quantum signature target date]}
  - {id: SCP-47, spine: [SC-13, SA-4], parameters: []}
  - {id: SCP-48, spine: [SC-13], parameters: []}
  - {id: SCP-49, spine: [SC-12], parameters: []}
  - {id: SCP-50, spine: [SC-12], parameters: []}
  - {id: SCP-51, spine: [SC-12], parameters: []}
  - {id: SCP-52, spine: [SC-12], parameters: [encryption key rotation]}
  - {id: SCP-53, spine: [SC-12], parameters: []}
  - {id: SCP-54, spine: [SC-12], parameters: []}
  - {id: SCP-55, spine: [SC-17], parameters: []}
  - {id: SCP-56, spine: [SC-17], parameters: []}
  - {id: SCP-57, spine: [SC-17], parameters: [certificate renewal lead time]}
  - {id: SCP-58, spine: [SC-20], parameters: []}
  - {id: SCP-59, spine: [SC-20], parameters: []}
  - {id: SCP-60, spine: [SC-20], parameters: [zone signature validity]}
  - {id: SCP-61, spine: [SC-21], parameters: []}
  - {id: SCP-62, spine: [SC-22], parameters: []}
  - {id: SCP-63, spine: [SC-22], parameters: []}
  - {id: SCP-64, spine: [SC-18], parameters: []}
  - {id: SCP-65, spine: [SC-18], parameters: []}
  - {id: SCP-66, spine: [SC-15], parameters: []}
  - {id: SCP-67, spine: [SC-15], parameters: []}
  - {id: SCP-68, spine: [SC-28], parameters: []}
  - {id: SCP-69, spine: [SC-28], parameters: []}
---

# System and Communications Protection Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | System and Communications Protection Policy |
| Policy id | POL-SC |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | SC |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy protects the organisation's information while it moves between systems and while it is stored, and
protects the systems themselves at their boundaries. It sets how networks are divided, what may cross between them,
how information is encrypted, how keys and certificates are managed and how name services are kept trustworthy.

## 2. Scope

The policy covers every network, system, application and service the organisation owns, rents or operates,
including cloud networks, remote access, name services and the cryptography inside products. Who may use a system
is in the Access Control Policy. Passwords, credentials and proof of identity are in the Identification and
Authentication Policy.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Keeps this policy, the list of approved cryptography and the
  cryptographic inventory current, and approves connections to outside networks.
- **Network manager.** Designs and runs the boundaries, the network zones and the name services.
- **System owner.** Makes sure the information of the system is protected in transit and at rest and that its
  boundary is documented.
- **Key manager.** Creates, stores, replaces and destroys cryptographic keys and certificates, and keeps the record
  of them.
- **Development lead and procurement manager.** Carry this policy into the systems the organisation builds and
  buys.
- **Platform administrator.** Applies the settings this policy requires to operating systems, applications and
  devices.
- **Chief Information Officer (approver).** Approves this policy and any exception.

## 4. Policy statements

### 4.1 Governance

**SCP-01** The policy owner shall review this policy and its procedures at least every [policy review: 12 months] and after any significant change to the organisation's networks or to the cryptography it relies on.

### 4.2 Separation inside systems

**SCP-02** The system owner shall keep the functions used to administer a system separate from the functions offered to its users.

**SCP-03** The platform administrator shall enable the protections that isolate the security functions of a system from everything else that runs on it.

**SCP-04** The platform administrator shall configure each system so that memory, storage and other shared resources reveal nothing of their previous use to the next user or process.

**SCP-05** A system shall run each process in its own protected space, so that one process cannot read or change another.

**SCP-06** The system owner shall make sure that a system or boundary device that fails does so in a safe state that does not remove its protection.

### 4.3 Denial of service

**SCP-07** The network manager shall list the kinds of denial-of-service attack each service must withstand and the measures against them.

**SCP-08** The platform administrator shall enable the limits on connections and traffic that the platform offers against flooding.

**SCP-09** The network manager shall monitor capacity, so that a service under attack or heavy load is noticed before it fails.

### 4.4 Network boundaries

**SCP-10** All traffic between the organisation's networks and outside networks shall pass through boundary devices that the network manager runs and monitors.

**SCP-11** The network manager shall divide the internal network into zones by sensitivity.

**SCP-12** The network manager shall control the traffic between the zones.

**SCP-13** Systems that can be reached from the Internet shall be placed in a zone separate from the internal networks.

**SCP-14** The network manager shall set boundary devices and host firewalls to refuse all traffic except the flows the Access Control Policy allows.

**SCP-15** The network manager shall record for each boundary rule its owner, its purpose and, for a temporary rule, its end date.

**SCP-16** The network manager shall review the exceptions to the boundary rules at least every [boundary exception review: 180 days].

**SCP-17** The network manager shall remove an exception to the boundary rules that is no longer needed.

**SCP-18** The policy owner shall approve each connection to an outside network before it is made.

**SCP-19** The network manager shall keep the number of connections to outside networks to what the organisation needs.

**SCP-20** A device connected by remote access shall send all its traffic through the organisation's network, with no direct Internet connection at the same time.

**SCP-21** Traffic from users to the Internet shall pass through a proxy or gateway that identifies the user.

**SCP-22** For a system that processes personal data, the network manager shall monitor the boundary for personal data leaving in a way the Personally Identifiable Information Processing and Transparency Policy does not allow.

**SCP-23** A system shall end a network connection at the end of the session or after [network disconnect: 10 minutes] without activity.

### 4.5 Information in transit

**SCP-24** The system owner shall have information encrypted and protected against change whenever it crosses a network, inside the organisation as well as outside.

**SCP-25** A system shall refuse connections that use a version of Transport Layer Security older than [minimum tls version: TLS 1.2].

**SCP-26** A system shall offer TLS 1.3 wherever its software supports it and the benchmark that applies to it allows it.

**SCP-27** Secure shell connections shall use only the ciphers [secure shell ciphers: AES-GCM or AES-CTR with 128-bit or 256-bit keys].

**SCP-28** Secure shell connections shall protect messages only with [secure shell message authentication: HMAC with SHA-256 or SHA-512].

**SCP-29** A secure shell connection shall renew its session key after [secure shell rekey data: 1 GB] of data or [secure shell rekey time: 1 hour], whichever comes first.

**SCP-30** An application shall give each session an unpredictable identifier that is sent only over an encrypted connection and ends when the user signs out.

**SCP-31** A system shall check that a certificate it is shown is valid, is not revoked and comes from an authority the organisation trusts before it trusts the connection.

### 4.6 Cryptography

**SCP-32** The policy owner shall keep a list of the approved cryptographic algorithms, key sizes and protocols, and what each may be used for.

**SCP-33** Cryptography that protects the organisation's information shall run in [cryptographic module standard: FIPS 140-3 approved mode].

**SCP-34** An RSA key shall be at least [minimum rsa key: 2048 bits] long.

**SCP-35** An elliptic curve key shall be at least [minimum elliptic curve key: 256 bits] long.

**SCP-36** A digital signature or certificate shall use a hash at least as strong as [minimum hash: SHA-256].

**SCP-37** The platform administrator shall apply the approved cryptography through the central setting of the platform, where there is one.

**SCP-38** No application shall override the central cryptographic setting of the platform.

**SCP-39** The policy owner shall keep an inventory of the cryptography in use, with the asset, the algorithm and the purpose.

**SCP-40** The policy owner shall review the cryptographic inventory at least every [cryptographic inventory review: 12 months].

### 4.7 Planned move to post-quantum cryptography

**SCP-41** The policy owner shall keep a plan for replacing public-key algorithms that a future quantum computer could break.

**SCP-42** The policy owner shall update the plan when the published standards or the law change.

**SCP-43** The plan shall put first the systems of highest value and the information that must stay secret for the longest time.

**SCP-44** The system owner of a high-value system shall plan for TLS 1.3 or its successor on every endpoint by [tls transition target date: 2 January 2030].

**SCP-45** The system owner of a high-value system shall plan to finish the move of key establishment to post-quantum algorithms by [post-quantum key establishment target date: 31 December 2030].

**SCP-46** The system owner of a high-value system shall plan to finish the move of digital signatures to post-quantum algorithms by [post-quantum signature target date: 31 December 2031].

**SCP-47** The procurement manager shall ask each supplier of a product that contains cryptography for its plan to support post-quantum algorithms.

**SCP-48** The development lead shall design new systems so that an algorithm can be replaced without redesigning the application.

### 4.8 Keys and certificates

**SCP-49** The key manager shall follow a written procedure for creating, giving out, storing, using, replacing, revoking and destroying keys.

**SCP-50** The key manager shall store keys in a protected key store, apart from the information they protect.

**SCP-51** No person shall place a key in source code, a script or a document.

**SCP-52** The key manager shall replace each key that encrypts stored information or protects other keys at least every [encryption key rotation: 12 months].

**SCP-53** The key manager shall revoke and replace a key at once when it may have been exposed.

**SCP-54** The key manager shall keep a protected copy of each key without which stored information could not be read.

**SCP-55** The key manager shall obtain certificates only from an authority the policy owner has approved.

**SCP-56** The platform administrator shall keep only approved authorities in the trust store of each system.

**SCP-57** The key manager shall replace each certificate no later than [certificate renewal lead time: 31 days] before it expires.

### 4.9 Name services

**SCP-58** The network manager shall sign the organisation's public name zones.

**SCP-59** The network manager shall publish the record that links each signed child zone to its parent.

**SCP-60** A signature on the keys or the child-zone records of a signed zone shall be valid for [zone signature validity: 2 to 7 days].

**SCP-61** The name servers that answer the organisation's own systems shall check the signatures on the answers they receive.

**SCP-62** The network manager shall run at least two name servers for each zone, in separate network locations.

**SCP-63** The network manager shall run the name service for the public separately from the name service for internal users.

### 4.10 Active content and meeting devices

**SCP-64** The policy owner shall state which kinds of active content, such as macros, scripts and browser add-ons, are allowed and where they may come from.

**SCP-65** The platform administrator shall block active content that is not allowed, including unsigned macros and macros in files from the Internet.

**SCP-66** The platform administrator shall prevent cameras, microphones and other meeting devices from being switched on from a distance, except where the policy owner has approved it.

**SCP-67** A camera, microphone or other meeting device shall show the people present when it is in use.

### 4.11 Information at rest

**SCP-68** The system owner shall have the organisation's information encrypted wherever it is stored, including on servers, laptops, databases, cloud storage and backups.

**SCP-69** The system owner shall have stored information protected against unauthorised change.

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check |
| boundary exception review | 180 days | `frameworks/federal/govramp/govramp_parameters.rego` (SC-7(4): at least every 180 days) |
| network disconnect | 10 minutes | `benchmarks/stig/rhel_9/ssh_config.rego` (RHEL-09-255100: ClientAliveInterval 1 to 600 seconds; RHEL-09-255095: ClientAliveCountMax 1) and `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-412035: TMOUT 600 or less; RHEL-09-412080: StopIdleSessionSec 600). The CIS RHEL 9 check in `benchmarks/cis/rhel_9/pam_validation.rego` (5.4.3.2) allows a shell timeout up to 900 seconds; the stricter value is recommended. It equals session termination in the Access Control Policy |
| minimum tls version | TLS 1.2 | `benchmarks/stig/cisco_asa_vpn/core.rego` (CASA-VN-000550: TLS 1.2 or 1.3), `benchmarks/stig/f5_big_ip_tmos_alg/core.rego` (F5BI-AP-300003: SSL 3.0, TLS 1.0 and TLS 1.1 off) and `frameworks/federal/cmmc/cmmc_system_communications_protection.rego` (3.13.8: 1.2 or higher). A Level 2 item in `benchmarks/cis/azure/cis_azure_foundations.rego` (7.2.3) asks for 1.3 on one service; 1.2 is recommended as the general minimum because the other checks accept it. APWS-AT-000900 in `benchmarks/stig/ansible_automation_controller_ws/core.rego` passes only when 1.2 is the single version offered, so on that product offering TLS 1.3 as well shows as a finding |
| secure shell ciphers | AES-GCM or AES-CTR with 128-bit or 256-bit keys | `benchmarks/stig/rhel_9/ssh_config.rego` (RHEL-09-255065 for the server and RHEL-09-255064 for the client: aes256-gcm, aes256-ctr, aes128-gcm, aes128-ctr only). The CIS RHEL 9 checks in `benchmarks/cis/rhel_9/initial_setup_validation.rego` (1.6.4 and 1.6.5) turn off CBC and have ChaCha20-Poly1305 reviewed; the STIG list is the stricter |
| secure shell message authentication | HMAC with SHA-256 or SHA-512 | `benchmarks/stig/rhel_9/ssh_config.rego` (RHEL-09-255075 for the server and RHEL-09-255070 for the client: hmac-sha2-256 and hmac-sha2-512, with or without encrypt-then-MAC). The CIS RHEL 9 check in `benchmarks/cis/rhel_9/initial_setup_validation.rego` (1.6.6) asks for a manual review of encrypt-then-MAC |
| secure shell rekey data | 1 GB | convention, no library check of a fixed value (RHEL-09-255090 in `benchmarks/stig/rhel_9/ssh_config.rego` requires that a data limit and a time limit are both set; 1 GB is the example in its fix text) |
| secure shell rekey time | 1 hour | convention, no library check of a fixed value (RHEL-09-255090 in `benchmarks/stig/rhel_9/ssh_config.rego` requires that a data limit and a time limit are both set; 1 hour is the example in its fix text) |
| cryptographic module standard | FIPS 140-3 approved mode | `benchmarks/stig/rhel_9/configuration_management.rego` (RHEL-09-671010: FIPS mode is on; RHEL-09-215105: the system-wide cryptographic policy is FIPS). The checks read the mode, not the validation certificate of the module |
| minimum rsa key | 2048 bits | `benchmarks/stig/rhel_9/configuration_management.rego` (RHEL-09-215105: min_rsa_size 2048 or more) and `benchmarks/cis/rhel_9/certificate_validation.rego` (RSA certificate keys of 2048 bits or more) |
| minimum elliptic curve key | 256 bits | `benchmarks/cis/rhel_9/certificate_validation.rego` (elliptic curve certificate keys of 256 bits or more) |
| minimum hash | SHA-256 | `benchmarks/cis/rhel_9/certificate_validation.rego` (certificates signed with MD5 or SHA-1 fail; the finding asks for SHA-256 or stronger) and `benchmarks/stig/rhel_9/configuration_management.rego` (RHEL-09-215105: no SHA-1 and nothing below 224 bits); the stricter value is recommended |
| cryptographic inventory review | 12 months | `frameworks/federal/pqc/pqc_regulation_evidence.rego` (inventory reviewed no more than 12 months before the assessment) |
| tls transition target date | 2 January 2030 | `frameworks/federal/pqc/pqc_main.rego` (federal profile: TLS 1.3 or a successor not later than 2 January 2030). The date binds United States federal agencies; any other organisation sets its own |
| post-quantum key establishment target date | 31 December 2030 | `frameworks/federal/pqc/pqc_main.rego` (federal profile: key establishment by 31 December 2030). The date applies to high-value and high-impact systems of United States federal agencies; any other organisation sets its own |
| post-quantum signature target date | 31 December 2031 | `frameworks/federal/pqc/pqc_main.rego` (federal profile: digital signatures by 31 December 2031). The date applies to high-value and high-impact systems of United States federal agencies; any other organisation sets its own |
| encryption key rotation | 12 months | `frameworks/sovereignty/digital_sovereignty/cryptographic_sovereignty.rego` (rotation every 365 days or less) and `frameworks/critical_infrastructure/ami/nist_ir_7628/nist_ir7628_system_comms.rego` (SG.SC-11: master keys every 365 days or less) |
| certificate renewal lead time | 31 days | `benchmarks/cis/rhel_9/certificate_validation.rego` (a certificate with 30 days or less left is a finding, so it is replaced on day 31 at the latest) |
| zone signature validity | 2 to 7 days | `benchmarks/stig/windows_server_dns/core.rego` (WDNS-22-000007 and WDNS-22-000014: 48 to 168 hours) |

Settings this policy relies on are checked in the RHEL 9 STIG module: the default-deny firewall (RHEL-09-251020)
and protection against connection flooding (RHEL-09-253010) in `benchmarks/stig/rhel_9/network.rego`; the
system-wide cryptographic policy that no application overrides (RHEL-09-672020) in
`benchmarks/stig/rhel_9/pki_crypto.rego`; and disk encryption (RHEL-09-231190) in
`benchmarks/stig/rhel_9/configuration_management.rego`. Remote access that sends all traffic through the
organisation's network is checked in `benchmarks/stig/cisco_asa_vpn/core.rego` (CASA-VN-000700) and
`benchmarks/stig/juniper_srx_sg_vpn/core.rego` (JUSX-VN-000028). Encrypted tunnels have a stricter key exchange
rule in `benchmarks/stig/f5_big_ip_tmos_vpn/core.rego` (F5BI-VN-300004).

The approved algorithms are what the library checks today. The standards and dates for post-quantum cryptography
are still changing, so section 4.7 states a plan with target dates, not a present requirement to use a particular
algorithm. The library's readiness module (`frameworks/federal/pqc/pqc_main.rego`) evaluates the inventory and the
plan.

### Controls not addressed by this policy

- SC-6: in no NIST Low, Moderate or High baseline. The limits of section 4.3 on connections and traffic cover the part that protects availability.
- SC-11: in no NIST Low, Moderate or High baseline. Most of the STIG rules mapped to it concern repeated authentication for privileged commands, which the Access Control Policy requires.
- SC-45: in no NIST Low, Moderate or High baseline. Clock synchronisation is in the Audit and Accountability Policy.
- SC-47: in no NIST Low, Moderate or High baseline. Other ways to communicate during a disruption belong to the Contingency Planning Policy.

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the
owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the
exception register. An exception that allows weaker cryptography names the system, the algorithm or protocol, the
information at risk and the date by which it will be replaced.

## 6. Compliance and enforcement

The policy owner reports for each compliance report of the Information Security Policy on boundary exceptions,
systems that use cryptography not on the approved list, certificates near expiry, information stored without
encryption and progress against the post-quantum plan. The information security function checks systems against
this policy, using the automated checks cited in Appendix A where they exist and signed attestation where they do
not. A breach of this policy may lead to disciplinary action, and a contractor's breach may end the contract.

## 7. Related documents

- Information Security Policy
- Access Control Policy
- Identification and Authentication Policy
- Configuration Management Policy
- Audit and Accountability Policy
- Personally Identifiable Information Processing and Transparency Policy
- List of approved cryptography, key management procedure and network diagrams (the organisation's own)

## 8. Definitions

- **Boundary device.** A firewall, gateway, proxy or router that controls traffic between networks.
- **Zone.** A part of the network that holds systems of similar sensitivity.
- **Encryption.** Changing information so that only a holder of the right key can read it.
- **Certificate.** A signed statement that ties a public key to a system or person.
- **Trust store.** The list of certificate authorities a system accepts.
- **Post-quantum cryptography.** Algorithms designed to resist attack by a quantum computer as well as by an
  ordinary one.
- **High-value system.** A system rated high impact under the Risk Assessment Policy, or one the organisation names
  as such.
- **Active content.** Code that runs on the user's device when a document or page is opened.

## 9. Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | [date of approval] | First published version of the reference policy. |

<!-- BEGIN GENERATED TRACEABILITY: do not edit; run make policy-documents -->

## Appendix A. Traceability (generated)

Generated by `scripts/gen_policy_traceability.py` from the 800-53 spine (`converters/exports/crosswalk_csv/dist/spine_800_53.csv`) and the library's crosswalk data. Do not edit by hand: run `make policy-documents`. Baseline letters are L (Low), M (Moderate), H (High). "Evidence" says how the library checks the control: STIG rules mapped to it, and whether the library's NIST SP 800-53 module reads collected facts or takes a signed attestation. A control with no STIG rule and no evaluation from collected facts is marked "attestation only: no automated check in the library".

### A.1 Statements and the controls they carry out

| Statement | Spine controls (baseline) | Evidence in this library |
|---|---|---|
| SCP-01 | SC-1 (L M H) | SC-1: collected facts |
| SCP-02 | SC-2 (M H) | SC-2: 44 STIG rules, collected facts |
| SCP-03 | SC-3 (H) | SC-3: 60 STIG rules, collected facts |
| SCP-04 | SC-4 (M H) | SC-4: 72 STIG rules, collected facts |
| SCP-05 | SC-39 (L M H) | SC-39: 3 STIG rules, collected facts |
| SCP-06 | SC-24 (H) | SC-24: 20 STIG rules, collected facts |
| SCP-07 | SC-5 (L M H) | SC-5: 188 STIG rules, collected facts |
| SCP-08 | SC-5 (L M H) | SC-5: 188 STIG rules, collected facts |
| SCP-09 | SC-5 (L M H) | SC-5: 188 STIG rules, collected facts |
| SCP-10 | SC-7 (L M H) | SC-7: 136 STIG rules, collected facts |
| SCP-11 | SC-7 (L M H) | SC-7: 136 STIG rules, collected facts |
| SCP-12 | SC-7 (L M H) | SC-7: 136 STIG rules, collected facts |
| SCP-13 | SC-7 (L M H) | SC-7: 136 STIG rules, collected facts |
| SCP-14 | AC-4 (M H); SC-7 (L M H) | AC-4: 93 STIG rules, collected facts; SC-7: 136 STIG rules, collected facts |
| SCP-15 | SC-7 (L M H) | SC-7: 136 STIG rules, collected facts |
| SCP-16 | SC-7 (L M H) | SC-7: 136 STIG rules, collected facts |
| SCP-17 | SC-7 (L M H) | SC-7: 136 STIG rules, collected facts |
| SCP-18 | SC-7 (L M H) | SC-7: 136 STIG rules, collected facts |
| SCP-19 | SC-7 (L M H) | SC-7: 136 STIG rules, collected facts |
| SCP-20 | SC-7 (L M H) | SC-7: 136 STIG rules, collected facts |
| SCP-21 | SC-7 (L M H) | SC-7: 136 STIG rules, collected facts |
| SCP-22 | SC-7 (L M H) | SC-7: 136 STIG rules, collected facts |
| SCP-23 | SC-10 (M H) | SC-10: 63 STIG rules, collected facts |
| SCP-24 | SC-8 (M H) | SC-8: 132 STIG rules, collected facts |
| SCP-25 | SC-8 (M H); SC-13 (L M H) | SC-8: 132 STIG rules, collected facts; SC-13: 69 STIG rules, collected facts |
| SCP-26 | SC-8 (M H); SC-13 (L M H) | SC-8: 132 STIG rules, collected facts; SC-13: 69 STIG rules, collected facts |
| SCP-27 | SC-8 (M H); SC-13 (L M H) | SC-8: 132 STIG rules, collected facts; SC-13: 69 STIG rules, collected facts |
| SCP-28 | SC-8 (M H); SC-13 (L M H) | SC-8: 132 STIG rules, collected facts; SC-13: 69 STIG rules, collected facts |
| SCP-29 | SC-8 (M H) | SC-8: 132 STIG rules, collected facts |
| SCP-30 | SC-23 (M H) | SC-23: 83 STIG rules, collected facts |
| SCP-31 | SC-17 (M H); SC-23 (M H) | SC-17: 19 STIG rules, collected facts; SC-23: 83 STIG rules, collected facts |
| SCP-32 | SC-13 (L M H) | SC-13: 69 STIG rules, collected facts |
| SCP-33 | SC-13 (L M H) | SC-13: 69 STIG rules, collected facts |
| SCP-34 | SC-13 (L M H) | SC-13: 69 STIG rules, collected facts |
| SCP-35 | SC-13 (L M H) | SC-13: 69 STIG rules, collected facts |
| SCP-36 | SC-13 (L M H) | SC-13: 69 STIG rules, collected facts |
| SCP-37 | SC-13 (L M H) | SC-13: 69 STIG rules, collected facts |
| SCP-38 | SC-13 (L M H) | SC-13: 69 STIG rules, collected facts |
| SCP-39 | SC-13 (L M H) | SC-13: 69 STIG rules, collected facts |
| SCP-40 | SC-13 (L M H) | SC-13: 69 STIG rules, collected facts |
| SCP-41 | SC-13 (L M H) | SC-13: 69 STIG rules, collected facts |
| SCP-42 | SC-13 (L M H) | SC-13: 69 STIG rules, collected facts |
| SCP-43 | SC-13 (L M H) | SC-13: 69 STIG rules, collected facts |
| SCP-44 | SC-8 (M H); SC-13 (L M H) | SC-8: 132 STIG rules, collected facts; SC-13: 69 STIG rules, collected facts |
| SCP-45 | SC-12 (L M H); SC-13 (L M H) | SC-12: 3 STIG rules, collected facts; SC-13: 69 STIG rules, collected facts |
| SCP-46 | SC-13 (L M H) | SC-13: 69 STIG rules, collected facts |
| SCP-47 | SA-4 (L M H); SC-13 (L M H) | SA-4: collected facts; SC-13: 69 STIG rules, collected facts |
| SCP-48 | SC-13 (L M H) | SC-13: 69 STIG rules, collected facts |
| SCP-49 | SC-12 (L M H) | SC-12: 3 STIG rules, collected facts |
| SCP-50 | SC-12 (L M H) | SC-12: 3 STIG rules, collected facts |
| SCP-51 | SC-12 (L M H) | SC-12: 3 STIG rules, collected facts |
| SCP-52 | SC-12 (L M H) | SC-12: 3 STIG rules, collected facts |
| SCP-53 | SC-12 (L M H) | SC-12: 3 STIG rules, collected facts |
| SCP-54 | SC-12 (L M H) | SC-12: 3 STIG rules, collected facts |
| SCP-55 | SC-17 (M H) | SC-17: 19 STIG rules, collected facts |
| SCP-56 | SC-17 (M H) | SC-17: 19 STIG rules, collected facts |
| SCP-57 | SC-17 (M H) | SC-17: 19 STIG rules, collected facts |
| SCP-58 | SC-20 (L M H) | SC-20: 16 STIG rules, collected facts |
| SCP-59 | SC-20 (L M H) | SC-20: 16 STIG rules, collected facts |
| SCP-60 | SC-20 (L M H) | SC-20: 16 STIG rules, collected facts |
| SCP-61 | SC-21 (L M H) | SC-21: 5 STIG rules, collected facts |
| SCP-62 | SC-22 (L M H) | SC-22: collected facts |
| SCP-63 | SC-22 (L M H) | SC-22: collected facts |
| SCP-64 | SC-18 (M H) | SC-18: 114 STIG rules, collected facts |
| SCP-65 | SC-18 (M H) | SC-18: 114 STIG rules, collected facts |
| SCP-66 | SC-15 (L M H) | SC-15: collected facts |
| SCP-67 | SC-15 (L M H) | SC-15: collected facts |
| SCP-68 | SC-28 (M H) | SC-28: 56 STIG rules, collected facts |
| SCP-69 | SC-28 (M H) | SC-28: 56 STIG rules, collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| AC-4 | M H | 93 STIG rules (CISC, CNTR, cisco_asa_firewall, cisco_asa_ndm, cisco_asa_vpn, cisco_nx_os_switch_rtr, f5_big_ip_tmos_alg, f5_big_ip_tmos_fw, f5_big_ip_tmos_vpn, google_chrome, juniper_ex_switches_ndm, juniper_ex_switches_rtr, juniper_router_ndm, juniper_router_rtr, juniper_srx_sg_idps, juniper_srx_sg_vpn, microsoft_edge, windows_server_dns); nist_800_53 module reads collected facts (access_control/ac_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SA-4 | L M H | nist_800_53 module reads collected facts (system_services_acquisition/sa_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| SC-1 | L M H | nist_800_53 module reads collected facts (system_communications/sc_controls.rego); cited by cjis, cyber_essentials; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SC-2 | M H | 44 STIG rules (AS24, AZLX, CD16, CNTR, MYS8, O19C, OL09, RHEL, almalinux_9, ansible_automation_controller_ws, apache_tomcat_9, iis_10_server, iis_10_site, jboss_eap_6_3, mariadb_enterprise_10, mongodb_enterprise_7); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); cited by cjis, cyber_essentials; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, txramp |
| SC-3 | H | 60 STIG rules (AZLX, CD16, CNTR, MYS8, O19C, OL08, OL09, RHEL, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_ws, iis_10_site); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); cited by cjis, cyber_essentials; selected by maps fedramp, govramp, nist_csf_2_0 |
| SC-4 | M H | 72 STIG rules (AZLX, CD16, CNTR, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, almalinux_9, apple_macos_26, mariadb_enterprise_10, mongodb_enterprise_7); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); cited by cjis, cyber_essentials; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_800_171_r3, nist_csf_2_0, txramp |
| SC-5 | L M H | 188 STIG rules (AS24, AZLX, CNTR, OL08, OL09, RHEL, SLES, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_as, ansible_automation_controller_ws, apache_tomcat_9, cisco_asa_firewall, cisco_asa_ips, cisco_asa_ndm, cisco_nx_os_switch_l2s, cisco_nx_os_switch_ndm, cisco_nx_os_switch_rtr, f5_big_ip_tmos_alg, f5_big_ip_tmos_dns, f5_big_ip_tmos_fw, f5_big_ip_tmos_ndm, iis_10_server, iis_10_site, jboss_eap_6_3, juniper_ex_switches_l2s, juniper_ex_switches_ndm, juniper_ex_switches_rtr, juniper_router_ndm, juniper_router_rtr, juniper_srx_sg_alg, juniper_srx_sg_idps, juniper_srx_sg_ndm, juniper_srx_sg_vpn, windows_server_dns); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); cited by cjis, cyber_essentials; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, iso_27001_2022, nist_csf_2_0, txramp |
| SC-7 | L M H | 136 STIG rules (CNTR, RHEL, WN25, cisco_asa_firewall, cisco_asa_vpn, cisco_nx_os_switch_l2s, cisco_nx_os_switch_rtr, f5_big_ip_tmos_alg, f5_big_ip_tmos_fw, juniper_ex_switches_l2s, juniper_ex_switches_rtr, juniper_router_rtr, juniper_srx_sg_alg, juniper_srx_sg_vpn); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SC-8 | M H | 132 STIG rules (AS24, AZLX, CD16, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, UBTU, WN11, WN22, WN25, active_directory_domain, almalinux_9, ansible_automation_controller_as, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, cisco_asa_vpn, f5_big_ip_tmos_vpn, iis_10_server, iis_10_site, jboss_eap_6_3, mariadb_enterprise_10, mongodb_enterprise_7, windows_server_dns); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SC-10 | M H | 63 STIG rules (AZLX, CISC, CNTR, ESXI, OL08, OL09, RHEL, SLES, UBTU, WN11, WN22, WN25, almalinux_9, apple_macos_26, cisco_asa_ndm, f5_big_ip_tmos_alg, f5_big_ip_tmos_ndm, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_alg, juniper_srx_sg_ndm, juniper_srx_sg_vpn); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |
| SC-12 | L M H | 3 STIG rules (CNTR); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SC-13 | L M H | 69 STIG rules (AZLX, CD16, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_as, apache_tomcat_9, apple_macos_26, cisco_asa_vpn, f5_big_ip_tmos_alg, f5_big_ip_tmos_vpn, jboss_eap_6_3, juniper_srx_sg_vpn, mariadb_enterprise_10, mongodb_enterprise_7, office_365_proplus, windows_server_dns); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SC-15 | L M H | nist_800_53 module reads collected facts (system_communications/sc_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |
| SC-17 | M H | 19 STIG rules (AZLX, CISC, O19C, OL09, RHEL, UBTU, WN25, almalinux_9, apache_tomcat_9, apple_macos_26, cisco_asa_ndm, f5_big_ip_tmos_ndm, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_ndm); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, txramp |
| SC-18 | M H | 114 STIG rules (cisco_asa_ips, google_chrome, iis_10_server, juniper_srx_sg_idps, office_365_proplus); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_800_171_r3, txramp |
| SC-20 | L M H | 16 STIG rules (f5_big_ip_tmos_dns, windows_server_dns); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, txramp |
| SC-21 | L M H | 5 STIG rules (f5_big_ip_tmos_dns, windows_server_dns); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, txramp |
| SC-22 | L M H | nist_800_53 module reads collected facts (system_communications/sc_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, txramp |
| SC-23 | M H | 83 STIG rules (AS24, AZLX, CD16, CNTR, MYS8, OL09, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_as, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, cisco_asa_vpn, f5_big_ip_tmos_alg, f5_big_ip_tmos_dns, f5_big_ip_tmos_vpn, iis_10_server, iis_10_site, jboss_eap_6_3, juniper_srx_sg_vpn, mariadb_enterprise_10, mongodb_enterprise_7, office_365_proplus, windows_server_dns); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_800_171_r3, txramp |
| SC-24 | H | 20 STIG rules (AS24, AZLX, O19C, OL08, OL09, RHEL, UBTU, almalinux_9, ansible_automation_controller_as, apache_tomcat_9, iis_10_server, mariadb_enterprise_10); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); selected by maps fedramp, govramp, nist_csf_2_0 |
| SC-28 | M H | 56 STIG rules (AZLX, CD16, CISC, CNTR, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_as, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, google_chrome, iis_10_server, iis_10_site, jboss_eap_6_3, juniper_ex_switches_ndm, mariadb_enterprise_10, mongodb_enterprise_7, office_365_proplus, windows_server_dns); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SC-39 | L M H | 3 STIG rules (CNTR, SQL6); nist_800_53 module reads collected facts (system_communications/sc_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_csf_2_0, txramp |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| SC | 18 | 18 | none |

<!-- END GENERATED TRACEABILITY -->
