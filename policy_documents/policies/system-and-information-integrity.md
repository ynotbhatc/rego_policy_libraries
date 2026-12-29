---
id: POL-SI
title: System and Information Integrity Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [SI]
review_cycle_months: 12
scope: Patching of flaws, protection against malicious code, system monitoring, integrity checking and safe handling of input, errors and output.
statements:
  - {id: SIP-01, spine: [SI-1], parameters: [policy review]}
  - {id: SIP-02, spine: [SI-2], parameters: []}
  - {id: SIP-03, spine: [SI-2], parameters: [critical patch window]}
  - {id: SIP-04, spine: [SI-2], parameters: [high patch window]}
  - {id: SIP-05, spine: [SI-2], parameters: [other patch window]}
  - {id: SIP-06, spine: [SI-2], parameters: []}
  - {id: SIP-07, spine: [SI-2], parameters: []}
  - {id: SIP-08, spine: [SI-2], parameters: [patch status check]}
  - {id: SIP-09, spine: [SI-2], parameters: []}
  - {id: SIP-10, spine: [SI-2], parameters: []}
  - {id: SIP-11, spine: [SI-3], parameters: []}
  - {id: SIP-12, spine: [SI-3], parameters: []}
  - {id: SIP-13, spine: [SI-3], parameters: []}
  - {id: SIP-14, spine: [SI-3], parameters: [malware full scan]}
  - {id: SIP-15, spine: [SI-3], parameters: []}
  - {id: SIP-16, spine: [SI-3], parameters: []}
  - {id: SIP-17, spine: [SI-4], parameters: []}
  - {id: SIP-18, spine: [SI-4], parameters: []}
  - {id: SIP-19, spine: [SI-4], parameters: []}
  - {id: SIP-20, spine: [SI-5], parameters: []}
  - {id: SIP-21, spine: [SI-5], parameters: []}
  - {id: SIP-22, spine: [SI-5], parameters: [advisory assessment]}
  - {id: SIP-23, spine: [SI-7], parameters: [file integrity check]}
  - {id: SIP-24, spine: [SI-7], parameters: []}
  - {id: SIP-25, spine: [SI-7], parameters: [integrity hash]}
  - {id: SIP-26, spine: [SI-7], parameters: []}
  - {id: SIP-27, spine: [SI-8], parameters: []}
  - {id: SIP-28, spine: [SI-10], parameters: []}
  - {id: SIP-29, spine: [SI-11], parameters: []}
  - {id: SIP-30, spine: [SI-11], parameters: []}
  - {id: SIP-31, spine: [SI-12], parameters: []}
  - {id: SIP-32, spine: [SI-12], parameters: []}
  - {id: SIP-33, spine: [SI-16], parameters: []}
---

# System and Information Integrity Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | System and Information Integrity Policy |
| Policy id | POL-SI |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | SI |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy keeps the organisation's systems and information correct, trusted and free of known weaknesses. It sets
how flaws are found and fixed, how malicious code is kept out, how systems are watched and checked for unauthorised
change, and how systems handle input, errors and output safely.

## 2. Scope

The policy covers every system the organisation owns, rents or operates, including operating systems, firmware,
applications, libraries, containers, network and security devices, cloud services and the software supplied with them.
It covers software the organisation writes and software it buys. Changes that fix a flaw follow the Configuration
Management Policy.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Keeps this policy current, sets the patch windows, receives
  security advisories and reports exceptions to the approver.
- **System owner.** Makes sure the system is patched inside the windows and protected, monitored and checked as this
  policy requires.
- **Patch and platform engineers.** Test and install fixes and report patch status.
- **Security operations.** Run malicious code protection and monitoring and respond to what they find.
- **Developers.** Check input, handle errors safely and keep software dependencies up to date.
- **Chief Information Officer (approver).** Approves this policy and any exception.

## 4. Policy statements

### 4.1 Governance

**SIP-01** The policy owner shall review this policy at least every [policy review: 12 months] and after any significant change in the threats to the organisation's systems.

### 4.2 Flaw remediation

**SIP-02** The system owner shall find flaws in the system's software and firmware from vendor notices, vulnerability scans and threat information, and shall record each one with its severity.

**SIP-03** A flaw rated critical, or one known to be exploited, shall be fixed within [critical patch window: 14 days] of the fix becoming available.

**SIP-04** A flaw rated high shall be fixed within [high patch window: 30 days] of the fix becoming available.

**SIP-05** A flaw of any other rating shall be fixed within [other patch window: 90 days] of the fix becoming available.

**SIP-06** A fix shall be tested before it reaches production and shall be approved through the change process of the Configuration Management Policy.

**SIP-07** A system shall take updates only from vendor sources whose signatures it verifies.

**SIP-08** Patch status shall be checked by automated means at least every [patch status check: 7 days].

**SIP-09** A system that is behind on patches shall be reported to its owner.

**SIP-10** Software and hardware that the vendor no longer supports with security fixes shall be replaced, or kept only under an exception with compensating measures.

### 4.3 Malicious code protection

**SIP-11** Every endpoint and server shall run protection against malicious code at its points of entry and exit, wherever the platform supports it.

**SIP-12** The protection shall update its signatures or rules automatically.

**SIP-13** The protection shall scan in real time.

**SIP-14** The protection shall run a full scan at least every [malware full scan: 7 days].

**SIP-15** A detection shall raise an alert to security operations and shall isolate or remove the item.

**SIP-16** A detection shall be handled under the Incident Response Policy.

### 4.4 Monitoring and advisories

**SIP-17** Security operations shall monitor systems and the network to detect attacks, unauthorised connections and unauthorised use, at the network boundary and at key internal points.

**SIP-18** Monitoring tools shall alert named staff to the events they detect.

**SIP-19** The named staff shall triage each alert at the pace the severity levels of the incident response plan require.

**SIP-20** The policy owner shall subscribe to security advisories from vendors of the organisation's technologies and from national authorities.

**SIP-21** The policy owner shall name who receives the advisories.

**SIP-22** The recipients shall assess each advisory within [advisory assessment: 2 business days] and pass any needed action to the system owner as a flaw to fix under this policy.

### 4.5 Integrity checking

**SIP-23** Each server shall have its software, firmware and critical configuration files checked for unauthorised change at least every [file integrity check: 1 day].

**SIP-24** A change found by an integrity check shall alert the administrators.

**SIP-25** Integrity checks shall compare cryptographic hashes at least as strong as [integrity hash: SHA-512].

**SIP-26** An unauthorised change found by an integrity check shall be treated as a security incident.

### 4.6 Input, errors and output

**SIP-27** The organisation shall protect its mail and messaging systems against unsolicited and malicious messages at the points where messages enter and on the endpoints that receive them.

**SIP-28** An application shall check that input is of the right type, length, range and format, and shall reject input that is not.

**SIP-29** An application shall show users only the error information they need to correct their input.

**SIP-30** An application shall keep detailed error information in logs that only administrators can read.

**SIP-31** The system owner shall handle and keep the information a system produces according to the law, contracts and the organisation's records schedule.

**SIP-32** The system owner shall dispose of that information securely at the end of its retention.

### 4.7 Memory protection

**SIP-33** A system shall enable the protections the platform offers against unauthorised code running from memory, including address space randomisation and non-executable memory.

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check |
| critical patch window | 14 days | convention, no library check (RHEL-09-211015 in `benchmarks/stig/rhel_9/software_integrity.rego` asks the administrator to attest that patching follows the organisation's own patching policy, with no fixed number) |
| high patch window | 30 days | convention, no library check |
| other patch window | 90 days | convention, no library check |
| patch status check | 7 days | convention, no library check |
| malware full scan | 7 days | convention, no library check |
| advisory assessment | 2 business days | convention, no library check |
| file integrity check | 1 day | convention, no library check (RHEL-09-651015 in `benchmarks/stig/rhel_9/configuration_management.rego` requires a scheduled integrity check that notifies staff, with no fixed interval) |
| integrity hash | SHA-512 | `benchmarks/stig/rhel_9/configuration_management.rego` (RHEL-09-651020: every selection line in the integrity tool's configuration uses SHA-512) |

Settings this policy relies on are checked in the RHEL 9 STIG module: signed update sources (RHEL-09-214015,
RHEL-09-214025) in `benchmarks/stig/rhel_9/software_integrity.rego`; the integrity tool and its schedule
(RHEL-09-651010 to RHEL-09-651035) and address space randomisation (RHEL-09-213070) in
`benchmarks/stig/rhel_9/configuration_management.rego`.

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the exception register. For a patch window, the exception names the flaw and the date by which it will be fixed, or the measures that reduce the risk until then.

## 6. Compliance and enforcement

The policy owner reports for each compliance report of the Information Security Policy on patch status against the windows, systems without protection or
monitoring, integrity findings and open exceptions. The information security function checks systems against this
policy, using the automated checks cited in Appendix A where they exist and signed attestation where they do not.
A breach of this policy may lead to disciplinary action, and a contractor's breach may end the contract.

## 7. Related documents

- Information Security Policy
- Configuration Management Policy
- Incident Response Policy
- Audit and Accountability Policy
- Vulnerability scanning and patching procedures (the organisation's own)

## 8. Definitions

- **Flaw.** A weakness in software or firmware that could be used to harm a system or its data.
- **Malicious code.** Software written to harm a system or its data, such as a virus, ransomware or a backdoor.
- **Patch window.** The time allowed between a fix becoming available and its installation.
- **Integrity check.** A comparison that shows whether a file or setting has changed.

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
| SIP-01 | SI-1 (L M H) | SI-1: collected facts |
| SIP-02 | SI-2 (L M H) | SI-2: 48 STIG rules, collected facts |
| SIP-03 | SI-2 (L M H) | SI-2: 48 STIG rules, collected facts |
| SIP-04 | SI-2 (L M H) | SI-2: 48 STIG rules, collected facts |
| SIP-05 | SI-2 (L M H) | SI-2: 48 STIG rules, collected facts |
| SIP-06 | SI-2 (L M H) | SI-2: 48 STIG rules, collected facts |
| SIP-07 | SI-2 (L M H) | SI-2: 48 STIG rules, collected facts |
| SIP-08 | SI-2 (L M H) | SI-2: 48 STIG rules, collected facts |
| SIP-09 | SI-2 (L M H) | SI-2: 48 STIG rules, collected facts |
| SIP-10 | SI-2 (L M H) | SI-2: 48 STIG rules, collected facts |
| SIP-11 | SI-3 (L M H) | SI-3: 12 STIG rules, collected facts |
| SIP-12 | SI-3 (L M H) | SI-3: 12 STIG rules, collected facts |
| SIP-13 | SI-3 (L M H) | SI-3: 12 STIG rules, collected facts |
| SIP-14 | SI-3 (L M H) | SI-3: 12 STIG rules, collected facts |
| SIP-15 | SI-3 (L M H) | SI-3: 12 STIG rules, collected facts |
| SIP-16 | SI-3 (L M H) | SI-3: 12 STIG rules, collected facts |
| SIP-17 | SI-4 (L M H) | SI-4: 19 STIG rules, collected facts |
| SIP-18 | SI-4 (L M H) | SI-4: 19 STIG rules, collected facts |
| SIP-19 | SI-4 (L M H) | SI-4: 19 STIG rules, collected facts |
| SIP-20 | SI-5 (L M H) | SI-5: collected facts |
| SIP-21 | SI-5 (L M H) | SI-5: collected facts |
| SIP-22 | SI-5 (L M H) | SI-5: collected facts |
| SIP-23 | SI-7 (M H) | SI-7: collected facts |
| SIP-24 | SI-7 (M H) | SI-7: collected facts |
| SIP-25 | SI-7 (M H) | SI-7: collected facts |
| SIP-26 | SI-7 (M H) | SI-7: collected facts |
| SIP-27 | SI-8 (M H) | SI-8: collected facts |
| SIP-28 | SI-10 (M H) | SI-10: 23 STIG rules, collected facts |
| SIP-29 | SI-11 (M H) | SI-11: 135 STIG rules, collected facts |
| SIP-30 | SI-11 (M H) | SI-11: 135 STIG rules, collected facts |
| SIP-31 | SI-12 (L M H) | SI-12: collected facts |
| SIP-32 | SI-12 (L M H) | SI-12: collected facts |
| SIP-33 | SI-16 (M H) | SI-16: 45 STIG rules, collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| SI-1 | L M H | nist_800_53 module reads collected facts (system_information_integrity/si_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SI-2 | L M H | 48 STIG rules (AS24, AZLX, CD16, CNTR, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN25, almalinux_9, ansible_automation_controller_as, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, cisco_nx_os_switch_ndm, f5_big_ip_tmos_ndm, google_chrome, jboss_eap_6_3, juniper_ex_switches_ndm, mariadb_enterprise_10, microsoft_edge, mongodb_enterprise_7); nist_800_53 module reads collected facts (system_information_integrity/si_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SI-3 | L M H | 12 STIG rules (CNTR, cisco_asa_ips, f5_big_ip_tmos_alg, juniper_srx_sg_idps); nist_800_53 module reads collected facts (system_information_integrity/si_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SI-4 | L M H | 19 STIG rules (cisco_asa_firewall, cisco_asa_ips, f5_big_ip_tmos_alg, f5_big_ip_tmos_fw, juniper_srx_sg_alg, juniper_srx_sg_idps); nist_800_53 module reads collected facts (system_information_integrity/si_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SI-5 | L M H | nist_800_53 module reads collected facts (system_information_integrity/si_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SI-7 | M H | nist_800_53 module reads collected facts (system_information_integrity/si_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_csf_2_0, txramp |
| SI-8 | M H | nist_800_53 module reads collected facts (system_information_integrity/si_controls.rego); cited by cjis; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021 |
| SI-10 | M H | 23 STIG rules (CD16, MYS8, O19C, ansible_automation_controller_ws, f5_big_ip_tmos_alg, iis_10_server, iis_10_site, mariadb_enterprise_10, mongodb_enterprise_7, windows_server_dns); nist_800_53 module reads collected facts (system_information_integrity/si_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_csf_2_0, txramp |
| SI-11 | M H | 135 STIG rules (AS24, AZLX, CD16, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_as, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, google_chrome, iis_10_server, iis_10_site, jboss_eap_6_3, juniper_srx_sg_alg, juniper_srx_sg_ndm, mongodb_enterprise_7); nist_800_53 module reads collected facts (system_information_integrity/si_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, txramp |
| SI-12 | L M H | nist_800_53 module reads collected facts (system_information_integrity/si_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_800_171_r3, nist_csf_2_0, txramp |
| SI-16 | M H | 45 STIG rules (AZLX, CNTR, OL08, OL09, RHEL, SLES, UBTU, WN11, WN22, WN25, almalinux_9); nist_800_53 module reads collected facts (system_information_integrity/si_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_csf_2_0, txramp |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| SI | 11 | 11 | none |

<!-- END GENERATED TRACEABILITY -->
