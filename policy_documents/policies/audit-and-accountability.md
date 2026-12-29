---
id: POL-AU
title: Audit and Accountability Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [AU]
review_cycle_months: 12
scope: Which events systems record, what a record holds, how records are protected, reviewed and kept, and how clocks are kept in step.
statements:
  - {id: AUP-01, spine: [AU-1], parameters: [policy review]}
  - {id: AUP-02, spine: [AU-2], parameters: []}
  - {id: AUP-03, spine: [AU-2], parameters: []}
  - {id: AUP-04, spine: [AU-2], parameters: [logged events review]}
  - {id: AUP-05, spine: [AU-3], parameters: []}
  - {id: AUP-06, spine: [AU-3], parameters: []}
  - {id: AUP-07, spine: [AU-4], parameters: [audit storage minimum]}
  - {id: AUP-08, spine: [AU-4], parameters: []}
  - {id: AUP-09, spine: [AU-5], parameters: [audit storage warning]}
  - {id: AUP-10, spine: [AU-5], parameters: [audit storage critical]}
  - {id: AUP-11, spine: [AU-5], parameters: []}
  - {id: AUP-12, spine: [AU-5], parameters: []}
  - {id: AUP-13, spine: [AU-6], parameters: [audit review frequency]}
  - {id: AUP-14, spine: [AU-6], parameters: []}
  - {id: AUP-15, spine: [AU-6], parameters: []}
  - {id: AUP-16, spine: [AU-7], parameters: []}
  - {id: AUP-17, spine: [AU-8], parameters: []}
  - {id: AUP-18, spine: [AU-8], parameters: []}
  - {id: AUP-19, spine: [AU-9], parameters: []}
  - {id: AUP-20, spine: [AU-9], parameters: []}
  - {id: AUP-21, spine: [AU-9], parameters: []}
  - {id: AUP-22, spine: [AU-11], parameters: [log retention]}
  - {id: AUP-23, spine: [AU-11], parameters: [log online availability]}
  - {id: AUP-24, spine: [AU-11], parameters: [log online availability]}
  - {id: AUP-25, spine: [AU-12], parameters: []}
  - {id: AUP-26, spine: [AU-12], parameters: []}
  - {id: AUP-27, spine: [AU-12], parameters: []}
---

# Audit and Accountability Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | Audit and Accountability Policy |
| Policy id | POL-AU |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | AU |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy makes sure the organisation can find out who did what, on which system and when. It sets which events are
recorded, what a record contains, how records are protected, reviewed and kept, and how the clocks that stamp them
are kept accurate.

## 2. Scope

The policy covers every system the organisation owns, rents or operates that handles organisation data or that can
change one that does: servers, workstations, network and security devices, databases, applications, cloud
services and the platforms that manage them. It covers audit records, the tools that make and read them, and the people
who administer those tools. How incidents found in the records are handled is in the Incident Response Policy.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Keeps this policy current, decides the minimum list of events to
  record and reports exceptions to the approver.
- **System owner.** Makes sure the system records the required events, keeps enough storage for the records and has
  the records reviewed.
- **Log platform administrator.** Runs the central log service, controls who can read it and applies the retention periods.
- **Security analyst.** Reviews records, investigates anything unusual and reports findings.
- **System administrators.** Keep audit services running on the systems they run, and do not alter or remove records.
- **Chief Information Officer (approver).** Approves this policy and any exception.

## 4. Policy statements

### 4.1 Governance

**AUP-01** The policy owner shall review this policy and the minimum list of recorded events at least every [policy review: 12 months] and after any significant change to the organisation's systems.

### 4.2 Events and content of records

**AUP-02** The policy owner and each system owner shall agree which events the system records and shall document the list.

**AUP-03** The list for every system shall include at least these events: sign-in and sign-out, successful and failed; creation, change and removal of accounts, groups and privileges; use of privileged commands; changes to security settings; changes to the audit configuration; failed attempts to read or change protected files and data; start and stop of security services; and the loading of kernel modules or other code into a running system.

**AUP-04** The policy owner shall review the list of recorded events at least every [logged events review: 12 months] against the threats the organisation faces.

**AUP-05** Each audit record shall show what happened, when it happened, where it happened, which source produced it, the outcome and the identity of every person, account or device involved.

**AUP-06** A Linux system shall write enriched audit records, in which numeric identifiers are resolved to names, so that a reader does not need the originating system to interpret them.

### 4.3 Storage and failure

**AUP-07** The system owner shall provide audit storage that holds at least [audit storage minimum: 1 week] of records at the system's busiest rate.

**AUP-08** Audit records shall be written to storage separate from the operating system and from user data, so that a full log store cannot stop the system or fill up other data.

**AUP-09** A system shall alert its administrators when free audit storage falls to [audit storage warning: 25% free].

**AUP-10** A system shall take the action the system owner has chosen for a critical shortage, which is a halt or a restriction to administrator access only, when free audit storage falls to [audit storage critical: 5% free].

**AUP-11** When a system cannot write audit records, because the store is full or has failed, it shall alert the system owner and the information security function.

**AUP-12** When a system cannot write audit records, it shall take the action the system owner has chosen rather than continue without recording.

### 4.4 Review and reporting

**AUP-13** A security analyst shall review audit records for signs of unauthorised or unusual activity at least every [audit review frequency: 7 days].

**AUP-14** The organisation shall correlate audit records from different systems, by automated means where it can, so that activity that crosses systems can be followed.

**AUP-15** A security analyst shall report suspected inappropriate or unusual activity to the information security function, which handles it under the Incident Response Policy.

**AUP-16** The log platform shall let an analyst search, sort, filter and report on records without changing the original records.

### 4.5 Time

**AUP-17** Every system shall keep its clock synchronised with an approved time source.

**AUP-18** Every system shall stamp audit records in, or convertible to, Coordinated Universal Time.

### 4.6 Protection and retention

**AUP-19** Audit records, audit settings and audit tools shall be readable and changeable only by the roles the log platform administrator has named.

**AUP-20** A system shall send its audit records to the central log service over an encrypted connection, promptly after they are made, so that a compromise of the system cannot erase them.

**AUP-21** A person who administers a system shall not hold the right to alter or delete that system's records in the central log service.

**AUP-22** Audit records shall be kept for at least [log retention: 12 months], and for longer where a law, contract or investigation requires.

**AUP-23** Records from the most recent [log online availability: 3 months] shall be searchable at once.

**AUP-24** Records older than [log online availability: 3 months] shall be restorable on request.

### 4.7 Generation

**AUP-25** Each system shall run its audit service from start-up and shall produce a record for every event on the list for that system.

**AUP-26** Only the administrators the system owner has named shall choose which events a system records.

**AUP-27** Every change to the choice of events a system records shall itself be recorded.

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check |
| logged events review | 12 months | convention, no library check |
| audit storage minimum | 1 week | `benchmarks/stig/rhel_9/audit_logging.rego` (RHEL-09-653030: the partition holding the audit log is reviewed and attested as large enough for at least one week of records) |
| audit storage warning | 25% free | `benchmarks/stig/rhel_9/audit_logging.rego` (RHEL-09-653035: space_left 25% or more of the audit volume) |
| audit storage critical | 5% free | `benchmarks/stig/rhel_9/audit_logging.rego` (RHEL-09-653045: admin_space_left 5% of the audit volume; RHEL-09-653050 sets the action to single-user mode) |
| audit review frequency | 7 days | convention, no library check |
| log retention | 12 months | convention, no library check |
| log online availability | 3 months | convention, no library check |

Other settings this policy relies on are checked in the same module, `benchmarks/stig/rhel_9/audit_logging.rego`:
the audit service is installed and active (RHEL-09-653010, RHEL-09-653015), full-store and error actions
(RHEL-09-653020, RHEL-09-653025), enriched records (RHEL-09-653100) and the rules for privileged commands, account
changes and file access failures (RHEL-09-6540xx). The CIS RHEL 9 module checks forwarding over TLS in
`benchmarks/cis/rhel_9/logging_validation.rego` (6.1.2.10 to 6.1.2.13).

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the exception register. An exception for a system that cannot forward its records to the central log service names where the records are kept and who reviews them.

## 6. Compliance and enforcement

The information security function checks, on the compliance reporting cycle of the Information Security Policy, that each system records the required events,
forwards them to the central log service and keeps the retention periods in this policy. It uses the automated
checks cited in Appendix A where they exist and signed attestation where they do not. A breach of this policy may
lead to disciplinary action, and a contractor's breach may end the contract. Tampering with audit records is treated
as a security incident.

## 7. Related documents

- Information Security Policy
- Access Control Policy
- Incident Response Policy
- System and Information Integrity Policy
- Log review and retention procedures (the organisation's own)

## 8. Definitions

- **Audit record.** A recorded entry that describes one event on a system.
- **Central log service.** A system, separate from those it collects from, that stores audit records from many systems.
- **Retention.** How long a record is kept before it may be deleted.
- **Time source.** A clock that systems trust and synchronise to.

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
| AUP-01 | AU-1 (L M H) | AU-1: collected facts |
| AUP-02 | AU-2 (L M H) | AU-2: collected facts |
| AUP-03 | AU-2 (L M H) | AU-2: collected facts |
| AUP-04 | AU-2 (L M H) | AU-2: collected facts |
| AUP-05 | AU-3 (L M H) | AU-3: 415 STIG rules, collected facts |
| AUP-06 | AU-3 (L M H) | AU-3: 415 STIG rules, collected facts |
| AUP-07 | AU-4 (L M H) | AU-4: 152 STIG rules, collected facts |
| AUP-08 | AU-4 (L M H) | AU-4: 152 STIG rules, collected facts |
| AUP-09 | AU-5 (L M H) | AU-5: 115 STIG rules, collected facts |
| AUP-10 | AU-5 (L M H) | AU-5: 115 STIG rules, collected facts |
| AUP-11 | AU-5 (L M H) | AU-5: 115 STIG rules, collected facts |
| AUP-12 | AU-5 (L M H) | AU-5: 115 STIG rules, collected facts |
| AUP-13 | AU-6 (L M H) | AU-6: 28 STIG rules, collected facts |
| AUP-14 | AU-6 (L M H) | AU-6: 28 STIG rules, collected facts |
| AUP-15 | AU-6 (L M H) | AU-6: 28 STIG rules, collected facts |
| AUP-16 | AU-7 (M H) | AU-7: 22 STIG rules, collected facts |
| AUP-17 | AU-8 (L M H) | AU-8: 50 STIG rules, collected facts |
| AUP-18 | AU-8 (L M H) | AU-8: 50 STIG rules, collected facts |
| AUP-19 | AU-9 (L M H) | AU-9: 213 STIG rules, collected facts |
| AUP-20 | AU-9 (L M H) | AU-9: 213 STIG rules, collected facts |
| AUP-21 | AU-9 (L M H) | AU-9: 213 STIG rules, collected facts |
| AUP-22 | AU-11 (L M H) | AU-11: collected facts |
| AUP-23 | AU-11 (L M H) | AU-11: collected facts |
| AUP-24 | AU-11 (L M H) | AU-11: collected facts |
| AUP-25 | AU-12 (L M H) | AU-12: 904 STIG rules, collected facts |
| AUP-26 | AU-12 (L M H) | AU-12: 904 STIG rules, collected facts |
| AUP-27 | AU-12 (L M H) | AU-12: 904 STIG rules, collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| AU-1 | L M H | nist_800_53 module reads collected facts (audit_accountability/au_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AU-2 | L M H | nist_800_53 module reads collected facts (audit_accountability/au_controls.rego); cited by cjis, govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AU-3 | L M H | 415 STIG rules (AS24, AZLX, CD16, CISC, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, cisco_asa_firewall, cisco_asa_ips, cisco_asa_ndm, cisco_asa_vpn, cisco_nx_os_switch_rtr, f5_big_ip_tmos_alg, f5_big_ip_tmos_fw, f5_big_ip_tmos_ndm, iis_10_server, iis_10_site, jboss_eap_6_3, juniper_ex_switches_ndm, juniper_ex_switches_rtr, juniper_router_ndm, juniper_router_rtr, juniper_srx_sg_ndm, mariadb_enterprise_10, mongodb_enterprise_7); nist_800_53 module reads collected facts (audit_accountability/au_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AU-4 | L M H | 152 STIG rules (AS24, AZLX, CD16, CISC, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_as, apple_macos_26, cisco_asa_ips, cisco_asa_ndm, cisco_nx_os_switch_ndm, f5_big_ip_tmos_fw, f5_big_ip_tmos_ndm, iis_10_server, iis_10_site, jboss_eap_6_3, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_alg, juniper_srx_sg_ndm, mariadb_enterprise_10, mongodb_enterprise_7); nist_800_53 module reads collected facts (audit_accountability/au_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, txramp |
| AU-5 | L M H | 115 STIG rules (AS24, AZLX, CD16, CISC, CNTR, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, almalinux_9, ansible_automation_controller_as, apache_tomcat_9, apple_macos_26, cisco_asa_firewall, cisco_asa_ips, cisco_asa_ndm, cisco_asa_vpn, f5_big_ip_tmos_fw, f5_big_ip_tmos_ndm, iis_10_server, iis_10_site, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_alg, juniper_srx_sg_ndm, mariadb_enterprise_10, mongodb_enterprise_7); nist_800_53 module reads collected facts (audit_accountability/au_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_800_171_r3, txramp |
| AU-6 | L M H | 28 STIG rules (AZLX, CNTR, OL08, OL09, RHEL, SLES, UBTU, almalinux_9, apple_macos_26); nist_800_53 module reads collected facts (audit_accountability/au_controls.rego); cited by cjis, govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AU-7 | M H | 22 STIG rules (AZLX, OL08, OL09, RHEL, SLES, UBTU, almalinux_9, ansible_automation_controller_as, apple_macos_26); nist_800_53 module reads collected facts (audit_accountability/au_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_800_171_r3, nist_csf_2_0 |
| AU-8 | L M H | 50 STIG rules (AS24, AZLX, CD16, CISC, CNTR, ESXI, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, almalinux_9, apple_macos_26, cisco_asa_ndm, cisco_nx_os_switch_ndm, f5_big_ip_tmos_ndm, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_ndm, mariadb_enterprise_10); nist_800_53 module reads collected facts (audit_accountability/au_controls.rego); cited by cjis, govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |
| AU-9 | L M H | 213 STIG rules (AS24, AZLX, CD16, CISC, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_as, apache_tomcat_9, apple_macos_26, cisco_asa_ndm, iis_10_server, iis_10_site, jboss_eap_6_3, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_ndm, mariadb_enterprise_10, mongodb_enterprise_7, windows_server_dns); nist_800_53 module reads collected facts (audit_accountability/au_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AU-11 | L M H | nist_800_53 module reads collected facts (audit_accountability/au_controls.rego); cited by cjis, govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AU-12 | L M H | 904 STIG rules (AS24, AZLX, CD16, CISC, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_as, apache_tomcat_9, apple_macos_26, cisco_asa_ips, cisco_asa_ndm, cisco_asa_vpn, cisco_nx_os_switch_ndm, f5_big_ip_tmos_alg, f5_big_ip_tmos_fw, f5_big_ip_tmos_ndm, google_chrome, jboss_eap_6_3, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_alg, juniper_srx_sg_idps, juniper_srx_sg_ndm, mariadb_enterprise_10, mongodb_enterprise_7, windows_server_dns); nist_800_53 module reads collected facts (audit_accountability/au_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| AU | 11 | 11 | none |

<!-- END GENERATED TRACEABILITY -->
