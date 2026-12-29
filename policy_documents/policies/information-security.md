---
id: POL-ISP
title: Information Security Policy
version: "1.1"
status: published
owner_role: Chief Information Security Officer
approver_role: Chief Executive Officer
effective_date: "[date of approval]"
families: [PL, PM]
review_cycle_months: 12
scope: The umbrella policy. Governance, roles, risk acceptance, exceptions, review and how the topic policies fit together.
statements:
  - {id: ISP-01, spine: [PL-1], parameters: []}
  - {id: ISP-02, spine: [PL-1], parameters: []}
  - {id: ISP-03, spine: [PL-1], parameters: []}
  - {id: ISP-04, spine: [PL-1], parameters: []}
  - {id: ISP-05, spine: [PL-1], parameters: []}
  - {id: ISP-06, spine: [PL-1], parameters: [policy review]}
  - {id: ISP-07, spine: [PL-1], parameters: []}
  - {id: ISP-08, spine: [PL-1], parameters: []}
  - {id: ISP-09, spine: [RA-3], parameters: [risk assessment]}
  - {id: ISP-10, spine: [RA-3], parameters: []}
  - {id: ISP-11, spine: [PL-2], parameters: []}
  - {id: ISP-12, spine: [PL-10], parameters: []}
  - {id: ISP-13, spine: [PL-11], parameters: []}
  - {id: ISP-14, spine: [PL-8], parameters: []}
  - {id: ISP-15, spine: [CA-6], parameters: [authorisation renewal]}
  - {id: ISP-16, spine: [CA-6], parameters: []}
  - {id: ISP-17, spine: [CA-5], parameters: []}
  - {id: ISP-18, spine: [CA-5], parameters: []}
  - {id: ISP-19, spine: [PL-4], parameters: [rules of behaviour acceptance]}
  - {id: ISP-20, spine: [PL-4], parameters: []}
  - {id: ISP-21, spine: [PL-1, CM-6], parameters: []}
  - {id: ISP-22, spine: [PL-1], parameters: []}
  - {id: ISP-23, spine: [PL-1], parameters: []}
  - {id: ISP-24, spine: [PL-1], parameters: [exception maximum term]}
  - {id: ISP-25, spine: [PL-1], parameters: []}
  - {id: ISP-26, spine: [PL-1], parameters: []}
  - {id: ISP-27, spine: [PL-1], parameters: [exception register review]}
  - {id: ISP-28, spine: [PL-1], parameters: []}
  - {id: ISP-29, spine: [PL-1], parameters: [compliance report]}
---

# Information Security Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | Information Security Policy |
| Policy id | POL-ISP |
| Version | 1.1 |
| Status | published |
| Owner | Chief Information Security Officer |
| Approver | Chief Executive Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | PL, PM |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This is the organisation's top-level statement on how it protects information and the systems that hold it. It sets
who is responsible, how risk is accepted, how exceptions are granted, how often policies are reviewed and how the
topic policies relate to it. It does not repeat the detailed rules, which are in the topic policies.

## 2. Scope

The policy applies to all employees, contractors and third parties who use or run the organisation's information and
systems, and to all information and systems the organisation owns, rents or operates, wherever they are. It is the
parent of every other security policy of the organisation.

## 3. Roles and responsibilities

- **Chief Executive Officer (approver).** Approves this policy, sets the level of risk the organisation accepts and
  makes sure the information security function has the means to do its work.
- **Chief Information Security Officer (owner of this policy).** Owns this policy and oversees the topic policies,
  reports on security to the executive at each compliance report, keeps the exception register and decides which
  controls the organisation uses.
- **Chief Information Officer.** Approves the topic policies and the exceptions that the topic policies assign to the role.
- **Authorising official.** The senior person who decides, for a system, that the remaining risk is acceptable and
  that it may run.
- **System owner.** Is accountable for the security of a system, keeps its security plan and carries out the
  policies for it.
- **Information security function.** Runs the control framework, assesses compliance and advises on risk.
- **All personnel.** Follow the policies, complete the training and report security events.

## 4. Policy statements

### 4.1 The policy set

**ISP-01** The organisation shall keep a written policy for each of the security topics in Section 7.

**ISP-02** Each topic policy shall name its owner and its approver.

**ISP-03** A topic policy shall be approved by its named approver before it takes effect.

**ISP-04** A topic policy shall be communicated to the people it applies to.

**ISP-05** A topic policy shall not weaken this policy, and where a topic policy and this policy differ, the stricter requirement shall apply until the difference is resolved.

**ISP-06** The owner of each policy shall review it at least every [policy review: 12 months] and after a major security incident or a significant change to the organisation, its systems or the law that applies to it.

**ISP-07** The Chief Information Security Officer shall keep the policies, their approvals and their previous versions where all personnel can read the current version.

**ISP-08** Each person who uses the organisation's systems shall comply with the policies that apply to them and shall report any breach or suspected breach.

### 4.2 Risk and authorisation

**ISP-09** The organisation shall assess the security risk to each system, and to the organisation as a whole, at least every [risk assessment: 12 months] and before a significant change.

**ISP-10** The organisation shall record the result of each risk assessment.

**ISP-11** Each system shall have a documented security plan, approved by the authorising official, that states what the system is, what it holds, the controls that protect it and who is responsible for them.

**ISP-12** The system owner shall choose a set of security controls for each system that matches the system's importance and the risk assessment, using a published control baseline as the starting point.

**ISP-13** The system owner shall record every change made to the chosen baseline, with the reason and the approver.

**ISP-14** The organisation shall maintain a description of its security architecture and shall review it when systems or threats change significantly.

**ISP-15** The authorising official shall decide, before a system goes into use and at least every [authorisation renewal: 3 years] after that, whether the remaining risk is acceptable.

**ISP-16** The authorising official shall record each authorisation decision.

**ISP-17** A weakness found by an assessment, a scan or an audit shall be entered in a remediation plan with an owner and a due date.

**ISP-18** The remediation plan shall be reviewed against its due dates.

### 4.3 Conduct

**ISP-19** Each person shall read and accept the organisation's rules of behaviour for its systems before getting access, and again at least every [rules of behaviour acceptance: 12 months].

**ISP-20** The rules of behaviour shall state what is and is not allowed on the organisation's systems and the consequence of a breach.

### 4.4 Exceptions

**ISP-21** A person who cannot meet a requirement of a policy, or a setting that a benchmark or baseline calls for, shall ask for an exception in writing before the requirement is missed, naming the requirement, the system, the reason, the risk, the compensating measures and an end date.

**ISP-22** The owner of the policy concerned shall assess each exception request.

**ISP-23** The approver named in the policy concerned shall approve or refuse each exception request.

**ISP-24** An exception shall last no longer than [exception maximum term: 12 months] and shall never be open ended.

**ISP-25** An exception shall not be renewed without a new assessment.

**ISP-26** The Chief Information Security Officer shall keep an exception register that records each exception with its approver and end date.

**ISP-27** The Chief Information Security Officer shall review the open exceptions every [exception register review: 3 months].

### 4.5 Measuring compliance

**ISP-28** The Chief Information Security Officer shall measure compliance with the policies, by automated checks of system settings where they exist and by signed attestation where they do not.

**ISP-29** The Chief Information Security Officer shall report the compliance results and the open exceptions to the executive at least every [compliance report: 3 months].

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check |
| risk assessment | 12 months | convention, no library check |
| authorisation renewal | 3 years | convention, no library check |
| rules of behaviour acceptance | 12 months | convention, no library check |
| exception maximum term | 12 months | convention, no library check |
| exception register review | 3 months | convention, no library check |
| compliance report | 3 months | convention, no library check |

### Program management family (PM)

The NIST SP 800-53 program management (PM) family has no place in the spine, because no baseline selects it, so
this policy does not trace to it. Program-level duties such as the information security program plan, the
resources for it and the governance reporting line are written into Section 3 and statements ISP-01 to ISP-08 and
ISP-28 in the organisation's own words.

## 5. Exceptions

This section is the organisation-wide exception process and applies to every topic policy. Statements ISP-21 to
ISP-27 state it. A topic policy names its owner, who assesses its exceptions, and the role that approves them, and it may add
requirements that are specific to its topic. The Chief Executive Officer decides any exception that the owner of the
policy concerned recommends refusing and that the requester contests, and any exception that would leave a risk above the level the Chief Executive
Officer has set.

## 6. Compliance and enforcement

Compliance is measured as statements ISP-28 and ISP-29 describe. A breach of any policy may lead to disciplinary action, up to
and including dismissal, and a contractor's or third party's breach may end the contract. A breach that is also a
legal offence may be reported to the authorities.

## 7. Related documents

The topic policies, one for each family of the NIST SP 800-53 Rev. 5 catalog, are all published: Access Control;
Awareness and Training; Audit and Accountability; Assessment, Authorization and Monitoring; Configuration
Management; Contingency Planning; Identification and Authentication; Incident Response; Maintenance; Media
Protection; Physical and Environmental Protection; Personnel Security; Personally Identifiable Information
Processing and Transparency; Risk Assessment; System and Services Acquisition; System and Communications
Protection; System and Information Integrity; Supply Chain Risk Management. The README of this section lists them with
their status.

## 8. Definitions

- **Authorising official.** The senior person who accepts the remaining risk of a system on the organisation's behalf.
- **Baseline.** A published starting set of security controls chosen by the importance of a system.
- **Exception.** A written, approved and time-limited permission not to meet a requirement.
- **Risk acceptance.** The decision, by someone with the authority to make it, that a risk is tolerable.
- **Topic policy.** A policy that covers one family of controls, such as access control.

## 9. Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | [date of approval] | First published version of the reference policy. |
| 1.1 | [date of approval] | Section 7 lists the eleven further published topic policies. No statement changed. |

<!-- BEGIN GENERATED TRACEABILITY: do not edit; run make policy-documents -->

## Appendix A. Traceability (generated)

Generated by `scripts/gen_policy_traceability.py` from the 800-53 spine (`converters/exports/crosswalk_csv/dist/spine_800_53.csv`) and the library's crosswalk data. Do not edit by hand: run `make policy-documents`. Baseline letters are L (Low), M (Moderate), H (High). "Evidence" says how the library checks the control: STIG rules mapped to it, and whether the library's NIST SP 800-53 module reads collected facts or takes a signed attestation. A control with no STIG rule and no evaluation from collected facts is marked "attestation only: no automated check in the library".

### A.1 Statements and the controls they carry out

| Statement | Spine controls (baseline) | Evidence in this library |
|---|---|---|
| ISP-01 | PL-1 (L M H) | PL-1: collected facts |
| ISP-02 | PL-1 (L M H) | PL-1: collected facts |
| ISP-03 | PL-1 (L M H) | PL-1: collected facts |
| ISP-04 | PL-1 (L M H) | PL-1: collected facts |
| ISP-05 | PL-1 (L M H) | PL-1: collected facts |
| ISP-06 | PL-1 (L M H) | PL-1: collected facts |
| ISP-07 | PL-1 (L M H) | PL-1: collected facts |
| ISP-08 | PL-1 (L M H) | PL-1: collected facts |
| ISP-09 | RA-3 (L M H) | RA-3: collected facts |
| ISP-10 | RA-3 (L M H) | RA-3: collected facts |
| ISP-11 | PL-2 (L M H) | PL-2: collected facts |
| ISP-12 | PL-10 (L M H) | PL-10: collected facts |
| ISP-13 | PL-11 (L M H) | PL-11: collected facts |
| ISP-14 | PL-8 (M H) | PL-8: collected facts |
| ISP-15 | CA-6 (L M H) | CA-6: collected facts |
| ISP-16 | CA-6 (L M H) | CA-6: collected facts |
| ISP-17 | CA-5 (L M H) | CA-5: collected facts |
| ISP-18 | CA-5 (L M H) | CA-5: collected facts |
| ISP-19 | PL-4 (L M H) | PL-4: collected facts |
| ISP-20 | PL-4 (L M H) | PL-4: collected facts |
| ISP-21 | CM-6 (L M H); PL-1 (L M H) | CM-6: 1271 STIG rules, collected facts; PL-1: collected facts |
| ISP-22 | PL-1 (L M H) | PL-1: collected facts |
| ISP-23 | PL-1 (L M H) | PL-1: collected facts |
| ISP-24 | PL-1 (L M H) | PL-1: collected facts |
| ISP-25 | PL-1 (L M H) | PL-1: collected facts |
| ISP-26 | PL-1 (L M H) | PL-1: collected facts |
| ISP-27 | PL-1 (L M H) | PL-1: collected facts |
| ISP-28 | PL-1 (L M H) | PL-1: collected facts |
| ISP-29 | PL-1 (L M H) | PL-1: collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| CA-5 | L M H | nist_800_53 module reads collected facts (assessment_authorization/ca_controls.rego); cited by cjis, govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CA-6 | L M H | nist_800_53 module reads collected facts (assessment_authorization/ca_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, txramp |
| CM-6 | L M H | 1271 STIG rules (AS24, AZLX, CISC, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, active_directory_domain, active_directory_forest, almalinux_9, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, cisco_asa_firewall, cisco_asa_ndm, cisco_asa_vpn, cisco_nx_os_switch_l2s, cisco_nx_os_switch_ndm, cisco_nx_os_switch_rtr, f5_big_ip_tmos_alg, f5_big_ip_tmos_dns, f5_big_ip_tmos_fw, f5_big_ip_tmos_ndm, f5_big_ip_tmos_vpn, google_chrome, iis_10_server, iis_10_site, jboss_eap_6_3, juniper_ex_switches_l2s, juniper_ex_switches_ndm, juniper_ex_switches_rtr, juniper_router_ndm, juniper_router_rtr, juniper_srx_sg_idps, juniper_srx_sg_ndm, juniper_srx_sg_vpn, mongodb_enterprise_7, office_365_proplus, windows_server_dns); nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| PL-1 | L M H | nist_800_53 module reads collected facts (planning/pl_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| PL-2 | L M H | nist_800_53 module reads collected facts (planning/pl_controls.rego); cited by govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| PL-4 | L M H | nist_800_53 module reads collected facts (planning/pl_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |
| PL-8 | M H | nist_800_53 module reads collected facts (planning/pl_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| PL-10 | L M H | nist_800_53 module reads collected facts (planning/pl_controls.rego); selected by maps fedramp, govramp |
| PL-11 | L M H | nist_800_53 module reads collected facts (planning/pl_controls.rego); selected by maps fedramp, govramp |
| RA-3 | L M H | nist_800_53 module reads collected facts (risk_assessment/ra_controls.rego); cited by govramp, irs_1075; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| PL | 6 | 6 | none |
| PM | 0 | 0 | none |

<!-- END GENERATED TRACEABILITY -->
