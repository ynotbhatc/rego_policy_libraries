---
id: POL-RA
title: Risk Assessment Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [RA]
review_cycle_months: 12
scope: Security categorisation, risk assessment, vulnerability monitoring and scanning.
statements:
  - {id: RAP-01, spine: [RA-1], parameters: [policy review]}
  - {id: RAP-02, spine: [RA-2], parameters: []}
  - {id: RAP-03, spine: [RA-2, PL-2], parameters: []}
  - {id: RAP-04, spine: [RA-2], parameters: []}
  - {id: RAP-05, spine: [RA-2], parameters: [rating review]}
  - {id: RAP-06, spine: [RA-3], parameters: []}
  - {id: RAP-07, spine: [RA-3], parameters: [risk assessment]}
  - {id: RAP-08, spine: [RA-3], parameters: []}
  - {id: RAP-09, spine: [RA-3], parameters: []}
  - {id: RAP-10, spine: [RA-3], parameters: []}
  - {id: RAP-11, spine: [RA-3], parameters: []}
  - {id: RAP-12, spine: [RA-3], parameters: []}
  - {id: RAP-13, spine: [RA-5], parameters: [vulnerability scan]}
  - {id: RAP-14, spine: [RA-5], parameters: [new vulnerability scan]}
  - {id: RAP-15, spine: [RA-5], parameters: [external scan]}
  - {id: RAP-16, spine: [RA-5], parameters: []}
  - {id: RAP-17, spine: [RA-5], parameters: []}
  - {id: RAP-18, spine: [RA-5], parameters: []}
  - {id: RAP-19, spine: [RA-5], parameters: []}
  - {id: RAP-20, spine: [RA-5], parameters: []}
  - {id: RAP-21, spine: [RA-5], parameters: []}
  - {id: RAP-22, spine: [RA-5, SI-2], parameters: []}
  - {id: RAP-23, spine: [RA-5], parameters: []}
  - {id: RAP-24, spine: [RA-5], parameters: []}
  - {id: RAP-25, spine: [RA-5], parameters: []}
  - {id: RAP-26, spine: [RA-5], parameters: [vulnerability report acknowledgement]}
  - {id: RAP-27, spine: [RA-7], parameters: []}
  - {id: RAP-28, spine: [RA-7, CA-6], parameters: []}
  - {id: RAP-29, spine: [RA-7, CA-5], parameters: []}
  - {id: RAP-30, spine: [RA-7, CA-5], parameters: []}
  - {id: RAP-31, spine: [RA-9], parameters: []}
  - {id: RAP-32, spine: [RA-9], parameters: []}
  - {id: RAP-33, spine: [RA-9], parameters: []}
---

# Risk Assessment Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | Risk Assessment Policy |
| Policy id | POL-RA |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | RA |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy sets how the organisation finds out what could harm its systems and information, how likely and how
serious that harm is, and what it decides to do about it. It covers rating each system by importance, assessing its
risks, scanning it for known weaknesses and acting on what is found.

## 2. Scope

The policy covers every system the organisation owns, rents or operates, including cloud services, network devices,
databases, applications, containers and services run by suppliers on its behalf. It covers risks to the
organisation and risks to the people whose personal data it holds. The level of risk the organisation accepts is
set under the Information Security Policy. The time allowed to fix a flaw is in the System and Information
Integrity Policy, and supplier risk is treated in detail in the Supply Chain Risk Management Policy.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Keeps this policy and the risk method current, runs the
  vulnerability scans, keeps the organisation's risk register and reports to the approver.
- **System owner.** Rates the system, has its risks assessed, makes sure all of it is scanned and acts on the
  findings.
- **Authorising official.** Approves the rating of a system and is the only person who may accept its remaining
  risk.
- **Information owner.** Tells the system owner how much harm would follow if the information were disclosed,
  changed or lost.
- **Security operations.** Runs scans, analyses the results and passes confirmed findings to the system owner.
- **Chief Information Officer (approver).** Approves this policy and any exception.

## 4. Policy statements

### 4.1 Governance

**RAP-01** The policy owner shall review this policy and the risk assessment procedures at least every [policy review: 12 months] and after any significant change in the threats the organisation faces.

### 4.2 Rating systems by importance

**RAP-02** The system owner shall rate each system as low, moderate or high impact, according to the harm that would follow if its information were disclosed, wrongly changed or unavailable.

**RAP-03** The system owner shall record the rating and the reasons for it in the security plan of the system.

**RAP-04** The authorising official shall approve the rating before the controls of the system are chosen.

**RAP-05** The system owner shall review the rating at least every [rating review: 12 months] and whenever the system starts to hold a new kind of information.

### 4.3 Assessing risk

**RAP-06** The system owner shall have the risks of a system assessed before it goes into use, covering the threats, the weaknesses, the likelihood of harm and its size.

**RAP-07** The system owner shall have the assessment updated at least every [risk assessment: 12 months].

**RAP-08** The system owner shall have the assessment updated when the system, its surroundings or the threats to it change significantly.

**RAP-09** The assessment shall cover harm to individuals from the way the system handles their personal data.

**RAP-10** The assessment shall cover the risks that come with the suppliers, components and services the system depends on.

**RAP-11** The system owner shall record the results of each assessment and give them to the authorising official and the policy owner.

**RAP-12** The policy owner shall combine the results of the systems in one risk register for the organisation, so that risks shared by several systems are seen together.

### 4.4 Vulnerability monitoring and scanning

**RAP-13** Security operations shall scan every system for known vulnerabilities at least every [vulnerability scan: 7 days].

**RAP-14** Security operations shall scan the systems that may be affected within [new vulnerability scan: 2 business days] of a serious new vulnerability being announced.

**RAP-15** Security operations shall examine every system that can be reached from the Internet from outside the organisation's network at least every [external scan: 1 month].

**RAP-16** The scans shall cover every component in the inventory kept under the Configuration Management Policy.

**RAP-17** Security operations shall report to the system owner any component that a scan did not reach.

**RAP-18** Security operations shall update the list of vulnerabilities to look for before each scan.

**RAP-19** A scan shall use authorised privileged access wherever the platform allows it, so that it reads the real state of the component.

**RAP-20** Scan results shall name vulnerabilities, products and severity with public, standard identifiers and scales, so that results from different sources can be compared.

**RAP-21** Security operations shall analyse the results of each scan and record every confirmed vulnerability with its severity and the system owner responsible for it.

**RAP-22** The system owner shall have each confirmed vulnerability fixed within the patch windows of the System and Information Integrity Policy.

**RAP-23** Security operations shall tell the owners of similar systems about a vulnerability that is likely to affect them too.

**RAP-24** Security operations shall limit access to scan results to the people who need them to do their work.

### 4.5 Reports from outside

**RAP-25** The policy owner shall publish a contact point through which anyone can report a vulnerability in the organisation's systems.

**RAP-26** Security operations shall acknowledge a report from outside within [vulnerability report acknowledgement: 3 business days].

### 4.6 Responding to risk

**RAP-27** The system owner shall decide and record a response to every finding from an assessment, a scan, an audit or monitoring: reduce the risk, avoid it, share it or ask for it to be accepted.

**RAP-28** Only the authorising official shall accept a risk, in writing and within the level the Chief Executive Officer has set.

**RAP-29** The system owner shall give each action that reduces a risk an owner and a due date.

**RAP-30** The system owner shall track each of these actions until it is done.

### 4.7 Critical components

**RAP-31** The system owner shall identify the components and functions whose failure or compromise would stop an essential service.

**RAP-32** The system owner shall repeat this analysis when the system is designed, before a component is bought and before each major change.

**RAP-33** The system owner shall use the result to decide which components are protected, assessed and recovered first.

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check |
| rating review | 12 months | convention, no library check |
| risk assessment | 12 months | `frameworks/federal/cmmc/cmmc_risk_assessment.rego` (3.11.1: the interval may not exceed 365 days). The GovRAMP values in `frameworks/federal/govramp/govramp_parameters.rego` (RA-3) allow up to 3 years; the stricter value is recommended, and it equals the one in the Information Security Policy |
| vulnerability scan | 7 days | `frameworks/compliance/ncsc_caf/caf_b4_system_security.rego` (B4.d: last scan no more than 7 days old for the best result, 30 for an acceptable one). `frameworks/management/tisax/tisax_main.rego` (5.2.5) allows 30 days, `frameworks/federal/fedramp/fedramp_main.rego` (RA-5) 31 and `frameworks/financial/pci_dss/security_testing/requirement_11.rego` (11.3) 90; the strictest value is recommended |
| new vulnerability scan | 2 business days | convention, no library check of a fixed value; the library's NIST SP 800-53 module checks that such a scan is made (RA-5 in `frameworks/federal/nist/sp_800_53/risk_assessment/ra_controls.rego`) |
| external scan | 1 month | convention, no library check of this value; `frameworks/financial/pci_dss/security_testing/requirement_11.rego` (11.3) allows up to 90 days, so 1 month satisfies it |
| vulnerability report acknowledgement | 3 business days | convention, no library check |

The library's NIST SP 800-53 module for this family
(`frameworks/federal/nist/sp_800_53/risk_assessment/ra_controls.rego`) compares the age of the last assessment,
scan and update with the organisation's own values. In an AAC deployment the scanning of technology components is
done with Ansible fact gathering, which collects the facts these checks read. The policy itself names no tool.

Privacy impact assessments (RA-8) are required by the Personally Identifiable Information Processing and
Transparency Policy.

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the
owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the
exception register. An exception for a component that cannot be scanned names the component, the reason and the
other way its weaknesses will be found.

## 6. Compliance and enforcement

The policy owner reports for each compliance report of the Information Security Policy on systems without a current
rating or assessment, scan coverage and age, vulnerabilities open beyond their patch window and risks accepted. The
information security function checks systems against this policy, using the automated checks cited in Appendix A
where they exist and signed attestation where they do not. A breach of this policy may lead to disciplinary action,
and a contractor's breach may end the contract.

## 7. Related documents

- Information Security Policy
- System and Information Integrity Policy
- Configuration Management Policy
- Supply Chain Risk Management Policy
- Personally Identifiable Information Processing and Transparency Policy
- Risk assessment method and vulnerability scanning procedures (the organisation's own)

## 8. Definitions

- **Risk.** The chance that a threat uses a weakness, combined with the harm that would follow.
- **Vulnerability.** A weakness in a system, its settings or its procedures that a threat could use.
- **Impact rating.** The level (low, moderate or high) of harm that a loss of confidentiality, integrity or
  availability would cause.
- **Risk register.** The organisation's list of known risks, with the owner, the response and the state of each.
- **Scan.** An automated reading of a component that compares what is found with known vulnerabilities.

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
| RAP-01 | RA-1 (L M H) | RA-1: collected facts |
| RAP-02 | RA-2 (L M H) | RA-2: collected facts |
| RAP-03 | PL-2 (L M H); RA-2 (L M H) | PL-2: collected facts; RA-2: collected facts |
| RAP-04 | RA-2 (L M H) | RA-2: collected facts |
| RAP-05 | RA-2 (L M H) | RA-2: collected facts |
| RAP-06 | RA-3 (L M H) | RA-3: collected facts |
| RAP-07 | RA-3 (L M H) | RA-3: collected facts |
| RAP-08 | RA-3 (L M H) | RA-3: collected facts |
| RAP-09 | RA-3 (L M H) | RA-3: collected facts |
| RAP-10 | RA-3 (L M H) | RA-3: collected facts |
| RAP-11 | RA-3 (L M H) | RA-3: collected facts |
| RAP-12 | RA-3 (L M H) | RA-3: collected facts |
| RAP-13 | RA-5 (L M H) | RA-5: 1 STIG rules, collected facts |
| RAP-14 | RA-5 (L M H) | RA-5: 1 STIG rules, collected facts |
| RAP-15 | RA-5 (L M H) | RA-5: 1 STIG rules, collected facts |
| RAP-16 | RA-5 (L M H) | RA-5: 1 STIG rules, collected facts |
| RAP-17 | RA-5 (L M H) | RA-5: 1 STIG rules, collected facts |
| RAP-18 | RA-5 (L M H) | RA-5: 1 STIG rules, collected facts |
| RAP-19 | RA-5 (L M H) | RA-5: 1 STIG rules, collected facts |
| RAP-20 | RA-5 (L M H) | RA-5: 1 STIG rules, collected facts |
| RAP-21 | RA-5 (L M H) | RA-5: 1 STIG rules, collected facts |
| RAP-22 | RA-5 (L M H); SI-2 (L M H) | RA-5: 1 STIG rules, collected facts; SI-2: 48 STIG rules, collected facts |
| RAP-23 | RA-5 (L M H) | RA-5: 1 STIG rules, collected facts |
| RAP-24 | RA-5 (L M H) | RA-5: 1 STIG rules, collected facts |
| RAP-25 | RA-5 (L M H) | RA-5: 1 STIG rules, collected facts |
| RAP-26 | RA-5 (L M H) | RA-5: 1 STIG rules, collected facts |
| RAP-27 | RA-7 (L M H) | RA-7: collected facts |
| RAP-28 | CA-6 (L M H); RA-7 (L M H) | CA-6: collected facts; RA-7: collected facts |
| RAP-29 | CA-5 (L M H); RA-7 (L M H) | CA-5: collected facts; RA-7: collected facts |
| RAP-30 | CA-5 (L M H); RA-7 (L M H) | CA-5: collected facts; RA-7: collected facts |
| RAP-31 | RA-9 (M H) | RA-9: collected facts |
| RAP-32 | RA-9 (M H) | RA-9: collected facts |
| RAP-33 | RA-9 (M H) | RA-9: collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| CA-5 | L M H | nist_800_53 module reads collected facts (assessment_authorization/ca_controls.rego); cited by cjis, govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CA-6 | L M H | nist_800_53 module reads collected facts (assessment_authorization/ca_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, txramp |
| PL-2 | L M H | nist_800_53 module reads collected facts (planning/pl_controls.rego); cited by govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| RA-1 | L M H | nist_800_53 module reads collected facts (risk_assessment/ra_controls.rego); cited by govramp, irs_1075; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| RA-2 | L M H | nist_800_53 module reads collected facts (risk_assessment/ra_controls.rego); cited by irs_1075; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, iso_27001_2022, nist_csf_2_0, txramp |
| RA-3 | L M H | nist_800_53 module reads collected facts (risk_assessment/ra_controls.rego); cited by govramp, irs_1075; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| RA-5 | L M H | 1 STIG rule (CNTR); nist_800_53 module reads collected facts (risk_assessment/ra_controls.rego); cited by govramp, irs_1075; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| RA-7 | L M H | nist_800_53 module reads collected facts (risk_assessment/ra_controls.rego); cited by irs_1075; selected by maps fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| RA-9 | M H | nist_800_53 module reads collected facts (risk_assessment/ra_controls.rego); selected by maps fedramp, govramp, iso_27001_2022, nist_csf_2_0 |
| SI-2 | L M H | 48 STIG rules (AS24, AZLX, CD16, CNTR, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN25, almalinux_9, ansible_automation_controller_as, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, cisco_nx_os_switch_ndm, f5_big_ip_tmos_ndm, google_chrome, jboss_eap_6_3, juniper_ex_switches_ndm, mariadb_enterprise_10, microsoft_edge, mongodb_enterprise_7); nist_800_53 module reads collected facts (system_information_integrity/si_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| RA | 6 | 6 | none |

<!-- END GENERATED TRACEABILITY -->
