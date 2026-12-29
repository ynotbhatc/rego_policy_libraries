---
id: POL-CA
title: Assessment, Authorization and Monitoring Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [CA]
review_cycle_months: 12
scope: How security controls are assessed and tested, how systems are authorised to run and to exchange data, how weaknesses are tracked to closure and how security is monitored between assessments.
statements:
  - {id: CAP-01, spine: [CA-1], parameters: [policy review]}
  - {id: CAP-02, spine: [CA-2], parameters: [control assessment]}
  - {id: CAP-03, spine: [CA-2, CA-6], parameters: []}
  - {id: CAP-04, spine: [CA-2], parameters: []}
  - {id: CAP-05, spine: [CA-2], parameters: []}
  - {id: CAP-06, spine: [CA-2], parameters: []}
  - {id: CAP-07, spine: [CA-2], parameters: []}
  - {id: CAP-08, spine: [CA-2], parameters: [assessment report]}
  - {id: CAP-09, spine: [CA-8], parameters: [penetration test]}
  - {id: CAP-10, spine: [CA-8], parameters: []}
  - {id: CAP-11, spine: [CA-8], parameters: []}
  - {id: CAP-12, spine: [CA-8], parameters: []}
  - {id: CAP-13, spine: [CA-8], parameters: []}
  - {id: CAP-14, spine: [CA-3], parameters: []}
  - {id: CAP-15, spine: [CA-3], parameters: []}
  - {id: CAP-16, spine: [CA-3], parameters: []}
  - {id: CAP-17, spine: [CA-3], parameters: [exchange agreement review]}
  - {id: CAP-18, spine: [CA-3], parameters: []}
  - {id: CAP-19, spine: [CA-9], parameters: []}
  - {id: CAP-20, spine: [CA-9], parameters: []}
  - {id: CAP-21, spine: [CA-9], parameters: [internal connection review]}
  - {id: CAP-22, spine: [CA-9], parameters: []}
  - {id: CAP-23, spine: [CA-5], parameters: []}
  - {id: CAP-24, spine: [CA-5], parameters: [remediation plan update]}
  - {id: CAP-25, spine: [CA-5], parameters: []}
  - {id: CAP-26, spine: [CA-5], parameters: []}
  - {id: CAP-27, spine: [CA-6], parameters: []}
  - {id: CAP-28, spine: [CA-6], parameters: []}
  - {id: CAP-29, spine: [CA-6], parameters: []}
  - {id: CAP-30, spine: [CA-6], parameters: []}
  - {id: CAP-31, spine: [CA-6], parameters: []}
  - {id: CAP-32, spine: [CA-6, CA-7], parameters: []}
  - {id: CAP-33, spine: [CA-6], parameters: []}
  - {id: CAP-34, spine: [CA-6], parameters: [authorisation renewal]}
  - {id: CAP-35, spine: [CA-7], parameters: []}
  - {id: CAP-36, spine: [CA-7], parameters: []}
  - {id: CAP-37, spine: [CA-7], parameters: []}
  - {id: CAP-38, spine: [CA-7], parameters: []}
  - {id: CAP-39, spine: [CA-7], parameters: []}
  - {id: CAP-40, spine: [CA-7], parameters: []}
  - {id: CAP-41, spine: [CA-7, CA-5], parameters: []}
  - {id: CAP-42, spine: [CA-7], parameters: [security status report]}
---

# Assessment, Authorization and Monitoring Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | Assessment, Authorization and Monitoring Policy |
| Policy id | POL-CA |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | CA |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy makes sure that the organisation knows whether its security controls work, that a named senior person
decides whether each system may run, and that weaknesses are fixed on a date someone has agreed to. It also sets how
connections between systems are approved and how security is watched between one assessment and the next.

## 2. Scope

The policy covers every system the organisation owns, rents or operates, the controls that several systems share, and
every exchange of information with a system outside the organisation or between systems inside it. The method for
assessing risk belongs to risk assessment, and the search for flaws in software is in the System and Information
Integrity Policy.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Runs the assessment programme and the monitoring strategy, chooses
  assessors and keeps the register of remediation plans.
- **Authorising official.** The senior person who decides, for a system or a set of shared controls, that the
  remaining risk is acceptable.
- **System owner.** Prepares the system for assessment, keeps its remediation plan current and asks for approval of its
  connections.
- **Assessor.** Tests the controls, independently of the people who built or run them, and reports what was found.
- **Shared control owner.** Runs controls that several systems rely on, such as a data centre or a sign-in service, and
  tells those systems when the controls change.
- **Chief Information Officer (approver).** Names the authorising officials and approves this policy and any exception.

## 4. Policy statements

### 4.1 Governance

**CAP-01** The policy owner shall review this policy and the assessment, authorisation and monitoring procedures at least every [policy review: 12 months] and after any significant change to the organisation or its systems.

### 4.2 Assessing controls

**CAP-02** The policy owner shall have the security and privacy controls of each system assessed at least every [control assessment: 12 months].

**CAP-03** The system owner shall have the controls of a new system, or of a system that has changed significantly, assessed before it goes into use.

**CAP-04** The policy owner shall choose assessors who have the skills for the work and who did not build, run or manage the system they assess.

**CAP-05** The assessor shall write a plan for each assessment that states the controls to be tested, how each will be tested, who will do it and when.

**CAP-06** The authorising official shall approve the assessment plan before the assessment starts.

**CAP-07** The assessor shall test whether each control is in place, works as intended and gives the protection it is meant to give.

**CAP-08** The assessor shall give a written report of the results to the system owner and the authorising official within [assessment report: 30 days] of finishing the tests.

### 4.3 Penetration testing

**CAP-09** The policy owner shall have every system that can be reached from the internet, and every system the organisation cannot work without, penetration tested at least every [penetration test: 12 months].

**CAP-10** The system owner shall have a system in the scope of statement CAP-09 penetration tested again after a significant change to the system or its network.

**CAP-11** The policy owner shall use penetration testers who are independent of the people who build and run the system.

**CAP-12** The system owner and the testers shall agree the scope, the limits, the timing and the emergency contacts in writing before a penetration test starts.

**CAP-13** The system owner shall have each exploitable weakness that a penetration test finds tested again after it is fixed.

### 4.4 Exchanging information with other organisations

**CAP-14** The authorising official shall approve each exchange of information between a system and a system outside the organisation before it starts.

**CAP-15** The system owner shall have a signed agreement with the other party for each such exchange.

**CAP-16** Each agreement shall describe the connection, the information exchanged and its sensitivity, the security and privacy requirements, and what each party is responsible for.

**CAP-17** The system owner shall review each agreement at least every [exchange agreement review: 12 months].

**CAP-18** The system owner shall end an exchange when its purpose ends or its agreement lapses.

### 4.5 Connections inside the organisation

**CAP-19** The system owner shall approve each connection between the system and another internal system or class of device before it is made.

**CAP-20** The system owner shall record, for each internal connection, how the two sides connect, what information passes and how it is protected.

**CAP-21** The system owner shall review the need for each internal connection at least every [internal connection review: 12 months].

**CAP-22** The system owner shall remove an internal connection when it is no longer needed or when either side no longer meets its security requirements.

### 4.6 Remediation plans

**CAP-23** The system owner shall enter every weakness found by an assessment, a scan, a test or an audit in the system's remediation plan, with the action to be taken, a person responsible and a due date.

**CAP-24** The system owner shall update the remediation plan at least every [remediation plan update: 1 month].

**CAP-25** The policy owner shall report each action that has passed its due date to the authorising official.

**CAP-26** A person other than the one who made the fix shall confirm that a weakness is gone before its entry is closed.

### 4.7 Authorisation

**CAP-27** The Chief Information Officer shall name a senior person as the authorising official for each system.

**CAP-28** The Chief Information Officer shall name a senior person as the authorising official for each set of controls that several systems share.

**CAP-29** A system shall not go into use until its authorising official has accepted the remaining risk in writing.

**CAP-30** The authorising official shall base the decision on the security plan, the latest assessment report and the remediation plan.

**CAP-31** The authorising official for a set of shared controls shall approve the controls before any system relies on them.

**CAP-32** The shared control owner shall tell the owners of the systems that rely on a shared control when the control changes or fails.

**CAP-33** The authorising official of a system shall state in the decision which shared controls the system relies on.

**CAP-34** The authorising official shall renew or withdraw each authorisation at least every [authorisation renewal: 3 years], and whenever a significant change or incident alters the risk.

### 4.8 Continuous monitoring

**CAP-35** The policy owner shall keep a monitoring strategy that states what is measured for each system, how often it is measured and how often each control is checked between full assessments.

**CAP-36** The strategy shall cover whether controls still work, whether systems still meet the organisation's requirements, and whether changes to systems or their surroundings have altered the risk.

**CAP-37** The system owner shall have the measurements and checks of the strategy carried out, by automated means wherever the platform allows it.

**CAP-38** The policy owner shall have the ongoing checks of controls made or confirmed by people who are independent of the system.

**CAP-39** The policy owner shall analyse the results of assessments and monitoring together, to find causes and trends that no single result shows.

**CAP-40** The system owner shall act on what the analysis shows.

**CAP-41** The system owner shall enter in the remediation plan any weakness the analysis shows that is not fixed at once.

**CAP-42** The policy owner shall report the security and privacy status of each system to its authorising official at least every [security status report: 3 months].

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last review with the organisation's own value (CA-1 in `frameworks/federal/nist/sp_800_53/assessment_authorization/ca_controls.rego`) |
| control assessment | 12 months | `frameworks/federal/cmmc/cmmc_security_assessment.rego` (CMMC 3.12.1, defence contractors: the organisation's own assessment interval may not exceed 365 days) |
| assessment report | 30 days | convention, no library check |
| penetration test | 12 months | `frameworks/financial/pci_dss/security_testing/requirement_11.rego` (PCI DSS 11.4, payment card data: at least every 12 months, by an independent tester). The NCSC CAF check in `frameworks/compliance/ncsc_caf/caf_b4_system_security.rego` also uses 365 days |
| exchange agreement review | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last review with the organisation's own value (CA-3 in `frameworks/federal/nist/sp_800_53/assessment_authorization/ca_controls.rego`) |
| internal connection review | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last review with the organisation's own value (CA-9 in `frameworks/federal/nist/sp_800_53/assessment_authorization/ca_controls.rego`) |
| remediation plan update | 1 month | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last update with the organisation's own value (CA-5 in `frameworks/federal/nist/sp_800_53/assessment_authorization/ca_controls.rego`) |
| authorisation renewal | 3 years | convention, no library check of a fixed value; the same value as the Information Security Policy. The library's NIST SP 800-53 module compares the days since the last authorisation with the organisation's own value (CA-6 in `frameworks/federal/nist/sp_800_53/assessment_authorization/ca_controls.rego`) |
| security status report | 3 months | convention, no library check of a fixed value; the same cycle as the compliance report of the Information Security Policy. The library's NIST SP 800-53 module compares the days since the last report with the organisation's own value (CA-7 in `frameworks/federal/nist/sp_800_53/assessment_authorization/ca_controls.rego`) |

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the exception register. No exception may let a system run without a named authorising official. An exception to the assessment interval of statement CAP-02 states the monitoring that takes its place until the assessment is done.

## 6. Compliance and enforcement

The policy owner reports for each compliance report of the Information Security Policy on systems without a current
assessment or authorisation, remediation actions past their due date and exchanges without a current agreement. The
information security function checks the records against this policy, using the automated checks cited in Appendix A
where they exist and signed attestation where they do not. A system that runs without authorisation may be
disconnected. A breach of this policy may lead to disciplinary action, and a contractor's breach may end the
contract.

## 7. Related documents

- Information Security Policy
- Access Control Policy
- Configuration Management Policy
- System and Information Integrity Policy
- Incident Response Policy
- System security plans, assessment reports and remediation plans (the organisation's own)

## 8. Definitions

- **Assessment.** A planned test of whether security and privacy controls are in place and work.
- **Authorisation.** The written decision of a senior person that a system may run with the risk that remains.
- **Remediation plan.** The list of a system's known weaknesses, each with an action, a person responsible and a due date.
- **Shared control.** A control that one team runs and several systems rely on.
- **Penetration test.** An agreed attempt to break into a system, made to find weaknesses before an attacker does.
- **Continuous monitoring.** Regular checks, between full assessments, that controls still work.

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
| CAP-01 | CA-1 (L M H) | CA-1: collected facts |
| CAP-02 | CA-2 (L M H) | CA-2: collected facts |
| CAP-03 | CA-2 (L M H); CA-6 (L M H) | CA-2: collected facts; CA-6: collected facts |
| CAP-04 | CA-2 (L M H) | CA-2: collected facts |
| CAP-05 | CA-2 (L M H) | CA-2: collected facts |
| CAP-06 | CA-2 (L M H) | CA-2: collected facts |
| CAP-07 | CA-2 (L M H) | CA-2: collected facts |
| CAP-08 | CA-2 (L M H) | CA-2: collected facts |
| CAP-09 | CA-8 (H) | CA-8: collected facts |
| CAP-10 | CA-8 (H) | CA-8: collected facts |
| CAP-11 | CA-8 (H) | CA-8: collected facts |
| CAP-12 | CA-8 (H) | CA-8: collected facts |
| CAP-13 | CA-8 (H) | CA-8: collected facts |
| CAP-14 | CA-3 (L M H) | CA-3: 1 STIG rules, collected facts |
| CAP-15 | CA-3 (L M H) | CA-3: 1 STIG rules, collected facts |
| CAP-16 | CA-3 (L M H) | CA-3: 1 STIG rules, collected facts |
| CAP-17 | CA-3 (L M H) | CA-3: 1 STIG rules, collected facts |
| CAP-18 | CA-3 (L M H) | CA-3: 1 STIG rules, collected facts |
| CAP-19 | CA-9 (L M H) | CA-9: collected facts |
| CAP-20 | CA-9 (L M H) | CA-9: collected facts |
| CAP-21 | CA-9 (L M H) | CA-9: collected facts |
| CAP-22 | CA-9 (L M H) | CA-9: collected facts |
| CAP-23 | CA-5 (L M H) | CA-5: collected facts |
| CAP-24 | CA-5 (L M H) | CA-5: collected facts |
| CAP-25 | CA-5 (L M H) | CA-5: collected facts |
| CAP-26 | CA-5 (L M H) | CA-5: collected facts |
| CAP-27 | CA-6 (L M H) | CA-6: collected facts |
| CAP-28 | CA-6 (L M H) | CA-6: collected facts |
| CAP-29 | CA-6 (L M H) | CA-6: collected facts |
| CAP-30 | CA-6 (L M H) | CA-6: collected facts |
| CAP-31 | CA-6 (L M H) | CA-6: collected facts |
| CAP-32 | CA-6 (L M H); CA-7 (L M H) | CA-6: collected facts; CA-7: collected facts |
| CAP-33 | CA-6 (L M H) | CA-6: collected facts |
| CAP-34 | CA-6 (L M H) | CA-6: collected facts |
| CAP-35 | CA-7 (L M H) | CA-7: collected facts |
| CAP-36 | CA-7 (L M H) | CA-7: collected facts |
| CAP-37 | CA-7 (L M H) | CA-7: collected facts |
| CAP-38 | CA-7 (L M H) | CA-7: collected facts |
| CAP-39 | CA-7 (L M H) | CA-7: collected facts |
| CAP-40 | CA-7 (L M H) | CA-7: collected facts |
| CAP-41 | CA-5 (L M H); CA-7 (L M H) | CA-5: collected facts; CA-7: collected facts |
| CAP-42 | CA-7 (L M H) | CA-7: collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| CA-1 | L M H | nist_800_53 module reads collected facts (assessment_authorization/ca_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CA-2 | L M H | nist_800_53 module reads collected facts (assessment_authorization/ca_controls.rego); cited by govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CA-3 | L M H | 1 STIG rule (WN22); nist_800_53 module reads collected facts (assessment_authorization/ca_controls.rego); cited by cjis, govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CA-5 | L M H | nist_800_53 module reads collected facts (assessment_authorization/ca_controls.rego); cited by cjis, govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CA-6 | L M H | nist_800_53 module reads collected facts (assessment_authorization/ca_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, txramp |
| CA-7 | L M H | nist_800_53 module reads collected facts (assessment_authorization/ca_controls.rego); cited by govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CA-8 | H | nist_800_53 module reads collected facts (assessment_authorization/ca_controls.rego); cited by govramp; selected by maps fedramp, govramp, irs_1075_2021, nist_csf_2_0, txramp |
| CA-9 | L M H | nist_800_53 module reads collected facts (assessment_authorization/ca_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_csf_2_0, txramp |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| CA | 7 | 7 | none |

<!-- END GENERATED TRACEABILITY -->
