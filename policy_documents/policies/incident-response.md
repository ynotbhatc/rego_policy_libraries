---
id: POL-IR
title: Incident Response Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [IR]
review_cycle_months: 12
scope: How security incidents are prepared for, reported, handled, recorded and learned from, and how the response is trained and tested.
statements:
  - {id: IRP-01, spine: [IR-1], parameters: [policy review]}
  - {id: IRP-02, spine: [IR-8], parameters: []}
  - {id: IRP-03, spine: [IR-8], parameters: []}
  - {id: IRP-04, spine: [IR-8], parameters: [incident response plan review]}
  - {id: IRP-05, spine: [IR-8], parameters: []}
  - {id: IRP-06, spine: [IR-2], parameters: [incident response training]}
  - {id: IRP-07, spine: [IR-2], parameters: []}
  - {id: IRP-08, spine: [IR-3], parameters: [incident response test]}
  - {id: IRP-09, spine: [IR-3], parameters: []}
  - {id: IRP-10, spine: [IR-3], parameters: []}
  - {id: IRP-11, spine: [IR-6], parameters: [internal incident reporting]}
  - {id: IRP-12, spine: [IR-6], parameters: []}
  - {id: IRP-13, spine: [IR-6], parameters: []}
  - {id: IRP-14, spine: [IR-4], parameters: []}
  - {id: IRP-15, spine: [IR-4], parameters: []}
  - {id: IRP-16, spine: [IR-4], parameters: []}
  - {id: IRP-17, spine: [IR-4], parameters: [post-incident review]}
  - {id: IRP-18, spine: [IR-5], parameters: []}
  - {id: IRP-19, spine: [IR-5], parameters: [incident trend review]}
  - {id: IRP-20, spine: [IR-5], parameters: []}
  - {id: IRP-21, spine: [IR-7], parameters: []}
---

# Incident Response Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | Incident Response Policy |
| Policy id | POL-IR |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | IR |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy makes sure the organisation can detect, contain and recover from security incidents quickly and
learn from each one. It sets who responds, how incidents are reported, handled and recorded, and how the
response is practised.

## 2. Scope

The policy covers every security incident that affects, or may affect, the confidentiality, integrity or
availability of the organisation's information or systems, including incidents at suppliers that hold organisation
data. It applies to all staff, contractors and third parties who use or run those systems. Disaster recovery of
services after an outage is in the Contingency Planning Policy.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Owns the incident response plan, leads the response team and
  reports to the approver on significant incidents.
- **Incident response team.** Named staff from security, operations, legal, communications and the business who
  respond to incidents.
- **Incident commander.** The person who leads the response to one incident and decides containment actions.
- **System owner.** Gives the team access to the system, takes the actions the team asks for and supports recovery.
- **All personnel.** Report anything they suspect to be an incident, without delay and without trying to fix it first.
- **Chief Information Officer (approver).** Approves this policy and the incident response plan and any exception.

## 4. Policy statements

### 4.1 Governance

**IRP-01** The policy owner shall review this policy at least every [policy review: 12 months] and after any significant change to the organisation or its systems.

### 4.2 The incident response plan

**IRP-02** The organisation shall have an incident response plan, approved by the Chief Information Officer, that states the aim of the response, the roles, the contacts, the severity levels and how each step is carried out.

**IRP-03** The plan shall define severity levels, with the criteria for each, and shall state who is told and how fast at each level.

**IRP-04** The policy owner shall review the plan at least every [incident response plan review: 12 months], after each significant incident and after each test.

**IRP-05** The policy owner shall give the updated plan to every person who has a role in it.

### 4.3 Training and testing

**IRP-06** Each member of the incident response team shall be trained for the role before taking it, when the plan or the systems change materially, and at least every [incident response training: 12 months].

**IRP-07** All personnel shall be told how to recognise a suspected incident and how to report it, as part of the organisation's awareness training.

**IRP-08** The policy owner shall test the incident response capability at least every [incident response test: 12 months] with an exercise that uses a realistic scenario.

**IRP-09** The policy owner shall record the results of each test.

**IRP-10** The policy owner shall correct the plan and the training for every weakness a test shows.

### 4.4 Reporting

**IRP-11** Any person who suspects an incident shall report it to the incident response team within [internal incident reporting: 1 hour] of noticing it.

**IRP-12** The incident commander shall report an incident to regulators, customers, law enforcement and other parties inside the deadlines that law and contract set.

**IRP-13** The plan shall list the reporting deadlines that law and contract set.

### 4.5 Handling

**IRP-14** The incident response team shall handle each incident through preparation, detection and analysis, containment, eradication, recovery and review, and shall record each step.

**IRP-15** The incident commander shall decide any containment action that stops a business service, and shall record the decision and the reason.

**IRP-16** The team shall preserve evidence and keep a record of who held it before affected systems are rebuilt or wiped.

**IRP-17** The incident commander shall hold a review within [post-incident review: 10 working days] of closing a significant incident and shall track each resulting change until it is done.

### 4.6 Tracking and support

**IRP-18** Every incident shall be recorded in an incident tracking system from detection to closure, with its time, the systems and data affected, its severity, the actions taken and its owner.

**IRP-19** The policy owner shall analyse the incident records for trends at least every [incident trend review: 3 months].

**IRP-20** The policy owner shall report the trends to the approver.

**IRP-21** The organisation shall provide a support resource for incidents that users and teams can reach at any hour and that can give advice and help with handling and reporting.

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check |
| incident response plan review | 12 months | convention, no library check |
| incident response training | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last training with the organisation's own value (IR-2 in `frameworks/federal/nist/sp_800_53/incident_response/ir_controls.rego`) |
| incident response test | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last test with the organisation's own value (IR-3 in `frameworks/federal/nist/sp_800_53/incident_response/ir_controls.rego`) |
| internal incident reporting | 1 hour | convention, no library check |
| post-incident review | 10 working days | convention, no library check |
| incident trend review | 3 months | convention, no library check |

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the exception register. No exception may remove the duty to report an incident (statements IRP-11 and IRP-12).

## 6. Compliance and enforcement

The policy owner reports for each compliance report of the Information Security Policy on incidents, the time to report and contain them, test results and open
corrective actions. The information security function checks the plan, the training and test records against this
policy, using the automated checks cited in Appendix A where they exist and signed attestation where they do not.
Failing to report a suspected incident may lead to disciplinary action, and a contractor's failure may end the
contract.

## 7. Related documents

- Information Security Policy
- Audit and Accountability Policy
- Contingency Planning Policy
- System and Information Integrity Policy
- The incident response plan and its contact list (the organisation's own)

## 8. Definitions

- **Incident.** An event that harms, or could harm, the confidentiality, integrity or availability of information or systems.
- **Containment.** Limiting the spread and effect of an incident.
- **Eradication.** Removing the cause of an incident, such as malicious code or an unauthorised account.
- **Incident commander.** The person who leads the response to one incident.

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
| IRP-01 | IR-1 (L M H) | IR-1: collected facts |
| IRP-02 | IR-8 (L M H) | IR-8: collected facts |
| IRP-03 | IR-8 (L M H) | IR-8: collected facts |
| IRP-04 | IR-8 (L M H) | IR-8: collected facts |
| IRP-05 | IR-8 (L M H) | IR-8: collected facts |
| IRP-06 | IR-2 (L M H) | IR-2: collected facts |
| IRP-07 | IR-2 (L M H) | IR-2: collected facts |
| IRP-08 | IR-3 (M H) | IR-3: collected facts |
| IRP-09 | IR-3 (M H) | IR-3: collected facts |
| IRP-10 | IR-3 (M H) | IR-3: collected facts |
| IRP-11 | IR-6 (L M H) | IR-6: collected facts |
| IRP-12 | IR-6 (L M H) | IR-6: collected facts |
| IRP-13 | IR-6 (L M H) | IR-6: collected facts |
| IRP-14 | IR-4 (L M H) | IR-4: collected facts |
| IRP-15 | IR-4 (L M H) | IR-4: collected facts |
| IRP-16 | IR-4 (L M H) | IR-4: collected facts |
| IRP-17 | IR-4 (L M H) | IR-4: collected facts |
| IRP-18 | IR-5 (L M H) | IR-5: collected facts |
| IRP-19 | IR-5 (L M H) | IR-5: collected facts |
| IRP-20 | IR-5 (L M H) | IR-5: collected facts |
| IRP-21 | IR-7 (L M H) | IR-7: collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| IR-1 | L M H | nist_800_53 module reads collected facts (incident_response/ir_controls.rego); cited by cjis, irs_1075; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| IR-2 | L M H | nist_800_53 module reads collected facts (incident_response/ir_controls.rego); cited by cjis, govramp, irs_1075; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |
| IR-3 | M H | nist_800_53 module reads collected facts (incident_response/ir_controls.rego); cited by cjis, govramp, irs_1075; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_800_171_r3, nist_csf_2_0, txramp |
| IR-4 | L M H | nist_800_53 module reads collected facts (incident_response/ir_controls.rego); cited by cjis, irs_1075; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| IR-5 | L M H | nist_800_53 module reads collected facts (incident_response/ir_controls.rego); cited by cjis, irs_1075; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_800_171_r3, nist_csf_2_0, txramp |
| IR-6 | L M H | nist_800_53 module reads collected facts (incident_response/ir_controls.rego); cited by cjis, irs_1075; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| IR-7 | L M H | nist_800_53 module reads collected facts (incident_response/ir_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_800_171_r3, nist_csf_2_0, txramp |
| IR-8 | L M H | nist_800_53 module reads collected facts (incident_response/ir_controls.rego); cited by cjis; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| IR | 8 | 8 | none |

<!-- END GENERATED TRACEABILITY -->
