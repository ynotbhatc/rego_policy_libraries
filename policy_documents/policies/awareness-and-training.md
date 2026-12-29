---
id: POL-AT
title: Awareness and Training Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [AT]
review_cycle_months: 12
scope: Security and privacy awareness for everyone, extra training for people in security-relevant roles, and the training records that prove it.
statements:
  - {id: ATP-01, spine: [AT-1], parameters: [policy review]}
  - {id: ATP-02, spine: [AT-2], parameters: []}
  - {id: ATP-03, spine: [AT-2], parameters: [awareness training]}
  - {id: ATP-04, spine: [AT-2], parameters: []}
  - {id: ATP-05, spine: [AT-2], parameters: []}
  - {id: ATP-06, spine: [AT-2], parameters: []}
  - {id: ATP-07, spine: [AT-2], parameters: []}
  - {id: ATP-08, spine: [AT-2], parameters: []}
  - {id: ATP-09, spine: [AT-2], parameters: [awareness reinforcement]}
  - {id: ATP-10, spine: [AT-2], parameters: [phishing exercise]}
  - {id: ATP-11, spine: [AT-2], parameters: []}
  - {id: ATP-12, spine: [AT-3], parameters: []}
  - {id: ATP-13, spine: [AT-3], parameters: []}
  - {id: ATP-14, spine: [AT-3], parameters: []}
  - {id: ATP-15, spine: [AT-3], parameters: [role training]}
  - {id: ATP-16, spine: [AT-3], parameters: [developer training]}
  - {id: ATP-17, spine: [AT-3], parameters: []}
  - {id: ATP-18, spine: [AT-3], parameters: []}
  - {id: ATP-19, spine: [AT-2, AT-3], parameters: [training content review]}
  - {id: ATP-20, spine: [AT-2, AT-3], parameters: []}
  - {id: ATP-21, spine: [AT-4], parameters: []}
  - {id: ATP-22, spine: [AT-4], parameters: [overdue training report]}
  - {id: ATP-23, spine: [AT-2, AT-3], parameters: [overdue training limit]}
  - {id: ATP-24, spine: [AT-4], parameters: [training record retention]}
  - {id: ATP-25, spine: [AT-4], parameters: [training results report]}
---

# Awareness and Training Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | Awareness and Training Policy |
| Policy id | POL-AT |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | AT |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy makes sure that everyone who uses the organisation's systems knows how to protect them, and that people
whose jobs carry more security responsibility are trained for it before they start. It also sets what training
records are kept, so that the organisation can show who was trained, in what and when.

## 2. Scope

The policy covers all employees, contractors and third parties who are given access to the organisation's systems or
information. It covers general awareness training and training for particular roles. Training for the incident
response team is in the Incident Response Policy and training for contingency roles is in the Contingency Planning
Policy; the records of both are kept under this policy.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Owns the training programme, decides which roles need extra
  training and approves the content.
- **Training manager.** Delivers the courses, keeps the training records and reports overdue training.
- **Privacy officer.** Approves the content about personal information.
- **Line manager.** Gives staff the time to train and follows up training that is overdue.
- **System owner.** Tells the training manager when a change to a system means people need new training, and withholds
  access from people who are not trained.
- **All personnel.** Complete the training assigned to them on time.
- **Chief Information Officer (approver).** Approves this policy and any exception.

## 4. Policy statements

### 4.1 Governance

**ATP-01** The policy owner shall review this policy and the training procedures at least every [policy review: 12 months] and after any significant change to the organisation, its systems or the threats it faces.

### 4.2 Awareness training for everyone

**ATP-02** The training manager shall give each person security and privacy awareness training before the person first uses the organisation's systems.

**ATP-03** Each person shall complete the awareness training again at least every [awareness training: 12 months].

**ATP-04** The training manager shall give extra training to the people affected when a change to a system, or a new threat, changes what they need to know.

**ATP-05** The awareness training shall teach people to recognise and report attempts to trick them, including fraudulent email, telephone calls, text messages and visits.

**ATP-06** The awareness training shall teach people to recognise and report signs that a colleague or contractor may be misusing their access.

**ATP-07** The awareness training shall teach people how to handle personal and other sensitive information.

**ATP-08** The awareness training shall teach people how to report a suspected security incident.

**ATP-09** The training manager shall remind all personnel of good security practice at least once every [awareness reinforcement: calendar quarter], through messages, posters, talks or similar means.

**ATP-10** The policy owner shall test how people respond to a simulated fraudulent message at least every [phishing exercise: 6 months].

**ATP-11** A person who fails a simulated fraudulent message shall be given further training, not punishment, by the training manager.

### 4.3 Training for particular roles

**ATP-12** The policy owner shall keep a list of the roles that need extra security or privacy training, with the training each role needs.

**ATP-13** The list shall include at least system, network, database and security administrators, developers, system owners, authorising officials and people who handle personal information as a main part of their job.

**ATP-14** A person in a listed role shall complete the training for the role before receiving the access or starting the duties that go with it.

**ATP-15** A person in a listed role shall complete the training for the role again at least every [role training: 12 months].

**ATP-16** Each developer shall complete training in secure coding, suited to the languages and tools the developer uses, at least every [developer training: 12 months].

**ATP-17** The privacy officer shall make sure that people who handle personal information are trained in the organisation's rules for collecting, using, sharing and deleting it.

**ATP-18** The system owner shall ask the training manager for new role training when a change to the system alters the duties of a listed role.

### 4.4 Keeping the content current

**ATP-19** The policy owner shall review the content of every course at least every [training content review: 12 months].

**ATP-20** The policy owner shall add the lessons of security incidents and privacy breaches, in the organisation and elsewhere, to the course content.

### 4.5 Records and follow-up

**ATP-21** The training manager shall record each course a person completes, with the person's name and role, the course and its version, the date and the result.

**ATP-22** The training manager shall report overdue training to the line managers concerned at least every [overdue training report: 1 month].

**ATP-23** The system owner shall suspend the access of a person whose required training is more than [overdue training limit: 30 days] late, until the training is complete.

**ATP-24** The training manager shall keep each training record for at least [training record retention: 3 years], and for longer where a law or contract requires.

**ATP-25** The policy owner shall report completion rates and exercise results to the approver at least every [training results report: 3 months].

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last review with the organisation's own value (AT-1 in `frameworks/federal/nist/sp_800_53/awareness_training/at_controls.rego`) |
| awareness training | 12 months | `frameworks/critical_infrastructure/iec_62443/part2_security_management.rego` (IEC 62443-2-1, industrial control systems: training interval of 12 months or less by default). The NERC CIP-004 check in `frameworks/critical_infrastructure/nerc_cip/cip_004_personnel_training.rego` allows up to 455 days (15 calendar months); the stricter value is recommended |
| awareness reinforcement | calendar quarter | `frameworks/critical_infrastructure/nerc_cip/cip_004_personnel_training.rego` (NERC CIP-004 R1 Part 1.1, electric utilities: the last reinforcement falls in the current calendar quarter or the one before it) |
| phishing exercise | 6 months | convention, no library check |
| role training | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last role training with the organisation's own value (AT-3 in `frameworks/federal/nist/sp_800_53/awareness_training/at_controls.rego`) |
| developer training | 12 months | `frameworks/financial/pci_dss/secure_development/requirement_6.rego` (PCI DSS 6.2.2, payment card data: secure coding training at least every 12 months) |
| training content review | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last content update with the organisation's own value (AT-2 and AT-3 in `frameworks/federal/nist/sp_800_53/awareness_training/at_controls.rego`) |
| overdue training report | 1 month | convention, no library check |
| overdue training limit | 30 days | convention, no library check |
| training record retention | 3 years | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the retention period in use with the organisation's own value (AT-4 in `frameworks/federal/nist/sp_800_53/awareness_training/at_controls.rego`) |
| training results report | 3 months | convention, no library check |

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the exception register. An exception that lets a person start work before the training of statements ATP-02 or ATP-14 is complete names the person, the limited access given and the date by which the training will be done.

## 6. Compliance and enforcement

The policy owner reports for each compliance report of the Information Security Policy on completion rates, overdue
training and access suspended under statement ATP-23. The information security function checks the training records
against the staff list and the list of roles, using the automated checks cited in Appendix A where they exist and
signed attestation where they do not. A person who repeatedly fails to complete required training may face
disciplinary action, and a contractor's failure may end the contract.

## 7. Related documents

- Information Security Policy
- Personnel Security Policy
- Incident Response Policy
- Contingency Planning Policy
- Access Control Policy
- The training plan and the list of roles that need extra training (the organisation's own)

## 8. Definitions

- **Awareness training.** Basic security and privacy training that everyone who uses the organisation's systems completes.
- **Role training.** Extra training for people whose job gives them particular security or privacy duties.
- **Simulated fraudulent message.** A harmless message, made to look like an attack, that shows how people respond.
- **Insider misuse.** Harm done, on purpose or by carelessness, by a person who has been given access.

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
| ATP-01 | AT-1 (L M H) | AT-1: collected facts |
| ATP-02 | AT-2 (L M H) | AT-2: collected facts |
| ATP-03 | AT-2 (L M H) | AT-2: collected facts |
| ATP-04 | AT-2 (L M H) | AT-2: collected facts |
| ATP-05 | AT-2 (L M H) | AT-2: collected facts |
| ATP-06 | AT-2 (L M H) | AT-2: collected facts |
| ATP-07 | AT-2 (L M H) | AT-2: collected facts |
| ATP-08 | AT-2 (L M H) | AT-2: collected facts |
| ATP-09 | AT-2 (L M H) | AT-2: collected facts |
| ATP-10 | AT-2 (L M H) | AT-2: collected facts |
| ATP-11 | AT-2 (L M H) | AT-2: collected facts |
| ATP-12 | AT-3 (L M H) | AT-3: collected facts |
| ATP-13 | AT-3 (L M H) | AT-3: collected facts |
| ATP-14 | AT-3 (L M H) | AT-3: collected facts |
| ATP-15 | AT-3 (L M H) | AT-3: collected facts |
| ATP-16 | AT-3 (L M H) | AT-3: collected facts |
| ATP-17 | AT-3 (L M H) | AT-3: collected facts |
| ATP-18 | AT-3 (L M H) | AT-3: collected facts |
| ATP-19 | AT-2 (L M H); AT-3 (L M H) | AT-2: collected facts; AT-3: collected facts |
| ATP-20 | AT-2 (L M H); AT-3 (L M H) | AT-2: collected facts; AT-3: collected facts |
| ATP-21 | AT-4 (L M H) | AT-4: collected facts |
| ATP-22 | AT-4 (L M H) | AT-4: collected facts |
| ATP-23 | AT-2 (L M H); AT-3 (L M H) | AT-2: collected facts; AT-3: collected facts |
| ATP-24 | AT-4 (L M H) | AT-4: collected facts |
| ATP-25 | AT-4 (L M H) | AT-4: collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| AT-1 | L M H | nist_800_53 module reads collected facts (awareness_training/at_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AT-2 | L M H | nist_800_53 module reads collected facts (awareness_training/at_controls.rego); cited by cjis, govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AT-3 | L M H | nist_800_53 module reads collected facts (awareness_training/at_controls.rego); cited by cjis, govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AT-4 | L M H | nist_800_53 module reads collected facts (awareness_training/at_controls.rego); cited by cjis, govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, txramp |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| AT | 4 | 4 | none |

<!-- END GENERATED TRACEABILITY -->
