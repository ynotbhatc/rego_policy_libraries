---
id: POL-PE
title: Physical and Environmental Protection Policy
version: "1.0"
status: published
owner_role: Facilities Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [PE]
review_cycle_months: 12
scope: Who may enter the organisation's facilities, how entry and visitors are controlled and monitored, and how systems are protected from power loss, fire, heat, water and other hazards.
statements:
  - {id: PEP-01, spine: [PE-1], parameters: [policy review]}
  - {id: PEP-02, spine: [PE-2], parameters: []}
  - {id: PEP-03, spine: [PE-2], parameters: []}
  - {id: PEP-04, spine: [PE-2], parameters: []}
  - {id: PEP-05, spine: [PE-2], parameters: [facility access review]}
  - {id: PEP-06, spine: [PE-2], parameters: [physical access removal]}
  - {id: PEP-07, spine: [PE-3], parameters: []}
  - {id: PEP-08, spine: [PE-3], parameters: []}
  - {id: PEP-09, spine: [PE-3], parameters: []}
  - {id: PEP-10, spine: [PE-3], parameters: []}
  - {id: PEP-11, spine: [PE-3], parameters: []}
  - {id: PEP-12, spine: [PE-3], parameters: []}
  - {id: PEP-13, spine: [PE-3], parameters: []}
  - {id: PEP-14, spine: [PE-3], parameters: [entry device inventory]}
  - {id: PEP-15, spine: [PE-3], parameters: [entry code change]}
  - {id: PEP-16, spine: [PE-3], parameters: []}
  - {id: PEP-17, spine: [PE-3, PE-16], parameters: []}
  - {id: PEP-18, spine: [PE-4], parameters: []}
  - {id: PEP-19, spine: [PE-5], parameters: []}
  - {id: PEP-20, spine: [PE-3], parameters: []}
  - {id: PEP-21, spine: [PE-3], parameters: []}
  - {id: PEP-22, spine: [PE-3], parameters: []}
  - {id: PEP-23, spine: [PE-8], parameters: []}
  - {id: PEP-24, spine: [PE-8], parameters: []}
  - {id: PEP-25, spine: [PE-8], parameters: [visitor record retention]}
  - {id: PEP-26, spine: [PE-8], parameters: [visitor record review]}
  - {id: PEP-27, spine: [PE-8], parameters: []}
  - {id: PEP-28, spine: [PE-6], parameters: []}
  - {id: PEP-29, spine: [PE-6], parameters: [physical access record retention]}
  - {id: PEP-30, spine: [PE-6], parameters: [physical access log review]}
  - {id: PEP-31, spine: [PE-6], parameters: []}
  - {id: PEP-32, spine: [PE-9], parameters: []}
  - {id: PEP-33, spine: [PE-10], parameters: []}
  - {id: PEP-34, spine: [PE-10], parameters: []}
  - {id: PEP-35, spine: [PE-11], parameters: []}
  - {id: PEP-36, spine: [PE-11], parameters: [backup power test]}
  - {id: PEP-37, spine: [PE-12], parameters: []}
  - {id: PEP-38, spine: [PE-12], parameters: [emergency lighting test]}
  - {id: PEP-39, spine: [PE-13], parameters: []}
  - {id: PEP-40, spine: [PE-13], parameters: []}
  - {id: PEP-41, spine: [PE-13], parameters: [fire system inspection]}
  - {id: PEP-42, spine: [PE-14], parameters: [room temperature]}
  - {id: PEP-43, spine: [PE-14], parameters: [room humidity]}
  - {id: PEP-44, spine: [PE-14], parameters: [climate reading]}
  - {id: PEP-45, spine: [PE-14], parameters: []}
  - {id: PEP-46, spine: [PE-15], parameters: []}
  - {id: PEP-47, spine: [PE-15], parameters: []}
  - {id: PEP-48, spine: [PE-16], parameters: []}
  - {id: PEP-49, spine: [PE-16], parameters: []}
  - {id: PEP-50, spine: [PE-18], parameters: []}
  - {id: PEP-51, spine: [PE-17], parameters: []}
  - {id: PEP-52, spine: [PE-17], parameters: []}
  - {id: PEP-53, spine: [PE-17], parameters: [remote work review]}
  - {id: PEP-54, spine: [PE-17], parameters: []}
---

# Physical and Environmental Protection Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | Physical and Environmental Protection Policy |
| Policy id | POL-PE |
| Version | 1.0 |
| Status | published |
| Owner | Facilities Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | PE |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy protects the organisation's people, equipment and information from unauthorised entry and from damage by
fire, water, heat and loss of power. It sets who may enter which areas, how entry is checked and recorded, and what
protection the buildings that hold systems need.

## 2. Scope

The policy covers every facility, or part of one, where the organisation's systems or information are kept or used,
including offices, data centres, network rooms and storage areas, and the places outside those facilities where staff
work. Where a landlord, data centre operator or cloud provider runs the facility, the organisation meets this policy
through the contract and the evidence the provider gives.

## 3. Roles and responsibilities

- **Facilities Manager (policy owner).** Keeps this policy current, runs the entry controls, monitoring and building
  protection, and reports exceptions to the approver.
- **Area owner.** Is accountable for a controlled area, such as a data centre or a network room, and decides who may
  enter it.
- **Security staff and reception.** Check people at entry points, handle visitors and respond to alarms.
- **Information Security Manager.** Works with the policy owner on physical security incidents and on work away from
  the organisation's facilities.
- **Privacy officer.** Agrees which personal information visitor records may hold.
- **Hosts.** Meet their visitors and stay with them.
- **All personnel.** Wear their badge, do not let others follow them through a controlled door, and report anyone who
  should not be there.
- **Chief Information Officer (approver).** Approves this policy and any exception.

## 4. Policy statements

### 4.1 Governance

**PEP-01** The policy owner shall review this policy and the physical security procedures at least every [policy review: 12 months] and after any significant change to the organisation's facilities.

### 4.2 Permission to enter

**PEP-02** The area owner shall approve each person who may enter a controlled area without an escort, before the person is given a badge, a key or a code for it.

**PEP-03** The policy owner shall keep a current list of the people who may enter each controlled area.

**PEP-04** The policy owner shall issue each person on a list with a badge or other credential of their own.

**PEP-05** The area owner shall review the list for the area against current need at least every [facility access review: 3 months].

**PEP-06** The policy owner shall withdraw a person's access to a facility within [physical access removal: 24 hours] of the person leaving the organisation or no longer needing the access.

### 4.3 Control of entry

**PEP-07** Every entrance to and exit from a controlled area shall be locked, or watched by security staff, at all times, without blocking escape in an emergency.

**PEP-08** The entry control or the security staff shall check that a person is on the list before letting the person in.

**PEP-09** The policy owner shall protect rooms that hold servers, network equipment or backup media with an entry control of their own, in addition to the control at the building entrance.

**PEP-10** The entry control or the security staff shall record each entry to and exit from a controlled area, with the person, the place and the time.

**PEP-11** The policy owner shall decide what protection is needed in areas open to the public.

**PEP-12** The policy owner shall put the protection decided for public areas in place.

**PEP-13** The policy owner shall keep keys, codes, spare badges and other entry devices secure.

**PEP-14** The policy owner shall check keys, badges and other entry devices against the inventory at least every [entry device inventory: 12 months].

**PEP-15** The policy owner shall change entry codes and combinations at least every [entry code change: 12 months].

**PEP-16** The policy owner shall change a lock, code or combination at once when a key is lost, a code becomes known to others or a person who held it leaves or changes role.

**PEP-17** The policy owner shall keep delivery and loading areas apart from the areas that hold systems.

**PEP-18** The policy owner shall keep network cabling, wiring cabinets and telephone rooms locked or otherwise out of reach of people who are not authorised to work on them.

**PEP-19** The area owner shall place screens, printers and other output devices so that people who are not authorised cannot see or take what they produce.

### 4.4 Visitors

**PEP-20** Reception or security staff shall confirm the identity of each visitor before letting the visitor in.

**PEP-21** Reception or security staff shall issue each visitor a badge that looks different from a staff badge.

**PEP-22** The host shall stay with a visitor throughout a visit to a controlled area.

**PEP-23** Reception or security staff shall record each visitor's name and organisation, the host, the purpose, and the times of arrival and departure.

**PEP-24** The visitor record shall hold no more personal information than the policy owner and the privacy officer have agreed is needed.

**PEP-25** The policy owner shall keep visitor records for at least [visitor record retention: 3 months].

**PEP-26** The policy owner shall review the visitor records at least every [visitor record review: 1 month].

**PEP-27** The policy owner shall report anything unusual in the visitor records to the Information Security Manager.

### 4.5 Monitoring

**PEP-28** The policy owner shall monitor controlled areas with intruder alarms and cameras, or an equivalent, at all times.

**PEP-29** The policy owner shall keep camera recordings and entry records for at least [physical access record retention: 90 days].

**PEP-30** The policy owner shall review the entry records at least every [physical access log review: 1 month], and at once after a suspected incident.

**PEP-31** Security staff shall report an unauthorised entry, or an attempt at one, as a security incident under the Incident Response Policy.

### 4.6 Power and lighting

**PEP-32** The policy owner shall protect power equipment and power cables that serve systems from damage and interference.

**PEP-33** The policy owner shall provide a way to cut power to the systems in a data centre or server room in an emergency, placed where staff can reach it safely.

**PEP-34** The policy owner shall guard the emergency power cut-off against use by accident or without authority.

**PEP-35** The policy owner shall provide backup power that lasts long enough to shut systems down in good order or to change over to a longer-term supply.

**PEP-36** The policy owner shall test the backup power under load at least every [backup power test: 12 months].

**PEP-37** The policy owner shall provide emergency lighting that comes on by itself when power fails and lights the exits and escape routes.

**PEP-38** The policy owner shall test the emergency lighting at least every [emergency lighting test: 12 months].

### 4.7 Fire, climate and water

**PEP-39** The policy owner shall provide fire detection and fire suppression that have a power source independent of the main supply.

**PEP-40** The fire detection system shall start by itself and alert both the responsible staff and the emergency services.

**PEP-41** The policy owner shall have the fire detection and suppression systems inspected by a qualified person at least every [fire system inspection: 12 months].

**PEP-42** The policy owner shall keep the temperature in rooms that hold servers or network equipment within [room temperature: 18 to 27 degrees Celsius].

**PEP-43** The policy owner shall keep the relative humidity in rooms that hold servers or network equipment within [room humidity: 40% to 60%].

**PEP-44** Sensors shall measure temperature and humidity in those rooms at least every [climate reading: 15 minutes].

**PEP-45** The climate monitoring shall alert the responsible staff when the temperature or humidity passes a limit.

**PEP-46** The policy owner shall make sure that the valves that shut off or isolate water near systems work, can be reached and are known to the staff who may need them.

**PEP-47** The policy owner shall fit water detectors that alert the responsible staff in rooms that hold servers or network equipment.

### 4.8 Deliveries, removals and location of equipment

**PEP-48** The area owner shall approve each system component that is brought into or taken out of a controlled area.

**PEP-49** The policy owner shall keep a record of the system components that enter and leave the facility.

**PEP-50** The area owner shall place systems within the facility where the risk of damage from hazards, and of access by people who are not authorised, is lowest.

### 4.9 Working away from the organisation's facilities

**PEP-51** The Information Security Manager shall decide which kinds of place, such as homes, hotels and shared offices, staff may work from.

**PEP-52** The Information Security Manager shall set the security measures that apply to each kind of place, including who may see the screen and where equipment and papers are kept.

**PEP-53** The Information Security Manager shall check that those measures work at least every [remote work review: 12 months].

**PEP-54** The Information Security Manager shall give staff who work away from the organisation's facilities a way to reach the information security function when something goes wrong.

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last review with the organisation's own value (PE-1 in `frameworks/federal/nist/sp_800_53/physical_environmental/pe_controls.rego`) |
| facility access review | 3 months | convention, no library check of this value; the supporting check of the NERC CIP-006 module in `frameworks/critical_infrastructure/nerc_cip/cip_006_physical_security.rego` accepts a review up to 455 days old, and the shorter period is recommended |
| physical access removal | 24 hours | `frameworks/critical_infrastructure/nerc_cip/cip_004_personnel_training.rego` (NERC CIP-004 R5 Part 5.1, electric utilities: access of a person who has left is removed within one day) |
| entry device inventory | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last inventory with the organisation's own value (PE-3 in `frameworks/federal/nist/sp_800_53/physical_environmental/pe_controls.rego`) |
| entry code change | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last change with the organisation's own value (PE-3 in `frameworks/federal/nist/sp_800_53/physical_environmental/pe_controls.rego`) |
| visitor record retention | 3 months | `frameworks/financial/pci_dss/physical_security/requirement_9.rego` (PCI DSS 9.3, payment card data: visitor log kept 3 months or more) |
| visitor record review | 1 month | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last review with the organisation's own value (PE-8 in `frameworks/federal/nist/sp_800_53/physical_environmental/pe_controls.rego`) |
| physical access record retention | 90 days | `frameworks/critical_infrastructure/nerc_cip/cip_006_physical_security.rego` (NERC CIP-006 R1 Part 1.9: 90 days or more), `frameworks/financial/pci_dss/physical_security/requirement_9.rego` (PCI DSS 9.2.1.1: 90 days or more) and `frameworks/federal/nist/sp_800_171/physical_protection/nist_800_171_pe.rego` (NIST SP 800-171 03.10.07: 90 days by default) |
| physical access log review | 1 month | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last review with the organisation's own value (PE-6 in `frameworks/federal/nist/sp_800_53/physical_environmental/pe_controls.rego`) |
| backup power test | 12 months | convention, no library check |
| emergency lighting test | 12 months | convention, no library check |
| fire system inspection | 12 months | convention, no library check |
| room temperature | 18 to 27 degrees Celsius | convention, no library check of a fixed value; the library's NIST SP 800-53 module asks whether the levels are inside the organisation's own limits (PE-14 in `frameworks/federal/nist/sp_800_53/physical_environmental/pe_controls.rego`) |
| room humidity | 40% to 60% | convention, no library check of a fixed value; read with the room temperature (PE-14 in the same module) |
| climate reading | 15 minutes | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last reading with the organisation's own value (PE-14 in the same module) |
| remote work review | 12 months | convention, no library check |

Local fire, building and safety law sets its own test and inspection intervals. Where the law asks for more than a
value in this table, the law applies.

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the exception register. An exception for a facility run by a landlord or provider names the measure that is missing and what the organisation does instead. No exception may set aside a duty that fire, building or safety law imposes.

## 6. Compliance and enforcement

The policy owner reports for each compliance report of the Information Security Policy on overdue access reviews,
overdue tests and inspections, and physical security incidents. The information security function checks the access
lists, entry and visitor records and test certificates against this policy, using the automated checks cited in
Appendix A where they exist and signed attestation where they do not. Lending a badge, or letting another person
through a controlled door without a check, is a breach. A breach of this policy may lead to disciplinary action, and
a contractor's breach may end the contract.

## 7. Related documents

- Information Security Policy
- Personnel Security Policy
- Access Control Policy
- Media Protection Policy
- Maintenance Policy
- Contingency Planning Policy
- Incident Response Policy
- Site plans, access lists and the fire and safety procedures of each building (the organisation's own)

## 8. Definitions

- **Facility.** A building, or part of one, where the organisation's systems or information are kept or used.
- **Controlled area.** A space where the organisation limits and records who may enter.
- **Entry device.** A key, badge, code, card reader or similar means of opening a controlled entrance.
- **Backup power.** A battery supply or generator that takes over when the main power fails.
- **Visitor.** A person who is not on the list of people who may enter an area without an escort.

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
| PEP-01 | PE-1 (L M H) | PE-1: collected facts |
| PEP-02 | PE-2 (L M H) | PE-2: collected facts |
| PEP-03 | PE-2 (L M H) | PE-2: collected facts |
| PEP-04 | PE-2 (L M H) | PE-2: collected facts |
| PEP-05 | PE-2 (L M H) | PE-2: collected facts |
| PEP-06 | PE-2 (L M H) | PE-2: collected facts |
| PEP-07 | PE-3 (L M H) | PE-3: collected facts |
| PEP-08 | PE-3 (L M H) | PE-3: collected facts |
| PEP-09 | PE-3 (L M H) | PE-3: collected facts |
| PEP-10 | PE-3 (L M H) | PE-3: collected facts |
| PEP-11 | PE-3 (L M H) | PE-3: collected facts |
| PEP-12 | PE-3 (L M H) | PE-3: collected facts |
| PEP-13 | PE-3 (L M H) | PE-3: collected facts |
| PEP-14 | PE-3 (L M H) | PE-3: collected facts |
| PEP-15 | PE-3 (L M H) | PE-3: collected facts |
| PEP-16 | PE-3 (L M H) | PE-3: collected facts |
| PEP-17 | PE-3 (L M H); PE-16 (L M H) | PE-3: collected facts; PE-16: attestation only: no automated check in the library |
| PEP-18 | PE-4 (M H) | PE-4: attestation only: no automated check in the library |
| PEP-19 | PE-5 (M H) | PE-5: attestation only: no automated check in the library |
| PEP-20 | PE-3 (L M H) | PE-3: collected facts |
| PEP-21 | PE-3 (L M H) | PE-3: collected facts |
| PEP-22 | PE-3 (L M H) | PE-3: collected facts |
| PEP-23 | PE-8 (L M H) | PE-8: collected facts |
| PEP-24 | PE-8 (L M H) | PE-8: collected facts |
| PEP-25 | PE-8 (L M H) | PE-8: collected facts |
| PEP-26 | PE-8 (L M H) | PE-8: collected facts |
| PEP-27 | PE-8 (L M H) | PE-8: collected facts |
| PEP-28 | PE-6 (L M H) | PE-6: collected facts |
| PEP-29 | PE-6 (L M H) | PE-6: collected facts |
| PEP-30 | PE-6 (L M H) | PE-6: collected facts |
| PEP-31 | PE-6 (L M H) | PE-6: collected facts |
| PEP-32 | PE-9 (M H) | PE-9: attestation only: no automated check in the library |
| PEP-33 | PE-10 (M H) | PE-10: attestation only: no automated check in the library |
| PEP-34 | PE-10 (M H) | PE-10: attestation only: no automated check in the library |
| PEP-35 | PE-11 (M H) | PE-11: collected facts |
| PEP-36 | PE-11 (M H) | PE-11: collected facts |
| PEP-37 | PE-12 (L M H) | PE-12: attestation only: no automated check in the library |
| PEP-38 | PE-12 (L M H) | PE-12: attestation only: no automated check in the library |
| PEP-39 | PE-13 (L M H) | PE-13: attestation only: no automated check in the library |
| PEP-40 | PE-13 (L M H) | PE-13: attestation only: no automated check in the library |
| PEP-41 | PE-13 (L M H) | PE-13: attestation only: no automated check in the library |
| PEP-42 | PE-14 (L M H) | PE-14: collected facts |
| PEP-43 | PE-14 (L M H) | PE-14: collected facts |
| PEP-44 | PE-14 (L M H) | PE-14: collected facts |
| PEP-45 | PE-14 (L M H) | PE-14: collected facts |
| PEP-46 | PE-15 (L M H) | PE-15: attestation only: no automated check in the library |
| PEP-47 | PE-15 (L M H) | PE-15: attestation only: no automated check in the library |
| PEP-48 | PE-16 (L M H) | PE-16: attestation only: no automated check in the library |
| PEP-49 | PE-16 (L M H) | PE-16: attestation only: no automated check in the library |
| PEP-50 | PE-18 (H) | PE-18: attestation only: no automated check in the library |
| PEP-51 | PE-17 (M H) | PE-17: attestation only: no automated check in the library |
| PEP-52 | PE-17 (M H) | PE-17: attestation only: no automated check in the library |
| PEP-53 | PE-17 (M H) | PE-17: attestation only: no automated check in the library |
| PEP-54 | PE-17 (M H) | PE-17: attestation only: no automated check in the library |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| PE-1 | L M H | nist_800_53 module reads collected facts (physical_environmental/pe_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| PE-2 | L M H | nist_800_53 module reads collected facts (physical_environmental/pe_controls.rego); cited by cjis, govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| PE-3 | L M H | nist_800_53 module reads collected facts (physical_environmental/pe_controls.rego); cited by cjis, govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| PE-4 | M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (physical_environmental/pe_controls.rego); cited by cjis; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| PE-5 | M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (physical_environmental/pe_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| PE-6 | L M H | nist_800_53 module reads collected facts (physical_environmental/pe_controls.rego); cited by govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| PE-8 | L M H | nist_800_53 module reads collected facts (physical_environmental/pe_controls.rego); cited by cjis, govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_csf_2_0, txramp |
| PE-9 | M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (physical_environmental/pe_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, iso_27001_2022, nist_csf_2_0, txramp |
| PE-10 | M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (physical_environmental/pe_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, iso_27001_2022, nist_csf_2_0, txramp |
| PE-11 | M H | nist_800_53 module reads collected facts (physical_environmental/pe_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, iso_27001_2022, nist_csf_2_0, txramp |
| PE-12 | L M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (physical_environmental/pe_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, iso_27001_2022, nist_csf_2_0, txramp |
| PE-13 | L M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (physical_environmental/pe_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, iso_27001_2022, nist_csf_2_0, txramp |
| PE-14 | L M H | nist_800_53 module reads collected facts (physical_environmental/pe_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, iso_27001_2022, nist_csf_2_0, txramp |
| PE-15 | L M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (physical_environmental/pe_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, iso_27001_2022, nist_csf_2_0, txramp |
| PE-16 | L M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (physical_environmental/pe_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, txramp |
| PE-17 | M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (physical_environmental/pe_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |
| PE-18 | H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (physical_environmental/pe_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, iso_27001_2022, nist_csf_2_0 |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| PE | 16 | 16 | none |

<!-- END GENERATED TRACEABILITY -->
