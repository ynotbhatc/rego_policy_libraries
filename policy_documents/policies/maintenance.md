---
id: POL-MA
title: Maintenance Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [MA]
review_cycle_months: 12
scope: How systems are serviced and repaired, which tools and people may do the work, and how remote maintenance is approved, protected and ended.
statements:
  - {id: MAP-01, spine: [MA-1], parameters: [policy review]}
  - {id: MAP-02, spine: [MA-2], parameters: []}
  - {id: MAP-03, spine: [MA-2], parameters: []}
  - {id: MAP-04, spine: [MA-2], parameters: []}
  - {id: MAP-05, spine: [MA-2], parameters: []}
  - {id: MAP-06, spine: [MA-2], parameters: []}
  - {id: MAP-07, spine: [MA-2], parameters: []}
  - {id: MAP-08, spine: [MA-2], parameters: []}
  - {id: MAP-09, spine: [MA-2], parameters: [maintenance record review]}
  - {id: MAP-10, spine: [MA-3], parameters: []}
  - {id: MAP-11, spine: [MA-3], parameters: [maintenance tool review]}
  - {id: MAP-12, spine: [MA-3], parameters: []}
  - {id: MAP-13, spine: [MA-3], parameters: []}
  - {id: MAP-14, spine: [MA-3], parameters: []}
  - {id: MAP-15, spine: [MA-3], parameters: []}
  - {id: MAP-16, spine: [MA-3], parameters: []}
  - {id: MAP-17, spine: [MA-3], parameters: []}
  - {id: MAP-18, spine: [MA-4], parameters: []}
  - {id: MAP-19, spine: [MA-4], parameters: []}
  - {id: MAP-20, spine: [MA-4], parameters: []}
  - {id: MAP-21, spine: [MA-4], parameters: []}
  - {id: MAP-22, spine: [MA-4], parameters: []}
  - {id: MAP-23, spine: [MA-4], parameters: []}
  - {id: MAP-24, spine: [MA-4], parameters: []}
  - {id: MAP-25, spine: [MA-4], parameters: []}
  - {id: MAP-26, spine: [MA-4], parameters: [remote maintenance timeout]}
  - {id: MAP-27, spine: [MA-4], parameters: []}
  - {id: MAP-28, spine: [MA-5], parameters: []}
  - {id: MAP-29, spine: [MA-5], parameters: []}
  - {id: MAP-30, spine: [MA-5], parameters: [authorised maintainer review]}
  - {id: MAP-31, spine: [MA-5], parameters: []}
  - {id: MAP-32, spine: [MA-5], parameters: []}
  - {id: MAP-33, spine: [MA-5], parameters: []}
  - {id: MAP-34, spine: [MA-6], parameters: []}
  - {id: MAP-35, spine: [MA-6], parameters: [maintenance response time]}
  - {id: MAP-36, spine: [MA-6], parameters: []}
---

# Maintenance Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | Maintenance Policy |
| Policy id | POL-MA |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | MA |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy makes sure that systems are kept in working order without opening a way in for an attacker. Maintenance
gives people and tools deep access to systems, so the policy sets who may do it, with what, under whose approval, and
what is checked and recorded afterwards.

## 2. Scope

The policy covers the servicing, repair and replacement of all hardware, firmware and software of the organisation's
systems, whether the work is done by staff or by a supplier, on site, off site or over a network. It includes the
supporting equipment that systems depend on. Changes to a system's configuration also follow the Configuration
Management Policy, and the time limits for security fixes are in the System and Information Integrity Policy.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Keeps this policy current, approves maintenance tools and the methods
  used for remote maintenance.
- **System owner.** Approves maintenance on the system, arranges support and spare parts, and confirms afterwards that
  the system's security still works.
- **Maintenance coordinator.** Schedules the work, keeps the maintenance records and the list of authorised maintenance
  people.
- **Maintenance staff and suppliers.** Do only the work that was approved, with approved tools.
- **Account administrator.** Enables a supplier's remote maintenance account for approved work and disables it afterwards.
- **Escort.** A member of staff with the access rights and the technical knowledge to supervise maintenance people who
  are not authorised to work alone.
- **Chief Information Officer (approver).** Approves this policy and any exception.

## 4. Policy statements

### 4.1 Governance

**MAP-01** The policy owner shall review this policy and the maintenance procedures at least every [policy review: 12 months] and after any significant change to the organisation's systems or suppliers.

### 4.2 Planned and controlled maintenance

**MAP-02** The maintenance coordinator shall schedule maintenance to match the manufacturer's or supplier's instructions and the organisation's own requirements.

**MAP-03** The system owner shall approve maintenance work before it starts, whether it is done on site or remotely, and whether the equipment stays in place or is moved.

**MAP-04** The maintenance coordinator shall have maintenance work monitored while it is carried out.

**MAP-05** The system owner shall approve in writing the removal of a system or component from the organisation's premises for maintenance.

**MAP-06** The maintenance coordinator shall have organisation information erased from equipment, under the Media Protection Policy, before the equipment leaves the premises for maintenance.

**MAP-07** The system owner shall check, after maintenance and before the system returns to use, that every security control the work could have affected still works.

**MAP-08** The maintenance coordinator shall record each piece of maintenance work, with the date and time, the system, the work done, the parts replaced, the people who did it and any escort.

**MAP-09** The maintenance coordinator shall review the maintenance records for missing, unapproved or overdue work at least every [maintenance record review: 3 months].

### 4.3 Maintenance tools

**MAP-10** Maintenance staff and suppliers shall use only the diagnostic and repair tools, hardware or software, that are on the policy owner's approved list.

**MAP-11** The policy owner shall review the list of approved tools at least every [maintenance tool review: 12 months].

**MAP-12** The policy owner shall take a tool off the list when it is out of date, unsupported or no longer needed.

**MAP-13** The maintenance coordinator shall have each tool that is brought onto the premises inspected for signs of tampering before it is used.

**MAP-14** The maintenance coordinator shall have media that holds diagnostic or test programs scanned for malicious code before it is connected to a system.

**MAP-15** The maintenance coordinator shall record who holds each approved tool and hand it out only for approved work.

**MAP-16** The maintenance coordinator shall monitor the use of the approved tools.

**MAP-17** The maintenance coordinator shall not let a tool or other maintenance equipment leave the premises until it is confirmed to hold no organisation information, has been erased or destroyed, or has the policy owner's written approval to leave.

### 4.4 Remote maintenance

**MAP-18** The system owner shall approve each remote maintenance session, or each standing arrangement for remote maintenance, before a connection is made.

**MAP-19** Remote maintenance shall use only the tools and connection methods that the policy owner has approved and the system's security plan describes.

**MAP-20** Every person who connects for remote maintenance shall sign in with more than one factor and with an account of their own.

**MAP-21** A remote maintenance connection shall be encrypted from end to end.

**MAP-22** The system owner shall have remote maintenance sessions monitored while they are open.

**MAP-23** The system shall record the start, the end, the user and the privileged commands of each remote maintenance session.

**MAP-24** A supplier shall connect for remote maintenance only from a system that is protected to at least the standard of the system being serviced.

**MAP-25** The person doing the maintenance shall close the session and the network connection as soon as the work is finished.

**MAP-26** A system shall end a remote maintenance session after [remote maintenance timeout: 10 minutes] without activity.

**MAP-27** The account administrator shall keep a supplier's remote maintenance account disabled except while approved work is under way.

### 4.5 Maintenance people

**MAP-28** The policy owner shall have a process for authorising the people and companies who do maintenance.

**MAP-29** The maintenance coordinator shall keep a current list of the authorised people and companies.

**MAP-30** The maintenance coordinator shall review the list of authorised people and companies at least every [authorised maintainer review: 3 months].

**MAP-31** The maintenance coordinator shall confirm that a maintenance person who will work without an escort has the access rights the work needs.

**MAP-32** The system owner shall name an escort, with the access rights and the technical knowledge to follow the work, to supervise any maintenance person who lacks the needed access rights.

**MAP-33** The escort shall make sure that organisation information on the equipment is erased, removed or otherwise out of reach before a maintenance person without the needed access rights starts work.

### 4.6 Support in time

**MAP-34** The system owner shall list the components whose failure would stop an essential service.

**MAP-35** The system owner shall arrange support or spare parts so that each listed component can be repaired or replaced within [maintenance response time: 24 hours] of failing.

**MAP-36** The system owner shall choose a shorter time for a component where the recovery objectives of the Contingency Planning Policy require it.

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last review with the organisation's own value (MA-1 in `frameworks/federal/nist/sp_800_53/maintenance/ma_controls.rego`) |
| maintenance record review | 3 months | convention, no library check |
| maintenance tool review | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last review with the organisation's own value (MA-3 in `frameworks/federal/nist/sp_800_53/maintenance/ma_controls.rego`) |
| remote maintenance timeout | 10 minutes | `benchmarks/stig/rhel_9/ssh_config.rego` (RHEL-09-255100: ClientAliveInterval 1 to 600 seconds, which drops an unresponsive connection) and `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-412035: shell idle timeout TMOUT 600 or less); the same value as session termination in the Access Control Policy |
| authorised maintainer review | 3 months | convention, no library check |
| maintenance response time | 24 hours | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the longest time taken to get support or parts with the organisation's own value (MA-6 in `frameworks/federal/nist/sp_800_53/maintenance/ma_controls.rego`) |

Settings this policy relies on are checked in the RHEL 9 STIG module: remote connections use the system's approved
sign-in service (RHEL-09-255050) in `benchmarks/stig/rhel_9/ssh_config.rego`, the system-wide cryptographic policy is
not overridden (RHEL-09-672020) in `benchmarks/stig/rhel_9/pki_crypto.rego`, and privileged commands and account
changes are recorded (RHEL-09-6540xx) in `benchmarks/stig/rhel_9/audit_logging.rego`.

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the exception register. In an emergency the system owner may approve maintenance by telephone or message; the approval required by statements MAP-03 and MAP-18 is then written down on the next working day.

## 6. Compliance and enforcement

The policy owner reports for each compliance report of the Information Security Policy on overdue maintenance,
unapproved tools and remote sessions without approval. The information security function checks the maintenance
records and the settings for remote sessions against this policy, using the automated checks cited in Appendix A
where they exist and signed attestation where they do not. A remote session that nobody approved is handled as a
security incident. A breach of this policy may lead to disciplinary action, and a contractor's breach may end the
contract.

## 7. Related documents

- Information Security Policy
- Access Control Policy
- Identification and Authentication Policy
- Configuration Management Policy
- Media Protection Policy
- Physical and Environmental Protection Policy
- Contingency Planning Policy
- Maintenance schedules and support contracts (the organisation's own)

## 8. Definitions

- **Maintenance.** Work that keeps a system running or restores it, including inspection, servicing, repair and replacement of parts.
- **Remote maintenance.** Maintenance done over a network by a person who is not physically at the system.
- **Maintenance tool.** Hardware or software used to diagnose or repair a system, such as a protocol analyser or a vendor's diagnostic program.
- **Escort.** A member of staff who supervises a person who may not work alone.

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
| MAP-01 | MA-1 (L M H) | MA-1: collected facts |
| MAP-02 | MA-2 (L M H) | MA-2: collected facts |
| MAP-03 | MA-2 (L M H) | MA-2: collected facts |
| MAP-04 | MA-2 (L M H) | MA-2: collected facts |
| MAP-05 | MA-2 (L M H) | MA-2: collected facts |
| MAP-06 | MA-2 (L M H) | MA-2: collected facts |
| MAP-07 | MA-2 (L M H) | MA-2: collected facts |
| MAP-08 | MA-2 (L M H) | MA-2: collected facts |
| MAP-09 | MA-2 (L M H) | MA-2: collected facts |
| MAP-10 | MA-3 (M H) | MA-3: 17 STIG rules, collected facts |
| MAP-11 | MA-3 (M H) | MA-3: 17 STIG rules, collected facts |
| MAP-12 | MA-3 (M H) | MA-3: 17 STIG rules, collected facts |
| MAP-13 | MA-3 (M H) | MA-3: 17 STIG rules, collected facts |
| MAP-14 | MA-3 (M H) | MA-3: 17 STIG rules, collected facts |
| MAP-15 | MA-3 (M H) | MA-3: 17 STIG rules, collected facts |
| MAP-16 | MA-3 (M H) | MA-3: 17 STIG rules, collected facts |
| MAP-17 | MA-3 (M H) | MA-3: 17 STIG rules, collected facts |
| MAP-18 | MA-4 (L M H) | MA-4: 397 STIG rules, collected facts |
| MAP-19 | MA-4 (L M H) | MA-4: 397 STIG rules, collected facts |
| MAP-20 | MA-4 (L M H) | MA-4: 397 STIG rules, collected facts |
| MAP-21 | MA-4 (L M H) | MA-4: 397 STIG rules, collected facts |
| MAP-22 | MA-4 (L M H) | MA-4: 397 STIG rules, collected facts |
| MAP-23 | MA-4 (L M H) | MA-4: 397 STIG rules, collected facts |
| MAP-24 | MA-4 (L M H) | MA-4: 397 STIG rules, collected facts |
| MAP-25 | MA-4 (L M H) | MA-4: 397 STIG rules, collected facts |
| MAP-26 | MA-4 (L M H) | MA-4: 397 STIG rules, collected facts |
| MAP-27 | MA-4 (L M H) | MA-4: 397 STIG rules, collected facts |
| MAP-28 | MA-5 (L M H) | MA-5: collected facts |
| MAP-29 | MA-5 (L M H) | MA-5: collected facts |
| MAP-30 | MA-5 (L M H) | MA-5: collected facts |
| MAP-31 | MA-5 (L M H) | MA-5: collected facts |
| MAP-32 | MA-5 (L M H) | MA-5: collected facts |
| MAP-33 | MA-5 (L M H) | MA-5: collected facts |
| MAP-34 | MA-6 (M H) | MA-6: collected facts |
| MAP-35 | MA-6 (M H) | MA-6: collected facts |
| MAP-36 | MA-6 (M H) | MA-6: collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| MA-1 | L M H | nist_800_53 module reads collected facts (maintenance/ma_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| MA-2 | L M H | nist_800_53 module reads collected facts (maintenance/ma_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| MA-3 | M H | 17 STIG rules (AZLX, OL08, OL09, RHEL, UBTU, WN25, almalinux_9, apple_macos_26, microsoft_edge); nist_800_53 module reads collected facts (maintenance/ma_controls.rego); cited by govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| MA-4 | L M H | 397 STIG rules (AZLX, CISC, CNTR, OL08, OL09, RHEL, SLES, UBTU, WN11, WN22, WN25, almalinux_9, apple_macos_26, cisco_asa_ndm, cisco_nx_os_switch_ndm, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_ndm, windows_server_dns); nist_800_53 module reads collected facts (maintenance/ma_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |
| MA-5 | L M H | nist_800_53 module reads collected facts (maintenance/ma_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_800_171_r3, txramp |
| MA-6 | M H | nist_800_53 module reads collected facts (maintenance/ma_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| MA | 6 | 6 | none |

<!-- END GENERATED TRACEABILITY -->
