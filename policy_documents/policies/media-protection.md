---
id: POL-MP
title: Media Protection Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [MP]
review_cycle_months: 12
scope: How paper and digital media are accessed, marked, stored, transported, erased and destroyed, and which portable storage may be used.
statements:
  - {id: MPP-01, spine: [MP-1], parameters: [policy review]}
  - {id: MPP-02, spine: [MP-2], parameters: []}
  - {id: MPP-03, spine: [MP-2], parameters: []}
  - {id: MPP-04, spine: [MP-2], parameters: []}
  - {id: MPP-05, spine: [MP-3], parameters: []}
  - {id: MPP-06, spine: [MP-3], parameters: []}
  - {id: MPP-07, spine: [MP-3], parameters: []}
  - {id: MPP-08, spine: [MP-4], parameters: []}
  - {id: MPP-09, spine: [MP-4], parameters: []}
  - {id: MPP-10, spine: [MP-4], parameters: []}
  - {id: MPP-11, spine: [MP-4], parameters: [media inventory check]}
  - {id: MPP-12, spine: [MP-4], parameters: []}
  - {id: MPP-13, spine: [MP-5], parameters: []}
  - {id: MPP-14, spine: [MP-5], parameters: []}
  - {id: MPP-15, spine: [MP-5], parameters: []}
  - {id: MPP-16, spine: [MP-5], parameters: []}
  - {id: MPP-17, spine: [MP-5], parameters: []}
  - {id: MPP-18, spine: [MP-5], parameters: []}
  - {id: MPP-19, spine: [MP-6], parameters: []}
  - {id: MPP-20, spine: [MP-6], parameters: []}
  - {id: MPP-21, spine: [MP-6], parameters: []}
  - {id: MPP-22, spine: [MP-6], parameters: []}
  - {id: MPP-23, spine: [MP-6], parameters: []}
  - {id: MPP-24, spine: [MP-6], parameters: []}
  - {id: MPP-25, spine: [MP-6], parameters: [erasure equipment test]}
  - {id: MPP-26, spine: [MP-6], parameters: [destruction backlog]}
  - {id: MPP-27, spine: [MP-7], parameters: []}
  - {id: MPP-28, spine: [MP-7], parameters: []}
  - {id: MPP-29, spine: [MP-7], parameters: []}
  - {id: MPP-30, spine: [MP-7], parameters: []}
  - {id: MPP-31, spine: [MP-7], parameters: []}
  - {id: MPP-32, spine: [MP-6, MP-7], parameters: []}
---

# Media Protection Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | Media Protection Policy |
| Policy id | POL-MP |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | MP |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy protects the organisation's information when it is held on something that can be picked up and carried
away: a disk, a backup tape, a memory stick, a laptop drive or a sheet of paper. It sets who may handle such media,
how they are marked, stored and moved, and how the information on them is destroyed when the media are no longer
needed.

## 2. Scope

The policy covers all digital and paper media that hold organisation information, wherever they are and whoever holds
them, including media held by suppliers and storage built into equipment such as printers and network devices. Mobile
phones and tablets are also covered by the Access Control Policy. The making and testing of backups is in the
Contingency Planning Policy.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Sets the marking, storage and erasure standards and approves the
  types of portable storage that may be used.
- **Information owner.** Decides how sensitive a set of information is and who may handle media that hold it.
- **Media custodian.** Keeps the media inventory, runs the media store, arranges transport and has media erased or
  destroyed.
- **System owner.** Makes sure the system blocks portable storage that is not approved.
- **All personnel.** Mark, lock away and carry media as this policy requires and report lost media at once.
- **Chief Information Officer (approver).** Approves this policy and any exception.

## 4. Policy statements

### 4.1 Governance

**MPP-01** The policy owner shall review this policy and the media handling procedures at least every [policy review: 12 months] and after any significant change to the types of media the organisation uses.

### 4.2 Access to media

**MPP-02** The information owner shall name the roles that may handle digital media that hold sensitive information.

**MPP-03** The information owner shall name the roles that may handle paper that holds sensitive information.

**MPP-04** The media custodian shall give media only to people in a role the information owner has named.

### 4.3 Marking

**MPP-05** The person who creates media that hold sensitive information shall mark them with how sensitive the information is, who may receive it and any special handling it needs.

**MPP-06** The policy owner shall list the types of media that may be left unmarked.

**MPP-07** The media custodian shall keep unmarked media of the listed types inside a controlled area.

### 4.4 Storage

**MPP-08** The holder of media that hold sensitive information shall keep them in a locked container or a controlled area whenever they are not in use.

**MPP-09** Sensitive information on portable digital media, and on the drives of laptops, shall be encrypted.

**MPP-10** The media custodian shall keep an inventory of the media in the media store and of backup media held anywhere else.

**MPP-11** The media custodian shall check the inventory against the media actually held at least every [media inventory check: 12 months].

**MPP-12** The media custodian shall protect media under this policy until they have been erased or destroyed by an approved method.

### 4.5 Transport

**MPP-13** The information owner shall approve the removal from a controlled area of media that hold sensitive information.

**MPP-14** Digital media that hold sensitive information shall be encrypted before they leave a controlled area.

**MPP-15** The sender shall move paper that holds sensitive information outside a controlled area in a sealed container that shows whether it has been opened.

**MPP-16** The media custodian shall use only named staff, or a courier who tracks the item and takes a signature, to carry media that hold sensitive information.

**MPP-17** The media custodian shall record each transport, with what was sent, by whom, to whom, when, and confirmation that it arrived.

**MPP-18** A person who finds that media are lost, stolen or late in transport shall report it as a security incident under the Incident Response Policy.

### 4.6 Erasure and destruction

**MPP-19** The media custodian shall have all media erased or destroyed before they are thrown away, given to another user, returned to a supplier or otherwise leave the organisation's control.

**MPP-20** The policy owner shall set, for each type of media and each level of sensitivity, the method of erasure or destruction to be used.

**MPP-21** The media custodian shall destroy media that cannot be erased by the approved method.

**MPP-22** Paper that holds sensitive information shall be destroyed by cross-cut shredding, pulping or burning.

**MPP-23** The media custodian shall record each erasure or destruction, with the item, the method, the date, the person who did it and the person who checked the result.

**MPP-24** The media custodian shall obtain a certificate that lists each item from any supplier who erases or destroys media.

**MPP-25** The media custodian shall test the erasure equipment and method, by trying to recover data from a sample, at least every [erasure equipment test: 12 months].

**MPP-26** The media custodian shall have media that are waiting for destruction erased or destroyed within [destruction backlog: 30 days].

### 4.7 Use of portable storage

**MPP-27** The policy owner shall list the types of portable storage device that may be used and the systems and purposes they may be used for.

**MPP-28** A system shall block the use of portable storage devices unless the device and the use are approved.

**MPP-29** No person shall connect a portable storage device that has no known owner to any system.

**MPP-30** No person shall put organisation information on a portable storage device that belongs to them personally.

**MPP-31** The system owner shall have an approved portable storage device scanned for malicious code each time it is connected.

**MPP-32** The media custodian shall have a new portable storage device, or one that has been outside the organisation's control, erased before it is first connected to a system.

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last review with the organisation's own value (MP-1 in `frameworks/federal/nist/sp_800_53/media_protection/mp_controls.rego`) |
| media inventory check | 12 months | convention, no library check |
| erasure equipment test | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module compares the days since the last test with the organisation's own value (MP-6(2) in `frameworks/federal/nist/sp_800_53/media_protection/mp_controls.rego`) |
| destruction backlog | 30 days | convention, no library check |

Settings this policy relies on are checked in the RHEL 9 STIG module
`benchmarks/stig/rhel_9/configuration_management.rego`: USB storage is disabled (RHEL-09-291010), unapproved USB
devices are blocked (RHEL-09-291015, RHEL-09-291020, RHEL-09-291030) and local disks are encrypted (RHEL-09-231190).
The CIS RHEL 9 check for USB storage is in `benchmarks/cis/rhel_9/filesystem_validation.rego` (1.1.1.10). DISA maps
these STIG rules to controls of other families (CM-7, IA-3 and SC-28), so Appendix A does not count them for this
policy.

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the exception register. An exception that allows unencrypted media under statements MPP-09 or MPP-14 names each item, what it holds and how it is guarded. No exception may let media leave the organisation's control without erasure or destruction under statement MPP-19, or remove the duty to report lost media under statement MPP-18.

## 6. Compliance and enforcement

The policy owner reports for each compliance report of the Information Security Policy on lost media, inventory
differences, media waiting for destruction and systems that do not block portable storage. The information security
function checks the inventory, transport and destruction records against this policy, using the automated checks cited
in Appendix A where they exist and signed attestation where they do not. A breach of this policy may lead to
disciplinary action, and a contractor's breach may end the contract.

## 7. Related documents

- Information Security Policy
- Access Control Policy
- Contingency Planning Policy
- Incident Response Policy
- Maintenance Policy
- Physical and Environmental Protection Policy
- The information classification scheme and the erasure standard (the organisation's own)

## 8. Definitions

- **Media.** Anything that holds information and can be carried: disks, tapes, memory cards and sticks, optical discs, drives inside equipment, and paper.
- **Controlled area.** A space where the organisation limits and records who may enter.
- **Erasure.** Removing information from media so that it cannot be recovered with reasonable effort, by overwriting, by destroying the encryption key or by another approved method.
- **Destruction.** Breaking media physically so that they can never be read again.
- **Portable storage device.** A small device that connects to a system and stores data, such as a memory stick or an external drive.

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
| MPP-01 | MP-1 (L M H) | MP-1: collected facts |
| MPP-02 | MP-2 (L M H) | MP-2: collected facts |
| MPP-03 | MP-2 (L M H) | MP-2: collected facts |
| MPP-04 | MP-2 (L M H) | MP-2: collected facts |
| MPP-05 | MP-3 (M H) | MP-3: attestation only: no automated check in the library |
| MPP-06 | MP-3 (M H) | MP-3: attestation only: no automated check in the library |
| MPP-07 | MP-3 (M H) | MP-3: attestation only: no automated check in the library |
| MPP-08 | MP-4 (M H) | MP-4: attestation only: no automated check in the library |
| MPP-09 | MP-4 (M H) | MP-4: attestation only: no automated check in the library |
| MPP-10 | MP-4 (M H) | MP-4: attestation only: no automated check in the library |
| MPP-11 | MP-4 (M H) | MP-4: attestation only: no automated check in the library |
| MPP-12 | MP-4 (M H) | MP-4: attestation only: no automated check in the library |
| MPP-13 | MP-5 (M H) | MP-5: attestation only: no automated check in the library |
| MPP-14 | MP-5 (M H) | MP-5: attestation only: no automated check in the library |
| MPP-15 | MP-5 (M H) | MP-5: attestation only: no automated check in the library |
| MPP-16 | MP-5 (M H) | MP-5: attestation only: no automated check in the library |
| MPP-17 | MP-5 (M H) | MP-5: attestation only: no automated check in the library |
| MPP-18 | MP-5 (M H) | MP-5: attestation only: no automated check in the library |
| MPP-19 | MP-6 (L M H) | MP-6: collected facts |
| MPP-20 | MP-6 (L M H) | MP-6: collected facts |
| MPP-21 | MP-6 (L M H) | MP-6: collected facts |
| MPP-22 | MP-6 (L M H) | MP-6: collected facts |
| MPP-23 | MP-6 (L M H) | MP-6: collected facts |
| MPP-24 | MP-6 (L M H) | MP-6: collected facts |
| MPP-25 | MP-6 (L M H) | MP-6: collected facts |
| MPP-26 | MP-6 (L M H) | MP-6: collected facts |
| MPP-27 | MP-7 (L M H) | MP-7: collected facts |
| MPP-28 | MP-7 (L M H) | MP-7: collected facts |
| MPP-29 | MP-7 (L M H) | MP-7: collected facts |
| MPP-30 | MP-7 (L M H) | MP-7: collected facts |
| MPP-31 | MP-7 (L M H) | MP-7: collected facts |
| MPP-32 | MP-6 (L M H); MP-7 (L M H) | MP-6: collected facts; MP-7: collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| MP-1 | L M H | nist_800_53 module reads collected facts (media_protection/mp_controls.rego); cited by cjis; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| MP-2 | L M H | nist_800_53 module reads collected facts (media_protection/mp_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |
| MP-3 | M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (media_protection/mp_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |
| MP-4 | M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (media_protection/mp_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |
| MP-5 | M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (media_protection/mp_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |
| MP-6 | L M H | nist_800_53 module reads collected facts (media_protection/mp_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |
| MP-7 | L M H | nist_800_53 module reads collected facts (media_protection/mp_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| MP | 7 | 7 | none |

<!-- END GENERATED TRACEABILITY -->
