---
id: POL-IA
title: Identification and Authentication Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [IA]
review_cycle_months: 12
scope: How people, devices and services prove who they are, and how passwords, keys and other authenticators are issued, protected and replaced.
statements:
  - {id: IAP-01, spine: [IA-1], parameters: [policy review]}
  - {id: IAP-02, spine: [IA-2], parameters: []}
  - {id: IAP-03, spine: [IA-2], parameters: []}
  - {id: IAP-04, spine: [IA-2], parameters: []}
  - {id: IAP-05, spine: [IA-2], parameters: []}
  - {id: IAP-06, spine: [IA-3], parameters: []}
  - {id: IAP-07, spine: [IA-4], parameters: []}
  - {id: IAP-08, spine: [IA-4], parameters: []}
  - {id: IAP-09, spine: [IA-4], parameters: []}
  - {id: IAP-10, spine: [IA-4], parameters: []}
  - {id: IAP-11, spine: [IA-5], parameters: []}
  - {id: IAP-12, spine: [IA-5], parameters: []}
  - {id: IAP-13, spine: [IA-5], parameters: []}
  - {id: IAP-14, spine: [IA-5], parameters: [password minimum length]}
  - {id: IAP-15, spine: [IA-5], parameters: [password character classes]}
  - {id: IAP-16, spine: [IA-5], parameters: [password change difference]}
  - {id: IAP-17, spine: [IA-5], parameters: []}
  - {id: IAP-18, spine: [IA-5], parameters: [password repeated characters]}
  - {id: IAP-19, spine: [IA-5], parameters: [password maximum age]}
  - {id: IAP-20, spine: [IA-5], parameters: [password minimum age]}
  - {id: IAP-21, spine: [IA-5], parameters: [password history]}
  - {id: IAP-22, spine: [IA-5], parameters: [password hash]}
  - {id: IAP-23, spine: [IA-5], parameters: [password hash rounds]}
  - {id: IAP-24, spine: [IA-5], parameters: []}
  - {id: IAP-25, spine: [IA-5], parameters: [service credential rotation]}
  - {id: IAP-26, spine: [IA-5], parameters: []}
  - {id: IAP-27, spine: [IA-5], parameters: []}
  - {id: IAP-28, spine: [IA-5], parameters: []}
  - {id: IAP-29, spine: [IA-5], parameters: []}
  - {id: IAP-30, spine: [IA-5], parameters: []}
  - {id: IAP-31, spine: [IA-6], parameters: []}
  - {id: IAP-32, spine: [IA-7], parameters: []}
  - {id: IAP-33, spine: [IA-8], parameters: []}
  - {id: IAP-34, spine: [IA-8], parameters: []}
  - {id: IAP-35, spine: [IA-11], parameters: []}
  - {id: IAP-36, spine: [IA-11], parameters: []}
  - {id: IAP-37, spine: [IA-11], parameters: []}
  - {id: IAP-38, spine: [IA-12], parameters: []}
  - {id: IAP-39, spine: [IA-12], parameters: []}
---

# Identification and Authentication Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | Identification and Authentication Policy |
| Policy id | POL-IA |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | IA |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy makes sure the organisation knows who or what is using its systems. It sets how people, devices and
services are identified, how each proves its identity, and how passwords, keys, tokens and certificates are issued,
kept safe and replaced.

## 2. Scope

The policy covers every person, device and service that signs in to, or connects to, a system the organisation owns,
rents or operates. It covers staff, contractors, customers and partners who hold an account, and the credentials
they use. What an account may do once signed in is in the Access Control Policy.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Keeps this policy current, sets the authentication standards and
  reports exceptions to the approver.
- **Identity administrator.** Issues, resets and revokes identifiers and authenticators as approved, and checks the
  identity of each person before doing so.
- **System owner.** Makes sure the system enforces this policy, or has an approved exception.
- **Users.** Keep their authenticators secret, do not share them and report loss or suspected compromise at once.
- **Chief Information Officer (approver).** Approves this policy and any exception.

## 4. Policy statements

### 4.1 Governance

**IAP-01** The policy owner shall review this policy and the authentication standards at least every [policy review: 12 months] and after any significant change in the threats to the organisation's systems.

### 4.2 Identifying and authenticating users

**IAP-02** Every user shall be uniquely identified and shall authenticate before the system gives any access that is not public.

**IAP-03** Every privileged account shall authenticate with more than one factor.

**IAP-04** Every user who reaches the organisation's systems from outside its own networks, or reaches a cloud management console, shall authenticate with more than one factor.

**IAP-05** The authentication of privileged accounts shall resist replay, so that a captured exchange cannot be used to sign in again.

**IAP-06** Each device shall identify itself, and be authenticated by a certificate or an approved equivalent, before it is given a connection to the internal network.

### 4.3 Identifiers

**IAP-07** The identity administrator shall create each identifier only on approval.

**IAP-08** The identity administrator shall make each identifier unique to one individual, device or service.

**IAP-09** The identity administrator shall record who or what each identifier belongs to.

**IAP-10** An identifier that has been used shall never be assigned to a different individual, device or service.

### 4.4 Authenticators

**IAP-11** The identity administrator shall confirm a person's identity before issuing, resetting or replacing that person's authenticator.

**IAP-12** The identity administrator shall issue an initial password that is unique and must be changed at first use.

**IAP-13** A default authenticator supplied with a product shall be changed before the product is put into use.

**IAP-14** A password shall be at least [password minimum length: 15 characters] long.

**IAP-15** A password shall contain characters from at least [password character classes: 4] of the four classes: upper case, lower case, digits and special characters.

**IAP-16** A new password shall differ from the one it replaces in at least [password change difference: 8 characters].

**IAP-17** A password shall be refused when it is a dictionary word or appears on the organisation's list of common or compromised passwords.

**IAP-18** A password shall not repeat the same character more than [password repeated characters: 3] times in a row.

**IAP-19** A password shall be changed at least every [password maximum age: 180 days].

**IAP-20** A password shall not be changed again until [password minimum age: 1 day] has passed.

**IAP-21** A system shall not accept a password that matches one of the user's last [password history: 24 passwords].

**IAP-22** A system shall store a password only as a salted, one-way hash made with [password hash: SHA-512] or a stronger method.

**IAP-23** A system shall apply at least [password hash rounds: 100000] hashing rounds when it stores a password.

**IAP-24** No account on any system shall have an empty password.

**IAP-25** A key, token, certificate or other non-password credential held by a service shall be replaced at least every [service credential rotation: 12 months].

**IAP-26** A credential shall be kept in a protected secret store and never in source code, a document, a ticket or a chat message.

**IAP-27** A credential shall be replaced at once when it is lost or may be compromised.

**IAP-28** A credential shall be replaced when a person who knew it leaves a role that required it.

**IAP-29** A user shall not share an authenticator.

**IAP-30** A user shall protect an authenticator from loss, theft and disclosure.

**IAP-31** A system shall not display a password, or the secret part of any other authenticator, while it is being entered.

**IAP-32** Cryptography used to authenticate shall come from modules that have been validated to a recognised national or international standard.

### 4.5 External users and re-authentication

**IAP-33** A person or system outside the organisation who is given access shall be uniquely identified and authenticated.

**IAP-34** Credentials from another organisation shall be accepted only from a provider that the policy owner has approved.

**IAP-35** A user shall authenticate again after a session lock.

**IAP-36** A user shall authenticate again when moving to a role with more rights.

**IAP-37** A user shall authenticate again each time a privileged command is run.

### 4.6 Identity proofing

**IAP-38** The organisation shall verify the identity of a person against an approved process, and to a level that matches the access to be given, before an account is issued.

**IAP-39** The organisation shall keep a record of how each person's identity was verified for as long as the account exists.

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check |
| password minimum length | 15 characters | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-611090: minlen 15 or greater). The CIS RHEL 9 check in `benchmarks/cis/rhel_9/pam_validation.rego` (5.3.3.2.2) requires 14; the stricter value is recommended |
| password character classes | 4 | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-611130: minclass 4 or greater) |
| password change difference | 8 characters | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-611115: difok 8 or greater) |
| password repeated characters | 3 | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-611125: maxrepeat 3 or less) |
| password maximum age | 180 days | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-411010: PASS_MAX_DAYS 180 or less). The CIS RHEL 9 check in `benchmarks/cis/rhel_9/pam_validation.rego` (5.4.1.1) allows up to 365; the stricter value is recommended |
| password minimum age | 1 day | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-611075: PASS_MIN_DAYS 1 or greater) |
| password history | 24 passwords | `benchmarks/cis/rhel_9/pam_validation.rego` (5.3.3.3.1: remember 24 or more); the STIG module has no history check |
| password hash | SHA-512 | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-611140: ENCRYPT_METHOD SHA512) |
| password hash rounds | 100000 | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-611050 and RHEL-09-611055: rounds 100000 or greater) |
| service credential rotation | 12 months | convention, no library check |

The library's STIG and CIS checks for dictionary words (RHEL-09-611105), empty passwords (RHEL-09-611155) and
certificate sign-in (RHEL-09-611165) are in the same module, `benchmarks/stig/rhel_9/account_auth.rego`.

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the exception register. A system that cannot meet a password rule, for example because its product has a fixed limit, is covered by an exception that states the compensating measures.

## 6. Compliance and enforcement

The information security function checks system settings against this policy on the compliance reporting cycle of the Information Security Policy, using the
automated checks cited in Appendix A where they exist and signed attestation where they do not. A breach of this policy may lead to disciplinary action, and a contractor's breach may end the
contract.

## 7. Related documents

- Information Security Policy
- Access Control Policy
- Audit and Accountability Policy
- Contingency Planning Policy
- Personnel Security Policy (planned)

## 8. Definitions

- **Authenticator.** Something a user, device or service holds or knows to prove its identity: a password, a key, a token, a certificate or a biometric.
- **Factor.** One independent kind of proof: something known, something held, or something the person is. Multi-factor means at least two different kinds.
- **Identifier.** The name by which a system knows a user, device or service.
- **Privileged account.** An account whose rights go beyond those of an ordinary user.
- **Replay.** Reusing a captured sign-in exchange to gain access.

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
| IAP-01 | IA-1 (L M H) | IA-1: collected facts |
| IAP-02 | IA-2 (L M H) | IA-2: 184 STIG rules, collected facts |
| IAP-03 | IA-2 (L M H) | IA-2: 184 STIG rules, collected facts |
| IAP-04 | IA-2 (L M H) | IA-2: 184 STIG rules, collected facts |
| IAP-05 | IA-2 (L M H) | IA-2: 184 STIG rules, collected facts |
| IAP-06 | IA-3 (M H) | IA-3: 86 STIG rules, collected facts |
| IAP-07 | IA-4 (L M H) | IA-4: 5 STIG rules, collected facts |
| IAP-08 | IA-4 (L M H) | IA-4: 5 STIG rules, collected facts |
| IAP-09 | IA-4 (L M H) | IA-4: 5 STIG rules, collected facts |
| IAP-10 | IA-4 (L M H) | IA-4: 5 STIG rules, collected facts |
| IAP-11 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-12 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-13 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-14 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-15 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-16 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-17 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-18 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-19 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-20 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-21 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-22 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-23 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-24 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-25 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-26 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-27 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-28 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-29 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-30 | IA-5 (L M H) | IA-5: 408 STIG rules, collected facts |
| IAP-31 | IA-6 (L M H) | IA-6: 8 STIG rules, collected facts |
| IAP-32 | IA-7 (L M H) | IA-7: 73 STIG rules, collected facts |
| IAP-33 | IA-8 (L M H) | IA-8: 27 STIG rules, collected facts |
| IAP-34 | IA-8 (L M H) | IA-8: 27 STIG rules, collected facts |
| IAP-35 | IA-11 (L M H) | IA-11: 57 STIG rules, collected facts |
| IAP-36 | IA-11 (L M H) | IA-11: 57 STIG rules, collected facts |
| IAP-37 | IA-11 (L M H) | IA-11: 57 STIG rules, collected facts |
| IAP-38 | IA-12 (M H) | IA-12: collected facts |
| IAP-39 | IA-12 (M H) | IA-12: collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| IA-1 | L M H | nist_800_53 module reads collected facts (identification_authentication/ia_controls.rego); cited by cjis; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| IA-2 | L M H | 184 STIG rules (AZLX, CD16, CISC, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, UBTU, WN11, WN22, WN25, active_directory_domain, almalinux_9, ansible_automation_controller_as, apache_tomcat_9, apple_macos_26, cisco_asa_ndm, cisco_asa_vpn, cisco_nx_os_switch_ndm, f5_big_ip_tmos_alg, f5_big_ip_tmos_ndm, jboss_eap_6_3, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_ndm, juniper_srx_sg_vpn, mariadb_enterprise_10, microsoft_edge, mongodb_enterprise_7); nist_800_53 module reads collected facts (identification_authentication/ia_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| IA-3 | M H | 86 STIG rules (AZLX, CISC, ESXI, OL08, OL09, RHEL, SLES, UBTU, WN11, WN22, WN25, almalinux_9, apple_macos_26, cisco_asa_ndm, cisco_asa_vpn, cisco_nx_os_switch_l2s, cisco_nx_os_switch_rtr, f5_big_ip_tmos_alg, f5_big_ip_tmos_dns, f5_big_ip_tmos_ndm, jboss_eap_6_3, juniper_ex_switches_l2s, juniper_ex_switches_ndm, juniper_ex_switches_rtr, juniper_router_ndm, juniper_router_rtr, juniper_srx_sg_ndm, office_365_proplus, windows_server_dns); nist_800_53 module reads collected facts (identification_authentication/ia_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_800_171_r3, nist_csf_2_0, txramp |
| IA-4 | L M H | 5 STIG rules (CNTR, SLES, UBTU, WN11, WN22); nist_800_53 module reads collected facts (identification_authentication/ia_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| IA-5 | L M H | 408 STIG rules (AS24, AZLX, CD16, CISC, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_as, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, cisco_asa_ndm, cisco_asa_vpn, f5_big_ip_tmos_alg, f5_big_ip_tmos_ndm, f5_big_ip_tmos_vpn, google_chrome, iis_10_site, jboss_eap_6_3, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_ndm, mariadb_enterprise_10, microsoft_edge, mongodb_enterprise_7, office_365_proplus, windows_server_dns); nist_800_53 module reads collected facts (identification_authentication/ia_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| IA-6 | L M H | 8 STIG rules (MYS8, O19C, SQL6, apple_macos_26, mariadb_enterprise_10, mongodb_enterprise_7); nist_800_53 module reads collected facts (identification_authentication/ia_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| IA-7 | L M H | 73 STIG rules (AS24, AZLX, CD16, CNTR, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_as, apache_tomcat_9, apple_macos_26, cisco_asa_vpn, cisco_nx_os_switch_l2s, cisco_nx_os_switch_rtr, juniper_ex_switches_l2s, juniper_ex_switches_ndm, juniper_ex_switches_rtr, juniper_router_rtr, juniper_srx_sg_vpn, mariadb_enterprise_10, mongodb_enterprise_7, office_365_proplus); nist_800_53 module reads collected facts (identification_authentication/ia_controls.rego); cited by cjis; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_csf_2_0, txramp |
| IA-8 | L M H | 27 STIG rules (AZLX, CD16, CNTR, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, active_directory_domain, almalinux_9, ansible_automation_controller_as, apache_tomcat_9, f5_big_ip_tmos_alg, juniper_srx_sg_vpn, mariadb_enterprise_10, mongodb_enterprise_7); nist_800_53 module reads collected facts (identification_authentication/ia_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| IA-11 | L M H | 57 STIG rules (AZLX, CD16, CNTR, MYS8, OL08, RHEL, SLES, UBTU, WN11, WN22, ansible_automation_controller_as, apache_tomcat_9, apple_macos_26, cisco_asa_vpn, f5_big_ip_tmos_vpn, mariadb_enterprise_10); nist_800_53 module reads collected facts (identification_authentication/ia_controls.rego); selected by maps cmmc_l2_via_800_171_r3, fedramp, govramp, irs_1075_2021, nist_800_171_r3, nist_csf_2_0, txramp |
| IA-12 | M H | nist_800_53 module reads collected facts (identification_authentication/ia_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_csf_2_0 |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| IA | 10 | 10 | none |

<!-- END GENERATED TRACEABILITY -->
