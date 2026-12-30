---
id: POL-AC
title: Access Control Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [AC]
review_cycle_months: 12
scope: Who may have an account, what each account may do, and how access is limited, locked, ended and reviewed.
statements:
  - {id: ACP-01, spine: [AC-1], parameters: [policy review]}
  - {id: ACP-02, spine: [AC-2], parameters: []}
  - {id: ACP-03, spine: [AC-2], parameters: []}
  - {id: ACP-04, spine: [AC-2], parameters: []}
  - {id: ACP-05, spine: [AC-2], parameters: []}
  - {id: ACP-06, spine: [AC-2], parameters: [temporary account lifetime]}
  - {id: ACP-07, spine: [AC-2], parameters: [leaver account disablement]}
  - {id: ACP-08, spine: [AC-2], parameters: []}
  - {id: ACP-09, spine: [AC-2], parameters: [inactive account limit]}
  - {id: ACP-10, spine: [AC-2, AC-6], parameters: [privileged account review]}
  - {id: ACP-11, spine: [AC-2, AC-6], parameters: [user account review]}
  - {id: ACP-12, spine: [AC-2, AC-6], parameters: []}
  - {id: ACP-13, spine: [AC-2], parameters: []}
  - {id: ACP-14, spine: [AC-2], parameters: []}
  - {id: ACP-15, spine: [AC-3], parameters: []}
  - {id: ACP-16, spine: [AC-3], parameters: []}
  - {id: ACP-17, spine: [AC-4], parameters: []}
  - {id: ACP-18, spine: [AC-4], parameters: []}
  - {id: ACP-19, spine: [AC-4], parameters: []}
  - {id: ACP-20, spine: [AC-5], parameters: []}
  - {id: ACP-21, spine: [AC-5], parameters: []}
  - {id: ACP-22, spine: [AC-6], parameters: []}
  - {id: ACP-23, spine: [AC-6], parameters: []}
  - {id: ACP-24, spine: [AC-6], parameters: []}
  - {id: ACP-25, spine: [AC-6], parameters: [privileged re-authentication timeout]}
  - {id: ACP-26, spine: [AC-6], parameters: []}
  - {id: ACP-27, spine: [AC-7], parameters: [lockout threshold, lockout window]}
  - {id: ACP-28, spine: [AC-7], parameters: []}
  - {id: ACP-29, spine: [AC-7], parameters: [lockout duration]}
  - {id: ACP-30, spine: [AC-7], parameters: []}
  - {id: ACP-31, spine: [AC-8], parameters: []}
  - {id: ACP-32, spine: [AC-8], parameters: []}
  - {id: ACP-33, spine: [AC-10], parameters: [concurrent sessions]}
  - {id: ACP-34, spine: [AC-11], parameters: [session lock]}
  - {id: ACP-35, spine: [AC-11], parameters: []}
  - {id: ACP-36, spine: [AC-12], parameters: [session termination]}
  - {id: ACP-37, spine: [AC-14], parameters: []}
  - {id: ACP-38, spine: [AC-14], parameters: []}
  - {id: ACP-39, spine: [AC-14], parameters: []}
  - {id: ACP-40, spine: [AC-17], parameters: []}
  - {id: ACP-41, spine: [AC-17], parameters: []}
  - {id: ACP-42, spine: [AC-17], parameters: []}
  - {id: ACP-43, spine: [AC-17], parameters: []}
  - {id: ACP-44, spine: [AC-17], parameters: []}
  - {id: ACP-45, spine: [AC-18], parameters: []}
  - {id: ACP-46, spine: [AC-18], parameters: []}
  - {id: ACP-47, spine: [AC-19], parameters: []}
  - {id: ACP-48, spine: [AC-19], parameters: []}
  - {id: ACP-49, spine: [AC-19], parameters: []}
  - {id: ACP-50, spine: [AC-20], parameters: []}
  - {id: ACP-51, spine: [AC-21], parameters: []}
  - {id: ACP-52, spine: [AC-21], parameters: []}
  - {id: ACP-53, spine: [AC-22], parameters: []}
  - {id: ACP-54, spine: [AC-22], parameters: []}
  - {id: ACP-55, spine: [AC-22], parameters: [public content review]}
---

# Access Control Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | Access Control Policy |
| Policy id | POL-AC |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | AC |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy sets who may use the organisation's systems and data, what each person or service may do with them, and
how that access is granted, limited, reviewed and ended. Its aim is that every access is approved, traceable to a
named owner, and no wider than the work needs.

## 2. Scope

The policy covers every account, human or automated, on every system the organisation owns, rents or operates,
including cloud services, network devices, databases, applications and the infrastructure under them. It covers
staff, contractors and any third party who is given an account. Identification and authentication (how an account
proves who it is) are in the Identification and Authentication Policy. Logging of access is in the Audit and
Accountability Policy.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Keeps this policy and its procedures current, defines the account
  types, runs the account reviews and reports exceptions to the approver.
- **System owner.** Decides who may have access to the system and at what level, approves account requests and
  signs off the account reviews for the system.
- **Line manager.** Requests accounts for their staff, confirms that access still matches the job and tells the
  account administrators when a person leaves or changes role.
- **Account administrator.** Creates, changes, disables and removes accounts as approved, and records each action.
- **Users.** Use only the access they are given, for the purpose it was given, and report access they should not have.
- **Chief Information Officer (approver).** Approves this policy and any exception that this policy reserves to them.

## 4. Policy statements

### 4.1 Governance

**ACP-01** The policy owner shall review this policy and the access control procedures at least every [policy review: 12 months] and after any significant change to the organisation's systems.

### 4.2 Account management

**ACP-02** An account shall be requested by the user's line manager, approved by the system owner and recorded before the account administrator creates it.

**ACP-03** Every account shall have a named owner and a recorded purpose.

**ACP-04** An account shared by several people shall not be used for interactive login unless an exception approves it.

**ACP-05** Service and other non-human accounts shall be kept separate from user accounts and shall not be used for interactive login.

**ACP-06** A temporary or emergency account shall have an expiry date no more than [temporary account lifetime: 72 hours] after it is created.

**ACP-07** The account administrator shall disable the accounts of a person within [leaver account disablement: 24 hours] of the person leaving.

**ACP-08** The account administrator shall change a person's access on the day the person's new role starts.

**ACP-09** An account that has not been used for [inactive account limit: 35 days] shall be disabled automatically or by the account administrator.

**ACP-10** The system owner shall review every privileged account and its access rights against current need at least every [privileged account review: 3 months].

**ACP-11** The system owner shall review every other account and its access rights against current need at least every [user account review: 12 months].

**ACP-12** The system owner shall have access that a review shows is no longer needed removed.

**ACP-13** Each creation, change, disabling and removal of an account shall be recorded.

**ACP-14** The information security function shall investigate use of an account that does not fit its owner's role or usual pattern.

### 4.3 Access enforcement and information flow

**ACP-15** Each system shall enforce the access that has been approved for each account and shall refuse everything that has not been approved.

**ACP-16** Access shall be granted through roles or groups, not to individual accounts one right at a time, wherever the system supports it.

**ACP-17** Network boundary devices and host firewalls shall deny traffic by default and allow only the flows that are documented and approved.

**ACP-18** The system owner shall approve any flow of information between systems of different sensitivity before it is enabled.

**ACP-19** The system owner shall record each approved flow of information between systems of different sensitivity.

### 4.4 Separation of duties and least privilege

**ACP-20** The system owner shall divide duties so that no one person can both request and approve their own access.

**ACP-21** The system owner shall divide duties so that no one person can both make and approve a change to a production system.

**ACP-22** Each account shall hold only the access its owner needs for the work assigned to it.

**ACP-23** A person who needs administrative rights shall use a separate administrative account for that work.

**ACP-24** A person shall not use an administrative account for email, web browsing or other routine tasks.

**ACP-25** A privileged command on a Linux system shall require the user to authenticate again each time it is run ([privileged re-authentication timeout: 0 minutes]).

**ACP-26** A Linux system shall not allow a privileged command to run without a password.

### 4.5 Failed sign-in attempts, notice, sessions

**ACP-27** A system shall lock an account after [lockout threshold: 3 attempts] failed sign-in attempts within [lockout window: 15 minutes].

**ACP-28** The lockout rule shall also apply to the administrator account.

**ACP-29** A locked account shall stay locked for [lockout duration: until released by an administrator].

**ACP-30** The administrator shall confirm the user's identity before releasing a locked account.

**ACP-31** Each system shall show an approved notice before sign-in that states that use is limited to authorised people, that use is monitored and that misuse may lead to action.

**ACP-32** The organisation's legal adviser shall approve the text of the notice.

**ACP-33** A system shall allow no more than [concurrent sessions: 10] sessions at the same time for one account.

**ACP-34** A system shall lock a session, and hide what it was showing, after [session lock: 10 minutes] without activity.

**ACP-35** A system shall let the user lock a session at any time.

**ACP-36** A system shall end a remote or command-line session after [session termination: 10 minutes] without activity.

**ACP-37** The system owner shall record any action that people may take without identifying themselves.

**ACP-38** Actions that people may take without identifying themselves shall be limited to publicly available information.

**ACP-39** The policy owner shall approve each action that people may take without identifying themselves.

### 4.6 Remote, wireless and mobile access

**ACP-40** Remote access shall use only the methods the policy owner has approved, and shall pass through a managed access point.

**ACP-41** Remote access shall be encrypted.

**ACP-42** Remote access shall be authorised by the system owner before it is enabled.

**ACP-43** On Linux systems the secure shell service shall refuse direct sign-in by the administrator account and sign-in with an empty password.

**ACP-44** A privileged command run over a remote connection shall be allowed only for the tasks the system owner has listed, and the reason shall be recorded.

**ACP-45** A wireless connection to the organisation's network shall be authorised before it is enabled.

**ACP-46** A wireless connection to the organisation's network shall use encrypted, authenticated links.

**ACP-47** A mobile device that holds or reaches organisation data shall be authorised and configured to the organisation's standard.

**ACP-48** A mobile device that holds or reaches organisation data shall be protected by a screen lock and encryption.

**ACP-49** A mobile device that holds or reaches organisation data shall be able to be wiped from a distance.

### 4.7 External systems, sharing and public content

**ACP-50** Organisation information shall be processed on, or reached from, an external system only when a written agreement or an approved configuration limits what the external party may do with it.

**ACP-51** The owner of a set of information shall decide whether it may be shared, with whom and under what restrictions.

**ACP-52** A person who shares information shall check those restrictions first.

**ACP-53** Only people named by the policy owner shall publish on a publicly accessible system.

**ACP-54** Each item shall be checked for sensitive content before it goes live on a publicly accessible system.

**ACP-55** Published content shall be reviewed at least every [public content review: 3 months].

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check |
| temporary account lifetime | 72 hours | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-411040: temporary accounts carry an expiry no more than 72 hours ahead) |
| leaver account disablement | 24 hours | convention, no library check |
| inactive account limit | 35 days | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-411050: 0 to 35 days). The CIS RHEL 9 check in `benchmarks/cis/rhel_9/pam_validation.rego` (5.4.1.5) allows up to 45; the stricter value is recommended |
| privileged account review | 3 months | convention, no library check |
| user account review | 12 months | convention, no library check |
| privileged re-authentication timeout | 0 minutes | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-432015: sudo timestamp_timeout is 0; RHEL-09-611085 forbids NOPASSWD) |
| lockout threshold | 3 attempts | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-411075: deny 1 to 3). The CIS RHEL 9 check in `benchmarks/cis/rhel_9/pam_validation.rego` accepts up to 5; the stricter value is recommended |
| lockout window | 15 minutes | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-411085: fail_interval 900 seconds or less) |
| lockout duration | until released by an administrator | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-411090: unlock_time 0). The CIS RHEL 9 check in `benchmarks/cis/rhel_9/pam_validation.rego` (5.3.3.1.2) accepts 0 or 900 seconds or more, so 0 satisfies both |
| concurrent sessions | 10 | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-412040: maxlogins 10 or less) |
| session lock | 10 minutes | `benchmarks/stig/rhel_9/configuration_management.rego` (RHEL-09-271065: idle delay 600 seconds or less, not 0). The CIS RHEL 9 check in `benchmarks/cis/rhel_9/initial_setup_validation.rego` (1.8.3) allows an idle delay up to 900 seconds; the stricter value is recommended |
| session termination | 10 minutes | `benchmarks/stig/rhel_9/account_auth.rego` (RHEL-09-412035: TMOUT 600 or less; RHEL-09-412080: StopIdleSessionSec 600) and `benchmarks/stig/rhel_9/ssh_config.rego` (RHEL-09-255100: ClientAliveInterval 600 or less). The CIS RHEL 9 check in `benchmarks/cis/rhel_9/pam_validation.rego` (5.4.3.2) allows a shell timeout up to 900 seconds; the stricter value is recommended |
| public content review | 3 months | convention, no library check |

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the exception register. An exception that allows a shared account to be used for interactive login names every person who uses the account.

## 6. Compliance and enforcement

The system owner shows compliance with the account reviews of statements ACP-10 and ACP-11 and with the settings in the
Parameters table. The information security function checks the settings of systems against this policy on the
compliance reporting cycle of the Information Security Policy, using the automated checks cited in Appendix A where they exist and signed attestation where they do
not. A breach of this policy may lead to disciplinary action, and a contractor's breach may end the contract.

## 7. Related documents

- Information Security Policy
- Identification and Authentication Policy
- Audit and Accountability Policy
- Configuration Management Policy
- Account request and review procedures (the organisation's own)

## 8. Definitions

- **Account.** A record that lets a person or a program sign in to a system and holds the access rights given to it.
- **Privileged account.** An account whose rights go beyond those of an ordinary user, such as an administrator or a database owner.
- **Service account.** An account used by a program, not by a person.
- **System owner.** The person accountable for a system and its data.
- **Least privilege.** Giving an account only the access it needs for its work.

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
| ACP-01 | AC-1 (L M H) | AC-1: collected facts |
| ACP-02 | AC-2 (L M H) | AC-2: 168 STIG rules, collected facts |
| ACP-03 | AC-2 (L M H) | AC-2: 168 STIG rules, collected facts |
| ACP-04 | AC-2 (L M H) | AC-2: 168 STIG rules, collected facts |
| ACP-05 | AC-2 (L M H) | AC-2: 168 STIG rules, collected facts |
| ACP-06 | AC-2 (L M H) | AC-2: 168 STIG rules, collected facts |
| ACP-07 | AC-2 (L M H) | AC-2: 168 STIG rules, collected facts |
| ACP-08 | AC-2 (L M H) | AC-2: 168 STIG rules, collected facts |
| ACP-09 | AC-2 (L M H) | AC-2: 168 STIG rules, collected facts |
| ACP-10 | AC-2 (L M H); AC-6 (M H) | AC-2: 168 STIG rules, collected facts; AC-6: 234 STIG rules, collected facts |
| ACP-11 | AC-2 (L M H); AC-6 (M H) | AC-2: 168 STIG rules, collected facts; AC-6: 234 STIG rules, collected facts |
| ACP-12 | AC-2 (L M H); AC-6 (M H) | AC-2: 168 STIG rules, collected facts; AC-6: 234 STIG rules, collected facts |
| ACP-13 | AC-2 (L M H) | AC-2: 168 STIG rules, collected facts |
| ACP-14 | AC-2 (L M H) | AC-2: 168 STIG rules, collected facts |
| ACP-15 | AC-3 (L M H) | AC-3: 235 STIG rules, collected facts |
| ACP-16 | AC-3 (L M H) | AC-3: 235 STIG rules, collected facts |
| ACP-17 | AC-4 (M H) | AC-4: 93 STIG rules, collected facts |
| ACP-18 | AC-4 (M H) | AC-4: 93 STIG rules, collected facts |
| ACP-19 | AC-4 (M H) | AC-4: 93 STIG rules, collected facts |
| ACP-20 | AC-5 (M H) | AC-5: collected facts |
| ACP-21 | AC-5 (M H) | AC-5: collected facts |
| ACP-22 | AC-6 (M H) | AC-6: 234 STIG rules, collected facts |
| ACP-23 | AC-6 (M H) | AC-6: 234 STIG rules, collected facts |
| ACP-24 | AC-6 (M H) | AC-6: 234 STIG rules, collected facts |
| ACP-25 | AC-6 (M H) | AC-6: 234 STIG rules, collected facts |
| ACP-26 | AC-6 (M H) | AC-6: 234 STIG rules, collected facts |
| ACP-27 | AC-7 (L M H) | AC-7: 103 STIG rules, collected facts |
| ACP-28 | AC-7 (L M H) | AC-7: 103 STIG rules, collected facts |
| ACP-29 | AC-7 (L M H) | AC-7: 103 STIG rules, collected facts |
| ACP-30 | AC-7 (L M H) | AC-7: 103 STIG rules, collected facts |
| ACP-31 | AC-8 (L M H) | AC-8: 65 STIG rules, collected facts |
| ACP-32 | AC-8 (L M H) | AC-8: 65 STIG rules, collected facts |
| ACP-33 | AC-10 (H) | AC-10: 37 STIG rules, collected facts |
| ACP-34 | AC-11 (M H) | AC-11: 79 STIG rules, collected facts |
| ACP-35 | AC-11 (M H) | AC-11: 79 STIG rules, collected facts |
| ACP-36 | AC-12 (M H) | AC-12: 43 STIG rules, collected facts |
| ACP-37 | AC-14 (L M H) | AC-14: collected facts |
| ACP-38 | AC-14 (L M H) | AC-14: collected facts |
| ACP-39 | AC-14 (L M H) | AC-14: collected facts |
| ACP-40 | AC-17 (L M H) | AC-17: 193 STIG rules, collected facts |
| ACP-41 | AC-17 (L M H) | AC-17: 193 STIG rules, collected facts |
| ACP-42 | AC-17 (L M H) | AC-17: 193 STIG rules, collected facts |
| ACP-43 | AC-17 (L M H) | AC-17: 193 STIG rules, collected facts |
| ACP-44 | AC-17 (L M H) | AC-17: 193 STIG rules, collected facts |
| ACP-45 | AC-18 (L M H) | AC-18: 16 STIG rules, collected facts |
| ACP-46 | AC-18 (L M H) | AC-18: 16 STIG rules, collected facts |
| ACP-47 | AC-19 (L M H) | AC-19: collected facts |
| ACP-48 | AC-19 (L M H) | AC-19: collected facts |
| ACP-49 | AC-19 (L M H) | AC-19: collected facts |
| ACP-50 | AC-20 (L M H) | AC-20: collected facts |
| ACP-51 | AC-21 (M H) | AC-21: collected facts |
| ACP-52 | AC-21 (M H) | AC-21: collected facts |
| ACP-53 | AC-22 (L M H) | AC-22: collected facts |
| ACP-54 | AC-22 (L M H) | AC-22: collected facts |
| ACP-55 | AC-22 (L M H) | AC-22: collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| AC-1 | L M H | nist_800_53 module reads collected facts (access_control/ac_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AC-2 | L M H | 168 STIG rules (AZLX, CD16, CISC, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, almalinux_9, apple_macos_26, cisco_asa_ndm, f5_big_ip_tmos_ndm, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_ndm, mariadb_enterprise_10, mongodb_enterprise_7); nist_800_53 module reads collected facts (access_control/ac_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AC-3 | L M H | 235 STIG rules (AS24, AZLX, CD16, CNTR, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, active_directory_domain, almalinux_9, apache_tomcat_9, apple_macos_26, f5_big_ip_tmos_alg, f5_big_ip_tmos_ndm, iis_10_server, jboss_eap_6_3, juniper_ex_switches_ndm, juniper_srx_sg_alg, juniper_srx_sg_ndm, mariadb_enterprise_10, mongodb_enterprise_7); nist_800_53 module reads collected facts (access_control/ac_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AC-4 | M H | 93 STIG rules (CISC, CNTR, cisco_asa_firewall, cisco_asa_ndm, cisco_asa_vpn, cisco_nx_os_switch_rtr, f5_big_ip_tmos_alg, f5_big_ip_tmos_fw, f5_big_ip_tmos_vpn, google_chrome, juniper_ex_switches_ndm, juniper_ex_switches_rtr, juniper_router_ndm, juniper_router_rtr, juniper_srx_sg_idps, juniper_srx_sg_vpn, microsoft_edge, windows_server_dns); nist_800_53 module reads collected facts (access_control/ac_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AC-5 | M H | nist_800_53 module reads collected facts (access_control/ac_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AC-6 | M H | 234 STIG rules (AS24, AZLX, CD16, CISC, CNTR, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, active_directory_forest, almalinux_9, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, cisco_asa_ndm, cisco_nx_os_switch_ndm, f5_big_ip_tmos_ndm, iis_10_server, jboss_eap_6_3, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_ndm, mariadb_enterprise_10, mongodb_enterprise_7, office_365_proplus); nist_800_53 module reads collected facts (access_control/ac_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AC-7 | L M H | 103 STIG rules (AZLX, CISC, CNTR, ESXI, OL08, OL09, RHEL, SLES, UBTU, WN11, WN22, WN25, almalinux_9, apple_macos_26, f5_big_ip_tmos_ndm, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_ndm); nist_800_53 module reads collected facts (access_control/ac_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AC-8 | L M H | 65 STIG rules (AZLX, CISC, CNTR, ESXI, OL08, OL09, RHEL, SLES, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_as, apple_macos_26, cisco_asa_ndm, cisco_asa_vpn, f5_big_ip_tmos_alg, f5_big_ip_tmos_ndm, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_ndm); nist_800_53 module reads collected facts (access_control/ac_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3 |
| AC-10 | H | 37 STIG rules (AS24, AZLX, CD16, CISC, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, almalinux_9, ansible_automation_controller_as, ansible_automation_controller_ws, apache_tomcat_9, cisco_asa_ndm, f5_big_ip_tmos_alg, f5_big_ip_tmos_ndm, iis_10_server, iis_10_site, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_ndm, juniper_srx_sg_vpn, mariadb_enterprise_10, mongodb_enterprise_7, windows_server_dns); nist_800_53 module reads collected facts (access_control/ac_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, nist_csf_2_0 |
| AC-11 | M H | 79 STIG rules (AZLX, ESXI, OL08, OL09, RHEL, SLES, UBTU, WN11, WN22, WN25, almalinux_9, apple_macos_26, f5_big_ip_tmos_ndm); nist_800_53 module reads collected facts (access_control/ac_controls.rego); cited by cjis, govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, txramp |
| AC-12 | M H | 43 STIG rules (AS24, AZLX, CD16, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_as, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, iis_10_site, juniper_srx_sg_ndm, juniper_srx_sg_vpn, mariadb_enterprise_10, mongodb_enterprise_7); nist_800_53 module reads collected facts (access_control/ac_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_800_171_r3, nist_csf_2_0, txramp |
| AC-14 | L M H | nist_800_53 module reads collected facts (access_control/ac_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_csf_2_0, txramp |
| AC-17 | L M H | 193 STIG rules (AS24, AZLX, CISC, CNTR, ESXI, OL08, OL09, RHEL, SLES, UBTU, WN11, WN22, WN25, active_directory_domain, almalinux_9, ansible_automation_controller_as, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, cisco_asa_firewall, cisco_asa_vpn, f5_big_ip_tmos_alg, f5_big_ip_tmos_fw, f5_big_ip_tmos_vpn, iis_10_server, iis_10_site, jboss_eap_6_3, juniper_router_ndm, juniper_srx_sg_vpn); nist_800_53 module reads collected facts (access_control/ac_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AC-18 | L M H | 16 STIG rules (OL08, OL09, RHEL, SLES, almalinux_9, apple_macos_26); nist_800_53 module reads collected facts (access_control/ac_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AC-19 | L M H | nist_800_53 module reads collected facts (access_control/ac_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AC-20 | L M H | nist_800_53 module reads collected facts (access_control/ac_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| AC-21 | M H | nist_800_53 module reads collected facts (access_control/ac_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021 |
| AC-22 | L M H | nist_800_53 module reads collected facts (access_control/ac_controls.rego); selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_800_171_r3, txramp |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| AC | 17 | 17 | none |

<!-- END GENERATED TRACEABILITY -->
