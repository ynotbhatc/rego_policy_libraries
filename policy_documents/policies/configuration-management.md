---
id: POL-CM
title: Configuration Management Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [CM]
review_cycle_months: 12
scope: Inventory, secure baselines, controlled change, least functionality and software use for every system.
statements:
  - {id: CMP-01, spine: [CM-1], parameters: [policy review]}
  - {id: CMP-02, spine: [CM-9], parameters: []}
  - {id: CMP-03, spine: [CM-8], parameters: []}
  - {id: CMP-04, spine: [CM-8], parameters: [inventory reconciliation]}
  - {id: CMP-05, spine: [CM-8], parameters: []}
  - {id: CMP-06, spine: [CM-8], parameters: []}
  - {id: CMP-07, spine: [CM-2], parameters: []}
  - {id: CMP-08, spine: [CM-2], parameters: [baseline review]}
  - {id: CMP-09, spine: [CM-2], parameters: []}
  - {id: CMP-10, spine: [CM-6], parameters: []}
  - {id: CMP-11, spine: [CM-6], parameters: []}
  - {id: CMP-12, spine: [CM-6], parameters: [configuration scan]}
  - {id: CMP-13, spine: [CM-6], parameters: []}
  - {id: CMP-14, spine: [CM-3], parameters: []}
  - {id: CMP-15, spine: [CM-3], parameters: []}
  - {id: CMP-16, spine: [CM-3], parameters: [emergency change review]}
  - {id: CMP-17, spine: [CM-4], parameters: []}
  - {id: CMP-18, spine: [CM-5], parameters: []}
  - {id: CMP-19, spine: [CM-5], parameters: []}
  - {id: CMP-20, spine: [CM-7], parameters: []}
  - {id: CMP-21, spine: [CM-7], parameters: [ports and services review]}
  - {id: CMP-22, spine: [CM-7], parameters: []}
  - {id: CMP-23, spine: [CM-7], parameters: []}
  - {id: CMP-24, spine: [CM-10], parameters: []}
  - {id: CMP-25, spine: [CM-10], parameters: []}
  - {id: CMP-26, spine: [CM-11], parameters: []}
  - {id: CMP-27, spine: [CM-11], parameters: []}
  - {id: CMP-28, spine: [CM-12], parameters: []}
  - {id: CMP-29, spine: [CM-12], parameters: []}
---

# Configuration Management Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | Configuration Management Policy |
| Policy id | POL-CM |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | CM |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy makes sure the organisation knows what it runs, runs it in a secure and approved state, and changes it
only in a controlled way. It sets how systems are inventoried, how secure baselines are defined and checked, how
changes are approved and how unneeded functions and unapproved software are kept out.

## 2. Scope

The policy covers every hardware, software, firmware, virtual, container and cloud component of every system the
organisation owns, rents or operates, in production and in the environments that lead to it. It covers the
configuration of those components and the tools that change them. Patching of known flaws is in the System and
Information Integrity Policy and follows the change rules of this one.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Keeps this policy current, approves the hardening benchmarks used
  for baselines and reports exceptions to the approver.
- **System owner.** Is accountable for the inventory entries, the baseline and the changes of the system.
- **Change approver.** The person or board that the policy owner names to approve changes for a class of system.
- **Platform and operations engineers.** Build systems to the baseline, make approved changes and record them.
- **Configuration manager.** Keeps the inventory and the configuration management plan and reports drift.
- **Chief Information Officer (approver).** Approves this policy and any exception.

## 4. Policy statements

### 4.1 Governance and planning

**CMP-01** The policy owner shall review this policy at least every [policy review: 12 months] and after any significant change to the organisation's systems.

**CMP-02** The configuration manager shall keep a configuration management plan that names the roles, the items under configuration control and the process by which changes to them are approved and recorded.

### 4.2 Inventory

**CMP-03** The configuration manager shall keep an inventory of every hardware, software, firmware, virtual, container and cloud component, with its owner, location, version and the system it belongs to.

**CMP-04** The inventory shall be reconciled with what is found on the network and in the cloud accounts at least every [inventory reconciliation: 1 month].

**CMP-05** Every difference found by a reconciliation shall be resolved or reported.

**CMP-06** The inventory shall be updated when a component is installed, removed or upgraded.

### 4.3 Baselines and settings

**CMP-07** Each type of system shall have a documented baseline configuration that the system owner has approved and that is held under version control.

**CMP-08** Each baseline shall be reviewed at least every [baseline review: 12 months] and after a major change.

**CMP-09** Earlier versions of each baseline shall be kept so that a system can be rolled back.

**CMP-10** Security settings in a baseline shall be taken from an industry hardening benchmark that the policy owner has approved, and the baseline shall name the benchmark and its version.

**CMP-11** A setting that differs from the benchmark shall be recorded with the reason and the approver, as an exception.

**CMP-12** Systems shall be checked against their baseline by automated means at least every [configuration scan: 7 days].

**CMP-13** A difference between a system and its baseline shall be reported to the system owner and corrected or recorded as an exception.

### 4.4 Change control

**CMP-14** A change to a production system shall be requested, assessed, approved by the change approver and recorded before it is made.

**CMP-15** A change shall be tested before it reaches production and shall have a plan for undoing it.

**CMP-16** An emergency change may be made without prior approval when it is needed to stop harm, and the change approver shall review it within [emergency change review: 3 working days].

**CMP-17** The security effect of a proposed change shall be assessed before it is approved.

**CMP-18** Only people the system owner has authorised shall be able to change the configuration of a production system.

**CMP-19** Changes to production shall be made through the approved tooling, which records them, and not by unrecorded direct edits.

### 4.5 Least functionality

**CMP-20** A system shall provide only the functions, ports, protocols and services it needs for its purpose, and everything else shall be disabled or removed.

**CMP-21** The system owner shall review the ports, protocols and services each system allows at least every [ports and services review: 12 months].

**CMP-22** A system shall allow only approved software to run where the platform can enforce that.

**CMP-23** Removable storage and unneeded peripheral interfaces shall be disabled by default and enabled only where the system owner has approved a need.

### 4.6 Software use

**CMP-24** Software shall be used only within its licence.

**CMP-25** The configuration manager shall track licences against installations.

**CMP-26** Users shall install software only from sources that the policy owner has approved, and only where the system owner permits it.

**CMP-27** A system shall install software packages only from sources whose digital signatures it verifies.

### 4.7 Information location

**CMP-28** The system owner shall record where sensitive information is processed, stored and sent, and which components handle it.

**CMP-29** The system owner shall update that record when the system changes.

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check |
| inventory reconciliation | 1 month | convention, no library check |
| baseline review | 12 months | convention, no library check |
| configuration scan | 7 days | convention, no library check |
| emergency change review | 3 working days | convention, no library check |
| ports and services review | 12 months | convention, no library check |

Settings this policy relies on are checked in the RHEL 9 STIG module: signed package sources (RHEL-09-214015,
RHEL-09-214025) and application allow-listing (RHEL-09-433010) in `benchmarks/stig/rhel_9/software_integrity.rego`;
USB storage blocked (RHEL-09-291010), the default-deny firewall zone (RHEL-09-251020) and the SELinux and kernel
settings of a hardened baseline in `benchmarks/stig/rhel_9/configuration_management.rego` and
`benchmarks/stig/rhel_9/network.rego`. The scan interval of statement CMP-12 is a convention: the library checks a
system's settings when it is given the facts and does not schedule the scan.

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the exception register. A setting that differs from a benchmark (statement CMP-11) is an exception of this kind and is recorded with its reason and approver.

## 6. Compliance and enforcement

The configuration manager reports to the policy owner for each compliance report of the Information Security Policy on inventory completeness, drift from baselines
and open exceptions. The information security function checks systems against their baselines, using the
automated checks cited in Appendix A where they exist and signed attestation where they do not. A change made
outside this policy is reported as a security incident. A breach of this policy may lead to disciplinary action, and
a contractor's breach may end the contract.

## 7. Related documents

- Information Security Policy
- Access Control Policy
- System and Information Integrity Policy
- Audit and Accountability Policy
- Hardening benchmarks the organisation has approved, with their versions

## 8. Definitions

- **Baseline.** The approved, documented configuration a type of system is built to and measured against.
- **Benchmark.** A published list of recommended secure settings for a product.
- **Configuration item.** Any component whose configuration is controlled.
- **Drift.** The difference between a system's actual settings and its baseline.
- **Least functionality.** Providing only what a system needs to do its job.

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
| CMP-01 | CM-1 (L M H) | CM-1: 1 STIG rules, collected facts |
| CMP-02 | CM-9 (M H) | CM-9: collected facts |
| CMP-03 | CM-8 (L M H) | CM-8: 1 STIG rules, collected facts |
| CMP-04 | CM-8 (L M H) | CM-8: 1 STIG rules, collected facts |
| CMP-05 | CM-8 (L M H) | CM-8: 1 STIG rules, collected facts |
| CMP-06 | CM-8 (L M H) | CM-8: 1 STIG rules, collected facts |
| CMP-07 | CM-2 (L M H) | CM-2: collected facts |
| CMP-08 | CM-2 (L M H) | CM-2: collected facts |
| CMP-09 | CM-2 (L M H) | CM-2: collected facts |
| CMP-10 | CM-6 (L M H) | CM-6: 1271 STIG rules, collected facts |
| CMP-11 | CM-6 (L M H) | CM-6: 1271 STIG rules, collected facts |
| CMP-12 | CM-6 (L M H) | CM-6: 1271 STIG rules, collected facts |
| CMP-13 | CM-6 (L M H) | CM-6: 1271 STIG rules, collected facts |
| CMP-14 | CM-3 (M H) | CM-3: 24 STIG rules, collected facts |
| CMP-15 | CM-3 (M H) | CM-3: 24 STIG rules, collected facts |
| CMP-16 | CM-3 (M H) | CM-3: 24 STIG rules, collected facts |
| CMP-17 | CM-4 (L M H) | CM-4: collected facts |
| CMP-18 | CM-5 (L M H) | CM-5: 217 STIG rules, collected facts |
| CMP-19 | CM-5 (L M H) | CM-5: 217 STIG rules, collected facts |
| CMP-20 | CM-7 (L M H) | CM-7: 667 STIG rules, collected facts |
| CMP-21 | CM-7 (L M H) | CM-7: 667 STIG rules, collected facts |
| CMP-22 | CM-7 (L M H) | CM-7: 667 STIG rules, collected facts |
| CMP-23 | CM-7 (L M H) | CM-7: 667 STIG rules, collected facts |
| CMP-24 | CM-10 (L M H) | CM-10: collected facts |
| CMP-25 | CM-10 (L M H) | CM-10: collected facts |
| CMP-26 | CM-11 (L M H) | CM-11: 17 STIG rules, collected facts |
| CMP-27 | CM-11 (L M H) | CM-11: 17 STIG rules, collected facts |
| CMP-28 | CM-12 (M H) | CM-12: collected facts |
| CMP-29 | CM-12 (M H) | CM-12: collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| CM-1 | L M H | 1 STIG rule (cisco_asa_firewall); nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CM-2 | L M H | nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); cited by cjis, govramp; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CM-3 | M H | 24 STIG rules (AZLX, OL08, OL09, RHEL, SLES, UBTU, WN22, WN25, almalinux_9); nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CM-4 | L M H | nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CM-5 | L M H | 217 STIG rules (AS24, AZLX, CD16, CISC, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN25, almalinux_9, ansible_automation_controller_as, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, iis_10_server, jboss_eap_6_3, juniper_ex_switches_ndm, juniper_router_ndm, mariadb_enterprise_10, mongodb_enterprise_7); nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CM-6 | L M H | 1271 STIG rules (AS24, AZLX, CISC, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, active_directory_domain, active_directory_forest, almalinux_9, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, cisco_asa_firewall, cisco_asa_ndm, cisco_asa_vpn, cisco_nx_os_switch_l2s, cisco_nx_os_switch_ndm, cisco_nx_os_switch_rtr, f5_big_ip_tmos_alg, f5_big_ip_tmos_dns, f5_big_ip_tmos_fw, f5_big_ip_tmos_ndm, f5_big_ip_tmos_vpn, google_chrome, iis_10_server, iis_10_site, jboss_eap_6_3, juniper_ex_switches_l2s, juniper_ex_switches_ndm, juniper_ex_switches_rtr, juniper_router_ndm, juniper_router_rtr, juniper_srx_sg_idps, juniper_srx_sg_ndm, juniper_srx_sg_vpn, mongodb_enterprise_7, office_365_proplus, windows_server_dns); nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CM-7 | L M H | 667 STIG rules (AS24, AZLX, CD16, CISC, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, almalinux_9, ansible_automation_controller_as, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, cisco_asa_firewall, cisco_asa_ndm, cisco_asa_vpn, f5_big_ip_tmos_alg, f5_big_ip_tmos_ndm, f5_big_ip_tmos_vpn, google_chrome, iis_10_server, iis_10_site, jboss_eap_6_3, juniper_ex_switches_l2s, juniper_ex_switches_ndm, juniper_ex_switches_rtr, juniper_router_ndm, juniper_router_rtr, juniper_srx_sg_alg, juniper_srx_sg_ndm, juniper_srx_sg_vpn, mariadb_enterprise_10, microsoft_edge, mongodb_enterprise_7, office_365_proplus); nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CM-8 | L M H | 1 STIG rule (juniper_srx_sg_ndm); nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| CM-9 | M H | nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| CM-10 | L M H | nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| CM-11 | L M H | 17 STIG rules (CD16, CNTR, MYS8, RHEL, WN11, WN22, WN25, apple_macos_26, juniper_ex_switches_ndm, juniper_router_ndm, juniper_srx_sg_ndm, mariadb_enterprise_10, microsoft_edge); nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| CM-12 | M H | nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); selected by maps fedramp, govramp, irs_1075_2021, nist_800_171_r3, nist_csf_2_0, txramp |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| CM | 12 | 12 | none |

<!-- END GENERATED TRACEABILITY -->
