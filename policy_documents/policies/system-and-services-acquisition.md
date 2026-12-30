---
id: POL-SA
title: System and Services Acquisition Policy
version: "1.0"
status: published
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [SA]
review_cycle_months: 12
scope: Acquisition, system development life cycle, developer testing and external services.
statements:
  - {id: SAP-01, spine: [SA-1], parameters: [policy review]}
  - {id: SAP-02, spine: [SA-2], parameters: []}
  - {id: SAP-03, spine: [SA-2], parameters: []}
  - {id: SAP-04, spine: [SA-3], parameters: []}
  - {id: SAP-05, spine: [SA-3], parameters: []}
  - {id: SAP-06, spine: [SA-3, RA-3], parameters: []}
  - {id: SAP-07, spine: [SA-4], parameters: []}
  - {id: SAP-08, spine: [SA-4], parameters: []}
  - {id: SAP-09, spine: [SA-4], parameters: []}
  - {id: SAP-10, spine: [SA-4], parameters: []}
  - {id: SAP-11, spine: [SA-4], parameters: []}
  - {id: SAP-12, spine: [SA-4, CM-6], parameters: []}
  - {id: SAP-13, spine: [SA-4], parameters: []}
  - {id: SAP-14, spine: [SA-4], parameters: []}
  - {id: SAP-15, spine: [SA-5], parameters: []}
  - {id: SAP-16, spine: [SA-5], parameters: []}
  - {id: SAP-17, spine: [SA-5], parameters: []}
  - {id: SAP-18, spine: [SA-5], parameters: []}
  - {id: SAP-19, spine: [SA-5], parameters: []}
  - {id: SAP-20, spine: [SA-8], parameters: []}
  - {id: SAP-21, spine: [SA-8], parameters: []}
  - {id: SAP-22, spine: [SA-8], parameters: []}
  - {id: SAP-23, spine: [SA-9], parameters: []}
  - {id: SAP-24, spine: [SA-9], parameters: []}
  - {id: SAP-25, spine: [SA-9], parameters: []}
  - {id: SAP-26, spine: [SA-9], parameters: [provider compliance check]}
  - {id: SAP-27, spine: [SA-9], parameters: []}
  - {id: SAP-28, spine: [SA-9], parameters: []}
  - {id: SAP-29, spine: [SA-10], parameters: []}
  - {id: SAP-30, spine: [SA-10], parameters: []}
  - {id: SAP-31, spine: [SA-10], parameters: []}
  - {id: SAP-32, spine: [SA-10], parameters: []}
  - {id: SAP-33, spine: [SA-10], parameters: []}
  - {id: SAP-34, spine: [SA-15], parameters: []}
  - {id: SAP-35, spine: [SA-15], parameters: [development process review]}
  - {id: SAP-36, spine: [SA-15, RA-9], parameters: []}
  - {id: SAP-37, spine: [SA-11], parameters: []}
  - {id: SAP-38, spine: [SA-11], parameters: []}
  - {id: SAP-39, spine: [SA-11], parameters: []}
  - {id: SAP-40, spine: [SA-11], parameters: [application penetration test]}
  - {id: SAP-41, spine: [SA-11], parameters: []}
  - {id: SAP-42, spine: [SA-11], parameters: []}
  - {id: SAP-43, spine: [SA-22], parameters: []}
  - {id: SAP-44, spine: [SA-22], parameters: [support status review]}
  - {id: SAP-45, spine: [SA-22], parameters: []}
  - {id: SAP-46, spine: [SA-22], parameters: []}
---

# System and Services Acquisition Policy

<!-- BEGIN GENERATED DOCUMENT CONTROL: do not edit; run make policy-documents -->
| Field | Value |
|---|---|
| Title | System and Services Acquisition Policy |
| Policy id | POL-SA |
| Version | 1.0 |
| Status | published |
| Owner | Information Security Manager |
| Approver | Chief Information Officer |
| Effective date | [date of approval] |
| Review cycle | every 12 months |
| 800-53 families | SA |
<!-- END GENERATED DOCUMENT CONTROL -->

## 1. Purpose

This policy makes sure that security and privacy are part of every system from the first idea to its retirement,
whether the organisation builds the system, buys it or uses it as a service. It sets what must be planned, what a
contract must say, what a developer must do and how outside services are supervised.

## 2. Scope

The policy covers every system, component and service the organisation develops, buys, rents or uses, including
cloud services and software developed by staff, and it covers the developers and suppliers who provide them.
Assessing suppliers and the origin of components is in the Supply Chain Risk Management Policy. Change to a system
in use is in the Configuration Management Policy.

## 3. Roles and responsibilities

- **Information Security Manager (policy owner).** Keeps this policy, the standard contract terms and the
  engineering principles current, and reviews purchases and designs.
- **System owner.** Sets the security and privacy requirements of the system, plans its resources and accepts or
  rejects what is delivered.
- **Procurement manager.** Makes sure each contract carries the required terms.
- **Development lead.** Runs development, testing and correction of flaws as this policy requires. The term covers
  an outside developer, who is bound by the contract.
- **Service manager.** Supervises an outside service on behalf of the system owner.
- **Chief Information Officer (approver).** Approves this policy, the budget for security and any exception.

## 4. Policy statements

### 4.1 Governance

**SAP-01** The policy owner shall review this policy and the acquisition procedures at least every [policy review: 12 months] and after any significant change in how the organisation buys or builds systems.

### 4.2 Resources and life cycle

**SAP-02** The system owner shall work out the security and privacy needs of a system or service while it is being planned.

**SAP-03** The system owner shall show the cost of meeting those needs as its own line in the budget of the project.

**SAP-04** The organisation shall develop, buy, run and retire each system under a defined life cycle that includes security and privacy work at every stage.

**SAP-05** The system owner shall name the people who hold security and privacy roles at each stage.

**SAP-06** The system owner shall have the risks of the system assessed at the stages of the life cycle that the Risk Assessment Policy names.

### 4.3 Buying systems and services

**SAP-07** The procurement manager shall include in each contract the security and privacy requirements, the evidence the supplier must give, who is responsible for what and the conditions for acceptance.

**SAP-08** The policy owner shall keep standard contract terms for security and privacy.

**SAP-09** The policy owner shall review a purchase of a system or service that will hold the organisation's information before the contract is signed.

**SAP-10** The contract shall require the supplier to describe the security functions of the product and how they are designed and built, in enough detail to assess them.

**SAP-11** The contract shall require the supplier to list, early in the work, the functions, ports, protocols and services the product needs.

**SAP-12** The contract shall require the product to be delivered with the organisation's secure settings in place.

**SAP-13** Where the law requires approved products for identity cards and their readers, the procurement manager shall buy only products on the approved list.

**SAP-14** The system owner shall accept a delivery only when it has been shown to meet the security and privacy requirements of the contract.

### 4.4 Documentation

**SAP-15** The system owner shall obtain or write administrator documentation that covers secure installation, configuration, operation and known weaknesses of the administrative functions.

**SAP-16** The system owner shall obtain or write user documentation that explains how to use the system securely and what the user is responsible for.

**SAP-17** The system owner shall record each attempt to obtain documentation that turns out not to be available, and what was done instead.

**SAP-18** The system owner shall give the documentation to the people who need it.

**SAP-19** The system owner shall protect the documentation from people who do not need it.

### 4.5 Secure design

**SAP-20** The policy owner shall publish the secure design principles the organisation follows, including least privilege, layers of defence, secure defaults and safe failure.

**SAP-21** The development lead shall apply those principles when a system is specified, designed, built and changed.

**SAP-22** The development lead shall design each system to collect and keep only the personal data it needs.

### 4.6 Outside services

**SAP-23** The service manager shall make sure the provider of an outside service is bound by contract to the organisation's security and privacy requirements.

**SAP-24** The service manager shall record which security duties the provider carries out and which the organisation keeps.

**SAP-25** The service manager shall have the provider state the functions, ports, protocols and services that use of the service requires.

**SAP-26** The service manager shall check that the provider meets the requirements at least every [provider compliance check: 12 months], from audit reports, tests or evidence the provider supplies.

**SAP-27** The system owner shall state in which countries or regions the organisation's information may be stored and processed.

**SAP-28** The service manager shall make sure an outside service stores and processes the organisation's information only in those countries or regions.

### 4.7 Development

**SAP-29** The development lead shall keep all code, configuration and build files under version control through design, development, use and retirement.

**SAP-30** The development lead shall make only approved changes to the system.

**SAP-31** The development lead shall record each change with its effect on security and privacy.

**SAP-32** The development lead shall track security flaws, and their correction, from discovery to release.

**SAP-33** The development lead shall sign the software that is released, so that those who install it can verify that it is unchanged.

**SAP-34** The development lead shall follow a written development process that covers security and privacy and names the standards, the tools and the settings of the tools.

**SAP-35** The development lead shall review the process, the tools and their settings at least every [development process review: 12 months].

**SAP-36** The development lead shall identify the critical components of the system at the design stage and before each major release.

### 4.8 Developer testing

**SAP-37** The development lead shall write and follow a plan for testing the security and privacy controls of the system at each stage of development.

**SAP-38** The development lead shall have the code analysed by automated means before each release.

**SAP-39** The development lead shall keep a current threat model for each application that can be reached from the Internet.

**SAP-40** The system owner shall have each application that can be reached from the Internet given a penetration test at least every [application penetration test: 12 months] and after each major change.

**SAP-41** The development lead shall keep the results of the tests as evidence.

**SAP-42** The development lead shall correct the flaws that testing shows, and test the correction, before release.

### 4.9 Unsupported components

**SAP-43** The system owner shall keep a list of the dates on which support ends for the components of the system.

**SAP-44** The system owner shall review that list at least every [support status review: 3 months].

**SAP-45** The system owner shall have a component replaced before its developer, vendor or maker stops supporting it.

**SAP-46** A component that cannot be replaced in time shall be kept only under an exception that names another source of support or the measures that reduce the risk.

### Parameters

| Parameter | Recommended value | Source |
|---|---|---|
| policy review | 12 months | convention, no library check |
| provider compliance check | 12 months | convention, no library check of a fixed value; the library's NIST SP 800-53 module checks that provider compliance is monitored on an ongoing basis (SA-9 in `frameworks/federal/nist/sp_800_53/system_services_acquisition/sa_controls.rego`) |
| development process review | 12 months | `frameworks/federal/govramp/govramp_parameters.rego` (SA-15: at least annually) |
| application penetration test | 12 months | `frameworks/compliance/ncsc_caf/caf_b4_system_security.rego` (B4.d: last penetration test no more than 365 days old) |
| support status review | 3 months | convention, no library check |

Whether a platform is still supported is checked in the operating system, database and other STIG modules, for
example `benchmarks/stig/rhel_9/configuration_management.rego` (RHEL-09-211010: the release is RHEL 9 and is
attested as vendor supported). The rules mapped to SA-22 are counted in Appendix A.

### Controls not addressed by this policy

- SA-16: selected by the High baseline only. An organisation with high-impact systems adds a contract term for training by the developer.
- SA-17: selected by the High baseline only. An organisation with high-impact systems adds a contract term for a security and privacy architecture from the developer.
- SA-21: selected by the High baseline only. Screening of the organisation's own staff belongs to the Personnel Security Policy.

## 5. Exceptions

Exceptions to this policy follow the process of the Information Security Policy: a written request, assessed by the
owner of this policy, approved or refused by the Chief Information Officer, limited in term and recorded in the
exception register. An exception to keep an unsupported component names the component, the measures that reduce the
risk and the date by which it will be replaced.

## 6. Compliance and enforcement

The system owner shows compliance with the contracts, test results and life cycle records of the system. The policy
owner reports for each compliance report of the Information Security Policy on contracts without the required
terms, providers without a current check, open flaws from testing and unsupported components. The information
security function checks compliance using the automated checks cited in Appendix A where they exist and signed
attestation where they do not. A breach of this policy may lead to disciplinary action, and a contractor's breach
may end the contract.

## 7. Related documents

- Information Security Policy
- Supply Chain Risk Management Policy
- Risk Assessment Policy
- Configuration Management Policy
- System and Information Integrity Policy
- Standard contract terms and secure development procedures (the organisation's own)

## 8. Definitions

- **Life cycle.** The stages of a system from planning through design, building or buying, use and retirement.
- **Outside service.** A service that processes, stores or carries the organisation's information and is run by
  someone else, such as a cloud service.
- **Threat model.** A description of how an attacker could misuse an application and what prevents it.
- **Penetration test.** A controlled attempt to break into a system to show its weaknesses.
- **Unsupported component.** A component for which the developer, vendor or maker no longer provides security
  fixes.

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
| SAP-01 | SA-1 (L M H) | SA-1: collected facts |
| SAP-02 | SA-2 (L M H) | SA-2: attestation only: no automated check in the library |
| SAP-03 | SA-2 (L M H) | SA-2: attestation only: no automated check in the library |
| SAP-04 | SA-3 (L M H) | SA-3: collected facts |
| SAP-05 | SA-3 (L M H) | SA-3: collected facts |
| SAP-06 | RA-3 (L M H); SA-3 (L M H) | RA-3: collected facts; SA-3: collected facts |
| SAP-07 | SA-4 (L M H) | SA-4: collected facts |
| SAP-08 | SA-4 (L M H) | SA-4: collected facts |
| SAP-09 | SA-4 (L M H) | SA-4: collected facts |
| SAP-10 | SA-4 (L M H) | SA-4: collected facts |
| SAP-11 | SA-4 (L M H) | SA-4: collected facts |
| SAP-12 | CM-6 (L M H); SA-4 (L M H) | CM-6: 1271 STIG rules, collected facts; SA-4: collected facts |
| SAP-13 | SA-4 (L M H) | SA-4: collected facts |
| SAP-14 | SA-4 (L M H) | SA-4: collected facts |
| SAP-15 | SA-5 (L M H) | SA-5: collected facts |
| SAP-16 | SA-5 (L M H) | SA-5: collected facts |
| SAP-17 | SA-5 (L M H) | SA-5: collected facts |
| SAP-18 | SA-5 (L M H) | SA-5: collected facts |
| SAP-19 | SA-5 (L M H) | SA-5: collected facts |
| SAP-20 | SA-8 (L M H) | SA-8: attestation only: no automated check in the library |
| SAP-21 | SA-8 (L M H) | SA-8: attestation only: no automated check in the library |
| SAP-22 | SA-8 (L M H) | SA-8: attestation only: no automated check in the library |
| SAP-23 | SA-9 (L M H) | SA-9: collected facts |
| SAP-24 | SA-9 (L M H) | SA-9: collected facts |
| SAP-25 | SA-9 (L M H) | SA-9: collected facts |
| SAP-26 | SA-9 (L M H) | SA-9: collected facts |
| SAP-27 | SA-9 (L M H) | SA-9: collected facts |
| SAP-28 | SA-9 (L M H) | SA-9: collected facts |
| SAP-29 | SA-10 (M H) | SA-10: collected facts |
| SAP-30 | SA-10 (M H) | SA-10: collected facts |
| SAP-31 | SA-10 (M H) | SA-10: collected facts |
| SAP-32 | SA-10 (M H) | SA-10: collected facts |
| SAP-33 | SA-10 (M H) | SA-10: collected facts |
| SAP-34 | SA-15 (M H) | SA-15: collected facts |
| SAP-35 | SA-15 (M H) | SA-15: collected facts |
| SAP-36 | RA-9 (M H); SA-15 (M H) | RA-9: collected facts; SA-15: collected facts |
| SAP-37 | SA-11 (M H) | SA-11: collected facts |
| SAP-38 | SA-11 (M H) | SA-11: collected facts |
| SAP-39 | SA-11 (M H) | SA-11: collected facts |
| SAP-40 | SA-11 (M H) | SA-11: collected facts |
| SAP-41 | SA-11 (M H) | SA-11: collected facts |
| SAP-42 | SA-11 (M H) | SA-11: collected facts |
| SAP-43 | SA-22 (L M H) | SA-22: 9 STIG rules, collected facts |
| SAP-44 | SA-22 (L M H) | SA-22: 9 STIG rules, collected facts |
| SAP-45 | SA-22 (L M H) | SA-22: 9 STIG rules, collected facts |
| SAP-46 | SA-22 (L M H) | SA-22: 9 STIG rules, collected facts |

### A.2 Evidence for each control

| Spine control | Baseline | STIG rules and platforms, library module, citing frameworks |
|---|---|---|
| CM-6 | L M H | 1271 STIG rules (AS24, AZLX, CISC, CNTR, ESXI, MYS8, O19C, OL08, OL09, RHEL, SLES, SQL6, UBTU, WN11, WN22, WN25, active_directory_domain, active_directory_forest, almalinux_9, ansible_automation_controller_ws, apache_tomcat_9, apple_macos_26, cisco_asa_firewall, cisco_asa_ndm, cisco_asa_vpn, cisco_nx_os_switch_l2s, cisco_nx_os_switch_ndm, cisco_nx_os_switch_rtr, f5_big_ip_tmos_alg, f5_big_ip_tmos_dns, f5_big_ip_tmos_fw, f5_big_ip_tmos_ndm, f5_big_ip_tmos_vpn, google_chrome, iis_10_server, iis_10_site, jboss_eap_6_3, juniper_ex_switches_l2s, juniper_ex_switches_ndm, juniper_ex_switches_rtr, juniper_router_ndm, juniper_router_rtr, juniper_srx_sg_idps, juniper_srx_sg_ndm, juniper_srx_sg_vpn, mongodb_enterprise_7, office_365_proplus, windows_server_dns); nist_800_53 module reads collected facts (configuration_management/cm_controls.rego); cited by cjis; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| RA-3 | L M H | nist_800_53 module reads collected facts (risk_assessment/ra_controls.rego); cited by govramp, irs_1075; selected by maps cmmc_l2_via_800_171_r3, cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| RA-9 | M H | nist_800_53 module reads collected facts (risk_assessment/ra_controls.rego); selected by maps fedramp, govramp, iso_27001_2022, nist_csf_2_0 |
| SA-1 | L M H | nist_800_53 module reads collected facts (system_services_acquisition/sa_controls.rego); cited by govramp; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SA-2 | L M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (system_services_acquisition/sa_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021 |
| SA-3 | L M H | nist_800_53 module reads collected facts (system_services_acquisition/sa_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| SA-4 | L M H | nist_800_53 module reads collected facts (system_services_acquisition/sa_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| SA-5 | L M H | nist_800_53 module reads collected facts (system_services_acquisition/sa_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| SA-8 | L M H | attestation only: no automated check in the library; nist_800_53 module takes a signed attestation (system_services_acquisition/sa_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SA-9 | L M H | nist_800_53 module reads collected facts (system_services_acquisition/sa_controls.rego); cited by cjis; selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_800_171_r3, nist_csf_2_0, txramp |
| SA-10 | M H | nist_800_53 module reads collected facts (system_services_acquisition/sa_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| SA-11 | M H | nist_800_53 module reads collected facts (system_services_acquisition/sa_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| SA-15 | M H | nist_800_53 module reads collected facts (system_services_acquisition/sa_controls.rego); cited by govramp; selected by maps fedramp, govramp, irs_1075_2021, iso_27001_2022, nist_csf_2_0, txramp |
| SA-22 | L M H | 9 STIG rules (CD16, MYS8, O19C, RHEL, SQL6, WN25, apple_macos_26, cisco_asa_ndm, mariadb_enterprise_10); nist_800_53 module reads collected facts (system_services_acquisition/sa_controls.rego); selected by maps cms_mars_e_2_0_via_r4_r5, fedramp, govramp, irs_1075_2021, nist_800_171_r3, nist_csf_2_0, txramp |

### A.3 Moderate-baseline coverage

| Family | Moderate controls | Referenced | Not addressed here |
|---|---|---|---|
| SA | 11 | 11 | none |

<!-- END GENERATED TRACEABILITY -->
