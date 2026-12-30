# Test coverage

> **Generated** — do not edit by hand. Refresh with `python3 scripts/coverage_report.py > COVERAGE.md`

**1286 of 1287 policy files have tests (100%).** 2565 test files, 1 policies still uncovered.

## How far each framework has been validated

A passing unit test proves a rule does what its author meant; it does not prove the rule reads what a real
collector sends. Every framework key carries one label, kept in `scripts/coverage_labels.json`:

- **validated**: run against real host or tenant evidence and the results checked; the evidence column says where.
- **partial**: rules implemented and unit-tested, but the evidence or collector is incomplete, or the module
  covers a subset of the benchmark; the evidence column says what is missing.
- **experimental**: generated or new, not yet run on real evidence. Treat its results as unverified.

**279 framework keys: 4 validated, 6 partial, 269 experimental.**

| framework key | label | modules | evidence |
|---|---|---|---|
| `cis_m365_v7` | validated | `benchmarks/cis/saas/m365_v7` | Run against real evidence on a lab and customer estate in November 2026 with the AAC product collectors. |
| `cis_rhel9` | validated | `benchmarks/cis/rhel_9` | Run against real evidence on a lab and customer estate in November 2026 with the AAC product collectors (collector-driven fixes: CHANGELOG, CIS RHEL 9 'found while building the compliance collectors'). |
| `cis_windows_2022` | validated | `benchmarks/cis/windows_server_2022_modular` | Run against real evidence on a lab and customer estate in November 2026 with the AAC product collectors. |
| `cis_windows_server_2022` | validated | `benchmarks/cis/windows_server_2022_modular` | Same module tree as cis_windows_2022. Run against real evidence on a lab and customer estate in November 2026 with the AAC product collectors. |
| `cis_amazon_linux_2023` | partial | `benchmarks/cis/amazon_linux_2023` | Fed real host evidence 2026-11-19; collector gaps open (issue #332). |
| `cis_ubuntu_2204` | partial | `benchmarks/cis/ubuntu_22_04` | Fed real host evidence 2026-11-19; collector gaps open (issue #332). |
| `cis_ubuntu_22_04` | partial | `benchmarks/cis/ubuntu_22_04` | Same module tree as cis_ubuntu_2204. Fed real host evidence 2026-11-19; collector gaps open (issue #332). |
| `pqc` | partial | `frameworks/federal/pqc` | Rules read against the source documents 2026-12-03 (NIST IR 8547 final, EO 14412, OMB M-26-15, NSA PP-26-4956, NSA CNSA 2.0 FAQ Ver. 2.2) and unit-tested, with a product collector for the inventory. One live run was made in the consumer, on RHEL 10 (2026-12-03, docs/ASSURANCE.md); its output is not stored in this repository. |
| `stig.rhel_9` | partial | `benchmarks/stig/rhel_9` | All 445 V2R10 rules written against DISA's check text. 104 ran on a real RHEL 9.6 host 2026-11-20; the 341 added 2026-11-22 are unit-tested only and most of their fact paths are not collected yet, so those rules report evidence missing. |
| `stig_rhel9` | partial | `benchmarks/stig/rhel_9` | Bridge onto stig.rhel_9. All 445 V2R10 rules written against DISA's check text; 104 ran on a real RHEL 9.6 host 2026-11-20, the 341 added 2026-11-22 are unit-tested only and most of their fact paths are not collected yet. |
| `aca_155_260` | experimental |  |  |
| `ai_governance` | experimental |  |  |
| `ami_device` | experimental |  |  |
| `ami_headend` | experimental |  |  |
| `ami_nist_ir7628` | experimental |  |  |
| `apra_cps234` | experimental |  |  |
| `as9100d` | experimental |  |  |
| `bnm_rmit` | experimental |  |  |
| `bsi_c5` | experimental |  |  |
| `c2m2` | experimental |  |  |
| `ccpa` | experimental |  |  |
| `cert_in` | experimental |  |  |
| `cert_rmm` | experimental |  |  |
| `cfr_part_11` | experimental |  |  |
| `cis.intune_defender_antivirus` | experimental |  |  |
| `cis.mobile.ios` | experimental |  |  |
| `cis.rhel_10` | experimental |  |  |
| `cis.sql_server_2022` | experimental |  |  |
| `cis.sql_server_2025` | experimental |  |  |
| `cis_aks` | experimental |  |  |
| `cis_aks_automatic` | experimental |  |  |
| `cis_aws` | experimental |  |  |
| `cis_azure` | experimental |  |  |
| `cis_cisco_ios_xe_17` | experimental |  |  |
| `cis_controls_v8` | experimental |  |  |
| `cis_debian_11` | experimental |  |  |
| `cis_debian_12` | experimental |  |  |
| `cis_debian_13` | experimental |  |  |
| `cis_docker` | experimental |  |  |
| `cis_eks` | experimental |  |  |
| `cis_gcp` | experimental |  |  |
| `cis_gke` | experimental |  |  |
| `cis_kubernetes` | experimental |  |  |
| `cis_mcp_server` | experimental |  |  |
| `cis_oci` | experimental |  |  |
| `cis_openshift` | experimental |  |  |
| `cis_opnsense` | experimental |  |  |
| `cis_palo_alto_panos` | experimental |  |  |
| `cis_pfsense` | experimental |  |  |
| `cis_postgresql` | experimental |  |  |
| `cis_postgresql_16` | experimental |  |  |
| `cis_postgresql_17` | experimental |  |  |
| `cis_postgresql_18` | experimental |  |  |
| `cis_rhel10` | experimental |  |  |
| `cis_rhel8` | experimental |  |  |
| `cis_rocky_linux_8` | experimental |  |  |
| `cis_rocky_linux_9` | experimental |  |  |
| `cis_suse16` | experimental |  |  |
| `cis_ubuntu_2004` | experimental |  |  |
| `cis_ubuntu_20_04` | experimental |  |  |
| `cis_ubuntu_2404` | experimental |  |  |
| `cis_ubuntu_24_04` | experimental |  |  |
| `cis_ubuntu_26_04` | experimental |  |  |
| `cis_vmware_esxi` | experimental |  |  |
| `cis_vmware_esxi_9` | experimental |  |  |
| `cis_vyos` | experimental |  |  |
| `cis_windows_10` | experimental |  |  |
| `cis_windows_11` | experimental |  |  |
| `cis_windows_2019` | experimental |  |  |
| `cis_windows_server_2016` | experimental |  |  |
| `cis_windows_server_2019` | experimental |  |  |
| `cis_windows_server_2025` | experimental |  |  |
| `cisa_cpg` | experimental |  |  |
| `cisa_ssdaf` | experimental |  |  |
| `cisa_tic3` | experimental |  |  |
| `cjis` | experimental |  |  |
| `cmmc` | experimental |  |  |
| `cms_mars_e` | experimental |  |  |
| `cobit` | experimental |  |  |
| `coppa` | experimental |  |  |
| `cra` | experimental |  |  |
| `crypto_miner_detection` | experimental |  |  |
| `csa_ccm` | experimental |  |  |
| `cyber_essentials` | experimental |  |  |
| `dcc` | experimental |  |  |
| `dfars_7012` | experimental |  |  |
| `digital_sovereignty` | experimental |  |  |
| `dora` | experimental |  |  |
| `dpdp` | experimental |  |  |
| `ens` | experimental |  |  |
| `eo_14028` | experimental |  |  |
| `essential_eight` | experimental |  |  |
| `estate_continuity` | experimental |  |  |
| `eu_ai_act` | experimental |  |  |
| `far_cyber` | experimental |  |  |
| `fedramp` | experimental |  |  |
| `fedramp_20x` | experimental |  |  |
| `ferpa` | experimental |  |  |
| `fisma` | experimental |  |  |
| `ftc_red_flags` | experimental |  |  |
| `gdpr` | experimental |  |  |
| `glba` | experimental |  |  |
| `golden_rhel_9` | experimental |  |  |
| `golden_windows_server_2022` | experimental |  |  |
| `govramp` | experimental |  |  |
| `hipaa` | experimental |  |  |
| `hitrust` | experimental |  |  |
| `hkma_trm` | experimental |  |  |
| `iec_62443` | experimental |  |  |
| `irs_1075` | experimental |  |  |
| `iso27001` | experimental |  |  |
| `iso27701` | experimental | `frameworks/privacy/iso27701` | Not validated: 108 items of ISO/IEC 27701:2025 (30 clause 4-10 rows from the publisher preview, 78 Annex A controls corroborated by three public sources), not checked against the purchased standard; the 2019 correspondence is single-source. Never run on real evidence. |
| `iso_27017` | experimental | `frameworks/management/iso_27017` | Not validated: the control identifiers were read from the publishers' public contents pages, not checked against the purchased standard; 4 cloud controls of the 2026 second edition; which role each control addresses is unverified; the 2015 edition is not covered. Attestation-only delta on ISO/IEC 27001; never run on real evidence. |
| `iso_27018` | experimental | `frameworks/privacy/iso_27018` | Not validated: the control identifiers were read from the publishers' public contents pages, not checked against the purchased standard; 25 Annex A controls of the 2019 second edition; the 2025 third edition is the separate key iso_27018_2025. Attestation-only delta on ISO/IEC 27001; never run on real evidence. |
| `iso_27018_2025` | experimental | `frameworks/privacy/iso_27018_2025` | Not validated: the 25 Annex A identifiers of the 2025 third edition were read from DIN's public contents page of the CEN draft adoption prEN ISO/IEC 27018:2026 (single source), not checked against the purchased standard; A.11.9 and A.11.10 are in the reverse order of 2019; the 2025-to-2019 correspondence is not public. Attestation-only delta on ISO/IEC 27001; never run on real evidence. |
| `iso_42001` | experimental |  |  |
| `iso_42005` | experimental |  |  |
| `itar` | experimental |  |  |
| `k8s_pss` | experimental |  |  |
| `kubernetes.admission` | experimental |  |  |
| `maritime_33cfr101f` | experimental |  |  |
| `mas_trm` | experimental |  |  |
| `meti_csm` | experimental |  |  |
| `ncsc_caf` | experimental |  |  |
| `nerc_cip` | experimental |  |  |
| `nis2` | experimental |  |  |
| `nispom` | experimental |  |  |
| `nist.ai_600_1` | experimental |  |  |
| `nist.ai_rmf` | experimental |  |  |
| `nist.csf` | experimental |  |  |
| `nist.rmf` | experimental |  |  |
| `nist.sp800_160v2` | experimental |  |  |
| `nist.sp800_171_r2` | experimental |  |  |
| `nist.sp800_171a` | experimental |  |  |
| `nist.sp800_171a_r2` | experimental |  |  |
| `nist.sp800_172` | experimental |  |  |
| `nist.sp800_39` | experimental |  |  |
| `nist.sp800_53` | experimental |  |  |
| `nist_800_171` | experimental |  |  |
| `nist_800_53` | experimental |  |  |
| `nist_800_82` | experimental |  |  |
| `nist_ai_rmf` | experimental |  |  |
| `nist_csf` | experimental |  |  |
| `nist_privacy_framework` | experimental |  |  |
| `nist_ssdf` | experimental |  |  |
| `nrc_73_54` | experimental |  |  |
| `nsa_cisa_k8s` | experimental |  |  |
| `ny_dfs` | experimental |  |  |
| `owasp_asvs` | experimental |  |  |
| `owasp_llm` | experimental |  |  |
| `owasp_top10` | experimental |  |  |
| `pci_dss` | experimental |  |  |
| `provider_change` | experimental |  |  |
| `sap_abap_baseline` | experimental |  |  |
| `scuba_m365` | experimental |  |  |
| `sec_cyber` | experimental |  |  |
| `sentinel_ansible` | experimental |  |  |
| `sentinel_dockerfile` | experimental |  |  |
| `sentinel_kubernetes` | experimental |  |  |
| `sentinel_terraform` | experimental |  |  |
| `soc2` | experimental |  |  |
| `sox` | experimental |  |  |
| `stig.active_directory_domain` | experimental |  |  |
| `stig.active_directory_forest` | experimental |  |  |
| `stig.almalinux_9` | experimental |  |  |
| `stig.amazon_linux_2023` | experimental |  |  |
| `stig.ansible_automation_controller_as` | experimental |  |  |
| `stig.ansible_automation_controller_ws` | experimental |  |  |
| `stig.apache_2_4_unix` | experimental |  |  |
| `stig.apache_tomcat_9` | experimental |  |  |
| `stig.apple_macos_26` | experimental |  |  |
| `stig.cisco_asa_firewall` | experimental |  |  |
| `stig.cisco_asa_ips` | experimental |  |  |
| `stig.cisco_asa_ndm` | experimental |  |  |
| `stig.cisco_asa_vpn` | experimental |  |  |
| `stig.cisco_ios_xe_router` | experimental |  |  |
| `stig.cisco_nx_os_switch_l2s` | experimental |  |  |
| `stig.cisco_nx_os_switch_ndm` | experimental |  |  |
| `stig.cisco_nx_os_switch_rtr` | experimental |  |  |
| `stig.f5_big_ip_tmos_alg` | experimental |  |  |
| `stig.f5_big_ip_tmos_dns` | experimental |  |  |
| `stig.f5_big_ip_tmos_fw` | experimental |  |  |
| `stig.f5_big_ip_tmos_ndm` | experimental |  |  |
| `stig.f5_big_ip_tmos_vpn` | experimental |  |  |
| `stig.google_chrome` | experimental |  |  |
| `stig.iis_10_server` | experimental |  |  |
| `stig.iis_10_site` | experimental |  |  |
| `stig.jboss_eap_6_3` | experimental |  |  |
| `stig.juniper_ex_switches_l2s` | experimental |  |  |
| `stig.juniper_ex_switches_ndm` | experimental |  |  |
| `stig.juniper_ex_switches_rtr` | experimental |  |  |
| `stig.juniper_router_ndm` | experimental |  |  |
| `stig.juniper_router_rtr` | experimental |  |  |
| `stig.juniper_srx_sg_alg` | experimental |  |  |
| `stig.juniper_srx_sg_idps` | experimental |  |  |
| `stig.juniper_srx_sg_ndm` | experimental |  |  |
| `stig.juniper_srx_sg_vpn` | experimental |  |  |
| `stig.kubernetes` | experimental |  |  |
| `stig.mariadb_enterprise_10` | experimental |  |  |
| `stig.microsoft_edge` | experimental |  |  |
| `stig.mongodb_enterprise_7` | experimental |  |  |
| `stig.ms_sql_2016` | experimental |  |  |
| `stig.office_365_proplus` | experimental |  |  |
| `stig.openshift_4` | experimental |  |  |
| `stig.oracle_database_19c` | experimental |  |  |
| `stig.oracle_linux_8` | experimental |  |  |
| `stig.oracle_linux_9` | experimental |  |  |
| `stig.oracle_mysql_8` | experimental |  |  |
| `stig.postgresql_16` | experimental |  |  |
| `stig.rhel_10` | experimental |  |  |
| `stig.rhel_8` | experimental |  |  |
| `stig.rke2` | experimental |  |  |
| `stig.sles_15` | experimental |  |  |
| `stig.ubuntu_22_04` | experimental |  |  |
| `stig.ubuntu_24_04` | experimental |  |  |
| `stig.vmware_vsphere_8` | experimental |  |  |
| `stig.windows_11` | experimental |  |  |
| `stig.windows_server_2016` | experimental |  |  |
| `stig.windows_server_2019` | experimental |  |  |
| `stig.windows_server_2022` | experimental |  |  |
| `stig.windows_server_2025` | experimental |  |  |
| `stig.windows_server_dns` | experimental |  |  |
| `stig_active_directory_domain` | experimental |  |  |
| `stig_active_directory_forest` | experimental |  |  |
| `stig_amazon_linux_2023` | experimental |  |  |
| `stig_ansible_automation_controller_as` | experimental |  |  |
| `stig_ansible_automation_controller_ws` | experimental |  |  |
| `stig_apache_2_4` | experimental |  |  |
| `stig_apache_tomcat_9` | experimental |  |  |
| `stig_apple_macos_26` | experimental |  |  |
| `stig_cisco_asa_firewall` | experimental |  |  |
| `stig_cisco_asa_ips` | experimental |  |  |
| `stig_cisco_asa_ndm` | experimental |  |  |
| `stig_cisco_asa_vpn` | experimental |  |  |
| `stig_cisco_ios_xe_router` | experimental |  |  |
| `stig_cisco_nx_os_switch_l2s` | experimental |  |  |
| `stig_cisco_nx_os_switch_ndm` | experimental |  |  |
| `stig_cisco_nx_os_switch_rtr` | experimental |  |  |
| `stig_f5_big_ip_tmos_alg` | experimental |  |  |
| `stig_f5_big_ip_tmos_dns` | experimental |  |  |
| `stig_f5_big_ip_tmos_fw` | experimental |  |  |
| `stig_f5_big_ip_tmos_ndm` | experimental |  |  |
| `stig_f5_big_ip_tmos_vpn` | experimental |  |  |
| `stig_google_chrome` | experimental |  |  |
| `stig_iis_10_server` | experimental |  |  |
| `stig_iis_10_site` | experimental |  |  |
| `stig_jboss_eap_6_3` | experimental |  |  |
| `stig_juniper_ex_switches_l2s` | experimental |  |  |
| `stig_juniper_ex_switches_ndm` | experimental |  |  |
| `stig_juniper_ex_switches_rtr` | experimental |  |  |
| `stig_juniper_router_ndm` | experimental |  |  |
| `stig_juniper_router_rtr` | experimental |  |  |
| `stig_juniper_srx_sg_alg` | experimental |  |  |
| `stig_juniper_srx_sg_idps` | experimental |  |  |
| `stig_juniper_srx_sg_ndm` | experimental |  |  |
| `stig_juniper_srx_sg_vpn` | experimental |  |  |
| `stig_kubernetes` | experimental |  |  |
| `stig_mariadb_enterprise_10` | experimental |  |  |
| `stig_microsoft_edge` | experimental |  |  |
| `stig_mongodb_enterprise_7` | experimental |  |  |
| `stig_ms_sql_2016` | experimental |  |  |
| `stig_office_365_proplus` | experimental |  |  |
| `stig_openshift_4` | experimental |  |  |
| `stig_postgresql_16` | experimental |  |  |
| `stig_rhel8` | experimental |  |  |
| `stig_rke2` | experimental |  |  |
| `stig_sles_15` | experimental |  |  |
| `stig_ubuntu_2204` | experimental |  |  |
| `stig_vsphere_8_esxi` | experimental |  |  |
| `stig_windows_11` | experimental |  |  |
| `stig_windows_server_2022` | experimental |  |  |
| `stig_windows_server_2025` | experimental |  |  |
| `stig_windows_server_dns` | experimental |  |  |
| `swift_csp` | experimental |  |  |
| `tisax` | experimental |  |  |
| `tsa_pipeline` | experimental |  |  |
| `txramp` | experimental |  |  |
| `uk_dpa_2018` | experimental |  |  |
| `zero_trust` | experimental |  |  |

## Why this file exists

This library is maintained on a best-effort basis and it is free. Publishing
the gap is cheaper than hiding it, and it answers "where can I help?"
directly — every uncovered policy below is a real, bounded,
mergeable contribution.

A file counts as tested when a test is named for its package, or a test reads a rule of its package;
the library-wide empty-input sweeps do not count. The exact rule is at the top of
`scripts/coverage_report.py`.

**Each one is small.** Copy the shape of a test that already exists next to
a covered policy, write cases for the violations the policy defines, and run
`opa test`. It passes or it does not — there is no judgement call. See
[CONTRIBUTING.md](CONTRIBUTING.md).

Pick anything below, open a PR, and say in the description which file you
took so two people do not write the same test.

## Where the gaps are

| area | policies without tests |
|---|---|
| `golden/rhel_9` | 1 |

## The queue

<details><summary><code>golden/rhel_9</code> — 1 file(s)</summary>

- `golden_rhel_9_main.rego`

</details>

