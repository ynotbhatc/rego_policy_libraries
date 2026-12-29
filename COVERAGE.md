# Test coverage

> **Generated** — do not edit by hand. Refresh with `python3 scripts/coverage_report.py > COVERAGE.md`

**1062 of 1266 policy files have tests (84%).** 2432 test files, 204 policies still uncovered.

## How far each framework has been validated

A passing unit test proves a rule does what its author meant; it does not prove the rule reads what a real
collector sends. Every framework key carries one label, kept in `scripts/coverage_labels.json`:

- **validated**: run against real host or tenant evidence and the results checked; the evidence column says where.
- **partial**: rules implemented and unit-tested, but the evidence or collector is incomplete, or the module
  covers a subset of the benchmark; the evidence column says what is missing.
- **experimental**: generated or new, not yet run on real evidence. Treat its results as unverified.

**278 framework keys: 4 validated, 6 partial, 268 experimental.**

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

**Each one is small.** Copy the shape of a test that already exists next to
a covered policy, write cases for the violations the policy defines, and run
`opa test`. It passes or it does not — there is no judgement call. See
[CONTRIBUTING.md](CONTRIBUTING.md).

Pick anything below, open a PR, and say in the description which file you
took so two people do not write the same test.

## Where the gaps are

| area | policies without tests |
|---|---|
| `benchmarks/stig` | 139 |
| `benchmarks/cis` | 35 |
| `frameworks/federal` | 8 |
| `benchmarks/sap` | 4 |
| `frameworks/privacy` | 3 |
| `frameworks/critical_infrastructure` | 2 |
| `frameworks/management` | 2 |
| `golden/rhel_9` | 2 |
| `enforcement/ansible` | 1 |
| `enforcement/kubernetes` | 1 |
| `enforcement/terraform` | 1 |
| `frameworks/financial` | 1 |
| `frameworks/regional` | 1 |
| `frameworks/sovereignty` | 1 |
| `governance/ai` | 1 |
| `governance/owasp_asvs` | 1 |
| `threat_detection/crypto_mining` | 1 |

## The queue

<details><summary><code>benchmarks/cis/aks</code> — 1 file(s)</summary>

- `cis_aks_main.rego`

</details>

<details><summary><code>benchmarks/cis/aks_automatic</code> — 1 file(s)</summary>

- `cis_aks_automatic_main.rego`

</details>

<details><summary><code>benchmarks/cis/amazon_linux_2023</code> — 2 file(s)</summary>

- `cis_amazon_linux_2023.rego`
- `cis_amazon_linux_2023_complete.rego`

</details>

<details><summary><code>benchmarks/cis/aws</code> — 1 file(s)</summary>

- `cis_aws_foundations.rego`

</details>

<details><summary><code>benchmarks/cis/azure</code> — 1 file(s)</summary>

- `cis_azure_foundations.rego`

</details>

<details><summary><code>benchmarks/cis/debian_12</code> — 1 file(s)</summary>

- `cis_debian_12.rego`

</details>

<details><summary><code>benchmarks/cis/debian_13</code> — 1 file(s)</summary>

- `cis_debian_13.rego`

</details>

<details><summary><code>benchmarks/cis/docker</code> — 1 file(s)</summary>

- `cis_docker_main.rego`

</details>

<details><summary><code>benchmarks/cis/intune_defender_antivirus</code> — 1 file(s)</summary>

- `cis_intune_defender_antivirus_main.rego`

</details>

<details><summary><code>benchmarks/cis/kubernetes</code> — 1 file(s)</summary>

- `cis_kubernetes_main.rego`

</details>

<details><summary><code>benchmarks/cis/mobile_devices/ios</code> — 1 file(s)</summary>

- `cis_mobile_ios_main.rego`

</details>

<details><summary><code>benchmarks/cis/network_devices/cisco_ios_xe_17</code> — 1 file(s)</summary>

- `cis_cisco_ios_xe_17_main.rego`

</details>

<details><summary><code>benchmarks/cis/network_devices/palo_alto</code> — 1 file(s)</summary>

- `cis_palo_alto_panos_main.rego`

</details>

<details><summary><code>benchmarks/cis/openshift</code> — 1 file(s)</summary>

- `cis_openshift_main.rego`

</details>

<details><summary><code>benchmarks/cis/rhel_10</code> — 1 file(s)</summary>

- `cis_rhel10_key_main.rego`

</details>

<details><summary><code>benchmarks/cis/rhel_8</code> — 2 file(s)</summary>

- `cis_rhel8_complete.rego`
- `l2_validation.rego`

</details>

<details><summary><code>benchmarks/cis/rocky_linux_8</code> — 2 file(s)</summary>

- `cis_rocky_linux_8_complete.rego`
- `l2_validation.rego`

</details>

<details><summary><code>benchmarks/cis/rocky_linux_9</code> — 2 file(s)</summary>

- `cis_rocky_linux_9_complete.rego`
- `l2_validation.rego`

</details>

<details><summary><code>benchmarks/cis/sql_server_2022</code> — 1 file(s)</summary>

- `cis_sql_server_2022_main.rego`

</details>

<details><summary><code>benchmarks/cis/sql_server_2025</code> — 1 file(s)</summary>

- `cis_sql_server_2025_main.rego`

</details>

<details><summary><code>benchmarks/cis/suse_16</code> — 1 file(s)</summary>

- `cis_suse_16.rego`

</details>

<details><summary><code>benchmarks/cis/ubuntu_20_04</code> — 1 file(s)</summary>

- `cis_ubuntu_2004_key_main.rego`

</details>

<details><summary><code>benchmarks/cis/ubuntu_22_04</code> — 2 file(s)</summary>

- `cis_ubuntu_2204_key_main.rego`
- `cis_ubuntu_22_04.rego`

</details>

<details><summary><code>benchmarks/cis/ubuntu_24_04</code> — 2 file(s)</summary>

- `cis_ubuntu_2404_key_main.rego`
- `cis_ubuntu_24_04.rego`

</details>

<details><summary><code>benchmarks/cis/ubuntu_26_04</code> — 1 file(s)</summary>

- `cis_ubuntu_26_04.rego`

</details>

<details><summary><code>benchmarks/cis/vmware/esxi</code> — 1 file(s)</summary>

- `cis_vmware_esxi_main.rego`

</details>

<details><summary><code>benchmarks/cis/vmware/esxi_9</code> — 1 file(s)</summary>

- `cis_vmware_esxi_9_main.rego`

</details>

<details><summary><code>benchmarks/cis/windows_server_2019_modular</code> — 1 file(s)</summary>

- `cis_windows_2019_key_main.rego`

</details>

<details><summary><code>benchmarks/cis/windows_server_2022_modular</code> — 1 file(s)</summary>

- `cis_windows_2022_key_main.rego`

</details>

<details><summary><code>benchmarks/sap/abap</code> — 4 file(s)</summary>

- `mapping_baseline.rego`
- `mapping_dsag.rego`
- `mapping_nist_csf_2_0.rego`
- `sap_abap_baseline_registry.rego`

</details>

<details><summary><code>benchmarks/stig/active_directory_domain</code> — 3 file(s)</summary>

- `core.rego`
- `stig_active_directory_domain_key_main.rego`
- `stig_active_directory_domain_main.rego`

</details>

<details><summary><code>benchmarks/stig/active_directory_forest</code> — 3 file(s)</summary>

- `core.rego`
- `stig_active_directory_forest_key_main.rego`
- `stig_active_directory_forest_main.rego`

</details>

<details><summary><code>benchmarks/stig/almalinux_9</code> — 10 file(s)</summary>

- `account_auth.rego`
- `audit_logging.rego`
- `configuration_management.rego`
- `file_permissions.rego`
- `network.rego`
- `pki_crypto.rego`
- `services.rego`
- `software_integrity.rego`
- `ssh_config.rego`
- `stig_almalinux_9_complete.rego`

</details>

<details><summary><code>benchmarks/stig/amazon_linux_2023</code> — 1 file(s)</summary>

- `stig_amazon_linux_2023_key_main.rego`

</details>

<details><summary><code>benchmarks/stig/ansible_automation_controller_as</code> — 3 file(s)</summary>

- `core.rego`
- `stig_ansible_automation_controller_as_key_main.rego`
- `stig_ansible_automation_controller_as_main.rego`

</details>

<details><summary><code>benchmarks/stig/ansible_automation_controller_ws</code> — 3 file(s)</summary>

- `core.rego`
- `stig_ansible_automation_controller_ws_key_main.rego`
- `stig_ansible_automation_controller_ws_main.rego`

</details>

<details><summary><code>benchmarks/stig/apache_2_4_unix</code> — 1 file(s)</summary>

- `stig_apache_2_4_main.rego`

</details>

<details><summary><code>benchmarks/stig/apache_tomcat_9</code> — 3 file(s)</summary>

- `core.rego`
- `stig_apache_tomcat_9_key_main.rego`
- `stig_apache_tomcat_9_main.rego`

</details>

<details><summary><code>benchmarks/stig/apple_macos_26</code> — 3 file(s)</summary>

- `core.rego`
- `stig_apple_macos_26_key_main.rego`
- `stig_apple_macos_26_main.rego`

</details>

<details><summary><code>benchmarks/stig/cisco_asa_firewall</code> — 3 file(s)</summary>

- `core.rego`
- `stig_cisco_asa_firewall_key_main.rego`
- `stig_cisco_asa_firewall_main.rego`

</details>

<details><summary><code>benchmarks/stig/cisco_asa_ips</code> — 3 file(s)</summary>

- `core.rego`
- `stig_cisco_asa_ips_key_main.rego`
- `stig_cisco_asa_ips_main.rego`

</details>

<details><summary><code>benchmarks/stig/cisco_asa_ndm</code> — 3 file(s)</summary>

- `core.rego`
- `stig_cisco_asa_ndm_key_main.rego`
- `stig_cisco_asa_ndm_main.rego`

</details>

<details><summary><code>benchmarks/stig/cisco_asa_vpn</code> — 3 file(s)</summary>

- `core.rego`
- `stig_cisco_asa_vpn_key_main.rego`
- `stig_cisco_asa_vpn_main.rego`

</details>

<details><summary><code>benchmarks/stig/cisco_ios_xe_router</code> — 1 file(s)</summary>

- `stig_cisco_ios_xe_router_key_main.rego`

</details>

<details><summary><code>benchmarks/stig/cisco_nx_os_switch_l2s</code> — 3 file(s)</summary>

- `core.rego`
- `stig_cisco_nx_os_switch_l2s_key_main.rego`
- `stig_cisco_nx_os_switch_l2s_main.rego`

</details>

<details><summary><code>benchmarks/stig/cisco_nx_os_switch_ndm</code> — 3 file(s)</summary>

- `core.rego`
- `stig_cisco_nx_os_switch_ndm_key_main.rego`
- `stig_cisco_nx_os_switch_ndm_main.rego`

</details>

<details><summary><code>benchmarks/stig/cisco_nx_os_switch_rtr</code> — 3 file(s)</summary>

- `core.rego`
- `stig_cisco_nx_os_switch_rtr_key_main.rego`
- `stig_cisco_nx_os_switch_rtr_main.rego`

</details>

<details><summary><code>benchmarks/stig/f5_big_ip_tmos_alg</code> — 3 file(s)</summary>

- `core.rego`
- `stig_f5_big_ip_tmos_alg_key_main.rego`
- `stig_f5_big_ip_tmos_alg_main.rego`

</details>

<details><summary><code>benchmarks/stig/f5_big_ip_tmos_dns</code> — 3 file(s)</summary>

- `core.rego`
- `stig_f5_big_ip_tmos_dns_key_main.rego`
- `stig_f5_big_ip_tmos_dns_main.rego`

</details>

<details><summary><code>benchmarks/stig/f5_big_ip_tmos_fw</code> — 3 file(s)</summary>

- `core.rego`
- `stig_f5_big_ip_tmos_fw_key_main.rego`
- `stig_f5_big_ip_tmos_fw_main.rego`

</details>

<details><summary><code>benchmarks/stig/f5_big_ip_tmos_ndm</code> — 3 file(s)</summary>

- `core.rego`
- `stig_f5_big_ip_tmos_ndm_key_main.rego`
- `stig_f5_big_ip_tmos_ndm_main.rego`

</details>

<details><summary><code>benchmarks/stig/f5_big_ip_tmos_vpn</code> — 3 file(s)</summary>

- `core.rego`
- `stig_f5_big_ip_tmos_vpn_key_main.rego`
- `stig_f5_big_ip_tmos_vpn_main.rego`

</details>

<details><summary><code>benchmarks/stig/google_chrome</code> — 3 file(s)</summary>

- `lib.rego`
- `stig_google_chrome_key_main.rego`
- `stig_google_chrome_main.rego`

</details>

<details><summary><code>benchmarks/stig/iis_10_server</code> — 3 file(s)</summary>

- `core.rego`
- `stig_iis_10_server_key_main.rego`
- `stig_iis_10_server_main.rego`

</details>

<details><summary><code>benchmarks/stig/iis_10_site</code> — 3 file(s)</summary>

- `core.rego`
- `stig_iis_10_site_key_main.rego`
- `stig_iis_10_site_main.rego`

</details>

<details><summary><code>benchmarks/stig/jboss_eap_6_3</code> — 3 file(s)</summary>

- `core.rego`
- `stig_jboss_eap_6_3_key_main.rego`
- `stig_jboss_eap_6_3_main.rego`

</details>

<details><summary><code>benchmarks/stig/juniper_ex_switches_l2s</code> — 3 file(s)</summary>

- `core.rego`
- `stig_juniper_ex_switches_l2s_key_main.rego`
- `stig_juniper_ex_switches_l2s_main.rego`

</details>

<details><summary><code>benchmarks/stig/juniper_ex_switches_ndm</code> — 3 file(s)</summary>

- `core.rego`
- `stig_juniper_ex_switches_ndm_key_main.rego`
- `stig_juniper_ex_switches_ndm_main.rego`

</details>

<details><summary><code>benchmarks/stig/juniper_ex_switches_rtr</code> — 3 file(s)</summary>

- `core.rego`
- `stig_juniper_ex_switches_rtr_key_main.rego`
- `stig_juniper_ex_switches_rtr_main.rego`

</details>

<details><summary><code>benchmarks/stig/juniper_router_ndm</code> — 3 file(s)</summary>

- `core.rego`
- `stig_juniper_router_ndm_key_main.rego`
- `stig_juniper_router_ndm_main.rego`

</details>

<details><summary><code>benchmarks/stig/juniper_router_rtr</code> — 3 file(s)</summary>

- `core.rego`
- `stig_juniper_router_rtr_key_main.rego`
- `stig_juniper_router_rtr_main.rego`

</details>

<details><summary><code>benchmarks/stig/juniper_srx_sg_alg</code> — 3 file(s)</summary>

- `core.rego`
- `stig_juniper_srx_sg_alg_key_main.rego`
- `stig_juniper_srx_sg_alg_main.rego`

</details>

<details><summary><code>benchmarks/stig/juniper_srx_sg_idps</code> — 3 file(s)</summary>

- `core.rego`
- `stig_juniper_srx_sg_idps_key_main.rego`
- `stig_juniper_srx_sg_idps_main.rego`

</details>

<details><summary><code>benchmarks/stig/juniper_srx_sg_ndm</code> — 3 file(s)</summary>

- `core.rego`
- `stig_juniper_srx_sg_ndm_key_main.rego`
- `stig_juniper_srx_sg_ndm_main.rego`

</details>

<details><summary><code>benchmarks/stig/juniper_srx_sg_vpn</code> — 3 file(s)</summary>

- `core.rego`
- `stig_juniper_srx_sg_vpn_key_main.rego`
- `stig_juniper_srx_sg_vpn_main.rego`

</details>

<details><summary><code>benchmarks/stig/kubernetes</code> — 1 file(s)</summary>

- `stig_kubernetes_key_main.rego`

</details>

<details><summary><code>benchmarks/stig/mariadb_enterprise_10</code> — 3 file(s)</summary>

- `core.rego`
- `stig_mariadb_enterprise_10_key_main.rego`
- `stig_mariadb_enterprise_10_main.rego`

</details>

<details><summary><code>benchmarks/stig/microsoft_edge</code> — 3 file(s)</summary>

- `lib.rego`
- `stig_microsoft_edge_key_main.rego`
- `stig_microsoft_edge_main.rego`

</details>

<details><summary><code>benchmarks/stig/mongodb_enterprise_7</code> — 3 file(s)</summary>

- `core.rego`
- `stig_mongodb_enterprise_7_key_main.rego`
- `stig_mongodb_enterprise_7_main.rego`

</details>

<details><summary><code>benchmarks/stig/ms_sql_2016</code> — 1 file(s)</summary>

- `stig_ms_sql_2016_key_main.rego`

</details>

<details><summary><code>benchmarks/stig/office_365_proplus</code> — 3 file(s)</summary>

- `lib.rego`
- `stig_office_365_proplus_key_main.rego`
- `stig_office_365_proplus_main.rego`

</details>

<details><summary><code>benchmarks/stig/openshift_4</code> — 1 file(s)</summary>

- `stig_openshift_4_key_main.rego`

</details>

<details><summary><code>benchmarks/stig/oracle_linux_8</code> — 1 file(s)</summary>

- `stig_oracle_linux_8_complete.rego`

</details>

<details><summary><code>benchmarks/stig/oracle_linux_9</code> — 1 file(s)</summary>

- `stig_oracle_linux_9_complete.rego`

</details>

<details><summary><code>benchmarks/stig/postgresql_16</code> — 1 file(s)</summary>

- `stig_postgresql_16_key_main.rego`

</details>

<details><summary><code>benchmarks/stig/rhel_10</code> — 1 file(s)</summary>

- `stig_rhel_10_complete.rego`

</details>

<details><summary><code>benchmarks/stig/rhel_8</code> — 2 file(s)</summary>

- `stig_rhel8_complete.rego`
- `stig_rhel8_main.rego`

</details>

<details><summary><code>benchmarks/stig/rhel_9</code> — 2 file(s)</summary>

- `stig_rhel9_complete.rego`
- `stig_rhel9_main.rego`

</details>

<details><summary><code>benchmarks/stig/rke2</code> — 1 file(s)</summary>

- `stig_rke2_key_main.rego`

</details>

<details><summary><code>benchmarks/stig/sles_15</code> — 1 file(s)</summary>

- `stig_sles_15_key_main.rego`

</details>

<details><summary><code>benchmarks/stig/ubuntu_22_04</code> — 1 file(s)</summary>

- `stig_ubuntu_2204_main.rego`

</details>

<details><summary><code>benchmarks/stig/vmware_vsphere_8</code> — 1 file(s)</summary>

- `stig_vsphere_8_esxi_main.rego`

</details>

<details><summary><code>benchmarks/stig/windows_11</code> — 1 file(s)</summary>

- `stig_windows_11_key_main.rego`

</details>

<details><summary><code>benchmarks/stig/windows_server_2022</code> — 1 file(s)</summary>

- `stig_windows_server_2022_key_main.rego`

</details>

<details><summary><code>benchmarks/stig/windows_server_2025</code> — 1 file(s)</summary>

- `stig_windows_server_2025_key_main.rego`

</details>

<details><summary><code>benchmarks/stig/windows_server_dns</code> — 3 file(s)</summary>

- `core.rego`
- `stig_windows_server_dns_key_main.rego`
- `stig_windows_server_dns_main.rego`

</details>

<details><summary><code>enforcement/ansible</code> — 1 file(s)</summary>

- `sentinel_ansible_main.rego`

</details>

<details><summary><code>enforcement/kubernetes</code> — 1 file(s)</summary>

- `sentinel_kubernetes_main.rego`

</details>

<details><summary><code>enforcement/terraform</code> — 1 file(s)</summary>

- `sentinel_terraform_main.rego`

</details>

<details><summary><code>frameworks/critical_infrastructure/iec_62443</code> — 1 file(s)</summary>

- `iec_62443_key_main.rego`

</details>

<details><summary><code>frameworks/critical_infrastructure/nerc_cip</code> — 1 file(s)</summary>

- `nerc_cip_key_main.rego`

</details>

<details><summary><code>frameworks/federal/cmmc</code> — 1 file(s)</summary>

- `cmmc_key_main.rego`

</details>

<details><summary><code>frameworks/federal/govramp</code> — 1 file(s)</summary>

- `govramp_index.rego`

</details>

<details><summary><code>frameworks/federal/nist/ai_rmf</code> — 2 file(s)</summary>

- `nist_ai_rmf.rego`
- `nist_ai_rmf_key_main.rego`

</details>

<details><summary><code>frameworks/federal/nist/cybersecurity_framework_2.0</code> — 1 file(s)</summary>

- `nist_csf_key_main.rego`

</details>

<details><summary><code>frameworks/federal/nist/sp_800_53</code> — 2 file(s)</summary>

- `nist_800_53_index.rego`
- `nist_800_53_key_main.rego`

</details>

<details><summary><code>frameworks/federal/txramp</code> — 1 file(s)</summary>

- `txramp_index.rego`

</details>

<details><summary><code>frameworks/financial/pci_dss/security_testing</code> — 1 file(s)</summary>

- `requirement_11.rego`

</details>

<details><summary><code>frameworks/management/iso27001</code> — 1 file(s)</summary>

- `iso27001_main.rego`

</details>

<details><summary><code>frameworks/management/iso_27017</code> — 1 file(s)</summary>

- `iso_27017_index.rego`

</details>

<details><summary><code>frameworks/privacy/iso27701</code> — 1 file(s)</summary>

- `iso27701_index.rego`

</details>

<details><summary><code>frameworks/privacy/iso_27018</code> — 1 file(s)</summary>

- `iso_27018_index.rego`

</details>

<details><summary><code>frameworks/privacy/iso_27018_2025</code> — 1 file(s)</summary>

- `iso_27018_2025_index.rego`

</details>

<details><summary><code>frameworks/regional/ens</code> — 1 file(s)</summary>

- `ens_index.rego`

</details>

<details><summary><code>frameworks/sovereignty/digital_sovereignty</code> — 1 file(s)</summary>

- `evidence.rego`

</details>

<details><summary><code>golden/rhel_9</code> — 2 file(s)</summary>

- `golden_rhel_9_complete.rego`
- `golden_rhel_9_main.rego`

</details>

<details><summary><code>governance/ai</code> — 1 file(s)</summary>

- `ai_governance_main.rego`

</details>

<details><summary><code>governance/owasp_asvs</code> — 1 file(s)</summary>

- `owasp_asvs_index.rego`

</details>

<details><summary><code>threat_detection/crypto_mining</code> — 1 file(s)</summary>

- `crypto_miner_detection_main.rego`

</details>

