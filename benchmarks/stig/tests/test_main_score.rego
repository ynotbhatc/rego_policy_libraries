package stig.main_score_test

# Every STIG framework-key main computes compliance_percentage from its upstream report. round() alone
# reported N-1 of N as 100 once N >= 200 (999 of 1000 is 99.9 %), next to compliant == false. Each main is
# fed a 1000-control upstream report with one Open finding (must score 99, not 100), one with every
# control passing (100), and 199 of 200 (99.5 %, also 99). Generated list: every *_main.rego under
# benchmarks/stig that carries the rule.

import rego.v1

_facts := {"collected": true}

_open := {"stig_id": "X-000001", "severity": "CAT II", "status": "Open"}

_one_open_of_1000 := {"total_controls": 1000, "open_findings": [_open]}

_one_open_of_200 := {"total_controls": 200, "open_findings": [_open]}

# an upstream report on the whole standard with nothing open: its own compliant is true (since 2026-12-25 the main
# also needs the upstream compliant, which is false while a module assesses part of its STIG)
_all_pass_of_1000 := {"total_controls": 1000, "open_findings": [], "compliant": true}

# every control of a partial module passes: 100 % of what is assessed, never compliant (decision 1)
_all_pass_partial := {"total_controls": 1000, "open_findings": [], "compliant": false, "assessed_controls": 1000, "standard_total": 1200}

test_active_directory_domain_one_open_of_1000_scores_99 if {
	rep := data.stig.active_directory_domain.main.compliance_report with data.stig.active_directory_domain.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_active_directory_domain_one_open_of_200_scores_99 if {
	rep := data.stig.active_directory_domain.main.compliance_report with data.stig.active_directory_domain.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_active_directory_domain_all_pass_scores_100 if {
	rep := data.stig.active_directory_domain.main.compliance_report with data.stig.active_directory_domain.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_active_directory_forest_one_open_of_1000_scores_99 if {
	rep := data.stig.active_directory_forest.main.compliance_report with data.stig.active_directory_forest.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_active_directory_forest_one_open_of_200_scores_99 if {
	rep := data.stig.active_directory_forest.main.compliance_report with data.stig.active_directory_forest.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_active_directory_forest_all_pass_scores_100 if {
	rep := data.stig.active_directory_forest.main.compliance_report with data.stig.active_directory_forest.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_almalinux_9_one_open_of_1000_scores_99 if {
	rep := data.stig.almalinux_9.main.compliance_report with data.stig.almalinux_9.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_almalinux_9_one_open_of_200_scores_99 if {
	rep := data.stig.almalinux_9.main.compliance_report with data.stig.almalinux_9.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_almalinux_9_all_pass_scores_100 if {
	rep := data.stig.almalinux_9.main.compliance_report with data.stig.almalinux_9.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_amazon_linux_2023_one_open_of_1000_scores_99 if {
	rep := data.stig.amazon_linux_2023.main.compliance_report with data.stig.amazon_linux_2023.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_amazon_linux_2023_one_open_of_200_scores_99 if {
	rep := data.stig.amazon_linux_2023.main.compliance_report with data.stig.amazon_linux_2023.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_amazon_linux_2023_all_pass_scores_100 if {
	rep := data.stig.amazon_linux_2023.main.compliance_report with data.stig.amazon_linux_2023.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_ansible_automation_controller_as_one_open_of_1000_scores_99 if {
	rep := data.stig.ansible_automation_controller_as.main.compliance_report with data.stig.ansible_automation_controller_as.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_ansible_automation_controller_as_one_open_of_200_scores_99 if {
	rep := data.stig.ansible_automation_controller_as.main.compliance_report with data.stig.ansible_automation_controller_as.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_ansible_automation_controller_as_all_pass_scores_100 if {
	rep := data.stig.ansible_automation_controller_as.main.compliance_report with data.stig.ansible_automation_controller_as.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_ansible_automation_controller_ws_one_open_of_1000_scores_99 if {
	rep := data.stig.ansible_automation_controller_ws.main.compliance_report with data.stig.ansible_automation_controller_ws.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_ansible_automation_controller_ws_one_open_of_200_scores_99 if {
	rep := data.stig.ansible_automation_controller_ws.main.compliance_report with data.stig.ansible_automation_controller_ws.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_ansible_automation_controller_ws_all_pass_scores_100 if {
	rep := data.stig.ansible_automation_controller_ws.main.compliance_report with data.stig.ansible_automation_controller_ws.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_apache_2_4_unix_one_open_of_1000_scores_99 if {
	rep := data.stig.apache_2_4_unix.main.compliance_report with data.stig.apache_2_4_unix.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_apache_2_4_unix_one_open_of_200_scores_99 if {
	rep := data.stig.apache_2_4_unix.main.compliance_report with data.stig.apache_2_4_unix.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_apache_2_4_unix_all_pass_scores_100 if {
	rep := data.stig.apache_2_4_unix.main.compliance_report with data.stig.apache_2_4_unix.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_apache_tomcat_9_one_open_of_1000_scores_99 if {
	rep := data.stig.apache_tomcat_9.main.compliance_report with data.stig.apache_tomcat_9.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_apache_tomcat_9_one_open_of_200_scores_99 if {
	rep := data.stig.apache_tomcat_9.main.compliance_report with data.stig.apache_tomcat_9.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_apache_tomcat_9_all_pass_scores_100 if {
	rep := data.stig.apache_tomcat_9.main.compliance_report with data.stig.apache_tomcat_9.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_apple_macos_26_one_open_of_1000_scores_99 if {
	rep := data.stig.apple_macos_26.main.compliance_report with data.stig.apple_macos_26.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_apple_macos_26_one_open_of_200_scores_99 if {
	rep := data.stig.apple_macos_26.main.compliance_report with data.stig.apple_macos_26.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_apple_macos_26_all_pass_scores_100 if {
	rep := data.stig.apple_macos_26.main.compliance_report with data.stig.apple_macos_26.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_cisco_asa_firewall_one_open_of_1000_scores_99 if {
	rep := data.stig.cisco_asa_firewall.main.compliance_report with data.stig.cisco_asa_firewall.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_asa_firewall_one_open_of_200_scores_99 if {
	rep := data.stig.cisco_asa_firewall.main.compliance_report with data.stig.cisco_asa_firewall.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_asa_firewall_all_pass_scores_100 if {
	rep := data.stig.cisco_asa_firewall.main.compliance_report with data.stig.cisco_asa_firewall.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_cisco_asa_ips_one_open_of_1000_scores_99 if {
	rep := data.stig.cisco_asa_ips.main.compliance_report with data.stig.cisco_asa_ips.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_asa_ips_one_open_of_200_scores_99 if {
	rep := data.stig.cisco_asa_ips.main.compliance_report with data.stig.cisco_asa_ips.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_asa_ips_all_pass_scores_100 if {
	rep := data.stig.cisco_asa_ips.main.compliance_report with data.stig.cisco_asa_ips.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_cisco_asa_ndm_one_open_of_1000_scores_99 if {
	rep := data.stig.cisco_asa_ndm.main.compliance_report with data.stig.cisco_asa_ndm.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_asa_ndm_one_open_of_200_scores_99 if {
	rep := data.stig.cisco_asa_ndm.main.compliance_report with data.stig.cisco_asa_ndm.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_asa_ndm_all_pass_scores_100 if {
	rep := data.stig.cisco_asa_ndm.main.compliance_report with data.stig.cisco_asa_ndm.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_cisco_asa_vpn_one_open_of_1000_scores_99 if {
	rep := data.stig.cisco_asa_vpn.main.compliance_report with data.stig.cisco_asa_vpn.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_asa_vpn_one_open_of_200_scores_99 if {
	rep := data.stig.cisco_asa_vpn.main.compliance_report with data.stig.cisco_asa_vpn.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_asa_vpn_all_pass_scores_100 if {
	rep := data.stig.cisco_asa_vpn.main.compliance_report with data.stig.cisco_asa_vpn.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_cisco_ios_xe_router_one_open_of_1000_scores_99 if {
	rep := data.stig.cisco_ios_xe_router.main.compliance_report with data.stig.cisco_ios_xe_router.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_ios_xe_router_one_open_of_200_scores_99 if {
	rep := data.stig.cisco_ios_xe_router.main.compliance_report with data.stig.cisco_ios_xe_router.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_ios_xe_router_all_pass_scores_100 if {
	rep := data.stig.cisco_ios_xe_router.main.compliance_report with data.stig.cisco_ios_xe_router.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_cisco_nx_os_switch_l2s_one_open_of_1000_scores_99 if {
	rep := data.stig.cisco_nx_os_switch_l2s.main.compliance_report with data.stig.cisco_nx_os_switch_l2s.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_nx_os_switch_l2s_one_open_of_200_scores_99 if {
	rep := data.stig.cisco_nx_os_switch_l2s.main.compliance_report with data.stig.cisco_nx_os_switch_l2s.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_nx_os_switch_l2s_all_pass_scores_100 if {
	rep := data.stig.cisco_nx_os_switch_l2s.main.compliance_report with data.stig.cisco_nx_os_switch_l2s.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_cisco_nx_os_switch_ndm_one_open_of_1000_scores_99 if {
	rep := data.stig.cisco_nx_os_switch_ndm.main.compliance_report with data.stig.cisco_nx_os_switch_ndm.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_nx_os_switch_ndm_one_open_of_200_scores_99 if {
	rep := data.stig.cisco_nx_os_switch_ndm.main.compliance_report with data.stig.cisco_nx_os_switch_ndm.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_nx_os_switch_ndm_all_pass_scores_100 if {
	rep := data.stig.cisco_nx_os_switch_ndm.main.compliance_report with data.stig.cisco_nx_os_switch_ndm.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_cisco_nx_os_switch_rtr_one_open_of_1000_scores_99 if {
	rep := data.stig.cisco_nx_os_switch_rtr.main.compliance_report with data.stig.cisco_nx_os_switch_rtr.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_nx_os_switch_rtr_one_open_of_200_scores_99 if {
	rep := data.stig.cisco_nx_os_switch_rtr.main.compliance_report with data.stig.cisco_nx_os_switch_rtr.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_cisco_nx_os_switch_rtr_all_pass_scores_100 if {
	rep := data.stig.cisco_nx_os_switch_rtr.main.compliance_report with data.stig.cisco_nx_os_switch_rtr.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_f5_big_ip_tmos_alg_one_open_of_1000_scores_99 if {
	rep := data.stig.f5_big_ip_tmos_alg.main.compliance_report with data.stig.f5_big_ip_tmos_alg.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_f5_big_ip_tmos_alg_one_open_of_200_scores_99 if {
	rep := data.stig.f5_big_ip_tmos_alg.main.compliance_report with data.stig.f5_big_ip_tmos_alg.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_f5_big_ip_tmos_alg_all_pass_scores_100 if {
	rep := data.stig.f5_big_ip_tmos_alg.main.compliance_report with data.stig.f5_big_ip_tmos_alg.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_f5_big_ip_tmos_dns_one_open_of_1000_scores_99 if {
	rep := data.stig.f5_big_ip_tmos_dns.main.compliance_report with data.stig.f5_big_ip_tmos_dns.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_f5_big_ip_tmos_dns_one_open_of_200_scores_99 if {
	rep := data.stig.f5_big_ip_tmos_dns.main.compliance_report with data.stig.f5_big_ip_tmos_dns.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_f5_big_ip_tmos_dns_all_pass_scores_100 if {
	rep := data.stig.f5_big_ip_tmos_dns.main.compliance_report with data.stig.f5_big_ip_tmos_dns.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_f5_big_ip_tmos_fw_one_open_of_1000_scores_99 if {
	rep := data.stig.f5_big_ip_tmos_fw.main.compliance_report with data.stig.f5_big_ip_tmos_fw.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_f5_big_ip_tmos_fw_one_open_of_200_scores_99 if {
	rep := data.stig.f5_big_ip_tmos_fw.main.compliance_report with data.stig.f5_big_ip_tmos_fw.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_f5_big_ip_tmos_fw_all_pass_scores_100 if {
	rep := data.stig.f5_big_ip_tmos_fw.main.compliance_report with data.stig.f5_big_ip_tmos_fw.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_f5_big_ip_tmos_ndm_one_open_of_1000_scores_99 if {
	rep := data.stig.f5_big_ip_tmos_ndm.main.compliance_report with data.stig.f5_big_ip_tmos_ndm.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_f5_big_ip_tmos_ndm_one_open_of_200_scores_99 if {
	rep := data.stig.f5_big_ip_tmos_ndm.main.compliance_report with data.stig.f5_big_ip_tmos_ndm.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_f5_big_ip_tmos_ndm_all_pass_scores_100 if {
	rep := data.stig.f5_big_ip_tmos_ndm.main.compliance_report with data.stig.f5_big_ip_tmos_ndm.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_f5_big_ip_tmos_vpn_one_open_of_1000_scores_99 if {
	rep := data.stig.f5_big_ip_tmos_vpn.main.compliance_report with data.stig.f5_big_ip_tmos_vpn.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_f5_big_ip_tmos_vpn_one_open_of_200_scores_99 if {
	rep := data.stig.f5_big_ip_tmos_vpn.main.compliance_report with data.stig.f5_big_ip_tmos_vpn.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_f5_big_ip_tmos_vpn_all_pass_scores_100 if {
	rep := data.stig.f5_big_ip_tmos_vpn.main.compliance_report with data.stig.f5_big_ip_tmos_vpn.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_google_chrome_one_open_of_1000_scores_99 if {
	rep := data.stig.google_chrome.main.compliance_report with data.stig.google_chrome.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_google_chrome_one_open_of_200_scores_99 if {
	rep := data.stig.google_chrome.main.compliance_report with data.stig.google_chrome.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_google_chrome_all_pass_scores_100 if {
	rep := data.stig.google_chrome.main.compliance_report with data.stig.google_chrome.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_iis_10_server_one_open_of_1000_scores_99 if {
	rep := data.stig.iis_10_server.main.compliance_report with data.stig.iis_10_server.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_iis_10_server_one_open_of_200_scores_99 if {
	rep := data.stig.iis_10_server.main.compliance_report with data.stig.iis_10_server.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_iis_10_server_all_pass_scores_100 if {
	rep := data.stig.iis_10_server.main.compliance_report with data.stig.iis_10_server.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_iis_10_site_one_open_of_1000_scores_99 if {
	rep := data.stig.iis_10_site.main.compliance_report with data.stig.iis_10_site.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_iis_10_site_one_open_of_200_scores_99 if {
	rep := data.stig.iis_10_site.main.compliance_report with data.stig.iis_10_site.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_iis_10_site_all_pass_scores_100 if {
	rep := data.stig.iis_10_site.main.compliance_report with data.stig.iis_10_site.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_jboss_eap_6_3_one_open_of_1000_scores_99 if {
	rep := data.stig.jboss_eap_6_3.main.compliance_report with data.stig.jboss_eap_6_3.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_jboss_eap_6_3_one_open_of_200_scores_99 if {
	rep := data.stig.jboss_eap_6_3.main.compliance_report with data.stig.jboss_eap_6_3.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_jboss_eap_6_3_all_pass_scores_100 if {
	rep := data.stig.jboss_eap_6_3.main.compliance_report with data.stig.jboss_eap_6_3.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_juniper_ex_switches_l2s_one_open_of_1000_scores_99 if {
	rep := data.stig.juniper_ex_switches_l2s.main.compliance_report with data.stig.juniper_ex_switches_l2s.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_ex_switches_l2s_one_open_of_200_scores_99 if {
	rep := data.stig.juniper_ex_switches_l2s.main.compliance_report with data.stig.juniper_ex_switches_l2s.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_ex_switches_l2s_all_pass_scores_100 if {
	rep := data.stig.juniper_ex_switches_l2s.main.compliance_report with data.stig.juniper_ex_switches_l2s.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_juniper_ex_switches_ndm_one_open_of_1000_scores_99 if {
	rep := data.stig.juniper_ex_switches_ndm.main.compliance_report with data.stig.juniper_ex_switches_ndm.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_ex_switches_ndm_one_open_of_200_scores_99 if {
	rep := data.stig.juniper_ex_switches_ndm.main.compliance_report with data.stig.juniper_ex_switches_ndm.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_ex_switches_ndm_all_pass_scores_100 if {
	rep := data.stig.juniper_ex_switches_ndm.main.compliance_report with data.stig.juniper_ex_switches_ndm.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_juniper_ex_switches_rtr_one_open_of_1000_scores_99 if {
	rep := data.stig.juniper_ex_switches_rtr.main.compliance_report with data.stig.juniper_ex_switches_rtr.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_ex_switches_rtr_one_open_of_200_scores_99 if {
	rep := data.stig.juniper_ex_switches_rtr.main.compliance_report with data.stig.juniper_ex_switches_rtr.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_ex_switches_rtr_all_pass_scores_100 if {
	rep := data.stig.juniper_ex_switches_rtr.main.compliance_report with data.stig.juniper_ex_switches_rtr.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_juniper_router_ndm_one_open_of_1000_scores_99 if {
	rep := data.stig.juniper_router_ndm.main.compliance_report with data.stig.juniper_router_ndm.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_router_ndm_one_open_of_200_scores_99 if {
	rep := data.stig.juniper_router_ndm.main.compliance_report with data.stig.juniper_router_ndm.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_router_ndm_all_pass_scores_100 if {
	rep := data.stig.juniper_router_ndm.main.compliance_report with data.stig.juniper_router_ndm.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_juniper_router_rtr_one_open_of_1000_scores_99 if {
	rep := data.stig.juniper_router_rtr.main.compliance_report with data.stig.juniper_router_rtr.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_router_rtr_one_open_of_200_scores_99 if {
	rep := data.stig.juniper_router_rtr.main.compliance_report with data.stig.juniper_router_rtr.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_router_rtr_all_pass_scores_100 if {
	rep := data.stig.juniper_router_rtr.main.compliance_report with data.stig.juniper_router_rtr.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_juniper_srx_sg_alg_one_open_of_1000_scores_99 if {
	rep := data.stig.juniper_srx_sg_alg.main.compliance_report with data.stig.juniper_srx_sg_alg.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_srx_sg_alg_one_open_of_200_scores_99 if {
	rep := data.stig.juniper_srx_sg_alg.main.compliance_report with data.stig.juniper_srx_sg_alg.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_srx_sg_alg_all_pass_scores_100 if {
	rep := data.stig.juniper_srx_sg_alg.main.compliance_report with data.stig.juniper_srx_sg_alg.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_juniper_srx_sg_idps_one_open_of_1000_scores_99 if {
	rep := data.stig.juniper_srx_sg_idps.main.compliance_report with data.stig.juniper_srx_sg_idps.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_srx_sg_idps_one_open_of_200_scores_99 if {
	rep := data.stig.juniper_srx_sg_idps.main.compliance_report with data.stig.juniper_srx_sg_idps.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_srx_sg_idps_all_pass_scores_100 if {
	rep := data.stig.juniper_srx_sg_idps.main.compliance_report with data.stig.juniper_srx_sg_idps.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_juniper_srx_sg_ndm_one_open_of_1000_scores_99 if {
	rep := data.stig.juniper_srx_sg_ndm.main.compliance_report with data.stig.juniper_srx_sg_ndm.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_srx_sg_ndm_one_open_of_200_scores_99 if {
	rep := data.stig.juniper_srx_sg_ndm.main.compliance_report with data.stig.juniper_srx_sg_ndm.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_srx_sg_ndm_all_pass_scores_100 if {
	rep := data.stig.juniper_srx_sg_ndm.main.compliance_report with data.stig.juniper_srx_sg_ndm.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_juniper_srx_sg_vpn_one_open_of_1000_scores_99 if {
	rep := data.stig.juniper_srx_sg_vpn.main.compliance_report with data.stig.juniper_srx_sg_vpn.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_srx_sg_vpn_one_open_of_200_scores_99 if {
	rep := data.stig.juniper_srx_sg_vpn.main.compliance_report with data.stig.juniper_srx_sg_vpn.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_juniper_srx_sg_vpn_all_pass_scores_100 if {
	rep := data.stig.juniper_srx_sg_vpn.main.compliance_report with data.stig.juniper_srx_sg_vpn.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_kubernetes_one_open_of_1000_scores_99 if {
	rep := data.stig.kubernetes.main.compliance_report with data.stig.kubernetes.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_kubernetes_one_open_of_200_scores_99 if {
	rep := data.stig.kubernetes.main.compliance_report with data.stig.kubernetes.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_kubernetes_all_pass_scores_100 if {
	rep := data.stig.kubernetes.main.compliance_report with data.stig.kubernetes.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_mariadb_enterprise_10_one_open_of_1000_scores_99 if {
	rep := data.stig.mariadb_enterprise_10.main.compliance_report with data.stig.mariadb_enterprise_10.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_mariadb_enterprise_10_one_open_of_200_scores_99 if {
	rep := data.stig.mariadb_enterprise_10.main.compliance_report with data.stig.mariadb_enterprise_10.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_mariadb_enterprise_10_all_pass_scores_100 if {
	rep := data.stig.mariadb_enterprise_10.main.compliance_report with data.stig.mariadb_enterprise_10.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_microsoft_edge_one_open_of_1000_scores_99 if {
	rep := data.stig.microsoft_edge.main.compliance_report with data.stig.microsoft_edge.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_microsoft_edge_one_open_of_200_scores_99 if {
	rep := data.stig.microsoft_edge.main.compliance_report with data.stig.microsoft_edge.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_microsoft_edge_all_pass_scores_100 if {
	rep := data.stig.microsoft_edge.main.compliance_report with data.stig.microsoft_edge.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_mongodb_enterprise_7_one_open_of_1000_scores_99 if {
	rep := data.stig.mongodb_enterprise_7.main.compliance_report with data.stig.mongodb_enterprise_7.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_mongodb_enterprise_7_one_open_of_200_scores_99 if {
	rep := data.stig.mongodb_enterprise_7.main.compliance_report with data.stig.mongodb_enterprise_7.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_mongodb_enterprise_7_all_pass_scores_100 if {
	rep := data.stig.mongodb_enterprise_7.main.compliance_report with data.stig.mongodb_enterprise_7.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_ms_sql_2016_one_open_of_1000_scores_99 if {
	rep := data.stig.ms_sql_2016.main.compliance_report with data.stig.ms_sql_2016.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_ms_sql_2016_one_open_of_200_scores_99 if {
	rep := data.stig.ms_sql_2016.main.compliance_report with data.stig.ms_sql_2016.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_ms_sql_2016_all_pass_scores_100 if {
	rep := data.stig.ms_sql_2016.main.compliance_report with data.stig.ms_sql_2016.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_office_365_proplus_one_open_of_1000_scores_99 if {
	rep := data.stig.office_365_proplus.main.compliance_report with data.stig.office_365_proplus.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_office_365_proplus_one_open_of_200_scores_99 if {
	rep := data.stig.office_365_proplus.main.compliance_report with data.stig.office_365_proplus.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_office_365_proplus_all_pass_scores_100 if {
	rep := data.stig.office_365_proplus.main.compliance_report with data.stig.office_365_proplus.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_openshift_4_one_open_of_1000_scores_99 if {
	rep := data.stig.openshift_4.main.compliance_report with data.stig.openshift_4.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_openshift_4_one_open_of_200_scores_99 if {
	rep := data.stig.openshift_4.main.compliance_report with data.stig.openshift_4.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_openshift_4_all_pass_scores_100 if {
	rep := data.stig.openshift_4.main.compliance_report with data.stig.openshift_4.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_oracle_database_19c_one_open_of_1000_scores_99 if {
	rep := data.stig.oracle_database_19c.main.compliance_report with data.stig.oracle_database_19c.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_oracle_database_19c_one_open_of_200_scores_99 if {
	rep := data.stig.oracle_database_19c.main.compliance_report with data.stig.oracle_database_19c.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_oracle_database_19c_all_pass_scores_100 if {
	rep := data.stig.oracle_database_19c.main.compliance_report with data.stig.oracle_database_19c.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_oracle_linux_8_one_open_of_1000_scores_99 if {
	rep := data.stig.oracle_linux_8.main.compliance_report with data.stig.oracle_linux_8.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_oracle_linux_8_one_open_of_200_scores_99 if {
	rep := data.stig.oracle_linux_8.main.compliance_report with data.stig.oracle_linux_8.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_oracle_linux_8_all_pass_scores_100 if {
	rep := data.stig.oracle_linux_8.main.compliance_report with data.stig.oracle_linux_8.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_oracle_linux_9_one_open_of_1000_scores_99 if {
	rep := data.stig.oracle_linux_9.main.compliance_report with data.stig.oracle_linux_9.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_oracle_linux_9_one_open_of_200_scores_99 if {
	rep := data.stig.oracle_linux_9.main.compliance_report with data.stig.oracle_linux_9.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_oracle_linux_9_all_pass_scores_100 if {
	rep := data.stig.oracle_linux_9.main.compliance_report with data.stig.oracle_linux_9.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_oracle_mysql_8_one_open_of_1000_scores_99 if {
	rep := data.stig.oracle_mysql_8.main.compliance_report with data.stig.oracle_mysql_8.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_oracle_mysql_8_one_open_of_200_scores_99 if {
	rep := data.stig.oracle_mysql_8.main.compliance_report with data.stig.oracle_mysql_8.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_oracle_mysql_8_all_pass_scores_100 if {
	rep := data.stig.oracle_mysql_8.main.compliance_report with data.stig.oracle_mysql_8.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_postgresql_16_one_open_of_1000_scores_99 if {
	rep := data.stig.postgresql_16.main.compliance_report with data.stig.postgresql_16.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_postgresql_16_one_open_of_200_scores_99 if {
	rep := data.stig.postgresql_16.main.compliance_report with data.stig.postgresql_16.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_postgresql_16_all_pass_scores_100 if {
	rep := data.stig.postgresql_16.main.compliance_report with data.stig.postgresql_16.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_rhel_10_one_open_of_1000_scores_99 if {
	rep := data.stig.rhel_10.main.compliance_report with data.stig.rhel_10.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_rhel_10_one_open_of_200_scores_99 if {
	rep := data.stig.rhel_10.main.compliance_report with data.stig.rhel_10.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_rhel_10_all_pass_scores_100 if {
	rep := data.stig.rhel_10.main.compliance_report with data.stig.rhel_10.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_rhel_8_one_open_of_1000_scores_99 if {
	rep := data.stig.rhel_8.main.compliance_report with data.stig.rhel_8.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_rhel_8_one_open_of_200_scores_99 if {
	rep := data.stig.rhel_8.main.compliance_report with data.stig.rhel_8.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_rhel_8_all_pass_scores_100 if {
	rep := data.stig.rhel_8.main.compliance_report with data.stig.rhel_8.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_rhel_9_one_open_of_1000_scores_99 if {
	rep := data.stig.rhel_9.main.compliance_report with data.stig.rhel_9.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_rhel_9_one_open_of_200_scores_99 if {
	rep := data.stig.rhel_9.main.compliance_report with data.stig.rhel_9.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_rhel_9_all_pass_scores_100 if {
	rep := data.stig.rhel_9.main.compliance_report with data.stig.rhel_9.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_rke2_one_open_of_1000_scores_99 if {
	rep := data.stig.rke2.main.compliance_report with data.stig.rke2.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_rke2_one_open_of_200_scores_99 if {
	rep := data.stig.rke2.main.compliance_report with data.stig.rke2.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_rke2_all_pass_scores_100 if {
	rep := data.stig.rke2.main.compliance_report with data.stig.rke2.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_sles_15_one_open_of_1000_scores_99 if {
	rep := data.stig.sles_15.main.compliance_report with data.stig.sles_15.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_sles_15_one_open_of_200_scores_99 if {
	rep := data.stig.sles_15.main.compliance_report with data.stig.sles_15.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_sles_15_all_pass_scores_100 if {
	rep := data.stig.sles_15.main.compliance_report with data.stig.sles_15.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_ubuntu_22_04_one_open_of_1000_scores_99 if {
	rep := data.stig.ubuntu_22_04.main.compliance_report with data.stig.ubuntu_22_04.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_ubuntu_22_04_one_open_of_200_scores_99 if {
	rep := data.stig.ubuntu_22_04.main.compliance_report with data.stig.ubuntu_22_04.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_ubuntu_22_04_all_pass_scores_100 if {
	rep := data.stig.ubuntu_22_04.main.compliance_report with data.stig.ubuntu_22_04.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_ubuntu_24_04_one_open_of_1000_scores_99 if {
	rep := data.stig.ubuntu_24_04.main.compliance_report with data.stig.ubuntu_24_04.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_ubuntu_24_04_one_open_of_200_scores_99 if {
	rep := data.stig.ubuntu_24_04.main.compliance_report with data.stig.ubuntu_24_04.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_ubuntu_24_04_all_pass_scores_100 if {
	rep := data.stig.ubuntu_24_04.main.compliance_report with data.stig.ubuntu_24_04.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_vmware_vsphere_8_one_open_of_1000_scores_99 if {
	rep := data.stig.vmware_vsphere_8.main.compliance_report with data.stig.vmware_vsphere_8.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_vmware_vsphere_8_one_open_of_200_scores_99 if {
	rep := data.stig.vmware_vsphere_8.main.compliance_report with data.stig.vmware_vsphere_8.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_vmware_vsphere_8_all_pass_scores_100 if {
	rep := data.stig.vmware_vsphere_8.main.compliance_report with data.stig.vmware_vsphere_8.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_windows_11_one_open_of_1000_scores_99 if {
	rep := data.stig.windows_11.main.compliance_report with data.stig.windows_11.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_windows_11_one_open_of_200_scores_99 if {
	rep := data.stig.windows_11.main.compliance_report with data.stig.windows_11.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_windows_11_all_pass_scores_100 if {
	rep := data.stig.windows_11.main.compliance_report with data.stig.windows_11.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_windows_server_2016_one_open_of_1000_scores_99 if {
	rep := data.stig.windows_server_2016.main.compliance_report with data.stig.windows_server_2016.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_windows_server_2016_one_open_of_200_scores_99 if {
	rep := data.stig.windows_server_2016.main.compliance_report with data.stig.windows_server_2016.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_windows_server_2016_all_pass_scores_100 if {
	rep := data.stig.windows_server_2016.main.compliance_report with data.stig.windows_server_2016.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_windows_server_2019_one_open_of_1000_scores_99 if {
	rep := data.stig.windows_server_2019.main.compliance_report with data.stig.windows_server_2019.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_windows_server_2019_one_open_of_200_scores_99 if {
	rep := data.stig.windows_server_2019.main.compliance_report with data.stig.windows_server_2019.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_windows_server_2019_all_pass_scores_100 if {
	rep := data.stig.windows_server_2019.main.compliance_report with data.stig.windows_server_2019.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_windows_server_2022_one_open_of_1000_scores_99 if {
	rep := data.stig.windows_server_2022.main.compliance_report with data.stig.windows_server_2022.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_windows_server_2022_one_open_of_200_scores_99 if {
	rep := data.stig.windows_server_2022.main.compliance_report with data.stig.windows_server_2022.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_windows_server_2022_all_pass_scores_100 if {
	rep := data.stig.windows_server_2022.main.compliance_report with data.stig.windows_server_2022.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_windows_server_2025_one_open_of_1000_scores_99 if {
	rep := data.stig.windows_server_2025.main.compliance_report with data.stig.windows_server_2025.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_windows_server_2025_one_open_of_200_scores_99 if {
	rep := data.stig.windows_server_2025.main.compliance_report with data.stig.windows_server_2025.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_windows_server_2025_all_pass_scores_100 if {
	rep := data.stig.windows_server_2025.main.compliance_report with data.stig.windows_server_2025.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_windows_server_dns_one_open_of_1000_scores_99 if {
	rep := data.stig.windows_server_dns.main.compliance_report with data.stig.windows_server_dns.compliance_report as _one_open_of_1000 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_windows_server_dns_one_open_of_200_scores_99 if {
	rep := data.stig.windows_server_dns.main.compliance_report with data.stig.windows_server_dns.compliance_report as _one_open_of_200 with input as _facts
	rep.compliance_percentage == 99
	rep.compliant == false
}

test_windows_server_dns_all_pass_scores_100 if {
	rep := data.stig.windows_server_dns.main.compliance_report with data.stig.windows_server_dns.compliance_report as _all_pass_of_1000 with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == true
}

test_windows_server_2022_partial_all_pass_is_not_compliant if {
	rep := data.stig.windows_server_2022.main.compliance_report with data.stig.windows_server_2022.compliance_report as _all_pass_partial with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == false
}

test_rhel_8_partial_all_pass_is_not_compliant if {
	rep := data.stig.rhel_8.main.compliance_report with data.stig.rhel_8.compliance_report as _all_pass_partial with input as _facts
	rep.compliance_percentage == 100
	rep.compliant == false
}
