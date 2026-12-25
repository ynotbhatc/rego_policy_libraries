# METADATA
# title: "DISA STIG — F5 BIG-IP TMOS Firewall Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_f5_big_ip_tmos_fw
#   source: disa
#   domains: [network]
#   coverage:
#     checks: 14
#     cited: 14
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.f5_big_ip_tmos_fw.core

# DISA STIG — F5 BIG-IP TMOS Firewall Security Technical Implementation Guide
# V1R2 | Release: 2 Benchmark Date: 30 Sep 2026
# 14 rules — every rule in the catalog (3 CAT I): 7 machine-checked,
# 7 machine-checked plus an attestation, 0 attestation-only (DISA's check is a
# documentation review or human judgment); 0 carry DISA's Not Applicable clause.
# IDs/severities/titles verified against the DISA XCCDF on 2026-12-05
# (tools/stig_generators/gen_f5.py; regenerate, don't hand-edit).
# FAIL-CLOSED: a rule whose evidence is absent is Open with detail
# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until
# input.attest.<key> is true; Not_Applicable only on an explicit collected fact.
# Input contract:
#   One evaluation per BIG-IP device. Sources: f5networks.f5_modules.bigip_device_info (gather_subset as named),
#   iControl REST GET /mgmt/tm/<path> (ansible.builtin.uri) or `tmsh list <path> all-properties` (bigip_command);
#   tmsh property names in snake_case. Named collections are objects keyed by full object name.
#     bigip.sys.httpd {max_clients, auth_pam_idle_timeout, auth_pam_dashboard_timeout, auth_pam_validate_ip}  /sys/httpd
#     bigip.sys.global_settings {gui_security_banner, gui_security_banner_text, console_inactivity_timeout}
#                                                                          /sys/global-settings
#     bigip.sys.sshd {banner, banner_text, inactivity_timeout}             /sys/sshd
#     bigip.cli.global_settings.idle_timeout (minutes)                     /cli/global-settings
#     bigip.sys.daemon_log_settings.tmm {os_log_level, ssl_log_level}, .mcpd {audit, log_level}  /sys/daemon-log-settings
#     bigip.sys.db {log_ssl_level, liveinstall_checksig, password_difok}   /sys/db (key dots -> underscores)
#     bigip.sys.ntp {timezone, include_servers {server: {key, trustedkey}} parsed from `ntp include`,
#                    keys_file_ids [key ids in /etc/ntp/keys]}            /sys/ntp + ansible.builtin.slurp
#     bigip.sys.syslog.remote_servers {name: {host, remote_port}}          /sys/syslog
#     bigip.sys.version                                                    /cm/device version (bigip_device_info devices)
#     bigip.sys.ucs_archives {name: {created_epoch}}; collected_at_epoch   /sys/ucs; collection time (seconds)
#     bigip.sys.software_update.auto_check; bigip.sys.live_update {name: {installation}}  /sys/software/update, live-update
#     bigip.sys.log_config.hsl_destinations {name: {protocol, pool_name}}  /sys/log-config/destination/remote-high-speed-log
#     bigip.sys.log_publishers {name: {destinations []}}; bigip.sys.log_destinations {name: {type}}
#     bigip.auth.users {name: {...}}                                       /auth/user (bigip_device_info users)
#     bigip.auth.source.type; bigip.auth.radius.servers {name: {host}}; bigip.auth.tacacs {servers [], authentication};
#     bigip.auth.ldap.servers []; bigip.auth.cert_ldap {ocsp_response_max_age, ocsp_responder}  /auth/source, radius-server,
#                                                                          tacacs, ldap, cert-ldap
#     bigip.auth.password_policy {policy_enforcement, minimum_length, required_uppercase|lowercase|numeric|special,
#                                 max_login_failures, lockout_duration}   /auth/password-policy
#     bigip.device_certificate.issuer                                      openssl x509 of /config/httpd/conf/ssl.crt/server.crt
#     bigip.ltm.virtual_servers {name: {port, ip_protocol, asm_policy, client_ssl_profiles [], smtp_profile, ftp_profile,
#                                       protocol_inspection_profile}}     /ltm/virtual (bigip_device_info virtual-servers)
#     bigip.ltm.client_ssl_profiles {name: {options [], ciphers}}; smtp_profiles / ftp_profiles {name: {protocol_security}};
#     bigip.ltm.pools {name: {queue_on_connection_limit}}
#     bigip.apm.access_profiles {name: {type, max_sessions_per_user, max_in_progress_sessions_per_ip, inactivity_timeout,
#         restrict_to_single_client_ip, httponly_cookie, secure_cookie, persistent_cookie, uses_connectivity_resources,
#         log_settings [], agents [{type: message-box|logon-page|aaa|ocsp-auth|crldp|resource-assign|on-demand-cert-auth,
#         message, server_type, cert_type, fallback, expressions [{acls []}]}]}}  /apm/profile/access + the per-session
#         policy items (/apm/policy/policy-item, /apm/policy/agent/*), one entry per VPE agent
#     bigip.apm.log_settings {name: {access_system_logs, levels {item: level}}}; bigip.apm.network_access {name:
#         {split_tunneling}}; bigip.apm.connectivity_profiles {name: {windows_always_connected_mode,
#         windows_machine_tunnel_service}}
#     bigip.asm.policies {name: {enforcement_mode, http_protocol_compliance, attack_types {<DISA attack type>:
#         {signatures, blocking_enforced}}}}                               /asm/policies (+ signatures, blocking-settings)
#     bigip.afm.policies {name: {rules [{name, classification_policy}]}}; bigip.afm.active_policies {context:
#         {policy_type}}; bigip.afm.firewall_options {virtual_server_self_ip_context, global_context}  /security/firewall
#     bigip.security_log.global_network {log_acl_match_accept|drop|reject, classification_publisher,
#         dos_publishers {dos type: publisher}}                            /security/log/profile/global-network
#     bigip.dos.device_protection {family: {dynamic_signatures, vectors {name: {state}}}}  /security/dos/device-config
#     bigip.net.vlans {name: {auto_lasthop, source_checking}}              /net/vlan
#     bigip.dns.listeners {name: {profile}}; bigip.dns.profiles {name: {use_local_bind, enable_cache, enable_dnssec}};
#     bigip.dns.dnssec_keys {name: {key_type ksk|zsk, algorithm, signature_validity_period (seconds)}};
#     bigip.dns.dnssec_zones {name: {zone_signing_keys [], key_signing_keys []}}; bigip.dns.nameservers {name: {tsig_key}};
#     bigip.dns.zones {name: {transfer_clients [], server_tsig_key}}; bigip.dns.zonerunner_zones [];
#     bigip.dns.root_hints_ns [NS names in /var/named/config/namedb/db.external.named.root]  /ltm/dns, /gtm
#     bigip.ipsec.ike_peers {name: {version [], phase1_encrypt_algorithm, phase1_hash_algorithm,
#         phase1_perfect_forward_secrecy, prf, lifetime (minutes)}}; bigip.ipsec.policies {name: {protocol,
#         ike_phase2_encrypt_algorithm, ike_phase2_auth_algorithm, ike_phase2_perfect_forward_secrecy,
#         ike_phase2_lifetime (minutes)}}; bigip.ipsec.manual_security_associations {}  /net/ipsec
#     collection_status.{virtual_servers, apm_access_profiles, zonerunner_zones, manual_security_associations} == "ok"
#         when the query ran (an empty result then means none)
#     site.* (declared site knowledge, Open when absent): roles {user_access_control, remote_access, tls_intermediary,
#         content_filtering, pki_user_auth, smtp_proxy, ftp_proxy, http_proxy, authoritative_dns, dns_recursion} (false =
#         DISA's Not Applicable clause), supported_tmos_versions, approved_ca_issuers, approved_ocsp_responders,
#         ppsm_approved_ports, remote_access_virtual_servers, smtp_/ftp_/http_virtual_servers, vpn_terminated_on_bigip,
#         vpn_access_profiles, internal_vlans, dos_families, authoritative_listeners, zone_transfer_from_non_bigip,
#         approved_zone_transfer_clients, custom_root_hints, persistent_cookie_required_profiles, and the
#         organization-defined values *_odv / backup_interval_days
#     attest.<key>                                                         named attestations (see each rule)

import rego.v1

# ── shared helpers ─────────────────────────────────────────────────────────────────────────────
# evidence present: the value exists at the path (an explicit null counts as not collected)
_collected(path) if object.get(input, path, null) != null

_nonempty(s) if {
	is_string(s)
	trim_space(s) != ""
}

# a number, or a string that is exactly a decimal number; anything else is undefined (fails the check)
_num(x) := x if is_number(x)

_num(x) := to_number(trim_space(x)) if {
	is_string(x)
	regex.match(`^\s*-?[0-9]+(\.[0-9]+)?\s*$`, x)
}

# whitespace-normalised text (banner comparison: line breaks and runs of blanks are equivalent)
_ws(s) := concat(" ", regex.split(`\s+`, trim_space(s))) if is_string(s)

_names_or_none(xs) := "none named" if count(xs) == 0

_names_or_none(xs) := concat(", ", sort(xs)) if count(xs) > 0

# a named collection that must contain at least one object
_objmap(c) if {
	is_object(c)
	count(c) > 0
}

# the collector reports that the query behind <name> ran to completion (an empty result then means "none")
_ran(name) if input.collection_status[name] == "ok"

# version v is release s or a maintenance release of it ("17.1.1.3" is in "17.1")
_ver_in(v, s) if v == s

_ver_in(v, s) if startswith(v, concat("", [s, "."]))

# tmsh/REST flags arrive as booleans or as "true"/"enabled"/"on"/"yes" (and the opposites)
_on(x) if x == true

_on(x) if x in {"true", "enabled", "enable", "on", "yes"}

_off(x) if x == false

_off(x) if x in {"false", "disabled", "disable", "off", "no"}

# declared scope list: an array of names with at least one entry
_scope(l) if {
	is_array(l)
	count(l) > 0
}

# F5BI-FW-300001 | V-266254 | CAT II | machine+attestation
missing_r_f5bi_fw_300001 := [concat(".", p) | some p in [["site", "vpn_terminated_on_bigip"]]; not _collected(p)]

default r_f5bi_fw_300001 := false

_ok_r_f5bi_fw_300001_leg3(o) if {
	some a in o.agents
	a.type == "resource-assign"
	some e in a.expressions
	count(e.acls) > 0
}

r_f5bi_fw_300001 if {
	count(missing_r_f5bi_fw_300001) == 0
	input.site.vpn_terminated_on_bigip == true
	_scope(input.site.vpn_access_profiles)
	every n in input.site.vpn_access_profiles {
		_ok_r_f5bi_fw_300001_leg3(object.get(input.bigip.apm.access_profiles, n, null))
	}
}

r_f5bi_fw_300001 if {
	count(missing_r_f5bi_fw_300001) == 0
	input.site.vpn_terminated_on_bigip == false
	_objmap(input.bigip.afm.policies)
	some p in input.bigip.afm.policies
	count(p.rules) > 0
	input.attest.afm_rules_monitor_remote_access_traffic == true
}

default detail_r_f5bi_fw_300001 := ""

detail_r_f5bi_fw_300001 := "F5BI-FW-300001: Not_a_Finding" if r_f5bi_fw_300001

detail_r_f5bi_fw_300001 := msg if {
	not r_f5bi_fw_300001
	count(missing_r_f5bi_fw_300001) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-FW-300001", concat(", ", missing_r_f5bi_fw_300001)])
}

detail_r_f5bi_fw_300001 := msg if {
	not r_f5bi_fw_300001
	count(missing_r_f5bi_fw_300001) == 0
	bad := [n | some n in input.site.vpn_access_profiles; not _ok_r_f5bi_fw_300001_leg3(object.get(input.bigip.apm.access_profiles, n, null))]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-FW-300001", "VPN terminated on the BIG-IP (input.site.vpn_terminated_on_bigip true): every VPN access profile in input.site.vpn_access_profiles assigns an Access Control List in an Advanced Resource Assign agent; otherwise: Network Firewall policy rules exist and input.attest.afm_rules_monitor_remote_access_traffic", _names_or_none(bad)])
}

finding_r_f5bi_fw_300001 := {
	"vuln_id": "V-266254",
	"stig_id": "F5BI-FW-300001",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance that filters traffic from the VPN access points must be configured with organization-defined filtering rules that apply to the monitoring of remote access traffic.",
	"check_type": "machine+attestation",
	"status": status_r_f5bi_fw_300001,
	"detail": detail_r_f5bi_fw_300001,
}

default status_r_f5bi_fw_300001 := "Open"

status_r_f5bi_fw_300001 := "Not_a_Finding" if r_f5bi_fw_300001

# F5BI-FW-300002 | V-266255 | CAT I | machine+attestation
missing_r_f5bi_fw_300002 := [concat(".", p) | some p in [["bigip", "afm", "policies"]]; not _collected(p)]

default r_f5bi_fw_300002 := false

r_f5bi_fw_300002 if {
	count(missing_r_f5bi_fw_300002) == 0
	_objmap(input.bigip.afm.policies)
	every p in input.bigip.afm.policies {
		is_array(p.rules)
		count(p.rules) > 0
	}
	input.attest.afm_rules_filter_on_packet_headers_and_attributes == true
}

default detail_r_f5bi_fw_300002 := ""

detail_r_f5bi_fw_300002 := "F5BI-FW-300002: Not_a_Finding" if r_f5bi_fw_300002

detail_r_f5bi_fw_300002 := msg if {
	not r_f5bi_fw_300002
	count(missing_r_f5bi_fw_300002) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-FW-300002", concat(", ", missing_r_f5bi_fw_300002)])
}

detail_r_f5bi_fw_300002 := "F5BI-FW-300002: check failed — Network Firewall policies exist and every policy has rules; input.attest.afm_rules_filter_on_packet_headers_and_attributes must be true (policy rules use source/destination addresses and ports to stop unauthorized traffic between networks with different security policies)" if {
	not r_f5bi_fw_300002
	count(missing_r_f5bi_fw_300002) == 0
}

finding_r_f5bi_fw_300002 := {
	"vuln_id": "V-266255",
	"stig_id": "F5BI-FW-300002",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must be configured to use filters that use packet headers and packet attributes, including source and destination IP addresses and ports, to prevent the flow of unauthorized or suspicious traffic ",
	"check_type": "machine+attestation",
	"status": status_r_f5bi_fw_300002,
	"detail": detail_r_f5bi_fw_300002,
}

default status_r_f5bi_fw_300002 := "Open"

status_r_f5bi_fw_300002 := "Not_a_Finding" if r_f5bi_fw_300002

# F5BI-FW-300005 | V-289261 | CAT II | machine
missing_r_f5bi_fw_300005 := [concat(".", p) | some p in [["bigip", "security_log", "global_network", "log_acl_match_accept"], ["bigip", "security_log", "global_network", "log_acl_match_drop"], ["bigip", "security_log", "global_network", "log_acl_match_reject"]]; not _collected(p)]

default r_f5bi_fw_300005 := false

r_f5bi_fw_300005 if {
	count(missing_r_f5bi_fw_300005) == 0
	input.bigip.security_log.global_network.log_acl_match_accept == "enabled"
	input.bigip.security_log.global_network.log_acl_match_drop == "enabled"
	input.bigip.security_log.global_network.log_acl_match_reject == "enabled"
}

default detail_r_f5bi_fw_300005 := ""

detail_r_f5bi_fw_300005 := "F5BI-FW-300005: Not_a_Finding" if r_f5bi_fw_300005

detail_r_f5bi_fw_300005 := msg if {
	not r_f5bi_fw_300005
	count(missing_r_f5bi_fw_300005) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-FW-300005", concat(", ", missing_r_f5bi_fw_300005)])
}

detail_r_f5bi_fw_300005 := "F5BI-FW-300005: check failed — global-network log profile: log-acl-match-accept, -drop and -reject enabled" if {
	not r_f5bi_fw_300005
	count(missing_r_f5bi_fw_300005) == 0
}

finding_r_f5bi_fw_300005 := {
	"vuln_id": "V-289261",
	"stig_id": "F5BI-FW-300005",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must generate traffic log entries containing information to establish the details of the event, including success or failure of the application of the firewall rule.",
	"check_type": "machine",
	"status": status_r_f5bi_fw_300005,
	"detail": detail_r_f5bi_fw_300005,
}

default status_r_f5bi_fw_300005 := "Open"

status_r_f5bi_fw_300005 := "Not_a_Finding" if r_f5bi_fw_300005

# F5BI-FW-300012 | V-266257 | CAT III | machine
missing_r_f5bi_fw_300012 := [concat(".", p) | some p in [["bigip", "sys", "log_config", "hsl_destinations"], ["bigip", "ltm", "pools"]]; not _collected(p)]

default r_f5bi_fw_300012 := false

_ok_r_f5bi_fw_300012(o) if {
	_on(o.queue_on_connection_limit)
}

r_f5bi_fw_300012 if {
	count(missing_r_f5bi_fw_300012) == 0
	_objmap(input.bigip.sys.log_config.hsl_destinations)
	every d in input.bigip.sys.log_config.hsl_destinations {
		_ok_r_f5bi_fw_300012(object.get(input.bigip.ltm.pools, d.pool_name, null))
	}
}

default detail_r_f5bi_fw_300012 := ""

detail_r_f5bi_fw_300012 := "F5BI-FW-300012: Not_a_Finding" if r_f5bi_fw_300012

detail_r_f5bi_fw_300012 := msg if {
	not r_f5bi_fw_300012
	count(missing_r_f5bi_fw_300012) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-FW-300012", concat(", ", missing_r_f5bi_fw_300012)])
}

detail_r_f5bi_fw_300012 := msg if {
	not r_f5bi_fw_300012
	count(missing_r_f5bi_fw_300012) == 0
	bad := [d.pool_name | some d in input.bigip.sys.log_config.hsl_destinations; not _ok_r_f5bi_fw_300012(object.get(input.bigip.ltm.pools, d.pool_name, null))]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-FW-300012", "every remote high-speed logging pool (the pool of each remote-high-speed-log destination) has queue-on-connection-limit (Enable Request Queueing) enabled", _names_or_none(bad)])
}

finding_r_f5bi_fw_300012 := {
	"vuln_id": "V-266257",
	"stig_id": "F5BI-FW-300012",
	"severity": "CAT III",
	"rule_title": "In the event that communication with the central audit server is lost, the F5 BIG-IP appliance must continue to queue traffic log records locally.",
	"check_type": "machine",
	"status": status_r_f5bi_fw_300012,
	"detail": detail_r_f5bi_fw_300012,
}

default status_r_f5bi_fw_300012 := "Open"

status_r_f5bi_fw_300012 := "Not_a_Finding" if r_f5bi_fw_300012

# F5BI-FW-300013 | V-266258 | CAT II | machine
missing_r_f5bi_fw_300013 := [concat(".", p) | some p in [["bigip", "sys", "log_config", "hsl_destinations"]]; not _collected(p)]

default r_f5bi_fw_300013 := false

_ok_r_f5bi_fw_300013(o) if {
	o.protocol == "tcp"
}

r_f5bi_fw_300013 if {
	count(missing_r_f5bi_fw_300013) == 0
	_objmap(input.bigip.sys.log_config.hsl_destinations)
	every o in input.bigip.sys.log_config.hsl_destinations {
		_ok_r_f5bi_fw_300013(o)
	}
}

default detail_r_f5bi_fw_300013 := ""

detail_r_f5bi_fw_300013 := "F5BI-FW-300013: Not_a_Finding" if r_f5bi_fw_300013

detail_r_f5bi_fw_300013 := msg if {
	not r_f5bi_fw_300013
	count(missing_r_f5bi_fw_300013) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-FW-300013", concat(", ", missing_r_f5bi_fw_300013)])
}

detail_r_f5bi_fw_300013 := msg if {
	not r_f5bi_fw_300013
	count(missing_r_f5bi_fw_300013) == 0
	bad := [n | some n, o in input.bigip.sys.log_config.hsl_destinations; not _ok_r_f5bi_fw_300013(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-FW-300013", "every remote-high-speed-log destination: protocol tcp (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_fw_300013 := {
	"vuln_id": "V-266258",
	"stig_id": "F5BI-FW-300013",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured to use TCP when sending log records to the central audit server.",
	"check_type": "machine",
	"status": status_r_f5bi_fw_300013,
	"detail": detail_r_f5bi_fw_300013,
}

default status_r_f5bi_fw_300013 := "Open"

status_r_f5bi_fw_300013 := "Not_a_Finding" if r_f5bi_fw_300013

# F5BI-FW-300015 | V-266259 | CAT II | machine
missing_r_f5bi_fw_300015 := [concat(".", p) | some p in [["site", "internal_vlans"], ["bigip", "net", "vlans"]]; not _collected(p)]

default r_f5bi_fw_300015 := false

_ok_r_f5bi_fw_300015(o) if {
	o.auto_lasthop == "disabled"
	o.source_checking == "enabled"
}

r_f5bi_fw_300015 if {
	count(missing_r_f5bi_fw_300015) == 0
	_scope(input.site.internal_vlans)
	every n in input.site.internal_vlans {
		_ok_r_f5bi_fw_300015(object.get(input.bigip.net.vlans, n, null))
	}
}

default detail_r_f5bi_fw_300015 := ""

detail_r_f5bi_fw_300015 := "F5BI-FW-300015: Not_a_Finding" if r_f5bi_fw_300015

detail_r_f5bi_fw_300015 := msg if {
	not r_f5bi_fw_300015
	count(missing_r_f5bi_fw_300015) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-FW-300015", concat(", ", missing_r_f5bi_fw_300015)])
}

detail_r_f5bi_fw_300015 := msg if {
	not r_f5bi_fw_300015
	count(missing_r_f5bi_fw_300015) == 0
	bad := [n | some n in input.site.internal_vlans; not _ok_r_f5bi_fw_300015(object.get(input.bigip.net.vlans, n, null))]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-FW-300015", "internal VLAN: auto-lasthop disabled and source-checking enabled (every object named in site.internal_vlans; an empty scope fails)", _names_or_none(bad)])
}

finding_r_f5bi_fw_300015 := {
	"vuln_id": "V-266259",
	"stig_id": "F5BI-FW-300015",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured to restrict itself from accepting outbound packets that contain an illegitimate address in the source address field via an egress filter or by enabling Unicast Reverse Path Forw",
	"check_type": "machine",
	"status": status_r_f5bi_fw_300015,
	"detail": detail_r_f5bi_fw_300015,
}

default status_r_f5bi_fw_300015 := "Open"

status_r_f5bi_fw_300015 := "Not_a_Finding" if r_f5bi_fw_300015

# F5BI-FW-300017 | V-266260 | CAT I | machine
missing_r_f5bi_fw_300017 := [concat(".", p) | some p in [["site", "dos_families"], ["bigip", "dos", "device_protection"]]; not _collected(p)]

default r_f5bi_fw_300017 := false

_ok_r_f5bi_fw_300017(o) if {
	_objmap(o.vectors)
	every v in o.vectors {
		v.state == "mitigate"
	}
}

r_f5bi_fw_300017 if {
	count(missing_r_f5bi_fw_300017) == 0
	_scope(input.site.dos_families)
	every n in input.site.dos_families {
		_ok_r_f5bi_fw_300017(object.get(input.bigip.dos.device_protection, n, null))
	}
}

default detail_r_f5bi_fw_300017 := ""

detail_r_f5bi_fw_300017 := "F5BI-FW-300017: Not_a_Finding" if r_f5bi_fw_300017

detail_r_f5bi_fw_300017 := msg if {
	not r_f5bi_fw_300017
	count(missing_r_f5bi_fw_300017) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-FW-300017", concat(", ", missing_r_f5bi_fw_300017)])
}

detail_r_f5bi_fw_300017 := msg if {
	not r_f5bi_fw_300017
	count(missing_r_f5bi_fw_300017) == 0
	bad := [n | some n in input.site.dos_families; not _ok_r_f5bi_fw_300017(object.get(input.bigip.dos.device_protection, n, null))]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-FW-300017", "DoS Device Protection: every signature (vector) of each applicable family (input.site.dos_families: Network, DNS, SIP as handled) must have state mitigate (every object named in site.dos_families; an empty scope fails)", _names_or_none(bad)])
}

finding_r_f5bi_fw_300017 := {
	"vuln_id": "V-266260",
	"stig_id": "F5BI-FW-300017",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must employ filters that prevent or limit the effects of all types of commonly known denial-of-service (DoS) attacks, including flooding, packet sweeps, and unauthorized port scanning.",
	"check_type": "machine",
	"status": status_r_f5bi_fw_300017,
	"detail": detail_r_f5bi_fw_300017,
}

default status_r_f5bi_fw_300017 := "Open"

status_r_f5bi_fw_300017 := "Not_a_Finding" if r_f5bi_fw_300017

# F5BI-FW-300020 | V-266261 | CAT I | machine
missing_r_f5bi_fw_300020 := [concat(".", p) | some p in [["bigip", "afm", "firewall_options", "virtual_server_self_ip_context"], ["bigip", "afm", "firewall_options", "global_context"]]; not _collected(p)]

default r_f5bi_fw_300020 := false

r_f5bi_fw_300020 if {
	count(missing_r_f5bi_fw_300020) == 0
	input.bigip.afm.firewall_options.virtual_server_self_ip_context in {"drop", "reject"}
	input.bigip.afm.firewall_options.global_context in {"drop", "reject"}
}

default detail_r_f5bi_fw_300020 := ""

detail_r_f5bi_fw_300020 := "F5BI-FW-300020: Not_a_Finding" if r_f5bi_fw_300020

detail_r_f5bi_fw_300020 := msg if {
	not r_f5bi_fw_300020
	count(missing_r_f5bi_fw_300020) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-FW-300020", concat(", ", missing_r_f5bi_fw_300020)])
}

detail_r_f5bi_fw_300020 := "F5BI-FW-300020: check failed — Firewall Options: Virtual Server & Self IP Contexts and Global Context default action Drop or Reject" if {
	not r_f5bi_fw_300020
	count(missing_r_f5bi_fw_300020) == 0
}

finding_r_f5bi_fw_300020 := {
	"vuln_id": "V-266261",
	"stig_id": "F5BI-FW-300020",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must deny network communications traffic by default and allow network communications traffic by exception (i.e., deny all, permit by exception).",
	"check_type": "machine",
	"status": status_r_f5bi_fw_300020,
	"detail": detail_r_f5bi_fw_300020,
}

default status_r_f5bi_fw_300020 := "Open"

status_r_f5bi_fw_300020 := "Not_a_Finding" if r_f5bi_fw_300020

# F5BI-FW-300021 | V-266262 | CAT III | machine
missing_r_f5bi_fw_300021 := [concat(".", p) | some p in [["bigip", "security_log", "global_network", "dos_publishers"], ["bigip", "sys", "log_publishers"], ["bigip", "sys", "log_destinations"]]; not _collected(p)]

default r_f5bi_fw_300021 := false

_ok_r_f5bi_fw_300021(o) if {
	pub := input.bigip.sys.log_publishers[o]
	some d in pub.destinations
	input.bigip.sys.log_destinations[d].type in {"remote-high-speed-log", "remote-syslog", "splunk", "arcsight", "ipfix"}
}

r_f5bi_fw_300021 if {
	count(missing_r_f5bi_fw_300021) == 0
	_objmap(input.bigip.security_log.global_network.dos_publishers)
	every p in input.bigip.security_log.global_network.dos_publishers {
		_ok_r_f5bi_fw_300021(p)
	}
}

default detail_r_f5bi_fw_300021 := ""

detail_r_f5bi_fw_300021 := "F5BI-FW-300021: Not_a_Finding" if r_f5bi_fw_300021

detail_r_f5bi_fw_300021 := msg if {
	not r_f5bi_fw_300021
	count(missing_r_f5bi_fw_300021) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-FW-300021", concat(", ", missing_r_f5bi_fw_300021)])
}

detail_r_f5bi_fw_300021 := msg if {
	not r_f5bi_fw_300021
	count(missing_r_f5bi_fw_300021) == 0
	bad := [t | some t, p in input.bigip.security_log.global_network.dos_publishers; not _ok_r_f5bi_fw_300021(p)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-FW-300021", "every DoS type in the global-network log profile publishes to a publisher with a remote log destination (remote-high-speed-log, remote-syslog, splunk, arcsight, ipfix)", _names_or_none(bad)])
}

finding_r_f5bi_fw_300021 := {
	"vuln_id": "V-266262",
	"stig_id": "F5BI-FW-300021",
	"severity": "CAT III",
	"rule_title": "The F5 BIG-IP appliance must generate an alert that can be forwarded to, at a minimum, the information system security officer (ISSO) and information system security manager (ISSM) when denial-of-service (DoS) incidents ",
	"check_type": "machine",
	"status": status_r_f5bi_fw_300021,
	"detail": detail_r_f5bi_fw_300021,
}

default status_r_f5bi_fw_300021 := "Open"

status_r_f5bi_fw_300021 := "Not_a_Finding" if r_f5bi_fw_300021

# F5BI-FW-300028 | V-266263 | CAT II | machine+attestation
missing_r_f5bi_fw_300028 := [concat(".", p) | some p in [["bigip", "afm", "policies"]]; not _collected(p)]

default r_f5bi_fw_300028 := false

r_f5bi_fw_300028 if {
	count(missing_r_f5bi_fw_300028) == 0
	_objmap(input.bigip.afm.policies)
	every p in input.bigip.afm.policies {
		is_array(p.rules)
		count(p.rules) > 0
	}
	input.attest.afm_rules_inspect_application_layer == true
}

default detail_r_f5bi_fw_300028 := ""

detail_r_f5bi_fw_300028 := "F5BI-FW-300028: Not_a_Finding" if r_f5bi_fw_300028

detail_r_f5bi_fw_300028 := msg if {
	not r_f5bi_fw_300028
	count(missing_r_f5bi_fw_300028) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-FW-300028", concat(", ", missing_r_f5bi_fw_300028)])
}

detail_r_f5bi_fw_300028 := "F5BI-FW-300028: check failed — Network Firewall policies exist and every policy has rules; input.attest.afm_rules_inspect_application_layer must be true (policy rules inspect all inbound and outbound traffic at the application layer)" if {
	not r_f5bi_fw_300028
	count(missing_r_f5bi_fw_300028) == 0
}

finding_r_f5bi_fw_300028 := {
	"vuln_id": "V-266263",
	"stig_id": "F5BI-FW-300028",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured to inspect all inbound and outbound traffic at the application layer.",
	"check_type": "machine+attestation",
	"status": status_r_f5bi_fw_300028,
	"detail": detail_r_f5bi_fw_300028,
}

default status_r_f5bi_fw_300028 := "Open"

status_r_f5bi_fw_300028 := "Not_a_Finding" if r_f5bi_fw_300028

# F5BI-FW-300029 | V-266264 | CAT II | machine+attestation
missing_r_f5bi_fw_300029 := [concat(".", p) | some p in [["bigip", "afm", "policies"]]; not _collected(p)]

default r_f5bi_fw_300029 := false

r_f5bi_fw_300029 if {
	count(missing_r_f5bi_fw_300029) == 0
	_objmap(input.bigip.afm.policies)
	every p in input.bigip.afm.policies {
		is_array(p.rules)
		count(p.rules) > 0
	}
	input.attest.afm_rules_filter_inbound_on_all_external_interfaces == true
}

default detail_r_f5bi_fw_300029 := ""

detail_r_f5bi_fw_300029 := "F5BI-FW-300029: Not_a_Finding" if r_f5bi_fw_300029

detail_r_f5bi_fw_300029 := msg if {
	not r_f5bi_fw_300029
	count(missing_r_f5bi_fw_300029) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-FW-300029", concat(", ", missing_r_f5bi_fw_300029)])
}

detail_r_f5bi_fw_300029 := "F5BI-FW-300029: check failed — Network Firewall policies exist and every policy has rules; input.attest.afm_rules_filter_inbound_on_all_external_interfaces must be true (policy rules filter inbound traffic on every active external interface)" if {
	not r_f5bi_fw_300029
	count(missing_r_f5bi_fw_300029) == 0
}

finding_r_f5bi_fw_300029 := {
	"vuln_id": "V-266264",
	"stig_id": "F5BI-FW-300029",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured to filter inbound traffic on all external interfaces.",
	"check_type": "machine+attestation",
	"status": status_r_f5bi_fw_300029,
	"detail": detail_r_f5bi_fw_300029,
}

default status_r_f5bi_fw_300029 := "Open"

status_r_f5bi_fw_300029 := "Not_a_Finding" if r_f5bi_fw_300029

# F5BI-FW-300030 | V-266265 | CAT II | machine+attestation
missing_r_f5bi_fw_300030 := [concat(".", p) | some p in [["bigip", "afm", "policies"]]; not _collected(p)]

default r_f5bi_fw_300030 := false

r_f5bi_fw_300030 if {
	count(missing_r_f5bi_fw_300030) == 0
	_objmap(input.bigip.afm.policies)
	every p in input.bigip.afm.policies {
		is_array(p.rules)
		count(p.rules) > 0
	}
	input.attest.afm_rules_filter_outbound_on_all_internal_interfaces == true
}

default detail_r_f5bi_fw_300030 := ""

detail_r_f5bi_fw_300030 := "F5BI-FW-300030: Not_a_Finding" if r_f5bi_fw_300030

detail_r_f5bi_fw_300030 := msg if {
	not r_f5bi_fw_300030
	count(missing_r_f5bi_fw_300030) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-FW-300030", concat(", ", missing_r_f5bi_fw_300030)])
}

detail_r_f5bi_fw_300030 := "F5BI-FW-300030: check failed — Network Firewall policies exist and every policy has rules; input.attest.afm_rules_filter_outbound_on_all_internal_interfaces must be true (policy rules filter outbound traffic on every internal interface)" if {
	not r_f5bi_fw_300030
	count(missing_r_f5bi_fw_300030) == 0
}

finding_r_f5bi_fw_300030 := {
	"vuln_id": "V-266265",
	"stig_id": "F5BI-FW-300030",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured to filter outbound traffic on all internal interfaces.",
	"check_type": "machine+attestation",
	"status": status_r_f5bi_fw_300030,
	"detail": detail_r_f5bi_fw_300030,
}

default status_r_f5bi_fw_300030 := "Open"

status_r_f5bi_fw_300030 := "Not_a_Finding" if r_f5bi_fw_300030

# F5BI-FW-300031 | V-266266 | CAT II | machine+attestation
missing_r_f5bi_fw_300031 := [concat(".", p) | some p in [["bigip", "afm", "policies"]]; not _collected(p)]

default r_f5bi_fw_300031 := false

r_f5bi_fw_300031 if {
	count(missing_r_f5bi_fw_300031) == 0
	_objmap(input.bigip.afm.policies)
	every p in input.bigip.afm.policies {
		is_array(p.rules)
		count(p.rules) > 0
	}
	input.attest.afm_rules_block_outbound_management_traffic == true
}

default detail_r_f5bi_fw_300031 := ""

detail_r_f5bi_fw_300031 := "F5BI-FW-300031: Not_a_Finding" if r_f5bi_fw_300031

detail_r_f5bi_fw_300031 := msg if {
	not r_f5bi_fw_300031
	count(missing_r_f5bi_fw_300031) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-FW-300031", concat(", ", missing_r_f5bi_fw_300031)])
}

detail_r_f5bi_fw_300031 := "F5BI-FW-300031: check failed — Network Firewall policies exist and every policy has rules; input.attest.afm_rules_block_outbound_management_traffic must be true (policy rules block all outbound management traffic)" if {
	not r_f5bi_fw_300031
	count(missing_r_f5bi_fw_300031) == 0
}

finding_r_f5bi_fw_300031 := {
	"vuln_id": "V-266266",
	"stig_id": "F5BI-FW-300031",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured to block all outbound management traffic.",
	"check_type": "machine+attestation",
	"status": status_r_f5bi_fw_300031,
	"detail": detail_r_f5bi_fw_300031,
}

default status_r_f5bi_fw_300031 := "Open"

status_r_f5bi_fw_300031 := "Not_a_Finding" if r_f5bi_fw_300031

# F5BI-FW-300033 | V-266267 | CAT II | machine+attestation
missing_r_f5bi_fw_300033 := [concat(".", p) | some p in [["bigip", "afm", "policies"]]; not _collected(p)]

default r_f5bi_fw_300033 := false

r_f5bi_fw_300033 if {
	count(missing_r_f5bi_fw_300033) == 0
	_objmap(input.bigip.afm.policies)
	every p in input.bigip.afm.policies {
		is_array(p.rules)
		count(p.rules) > 0
	}
	input.attest.afm_inbound_rules_match_ppsm_cal == true
}

default detail_r_f5bi_fw_300033 := ""

detail_r_f5bi_fw_300033 := "F5BI-FW-300033: Not_a_Finding" if r_f5bi_fw_300033

detail_r_f5bi_fw_300033 := msg if {
	not r_f5bi_fw_300033
	count(missing_r_f5bi_fw_300033) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-FW-300033", concat(", ", missing_r_f5bi_fw_300033)])
}

detail_r_f5bi_fw_300033 := "F5BI-FW-300033: check failed — Network Firewall policies exist and every policy has rules; input.attest.afm_inbound_rules_match_ppsm_cal must be true (policy rules allow inbound traffic only as registered in the PPSM CAL)" if {
	not r_f5bi_fw_300033
	count(missing_r_f5bi_fw_300033) == 0
}

finding_r_f5bi_fw_300033 := {
	"vuln_id": "V-266267",
	"stig_id": "F5BI-FW-300033",
	"severity": "CAT II",
	"rule_title": "The BIG-IP appliance perimeter firewall must be configured to filter traffic destined to the enclave in accordance with the specific traffic that is approved and registered in the Ports, Protocols, and Services Managemen",
	"check_type": "machine+attestation",
	"status": status_r_f5bi_fw_300033,
	"detail": detail_r_f5bi_fw_300033,
}

default status_r_f5bi_fw_300033 := "Open"

status_r_f5bi_fw_300033 := "Not_a_Finding" if r_f5bi_fw_300033

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "bigip.afm" if {
	v := input.bigip.afm
	not type_name(v) in {"object"}
}

_unreadable contains "bigip.afm.policies" if {
	v := input.bigip.afm.policies
	not type_name(v) in {"object"}
}

_unreadable contains "bigip.afm.policies[]" if {
	some v1 in input.bigip.afm.policies
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.afm.policies[].rules" if {
	some v1 in input.bigip.afm.policies
	v := v1.rules
	not type_name(v) in {"array"}
}

_unreadable contains "bigip.afm.policies[].rules" if {
	some v1 in input.bigip.afm.policies
	not "rules" in object.keys(v1)
}

_unreadable contains "bigip.afm.policies[].rules[]" if {
	some v1 in input.bigip.afm.policies
	some v2 in v1.rules
	not type_name(v2) in {"object"}
}

_unreadable contains "bigip.afm.policies[].rules[]" if {
	some v1 in input.bigip.afm.policies
	some v2 in v1.rules
	count(v2) == 0
}

_unreadable contains "bigip.apm.access_profiles[]" if {
	some v1 in input.bigip.apm.access_profiles
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.apm.access_profiles[].agents" if {
	some v1 in input.bigip.apm.access_profiles
	not "agents" in object.keys(v1)
}

_unreadable contains "bigip.apm.access_profiles[].agents[]" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	not type_name(v2) in {"object"}
}

_unreadable contains "bigip.apm.access_profiles[].agents[].expressions" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	v := v2.expressions
	not type_name(v) in {"array"}
}

_unreadable contains "bigip.apm.access_profiles[].agents[].expressions[]" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	some v3 in v2.expressions
	not type_name(v3) in {"object"}
}

_unreadable contains "bigip.apm.access_profiles[].agents[].expressions[].acls" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	some v3 in v2.expressions
	v := v3.acls
	not type_name(v) in {"array"}
}

_unreadable contains "bigip.apm.access_profiles[].agents[].expressions[].acls" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	some v3 in v2.expressions
	not "acls" in object.keys(v3)
}

_unreadable contains "bigip.apm.access_profiles[].agents[].expressions[].acls[]" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	some v3 in v2.expressions
	some v4 in v3.acls
	not type_name(v4) in {"string"}
}

_unreadable contains "bigip.apm.access_profiles[].agents[].expressions[].acls[]" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	some v3 in v2.expressions
	some v4 in v3.acls
	trim_space(v4) == ""
}

_unreadable contains "bigip.apm.access_profiles[].agents[].expressions[].acls[]" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	some v3 in v2.expressions
	count(v3.acls) > 0
	every x in v3.acls {
		is_string(x)
		trim_space(x) == ""
	}
}

_unreadable contains "bigip.apm.access_profiles[].agents[].type" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	v := v2.type
	not type_name(v) in {"string"}
}

_unreadable contains "bigip.apm.access_profiles[].agents[].type" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	not "type" in object.keys(v2)
}

_unreadable contains "bigip.dos.device_protection[]" if {
	some v1 in input.bigip.dos.device_protection
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.dos.device_protection[].vectors" if {
	some v1 in input.bigip.dos.device_protection
	not "vectors" in object.keys(v1)
}

_unreadable contains "bigip.ltm.pools[]" if {
	some v1 in input.bigip.ltm.pools
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.ltm.pools[].queue_on_connection_limit" if {
	some v1 in input.bigip.ltm.pools
	not "queue_on_connection_limit" in object.keys(v1)
}

_unreadable contains "bigip.net.vlans[]" if {
	some v1 in input.bigip.net.vlans
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.net.vlans[].auto_lasthop" if {
	some v1 in input.bigip.net.vlans
	not "auto_lasthop" in object.keys(v1)
}

_unreadable contains "bigip.net.vlans[].source_checking" if {
	some v1 in input.bigip.net.vlans
	not "source_checking" in object.keys(v1)
}

_unreadable contains "bigip.sys.log_config.hsl_destinations[].pool_name" if {
	some v1 in input.bigip.sys.log_config.hsl_destinations
	v := v1.pool_name
	not type_name(v) in {"number", "string"}
}

_unreadable contains "bigip.sys.log_destinations[]" if {
	some v1 in input.bigip.sys.log_destinations
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.sys.log_destinations[].type" if {
	some v1 in input.bigip.sys.log_destinations
	not "type" in object.keys(v1)
}

_unreadable contains "bigip.sys.log_publishers[]" if {
	some v1 in input.bigip.sys.log_publishers
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.sys.log_publishers[].destinations" if {
	some v1 in input.bigip.sys.log_publishers
	v := v1.destinations
	not type_name(v) in {"array"}
}

_unreadable contains "bigip.sys.log_publishers[].destinations" if {
	some v1 in input.bigip.sys.log_publishers
	not "destinations" in object.keys(v1)
}

_unreadable contains "bigip.sys.log_publishers[].destinations[]" if {
	some v1 in input.bigip.sys.log_publishers
	some v2 in v1.destinations
	not type_name(v2) in {"string"}
}

_unreadable contains "bigip.sys.log_publishers[].destinations[]" if {
	some v1 in input.bigip.sys.log_publishers
	some v2 in v1.destinations
	trim_space(v2) == ""
}

_unreadable contains "site.dos_families[]" if {
	some v1 in input.site.dos_families
	not type_name(v1) in {"number", "string"}
}

_unreadable contains "site.internal_vlans[]" if {
	some v1 in input.site.internal_vlans
	not type_name(v1) in {"number", "string"}
}

_unreadable contains "site.vpn_access_profiles[]" if {
	some v1 in input.site.vpn_access_profiles
	not type_name(v1) in {"number", "string"}
}

# the rules that read each of those places
_readers := {
	"bigip.afm": {"F5BI-FW-300001", "F5BI-FW-300002", "F5BI-FW-300020", "F5BI-FW-300028", "F5BI-FW-300029", "F5BI-FW-300030", "F5BI-FW-300031", "F5BI-FW-300033"},
	"bigip.afm.policies": {"F5BI-FW-300001", "F5BI-FW-300002", "F5BI-FW-300028", "F5BI-FW-300029", "F5BI-FW-300030", "F5BI-FW-300031", "F5BI-FW-300033"},
	"bigip.afm.policies[]": {"F5BI-FW-300001", "F5BI-FW-300002", "F5BI-FW-300028", "F5BI-FW-300029", "F5BI-FW-300030", "F5BI-FW-300031", "F5BI-FW-300033"},
	"bigip.afm.policies[].rules": {"F5BI-FW-300001", "F5BI-FW-300002", "F5BI-FW-300028", "F5BI-FW-300029", "F5BI-FW-300030", "F5BI-FW-300031", "F5BI-FW-300033"},
	"bigip.afm.policies[].rules[]": {"F5BI-FW-300001", "F5BI-FW-300002", "F5BI-FW-300028", "F5BI-FW-300029", "F5BI-FW-300030", "F5BI-FW-300031", "F5BI-FW-300033"},
	"bigip.apm.access_profiles[]": {"F5BI-FW-300001"},
	"bigip.apm.access_profiles[].agents": {"F5BI-FW-300001"},
	"bigip.apm.access_profiles[].agents[]": {"F5BI-FW-300001"},
	"bigip.apm.access_profiles[].agents[].expressions": {"F5BI-FW-300001"},
	"bigip.apm.access_profiles[].agents[].expressions[]": {"F5BI-FW-300001"},
	"bigip.apm.access_profiles[].agents[].expressions[].acls": {"F5BI-FW-300001"},
	"bigip.apm.access_profiles[].agents[].expressions[].acls[]": {"F5BI-FW-300001"},
	"bigip.apm.access_profiles[].agents[].type": {"F5BI-FW-300001"},
	"bigip.dos.device_protection[]": {"F5BI-FW-300017"},
	"bigip.dos.device_protection[].vectors": {"F5BI-FW-300017"},
	"bigip.ltm.pools[]": {"F5BI-FW-300012"},
	"bigip.ltm.pools[].queue_on_connection_limit": {"F5BI-FW-300012"},
	"bigip.net.vlans[]": {"F5BI-FW-300015"},
	"bigip.net.vlans[].auto_lasthop": {"F5BI-FW-300015"},
	"bigip.net.vlans[].source_checking": {"F5BI-FW-300015"},
	"bigip.sys.log_config.hsl_destinations[].pool_name": {"F5BI-FW-300012"},
	"bigip.sys.log_destinations[]": {"F5BI-FW-300021"},
	"bigip.sys.log_destinations[].type": {"F5BI-FW-300021"},
	"bigip.sys.log_publishers[]": {"F5BI-FW-300021"},
	"bigip.sys.log_publishers[].destinations": {"F5BI-FW-300021"},
	"bigip.sys.log_publishers[].destinations[]": {"F5BI-FW-300021"},
	"site.dos_families": {"F5BI-FW-300017"},
	"site.dos_families[]": {"F5BI-FW-300017"},
	"site.internal_vlans": {"F5BI-FW-300015"},
	"site.internal_vlans[]": {"F5BI-FW-300015"},
	"site.vpn_access_profiles": {"F5BI-FW-300001"},
	"site.vpn_access_profiles[]": {"F5BI-FW-300001"},
}

_judged(f) := object.union(f, {
	"status": "Open",
	"detail": sprintf("%s: evidence invalid — %s cannot be read", [f.stig_id, concat(", ", facts)]),
}) if {
	f.status in {"Not_a_Finding", "Not_Applicable"}
	facts := [u | some u in _unreadable; f.stig_id in _readers[u]]
	count(facts) > 0
}

else := f

# ── end of the evidence guard ──

findings := [_judged(f) |
	some f in [
		finding_r_f5bi_fw_300001,
		finding_r_f5bi_fw_300002,
		finding_r_f5bi_fw_300005,
		finding_r_f5bi_fw_300012,
		finding_r_f5bi_fw_300013,
		finding_r_f5bi_fw_300015,
		finding_r_f5bi_fw_300017,
		finding_r_f5bi_fw_300020,
		finding_r_f5bi_fw_300021,
		finding_r_f5bi_fw_300028,
		finding_r_f5bi_fw_300029,
		finding_r_f5bi_fw_300030,
		finding_r_f5bi_fw_300031,
		finding_r_f5bi_fw_300033,
	]
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
