# METADATA
# title: "DISA STIG — F5 BIG-IP TMOS NDM Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_f5_big_ip_tmos_ndm
#   source: disa
#   domains: [network]
#   coverage:
#     checks: 29
#     cited: 29
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.f5_big_ip_tmos_ndm.core

# DISA STIG — F5 BIG-IP TMOS NDM Security Technical Implementation Guide
# V1R3 | Release: 3 Benchmark Date: 30 Sep 2026
# 29 rules — every rule in the catalog (8 CAT I): 24 machine-checked,
# 2 machine-checked plus an attestation, 3 attestation-only (DISA's check is a
# documentation review or human judgment); 0 carry DISA's Not Applicable clause.
# IDs/severities/titles verified against the DISA XCCDF on 2026-12-05
# (tools/stig_generators/gen_f5.py; regenerate, don't hand-edit).
# FAIL-CLOSED: a rule whose evidence is absent is Open with detail
# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until
# input.attest.<key> is true; Not_Applicable only on an explicit collected fact.
# Not_Applicable by the library's reading, where DISA's check text states no N/A clause: the rule's
# precondition (a feature or role) is declared or collected as absent, from evidence that is present and
# correctly typed. A Not_a_Finding would count toward 'satisfied' on the 800-53 spine although nothing
# was evidenced; absent or wrongly typed evidence stays Open. Rules: F5BI-DM-300055, F5BI-DM-300056.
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

# F5BI-DM-300001 | V-266064 | CAT II | machine
missing_r_f5bi_dm_300001 := [concat(".", p) | some p in [["bigip", "sys", "httpd", "max_clients"]]; not _collected(p)]

default r_f5bi_dm_300001 := false

r_f5bi_dm_300001 if {
	count(missing_r_f5bi_dm_300001) == 0
	is_number(_num(input.bigip.sys.httpd.max_clients))
	_num(input.bigip.sys.httpd.max_clients) >= 1
	_num(input.bigip.sys.httpd.max_clients) <= 10
}

r_f5bi_dm_300001 if {
	count(missing_r_f5bi_dm_300001) == 0
	x := _num(input.bigip.sys.httpd.max_clients)
	x >= 1
	x == _num(input.site.httpd_max_clients_odv)
}

default detail_r_f5bi_dm_300001 := ""

detail_r_f5bi_dm_300001 := "F5BI-DM-300001: Not_a_Finding" if r_f5bi_dm_300001

detail_r_f5bi_dm_300001 := msg if {
	not r_f5bi_dm_300001
	count(missing_r_f5bi_dm_300001) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300001", concat(", ", missing_r_f5bi_dm_300001)])
}

detail_r_f5bi_dm_300001 := "F5BI-DM-300001: check failed — sys httpd max-clients must be 1-10, or equal the organization-defined input.site.httpd_max_clients_odv" if {
	not r_f5bi_dm_300001
	count(missing_r_f5bi_dm_300001) == 0
}

finding_r_f5bi_dm_300001 := {
	"vuln_id": "V-266064",
	"stig_id": "F5BI-DM-300001",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured to limit the number of concurrent sessions to the Configuration Utility to 10 or an organization-defined number.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300001,
	"detail": detail_r_f5bi_dm_300001,
}

default status_r_f5bi_dm_300001 := "Open"

status_r_f5bi_dm_300001 := "Not_a_Finding" if r_f5bi_dm_300001

# F5BI-DM-300003 | V-266065 | CAT II | attestation
missing_r_f5bi_dm_300003 := []

default r_f5bi_dm_300003 := false

r_f5bi_dm_300003 if {
	count(missing_r_f5bi_dm_300003) == 0
	input.attest.no_inactive_shared_accounts_active == true
}

default detail_r_f5bi_dm_300003 := ""

detail_r_f5bi_dm_300003 := "F5BI-DM-300003: Not_a_Finding" if r_f5bi_dm_300003

detail_r_f5bi_dm_300003 := msg if {
	not r_f5bi_dm_300003
	count(missing_r_f5bi_dm_300003) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300003", concat(", ", missing_r_f5bi_dm_300003)])
}

detail_r_f5bi_dm_300003 := "F5BI-DM-300003: not attested — input.attest.no_inactive_shared_accounts_active must be true (tmsh list auth user reviewed: no shared/group account remains active after members leave)" if {
	not r_f5bi_dm_300003
	count(missing_r_f5bi_dm_300003) == 0
}

finding_r_f5bi_dm_300003 := {
	"vuln_id": "V-266065",
	"stig_id": "F5BI-DM-300003",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must terminate shared/group account credentials when members leave the group.",
	"check_type": "attestation",
	"status": status_r_f5bi_dm_300003,
	"detail": detail_r_f5bi_dm_300003,
}

default status_r_f5bi_dm_300003 := "Open"

status_r_f5bi_dm_300003 := "Not_a_Finding" if r_f5bi_dm_300003

# F5BI-DM-300009 | V-266066 | CAT II | machine
missing_r_f5bi_dm_300009 := [concat(".", p) | some p in [["bigip", "auth", "users"]]; not _collected(p)]

default r_f5bi_dm_300009 := false

r_f5bi_dm_300009 if {
	count(missing_r_f5bi_dm_300009) == 0
	_objmap(input.bigip.auth.users)
	count(input.bigip.auth.users) == 1
}

default detail_r_f5bi_dm_300009 := ""

detail_r_f5bi_dm_300009 := "F5BI-DM-300009: Not_a_Finding" if r_f5bi_dm_300009

detail_r_f5bi_dm_300009 := msg if {
	not r_f5bi_dm_300009
	count(missing_r_f5bi_dm_300009) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300009", concat(", ", missing_r_f5bi_dm_300009)])
}

detail_r_f5bi_dm_300009 := "F5BI-DM-300009: check failed — tmsh list auth user must list exactly one local account (the account of last resort)" if {
	not r_f5bi_dm_300009
	count(missing_r_f5bi_dm_300009) == 0
}

finding_r_f5bi_dm_300009 := {
	"vuln_id": "V-266066",
	"stig_id": "F5BI-DM-300009",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured with only one local account to be used as the account of last resort in the event the authentication server is unavailable.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300009,
	"detail": detail_r_f5bi_dm_300009,
}

default status_r_f5bi_dm_300009 := "Open"

status_r_f5bi_dm_300009 := "Not_a_Finding" if r_f5bi_dm_300009

# F5BI-DM-300010 | V-266067 | CAT I | attestation
missing_r_f5bi_dm_300010 := []

default r_f5bi_dm_300010 := false

r_f5bi_dm_300010 if {
	count(missing_r_f5bi_dm_300010) == 0
	input.attest.remote_role_groups_assigned_appropriate_roles == true
}

default detail_r_f5bi_dm_300010 := ""

detail_r_f5bi_dm_300010 := "F5BI-DM-300010: Not_a_Finding" if r_f5bi_dm_300010

detail_r_f5bi_dm_300010 := msg if {
	not r_f5bi_dm_300010
	count(missing_r_f5bi_dm_300010) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300010", concat(", ", missing_r_f5bi_dm_300010)])
}

detail_r_f5bi_dm_300010 := "F5BI-DM-300010: not attested — input.attest.remote_role_groups_assigned_appropriate_roles must be true (tmsh list auth remote-role reviewed: every configured group maps to its appropriate role)" if {
	not r_f5bi_dm_300010
	count(missing_r_f5bi_dm_300010) == 0
}

finding_r_f5bi_dm_300010 := {
	"vuln_id": "V-266067",
	"stig_id": "F5BI-DM-300010",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must be configured to assign appropriate user roles or access levels to authenticated users.",
	"check_type": "attestation",
	"status": status_r_f5bi_dm_300010,
	"detail": detail_r_f5bi_dm_300010,
}

default status_r_f5bi_dm_300010 := "Open"

status_r_f5bi_dm_300010 := "Not_a_Finding" if r_f5bi_dm_300010

# F5BI-DM-300012 | V-266068 | CAT II | machine
missing_r_f5bi_dm_300012 := [concat(".", p) | some p in [["bigip", "sys", "daemon_log_settings", "tmm", "os_log_level"], ["bigip", "sys", "daemon_log_settings", "tmm", "ssl_log_level"], ["bigip", "sys", "daemon_log_settings", "mcpd", "audit"], ["bigip", "sys", "daemon_log_settings", "mcpd", "log_level"], ["bigip", "sys", "db", "log_ssl_level"]]; not _collected(p)]

default r_f5bi_dm_300012 := false

r_f5bi_dm_300012 if {
	count(missing_r_f5bi_dm_300012) == 0
	input.bigip.sys.daemon_log_settings.tmm.os_log_level == "informational"
	input.bigip.sys.daemon_log_settings.tmm.ssl_log_level == "informational"
	input.bigip.sys.daemon_log_settings.mcpd.audit == "enabled"
	input.bigip.sys.daemon_log_settings.mcpd.log_level == "notice"
	input.bigip.sys.db.log_ssl_level == "informational"
}

default detail_r_f5bi_dm_300012 := ""

detail_r_f5bi_dm_300012 := "F5BI-DM-300012: Not_a_Finding" if r_f5bi_dm_300012

detail_r_f5bi_dm_300012 := msg if {
	not r_f5bi_dm_300012
	count(missing_r_f5bi_dm_300012) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300012", concat(", ", missing_r_f5bi_dm_300012)])
}

detail_r_f5bi_dm_300012 := "F5BI-DM-300012: check failed — tmm os-log-level and ssl-log-level informational, mcpd audit enabled, mcpd log-level notice, sys db log.ssl.level informational" if {
	not r_f5bi_dm_300012
	count(missing_r_f5bi_dm_300012) == 0
}

finding_r_f5bi_dm_300012 := {
	"vuln_id": "V-266068",
	"stig_id": "F5BI-DM-300012",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured to audit the execution of privileged functions such as accounts additions and changes.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300012,
	"detail": detail_r_f5bi_dm_300012,
}

default status_r_f5bi_dm_300012 := "Open"

status_r_f5bi_dm_300012 := "Not_a_Finding" if r_f5bi_dm_300012

# F5BI-DM-300013 | V-266069 | CAT II | machine
missing_r_f5bi_dm_300013 := [concat(".", p) | some p in [["bigip", "auth", "password_policy", "max_login_failures"], ["bigip", "auth", "password_policy", "lockout_duration"]]; not _collected(p)]

default r_f5bi_dm_300013 := false

r_f5bi_dm_300013 if {
	count(missing_r_f5bi_dm_300013) == 0
	is_number(_num(input.bigip.auth.password_policy.max_login_failures))
	_num(input.bigip.auth.password_policy.max_login_failures) >= 1
	_num(input.bigip.auth.password_policy.max_login_failures) <= 3
	is_number(_num(input.bigip.auth.password_policy.lockout_duration))
	_num(input.bigip.auth.password_policy.lockout_duration) >= 900
}

default detail_r_f5bi_dm_300013 := ""

detail_r_f5bi_dm_300013 := "F5BI-DM-300013: Not_a_Finding" if r_f5bi_dm_300013

detail_r_f5bi_dm_300013 := msg if {
	not r_f5bi_dm_300013
	count(missing_r_f5bi_dm_300013) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300013", concat(", ", missing_r_f5bi_dm_300013)])
}

detail_r_f5bi_dm_300013 := "F5BI-DM-300013: check failed — auth password-policy max-login-failures 1-3 (0 = no lockout fails) and lockout-duration >= 900 seconds" if {
	not r_f5bi_dm_300013
	count(missing_r_f5bi_dm_300013) == 0
}

finding_r_f5bi_dm_300013 := {
	"vuln_id": "V-266069",
	"stig_id": "F5BI-DM-300013",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured to enforce the limit of three consecutive invalid logon attempts, after which time it must block any login attempt for at least 15 minutes.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300013,
	"detail": detail_r_f5bi_dm_300013,
}

default status_r_f5bi_dm_300013 := "Open"

status_r_f5bi_dm_300013 := "Not_a_Finding" if r_f5bi_dm_300013

# F5BI-DM-300014 | V-266070 | CAT II | machine
missing_r_f5bi_dm_300014 := [concat(".", p) | some p in [["bigip", "sys", "global_settings", "gui_security_banner"], ["bigip", "sys", "global_settings", "gui_security_banner_text"]]; not _collected(p)]

default r_f5bi_dm_300014 := false

r_f5bi_dm_300014 if {
	count(missing_r_f5bi_dm_300014) == 0
	input.bigip.sys.global_settings.gui_security_banner == "enabled"
	_ws(input.bigip.sys.global_settings.gui_security_banner_text) == "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. By using this IS (which includes any device attached to this IS), you consent to the following conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details."
}

default detail_r_f5bi_dm_300014 := ""

detail_r_f5bi_dm_300014 := "F5BI-DM-300014: Not_a_Finding" if r_f5bi_dm_300014

detail_r_f5bi_dm_300014 := msg if {
	not r_f5bi_dm_300014
	count(missing_r_f5bi_dm_300014) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300014", concat(", ", missing_r_f5bi_dm_300014)])
}

detail_r_f5bi_dm_300014 := "F5BI-DM-300014: check failed — sys global-settings gui-security-banner enabled with the Standard Mandatory DoW banner text (whitespace-normalised exact match)" if {
	not r_f5bi_dm_300014
	count(missing_r_f5bi_dm_300014) == 0
}

finding_r_f5bi_dm_300014 := {
	"vuln_id": "V-266070",
	"stig_id": "F5BI-DM-300014",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured to display the Standard Mandatory DoW Notice and Consent Banner upon access to the TMOS User Interface.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300014,
	"detail": detail_r_f5bi_dm_300014,
}

default status_r_f5bi_dm_300014 := "Open"

status_r_f5bi_dm_300014 := "Not_a_Finding" if r_f5bi_dm_300014

# F5BI-DM-300033 | V-266074 | CAT III | attestation
missing_r_f5bi_dm_300033 := []

default r_f5bi_dm_300033 := false

r_f5bi_dm_300033 if {
	count(missing_r_f5bi_dm_300033) == 0
	input.attest.audit_storage_capacity_managed_per_ssp == true
}

default detail_r_f5bi_dm_300033 := ""

detail_r_f5bi_dm_300033 := "F5BI-DM-300033: Not_a_Finding" if r_f5bi_dm_300033

detail_r_f5bi_dm_300033 := msg if {
	not r_f5bi_dm_300033
	count(missing_r_f5bi_dm_300033) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300033", concat(", ", missing_r_f5bi_dm_300033)])
}

detail_r_f5bi_dm_300033 := "F5BI-DM-300033: not attested — input.attest.audit_storage_capacity_managed_per_ssp must be true (log rotation / retention / archive count / alertd settings set per the SSP and documented)" if {
	not r_f5bi_dm_300033
	count(missing_r_f5bi_dm_300033) == 0
}

finding_r_f5bi_dm_300033 := {
	"vuln_id": "V-266074",
	"stig_id": "F5BI-DM-300033",
	"severity": "CAT III",
	"rule_title": "The F5 BIG-IP appliance must manage local audit storage capacity in accordance with organization-defined audit record storage requirements.",
	"check_type": "attestation",
	"status": status_r_f5bi_dm_300033,
	"detail": detail_r_f5bi_dm_300033,
}

default status_r_f5bi_dm_300033 := "Open"

status_r_f5bi_dm_300033 := "Not_a_Finding" if r_f5bi_dm_300033

# F5BI-DM-300034 | V-266075 | CAT I | machine
missing_r_f5bi_dm_300034 := [concat(".", p) | some p in [["bigip", "sys", "syslog", "remote_servers"]]; not _collected(p)]

default r_f5bi_dm_300034 := false

r_f5bi_dm_300034 if {
	count(missing_r_f5bi_dm_300034) == 0
	_objmap(input.bigip.sys.syslog.remote_servers)
	hosts := {lower(trim_space(s.host)) | some s in input.bigip.sys.syslog.remote_servers; _nonempty(s.host)}
	count(hosts) == count(input.bigip.sys.syslog.remote_servers)
	count(hosts) >= 2
}

default detail_r_f5bi_dm_300034 := ""

detail_r_f5bi_dm_300034 := "F5BI-DM-300034: Not_a_Finding" if r_f5bi_dm_300034

detail_r_f5bi_dm_300034 := msg if {
	not r_f5bi_dm_300034
	count(missing_r_f5bi_dm_300034) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300034", concat(", ", missing_r_f5bi_dm_300034)])
}

detail_r_f5bi_dm_300034 := "F5BI-DM-300034: check failed — sys syslog remote-servers must name at least two distinct remote hosts" if {
	not r_f5bi_dm_300034
	count(missing_r_f5bi_dm_300034) == 0
}

finding_r_f5bi_dm_300034 := {
	"vuln_id": "V-266075",
	"stig_id": "F5BI-DM-300034",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must generate audit records and send records to redundant central syslog servers that are separate from the appliance.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300034,
	"detail": detail_r_f5bi_dm_300034,
}

default status_r_f5bi_dm_300034 := "Open"

status_r_f5bi_dm_300034 := "Not_a_Finding" if r_f5bi_dm_300034

# F5BI-DM-300037 | V-266077 | CAT II | machine
missing_r_f5bi_dm_300037 := [concat(".", p) | some p in [["bigip", "sys", "ntp", "timezone"]]; not _collected(p)]

default r_f5bi_dm_300037 := false

r_f5bi_dm_300037 if {
	count(missing_r_f5bi_dm_300037) == 0
	input.bigip.sys.ntp.timezone == "UTC"
}

default detail_r_f5bi_dm_300037 := ""

detail_r_f5bi_dm_300037 := "F5BI-DM-300037: Not_a_Finding" if r_f5bi_dm_300037

detail_r_f5bi_dm_300037 := msg if {
	not r_f5bi_dm_300037
	count(missing_r_f5bi_dm_300037) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300037", concat(", ", missing_r_f5bi_dm_300037)])
}

detail_r_f5bi_dm_300037 := "F5BI-DM-300037: check failed — bigip.sys.ntp.timezone must be \"UTC\"" if {
	not r_f5bi_dm_300037
	count(missing_r_f5bi_dm_300037) == 0
}

finding_r_f5bi_dm_300037 := {
	"vuln_id": "V-266077",
	"stig_id": "F5BI-DM-300037",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must record time stamps for audit records that can be mapped to Coordinated Universal Time (UTC).",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300037,
	"detail": detail_r_f5bi_dm_300037,
}

default status_r_f5bi_dm_300037 := "Open"

status_r_f5bi_dm_300037 := "Not_a_Finding" if r_f5bi_dm_300037

# F5BI-DM-300039 | V-266078 | CAT II | machine
missing_r_f5bi_dm_300039 := [concat(".", p) | some p in [["bigip", "sys", "db", "liveinstall_checksig"]]; not _collected(p)]

default r_f5bi_dm_300039 := false

r_f5bi_dm_300039 if {
	count(missing_r_f5bi_dm_300039) == 0
	input.bigip.sys.db.liveinstall_checksig == "enable"
}

default detail_r_f5bi_dm_300039 := ""

detail_r_f5bi_dm_300039 := "F5BI-DM-300039: Not_a_Finding" if r_f5bi_dm_300039

detail_r_f5bi_dm_300039 := msg if {
	not r_f5bi_dm_300039
	count(missing_r_f5bi_dm_300039) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300039", concat(", ", missing_r_f5bi_dm_300039)])
}

detail_r_f5bi_dm_300039 := "F5BI-DM-300039: check failed — sys db liveinstall.checksig must be \"enable\"" if {
	not r_f5bi_dm_300039
	count(missing_r_f5bi_dm_300039) == 0
}

finding_r_f5bi_dm_300039 := {
	"vuln_id": "V-266078",
	"stig_id": "F5BI-DM-300039",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured to prevent the installation of patches, service packs, or application components without verification the software component has been digitally signed using a certificate that i",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300039,
	"detail": detail_r_f5bi_dm_300039,
}

default status_r_f5bi_dm_300039 := "Open"

status_r_f5bi_dm_300039 := "Not_a_Finding" if r_f5bi_dm_300039

# F5BI-DM-300040 | V-266079 | CAT I | machine
missing_r_f5bi_dm_300040 := [concat(".", p) | some p in [["bigip", "auth", "source", "type"]]; not _collected(p)]

default r_f5bi_dm_300040 := false

r_f5bi_dm_300040 if {
	count(missing_r_f5bi_dm_300040) == 0
	input.bigip.auth.source.type == "radius"
	_objmap(input.bigip.auth.radius.servers)
	hosts := {lower(trim_space(s.host)) | some s in input.bigip.auth.radius.servers; _nonempty(s.host)}
	count(hosts) == count(input.bigip.auth.radius.servers)
	count(hosts) >= 2
}

r_f5bi_dm_300040 if {
	count(missing_r_f5bi_dm_300040) == 0
	input.bigip.auth.source.type == "tacacs"
	input.bigip.auth.tacacs.authentication == "use-all-servers"
	is_array(input.bigip.auth.tacacs.servers)
	hosts := {lower(trim_space(h)) | some h in input.bigip.auth.tacacs.servers; _nonempty(h)}
	count(hosts) == count(input.bigip.auth.tacacs.servers)
	count(hosts) >= 2
}

r_f5bi_dm_300040 if {
	count(missing_r_f5bi_dm_300040) == 0
	input.bigip.auth.source.type in {"ldap", "cert-ldap", "active-directory"}
	is_array(input.bigip.auth.ldap.servers)
	hosts := {lower(trim_space(h)) | some h in input.bigip.auth.ldap.servers; _nonempty(h)}
	count(hosts) == count(input.bigip.auth.ldap.servers)
	count(hosts) >= 2
}

default detail_r_f5bi_dm_300040 := ""

detail_r_f5bi_dm_300040 := "F5BI-DM-300040: Not_a_Finding" if r_f5bi_dm_300040

detail_r_f5bi_dm_300040 := msg if {
	not r_f5bi_dm_300040
	count(missing_r_f5bi_dm_300040) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300040", concat(", ", missing_r_f5bi_dm_300040)])
}

detail_r_f5bi_dm_300040 := "F5BI-DM-300040: check failed — remote authentication with two distinct servers: RADIUS primary and secondary hosts differ; TACACS+ lists at least two servers with authentication use-all-servers; LDAP/ClientCert LDAP at least two servers" if {
	not r_f5bi_dm_300040
	count(missing_r_f5bi_dm_300040) == 0
}

finding_r_f5bi_dm_300040 := {
	"vuln_id": "V-266079",
	"stig_id": "F5BI-DM-300040",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must be configured to use at least two authentication servers to authenticate administrative users.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300040,
	"detail": detail_r_f5bi_dm_300040,
}

default status_r_f5bi_dm_300040 := "Open"

status_r_f5bi_dm_300040 := "Not_a_Finding" if r_f5bi_dm_300040

# F5BI-DM-300041 | V-266080 | CAT I | machine
missing_r_f5bi_dm_300041 := [concat(".", p) | some p in [["bigip", "sys", "version"], ["site", "supported_tmos_versions"]]; not _collected(p)]

default r_f5bi_dm_300041 := false

r_f5bi_dm_300041 if {
	count(missing_r_f5bi_dm_300041) == 0
	v := input.bigip.sys.version
	_nonempty(v)
	some s in input.site.supported_tmos_versions
	_nonempty(s)
	_ver_in(v, s)
}

default detail_r_f5bi_dm_300041 := ""

detail_r_f5bi_dm_300041 := "F5BI-DM-300041: Not_a_Finding" if r_f5bi_dm_300041

detail_r_f5bi_dm_300041 := msg if {
	not r_f5bi_dm_300041
	count(missing_r_f5bi_dm_300041) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300041", concat(", ", missing_r_f5bi_dm_300041)])
}

detail_r_f5bi_dm_300041 := "F5BI-DM-300041: check failed — the running TMOS version (tmsh list cm device version) must be in the declared list of vendor-supported releases input.site.supported_tmos_versions (from F5's support lifecycle)" if {
	not r_f5bi_dm_300041
	count(missing_r_f5bi_dm_300041) == 0
}

finding_r_f5bi_dm_300041 := {
	"vuln_id": "V-266080",
	"stig_id": "F5BI-DM-300041",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must be running an operating system release that is currently supported by the vendor.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300041,
	"detail": detail_r_f5bi_dm_300041,
}

default status_r_f5bi_dm_300041 := "Open"

status_r_f5bi_dm_300041 := "Not_a_Finding" if r_f5bi_dm_300041

# F5BI-DM-300044 | V-266083 | CAT II | machine
missing_r_f5bi_dm_300044 := [concat(".", p) | some p in [["bigip", "device_certificate", "issuer"], ["site", "approved_ca_issuers"]]; not _collected(p)]

default r_f5bi_dm_300044 := false

r_f5bi_dm_300044 if {
	count(missing_r_f5bi_dm_300044) == 0
	_nonempty(input.bigip.device_certificate.issuer)
	input.bigip.device_certificate.issuer in input.site.approved_ca_issuers
}

default detail_r_f5bi_dm_300044 := ""

detail_r_f5bi_dm_300044 := "F5BI-DM-300044: Not_a_Finding" if r_f5bi_dm_300044

detail_r_f5bi_dm_300044 := msg if {
	not r_f5bi_dm_300044
	count(missing_r_f5bi_dm_300044) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300044", concat(", ", missing_r_f5bi_dm_300044)])
}

detail_r_f5bi_dm_300044 := "F5BI-DM-300044: check failed — the device certificate (/config/httpd/conf/ssl.crt/server.crt) issuer must be an approved CA listed in input.site.approved_ca_issuers" if {
	not r_f5bi_dm_300044
	count(missing_r_f5bi_dm_300044) == 0
}

finding_r_f5bi_dm_300044 := {
	"vuln_id": "V-266083",
	"stig_id": "F5BI-DM-300044",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must obtain its public key certificates from an appropriate certificate policy through an approved service provider.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300044,
	"detail": detail_r_f5bi_dm_300044,
}

default status_r_f5bi_dm_300044 := "Open"

status_r_f5bi_dm_300044 := "Not_a_Finding" if r_f5bi_dm_300044

# F5BI-DM-300045 | V-266084 | CAT I | machine
missing_r_f5bi_dm_300045 := [concat(".", p) | some p in [["bigip", "ltm", "virtual_servers"], ["site", "ppsm_approved_ports"], ["collection_status", "virtual_servers"]]; not _collected(p)]

default r_f5bi_dm_300045 := false

_ok_r_f5bi_dm_300045(o) if {
	p := _num(o.port)
	p in {_num(x) | some x in input.site.ppsm_approved_ports}
}

r_f5bi_dm_300045 if {
	count(missing_r_f5bi_dm_300045) == 0
	is_object(input.bigip.ltm.virtual_servers)
	_ran("virtual_servers")
	every o in input.bigip.ltm.virtual_servers {
		_ok_r_f5bi_dm_300045(o)
	}
}

default detail_r_f5bi_dm_300045 := ""

detail_r_f5bi_dm_300045 := "F5BI-DM-300045: Not_a_Finding" if r_f5bi_dm_300045

detail_r_f5bi_dm_300045 := msg if {
	not r_f5bi_dm_300045
	count(missing_r_f5bi_dm_300045) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300045", concat(", ", missing_r_f5bi_dm_300045)])
}

detail_r_f5bi_dm_300045 := msg if {
	not r_f5bi_dm_300045
	count(missing_r_f5bi_dm_300045) == 0
	bad := [n | some n, o in input.bigip.ltm.virtual_servers; not _ok_r_f5bi_dm_300045(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-DM-300045", "every virtual server must listen only on a port in input.site.ppsm_approved_ports", _names_or_none(bad)])
}

finding_r_f5bi_dm_300045 := {
	"vuln_id": "V-266084",
	"stig_id": "F5BI-DM-300045",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must be configured to prohibit the use of all unnecessary and/or nonsecure functions, ports, protocols, and/or services.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300045,
	"detail": detail_r_f5bi_dm_300045,
}

default status_r_f5bi_dm_300045 := "Open"

status_r_f5bi_dm_300045 := "Not_a_Finding" if r_f5bi_dm_300045

# F5BI-DM-300046 | V-266085 | CAT I | machine
missing_r_f5bi_dm_300046 := [concat(".", p) | some p in [["bigip", "auth", "source", "type"]]; not _collected(p)]

default r_f5bi_dm_300046 := false

r_f5bi_dm_300046 if {
	count(missing_r_f5bi_dm_300046) == 0
	input.bigip.auth.source.type in {"cert-ldap", "radius", "tacacs"}
}

default detail_r_f5bi_dm_300046 := ""

detail_r_f5bi_dm_300046 := "F5BI-DM-300046: Not_a_Finding" if r_f5bi_dm_300046

detail_r_f5bi_dm_300046 := msg if {
	not r_f5bi_dm_300046
	count(missing_r_f5bi_dm_300046) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300046", concat(", ", missing_r_f5bi_dm_300046)])
}

detail_r_f5bi_dm_300046 := "F5BI-DM-300046: check failed — tmsh list auth source type must be cert-ldap, radius or tacacs" if {
	not r_f5bi_dm_300046
	count(missing_r_f5bi_dm_300046) == 0
}

finding_r_f5bi_dm_300046 := {
	"vuln_id": "V-266085",
	"stig_id": "F5BI-DM-300046",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must be configured to use multifactor authentication (MFA) for interactive logins.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300046,
	"detail": detail_r_f5bi_dm_300046,
}

default status_r_f5bi_dm_300046 := "Open"

status_r_f5bi_dm_300046 := "Not_a_Finding" if r_f5bi_dm_300046

# F5BI-DM-300048 | V-266086 | CAT II | machine+attestation
missing_r_f5bi_dm_300048 := [concat(".", p) | some p in [["bigip", "sys", "ntp", "include_servers"], ["bigip", "sys", "ntp", "keys_file_ids"]]; not _collected(p)]

default r_f5bi_dm_300048 := false

_ok_r_f5bi_dm_300048(o) if {
	k := _num(o.key)
	_num(o.trustedkey) == k
	k in {_num(x) | some x in input.bigip.sys.ntp.keys_file_ids}
}

r_f5bi_dm_300048 if {
	count(missing_r_f5bi_dm_300048) == 0
	_objmap(input.bigip.sys.ntp.include_servers)
	every o in input.bigip.sys.ntp.include_servers {
		_ok_r_f5bi_dm_300048(o)
	}
	input.attest.ntp_keys_installed_on_all_ntp_peers == true
}

default detail_r_f5bi_dm_300048 := ""

detail_r_f5bi_dm_300048 := "F5BI-DM-300048: Not_a_Finding" if r_f5bi_dm_300048

detail_r_f5bi_dm_300048 := msg if {
	not r_f5bi_dm_300048
	count(missing_r_f5bi_dm_300048) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300048", concat(", ", missing_r_f5bi_dm_300048)])
}

detail_r_f5bi_dm_300048 := msg if {
	not r_f5bi_dm_300048
	count(missing_r_f5bi_dm_300048) == 0
	bad := [n | some n, o in input.bigip.sys.ntp.include_servers; not _ok_r_f5bi_dm_300048(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-DM-300048", "every server line in sys ntp include must carry a key that is also its trustedkey and is defined in /etc/ntp/keys (an empty list fails); input.attest.ntp_keys_installed_on_all_ntp_peers must be true (the /etc/ntp/keys key is installed on every NTP server and client in the synchronisation)", _names_or_none(bad)])
}

finding_r_f5bi_dm_300048 := {
	"vuln_id": "V-266086",
	"stig_id": "F5BI-DM-300048",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must authenticate Network Time Protocol (NTP) sources using authentication that is cryptographically based.",
	"check_type": "machine+attestation",
	"status": status_r_f5bi_dm_300048,
	"detail": detail_r_f5bi_dm_300048,
}

default status_r_f5bi_dm_300048 := "Open"

status_r_f5bi_dm_300048 := "Not_a_Finding" if r_f5bi_dm_300048

# F5BI-DM-300049 | V-266087 | CAT II | machine
missing_r_f5bi_dm_300049 := [concat(".", p) | some p in [["bigip", "auth", "password_policy", "policy_enforcement"], ["bigip", "auth", "password_policy", "minimum_length"]]; not _collected(p)]

default r_f5bi_dm_300049 := false

r_f5bi_dm_300049 if {
	count(missing_r_f5bi_dm_300049) == 0
	input.bigip.auth.password_policy.policy_enforcement == "enabled"
	is_number(_num(input.bigip.auth.password_policy.minimum_length))
	_num(input.bigip.auth.password_policy.minimum_length) >= 15
}

default detail_r_f5bi_dm_300049 := ""

detail_r_f5bi_dm_300049 := "F5BI-DM-300049: Not_a_Finding" if r_f5bi_dm_300049

detail_r_f5bi_dm_300049 := msg if {
	not r_f5bi_dm_300049
	count(missing_r_f5bi_dm_300049) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300049", concat(", ", missing_r_f5bi_dm_300049)])
}

detail_r_f5bi_dm_300049 := "F5BI-DM-300049: check failed — bigip.auth.password_policy.policy_enforcement must be enabled and minimum-length >= 15" if {
	not r_f5bi_dm_300049
	count(missing_r_f5bi_dm_300049) == 0
}

finding_r_f5bi_dm_300049 := {
	"vuln_id": "V-266087",
	"stig_id": "F5BI-DM-300049",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must enforce a minimum 15-character password length.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300049,
	"detail": detail_r_f5bi_dm_300049,
}

default status_r_f5bi_dm_300049 := "Open"

status_r_f5bi_dm_300049 := "Not_a_Finding" if r_f5bi_dm_300049

# F5BI-DM-300050 | V-266088 | CAT II | machine
missing_r_f5bi_dm_300050 := [concat(".", p) | some p in [["bigip", "auth", "password_policy", "policy_enforcement"], ["bigip", "auth", "password_policy", "required_uppercase"]]; not _collected(p)]

default r_f5bi_dm_300050 := false

r_f5bi_dm_300050 if {
	count(missing_r_f5bi_dm_300050) == 0
	input.bigip.auth.password_policy.policy_enforcement == "enabled"
	is_number(_num(input.bigip.auth.password_policy.required_uppercase))
	_num(input.bigip.auth.password_policy.required_uppercase) >= 1
}

default detail_r_f5bi_dm_300050 := ""

detail_r_f5bi_dm_300050 := "F5BI-DM-300050: Not_a_Finding" if r_f5bi_dm_300050

detail_r_f5bi_dm_300050 := msg if {
	not r_f5bi_dm_300050
	count(missing_r_f5bi_dm_300050) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300050", concat(", ", missing_r_f5bi_dm_300050)])
}

detail_r_f5bi_dm_300050 := "F5BI-DM-300050: check failed — bigip.auth.password_policy.policy_enforcement must be enabled and required-uppercase >= 1" if {
	not r_f5bi_dm_300050
	count(missing_r_f5bi_dm_300050) == 0
}

finding_r_f5bi_dm_300050 := {
	"vuln_id": "V-266088",
	"stig_id": "F5BI-DM-300050",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must enforce password complexity by requiring that at least one uppercase character be used.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300050,
	"detail": detail_r_f5bi_dm_300050,
}

default status_r_f5bi_dm_300050 := "Open"

status_r_f5bi_dm_300050 := "Not_a_Finding" if r_f5bi_dm_300050

# F5BI-DM-300051 | V-266089 | CAT II | machine
missing_r_f5bi_dm_300051 := [concat(".", p) | some p in [["bigip", "auth", "password_policy", "policy_enforcement"], ["bigip", "auth", "password_policy", "required_lowercase"]]; not _collected(p)]

default r_f5bi_dm_300051 := false

r_f5bi_dm_300051 if {
	count(missing_r_f5bi_dm_300051) == 0
	input.bigip.auth.password_policy.policy_enforcement == "enabled"
	is_number(_num(input.bigip.auth.password_policy.required_lowercase))
	_num(input.bigip.auth.password_policy.required_lowercase) >= 1
}

default detail_r_f5bi_dm_300051 := ""

detail_r_f5bi_dm_300051 := "F5BI-DM-300051: Not_a_Finding" if r_f5bi_dm_300051

detail_r_f5bi_dm_300051 := msg if {
	not r_f5bi_dm_300051
	count(missing_r_f5bi_dm_300051) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300051", concat(", ", missing_r_f5bi_dm_300051)])
}

detail_r_f5bi_dm_300051 := "F5BI-DM-300051: check failed — bigip.auth.password_policy.policy_enforcement must be enabled and required-lowercase >= 1" if {
	not r_f5bi_dm_300051
	count(missing_r_f5bi_dm_300051) == 0
}

finding_r_f5bi_dm_300051 := {
	"vuln_id": "V-266089",
	"stig_id": "F5BI-DM-300051",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must enforce password complexity by requiring that at least one lowercase character be used.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300051,
	"detail": detail_r_f5bi_dm_300051,
}

default status_r_f5bi_dm_300051 := "Open"

status_r_f5bi_dm_300051 := "Not_a_Finding" if r_f5bi_dm_300051

# F5BI-DM-300052 | V-266090 | CAT II | machine
missing_r_f5bi_dm_300052 := [concat(".", p) | some p in [["bigip", "auth", "password_policy", "policy_enforcement"], ["bigip", "auth", "password_policy", "required_numeric"]]; not _collected(p)]

default r_f5bi_dm_300052 := false

r_f5bi_dm_300052 if {
	count(missing_r_f5bi_dm_300052) == 0
	input.bigip.auth.password_policy.policy_enforcement == "enabled"
	is_number(_num(input.bigip.auth.password_policy.required_numeric))
	_num(input.bigip.auth.password_policy.required_numeric) >= 1
}

default detail_r_f5bi_dm_300052 := ""

detail_r_f5bi_dm_300052 := "F5BI-DM-300052: Not_a_Finding" if r_f5bi_dm_300052

detail_r_f5bi_dm_300052 := msg if {
	not r_f5bi_dm_300052
	count(missing_r_f5bi_dm_300052) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300052", concat(", ", missing_r_f5bi_dm_300052)])
}

detail_r_f5bi_dm_300052 := "F5BI-DM-300052: check failed — bigip.auth.password_policy.policy_enforcement must be enabled and required-numeric >= 1" if {
	not r_f5bi_dm_300052
	count(missing_r_f5bi_dm_300052) == 0
}

finding_r_f5bi_dm_300052 := {
	"vuln_id": "V-266090",
	"stig_id": "F5BI-DM-300052",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must enforce password complexity by requiring that at least one numeric character be used.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300052,
	"detail": detail_r_f5bi_dm_300052,
}

default status_r_f5bi_dm_300052 := "Open"

status_r_f5bi_dm_300052 := "Not_a_Finding" if r_f5bi_dm_300052

# F5BI-DM-300053 | V-266091 | CAT II | machine
missing_r_f5bi_dm_300053 := [concat(".", p) | some p in [["bigip", "auth", "password_policy", "policy_enforcement"], ["bigip", "auth", "password_policy", "required_special"]]; not _collected(p)]

default r_f5bi_dm_300053 := false

r_f5bi_dm_300053 if {
	count(missing_r_f5bi_dm_300053) == 0
	input.bigip.auth.password_policy.policy_enforcement == "enabled"
	is_number(_num(input.bigip.auth.password_policy.required_special))
	_num(input.bigip.auth.password_policy.required_special) >= 1
}

default detail_r_f5bi_dm_300053 := ""

detail_r_f5bi_dm_300053 := "F5BI-DM-300053: Not_a_Finding" if r_f5bi_dm_300053

detail_r_f5bi_dm_300053 := msg if {
	not r_f5bi_dm_300053
	count(missing_r_f5bi_dm_300053) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300053", concat(", ", missing_r_f5bi_dm_300053)])
}

detail_r_f5bi_dm_300053 := "F5BI-DM-300053: check failed — bigip.auth.password_policy.policy_enforcement must be enabled and required-special >= 1" if {
	not r_f5bi_dm_300053
	count(missing_r_f5bi_dm_300053) == 0
}

finding_r_f5bi_dm_300053 := {
	"vuln_id": "V-266091",
	"stig_id": "F5BI-DM-300053",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must enforce password complexity by requiring that at least one special character be used.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300053,
	"detail": detail_r_f5bi_dm_300053,
}

default status_r_f5bi_dm_300053 := "Open"

status_r_f5bi_dm_300053 := "Not_a_Finding" if r_f5bi_dm_300053

# F5BI-DM-300054 | V-266092 | CAT II | machine
missing_r_f5bi_dm_300054 := [concat(".", p) | some p in [["bigip", "sys", "db", "password_difok"]]; not _collected(p)]

default r_f5bi_dm_300054 := false

r_f5bi_dm_300054 if {
	count(missing_r_f5bi_dm_300054) == 0
	is_number(_num(input.bigip.sys.db.password_difok))
	_num(input.bigip.sys.db.password_difok) >= 8
}

default detail_r_f5bi_dm_300054 := ""

detail_r_f5bi_dm_300054 := "F5BI-DM-300054: Not_a_Finding" if r_f5bi_dm_300054

detail_r_f5bi_dm_300054 := msg if {
	not r_f5bi_dm_300054
	count(missing_r_f5bi_dm_300054) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300054", concat(", ", missing_r_f5bi_dm_300054)])
}

detail_r_f5bi_dm_300054 := "F5BI-DM-300054: check failed — sys db password.difok must be at least 8" if {
	not r_f5bi_dm_300054
	count(missing_r_f5bi_dm_300054) == 0
}

finding_r_f5bi_dm_300054 := {
	"vuln_id": "V-266092",
	"stig_id": "F5BI-DM-300054",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must require that when a password is changed, the characters are changed in at least eight of the positions within the password.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300054,
	"detail": detail_r_f5bi_dm_300054,
}

default status_r_f5bi_dm_300054 := "Open"

status_r_f5bi_dm_300054 := "Not_a_Finding" if r_f5bi_dm_300054

# F5BI-DM-300055 | V-266093 | CAT II | machine
missing_r_f5bi_dm_300055 := [concat(".", p) | some p in [["bigip", "auth", "source", "type"]]; not _collected(p)]

default r_f5bi_dm_300055 := false

r_f5bi_dm_300055 if {
	count(missing_r_f5bi_dm_300055) == 0
	input.bigip.auth.source.type == "cert-ldap"
	x := _num(input.bigip.auth.cert_ldap.ocsp_response_max_age)
	x > 0
	x <= 28800
}

na_missing_r_f5bi_dm_300055 := [concat(".", p) | some p in [["bigip", "auth", "source", "type"]]; not _collected(p)]

default na_r_f5bi_dm_300055 := false

na_r_f5bi_dm_300055 if {
	count(na_missing_r_f5bi_dm_300055) == 0
	not r_f5bi_dm_300055
	input.bigip.auth.source.type in {"local", "ldap", "active-directory", "radius", "tacacs"}
}

default detail_r_f5bi_dm_300055 := ""

detail_r_f5bi_dm_300055 := "F5BI-DM-300055: Not_a_Finding" if r_f5bi_dm_300055

detail_r_f5bi_dm_300055 := "F5BI-DM-300055: Not_Applicable — Remote - ClientCert LDAP user directory not configured: requirement not applicable" if na_r_f5bi_dm_300055

detail_r_f5bi_dm_300055 := msg if {
	not r_f5bi_dm_300055
	not na_r_f5bi_dm_300055
	count(missing_r_f5bi_dm_300055) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300055", concat(", ", missing_r_f5bi_dm_300055)])
}

detail_r_f5bi_dm_300055 := "F5BI-DM-300055: check failed — when the user directory is Remote - ClientCert LDAP, OCSP Response Max Age must be set, 1-28800 seconds (eight hours)" if {
	not r_f5bi_dm_300055
	not na_r_f5bi_dm_300055
	count(missing_r_f5bi_dm_300055) == 0
}

finding_r_f5bi_dm_300055 := {
	"vuln_id": "V-266093",
	"stig_id": "F5BI-DM-300055",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must prohibit the use of cached authenticators after eight hours or less.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300055,
	"detail": detail_r_f5bi_dm_300055,
}

default status_r_f5bi_dm_300055 := "Open"

status_r_f5bi_dm_300055 := "Not_a_Finding" if r_f5bi_dm_300055

status_r_f5bi_dm_300055 := "Not_Applicable" if na_r_f5bi_dm_300055

# F5BI-DM-300056 | V-266094 | CAT I | machine
missing_r_f5bi_dm_300056 := [concat(".", p) | some p in [["bigip", "auth", "source", "type"]]; not _collected(p)]

default r_f5bi_dm_300056 := false

r_f5bi_dm_300056 if {
	count(missing_r_f5bi_dm_300056) == 0
	input.bigip.auth.source.type == "cert-ldap"
	_nonempty(input.bigip.auth.cert_ldap.ocsp_responder)
	input.bigip.auth.cert_ldap.ocsp_responder in input.site.approved_ocsp_responders
}

na_missing_r_f5bi_dm_300056 := [concat(".", p) | some p in [["bigip", "auth", "source", "type"]]; not _collected(p)]

default na_r_f5bi_dm_300056 := false

na_r_f5bi_dm_300056 if {
	count(na_missing_r_f5bi_dm_300056) == 0
	not r_f5bi_dm_300056
	input.bigip.auth.source.type in {"local", "ldap", "active-directory", "radius", "tacacs"}
}

default detail_r_f5bi_dm_300056 := ""

detail_r_f5bi_dm_300056 := "F5BI-DM-300056: Not_a_Finding" if r_f5bi_dm_300056

detail_r_f5bi_dm_300056 := "F5BI-DM-300056: Not_Applicable — Remote - ClientCert LDAP user directory not configured: requirement not applicable" if na_r_f5bi_dm_300056

detail_r_f5bi_dm_300056 := msg if {
	not r_f5bi_dm_300056
	not na_r_f5bi_dm_300056
	count(missing_r_f5bi_dm_300056) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300056", concat(", ", missing_r_f5bi_dm_300056)])
}

detail_r_f5bi_dm_300056 := "F5BI-DM-300056: check failed — when the user directory is Remote - ClientCert LDAP, the OCSP responder must be in input.site.approved_ocsp_responders (DoW-approved)" if {
	not r_f5bi_dm_300056
	not na_r_f5bi_dm_300056
	count(missing_r_f5bi_dm_300056) == 0
}

finding_r_f5bi_dm_300056 := {
	"vuln_id": "V-266094",
	"stig_id": "F5BI-DM-300056",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must be configured to use DoW approved OCSP responders or CRLs to validate certificates used for PKI-based authentication.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300056,
	"detail": detail_r_f5bi_dm_300056,
}

default status_r_f5bi_dm_300056 := "Open"

status_r_f5bi_dm_300056 := "Not_a_Finding" if r_f5bi_dm_300056

status_r_f5bi_dm_300056 := "Not_Applicable" if na_r_f5bi_dm_300056

# F5BI-DM-300057 | V-266095 | CAT I | machine
missing_r_f5bi_dm_300057 := [concat(".", p) | some p in [["bigip", "sys", "httpd", "auth_pam_idle_timeout"], ["bigip", "sys", "httpd", "auth_pam_dashboard_timeout"], ["bigip", "sys", "global_settings", "console_inactivity_timeout"], ["bigip", "cli", "global_settings", "idle_timeout"], ["bigip", "sys", "sshd", "inactivity_timeout"]]; not _collected(p)]

default r_f5bi_dm_300057 := false

r_f5bi_dm_300057 if {
	count(missing_r_f5bi_dm_300057) == 0
	is_number(_num(input.bigip.sys.httpd.auth_pam_idle_timeout))
	_num(input.bigip.sys.httpd.auth_pam_idle_timeout) >= 1
	_num(input.bigip.sys.httpd.auth_pam_idle_timeout) <= 300
	input.bigip.sys.httpd.auth_pam_dashboard_timeout == "on"
	is_number(_num(input.bigip.sys.global_settings.console_inactivity_timeout))
	_num(input.bigip.sys.global_settings.console_inactivity_timeout) >= 1
	_num(input.bigip.sys.global_settings.console_inactivity_timeout) <= 300
	is_number(_num(input.bigip.cli.global_settings.idle_timeout))
	_num(input.bigip.cli.global_settings.idle_timeout) >= 1
	_num(input.bigip.cli.global_settings.idle_timeout) <= 5
	is_number(_num(input.bigip.sys.sshd.inactivity_timeout))
	_num(input.bigip.sys.sshd.inactivity_timeout) >= 1
	_num(input.bigip.sys.sshd.inactivity_timeout) <= 300
}

r_f5bi_dm_300057 if {
	count(missing_r_f5bi_dm_300057) == 0
	input.attest.idle_timeout_exception_documented_and_validated == true
}

default detail_r_f5bi_dm_300057 := ""

detail_r_f5bi_dm_300057 := "F5BI-DM-300057: Not_a_Finding" if r_f5bi_dm_300057

detail_r_f5bi_dm_300057 := msg if {
	not r_f5bi_dm_300057
	count(missing_r_f5bi_dm_300057) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300057", concat(", ", missing_r_f5bi_dm_300057)])
}

detail_r_f5bi_dm_300057 := "F5BI-DM-300057: check failed — httpd auth-pam-idle-timeout 1-300 s, auth-pam-dashboard-timeout on, global-settings console-inactivity-timeout 1-300 s, cli global-settings idle-timeout 1-5 minutes, sshd inactivity-timeout 1-300 s (0 = never times out fails); or input.attest.idle_timeout_exception_documented_and_validated" if {
	not r_f5bi_dm_300057
	count(missing_r_f5bi_dm_300057) == 0
}

finding_r_f5bi_dm_300057 := {
	"vuln_id": "V-266095",
	"stig_id": "F5BI-DM-300057",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must set the idle time before automatic logout to five minutes of inactivity except to fulfill documented and validated mission requirements.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300057,
	"detail": detail_r_f5bi_dm_300057,
}

default status_r_f5bi_dm_300057 := "Open"

status_r_f5bi_dm_300057 := "Not_a_Finding" if r_f5bi_dm_300057

# F5BI-DM-300060 | V-266096 | CAT II | machine+attestation
missing_r_f5bi_dm_300060 := [concat(".", p) | some p in [["bigip", "sys", "ucs_archives"], ["collected_at_epoch"]]; not _collected(p)]

default r_f5bi_dm_300060 := false

_ok_r_f5bi_dm_300060_days := d if {
	d := _num(input.site.backup_interval_days)
	d > 0
}

_ok_r_f5bi_dm_300060_days := 7 if not _collected(["site", "backup_interval_days"])

r_f5bi_dm_300060 if {
	count(missing_r_f5bi_dm_300060) == 0
	_objmap(input.bigip.sys.ucs_archives)
	ages := [_num(a.created_epoch) | some a in input.bigip.sys.ucs_archives]
	count(ages) == count(input.bigip.sys.ucs_archives)
	_num(input.collected_at_epoch) - max(ages) <= _ok_r_f5bi_dm_300060_days * 86400
	max(ages) <= _num(input.collected_at_epoch)
	input.attest.config_backups_stored_on_separate_device == true
}

default detail_r_f5bi_dm_300060 := ""

detail_r_f5bi_dm_300060 := "F5BI-DM-300060: Not_a_Finding" if r_f5bi_dm_300060

detail_r_f5bi_dm_300060 := msg if {
	not r_f5bi_dm_300060
	count(missing_r_f5bi_dm_300060) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300060", concat(", ", missing_r_f5bi_dm_300060)])
}

detail_r_f5bi_dm_300060 := "F5BI-DM-300060: check failed — the newest UCS archive (tmsh list sys ucs) must be no older than seven days, or input.site.backup_interval_days when declared; input.attest.config_backups_stored_on_separate_device" if {
	not r_f5bi_dm_300060
	count(missing_r_f5bi_dm_300060) == 0
}

finding_r_f5bi_dm_300060 := {
	"vuln_id": "V-266096",
	"stig_id": "F5BI-DM-300060",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must conduct backups of the configuration at a weekly or organization-defined frequency and store on a separate device.",
	"check_type": "machine+attestation",
	"status": status_r_f5bi_dm_300060,
	"detail": detail_r_f5bi_dm_300060,
}

default status_r_f5bi_dm_300060 := "Open"

status_r_f5bi_dm_300060 := "Not_a_Finding" if r_f5bi_dm_300060

# F5BI-DM-300098 | V-266134 | CAT II | machine
missing_r_f5bi_dm_300098 := [concat(".", p) | some p in [["bigip", "sys", "sshd", "banner"], ["bigip", "sys", "sshd", "banner_text"]]; not _collected(p)]

default r_f5bi_dm_300098 := false

r_f5bi_dm_300098 if {
	count(missing_r_f5bi_dm_300098) == 0
	input.bigip.sys.sshd.banner == "enabled"
	_ws(input.bigip.sys.sshd.banner_text) == "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. By using this IS (which includes any device attached to this IS), you consent to the following conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details."
}

default detail_r_f5bi_dm_300098 := ""

detail_r_f5bi_dm_300098 := "F5BI-DM-300098: Not_a_Finding" if r_f5bi_dm_300098

detail_r_f5bi_dm_300098 := msg if {
	not r_f5bi_dm_300098
	count(missing_r_f5bi_dm_300098) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300098", concat(", ", missing_r_f5bi_dm_300098)])
}

detail_r_f5bi_dm_300098 := "F5BI-DM-300098: check failed — sys sshd banner enabled with the Standard Mandatory DoW banner text" if {
	not r_f5bi_dm_300098
	count(missing_r_f5bi_dm_300098) == 0
}

finding_r_f5bi_dm_300098 := {
	"vuln_id": "V-266134",
	"stig_id": "F5BI-DM-300098",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured to display the Standard Mandatory DoW Notice and Consent Banner when accessing via SSH.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300098,
	"detail": detail_r_f5bi_dm_300098,
}

default status_r_f5bi_dm_300098 := "Open"

status_r_f5bi_dm_300098 := "Not_a_Finding" if r_f5bi_dm_300098

# F5BI-DM-300099 | V-266135 | CAT II | machine
missing_r_f5bi_dm_300099 := [concat(".", p) | some p in [["bigip", "sys", "httpd", "auth_pam_validate_ip"]]; not _collected(p)]

default r_f5bi_dm_300099 := false

r_f5bi_dm_300099 if {
	count(missing_r_f5bi_dm_300099) == 0
	input.bigip.sys.httpd.auth_pam_validate_ip == "on"
}

default detail_r_f5bi_dm_300099 := ""

detail_r_f5bi_dm_300099 := "F5BI-DM-300099: Not_a_Finding" if r_f5bi_dm_300099

detail_r_f5bi_dm_300099 := msg if {
	not r_f5bi_dm_300099
	count(missing_r_f5bi_dm_300099) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DM-300099", concat(", ", missing_r_f5bi_dm_300099)])
}

detail_r_f5bi_dm_300099 := "F5BI-DM-300099: check failed — sys httpd auth-pam-validate-ip must be \"on\"" if {
	not r_f5bi_dm_300099
	count(missing_r_f5bi_dm_300099) == 0
}

finding_r_f5bi_dm_300099 := {
	"vuln_id": "V-266135",
	"stig_id": "F5BI-DM-300099",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured to restrict a consistent inbound IP for the entire management session.",
	"check_type": "machine",
	"status": status_r_f5bi_dm_300099,
	"detail": detail_r_f5bi_dm_300099,
}

default status_r_f5bi_dm_300099 := "Open"

status_r_f5bi_dm_300099 := "Not_a_Finding" if r_f5bi_dm_300099

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "bigip.auth.cert_ldap" if {
	v := input.bigip.auth.cert_ldap
	not type_name(v) in {"object"}
}

_unreadable contains "bigip.sys.ntp.keys_file_ids" if {
	v := input.bigip.sys.ntp.keys_file_ids
	not type_name(v) in {"array"}
}

_unreadable contains "bigip.sys.ntp.keys_file_ids[]" if {
	some v1 in input.bigip.sys.ntp.keys_file_ids
	not type_name(v1) in {"number"}
}

_unreadable contains "site" if {
	v := input.site
	not type_name(v) in {"object"}
}

_unreadable contains "site" if {
	count(input.site) == 0
}

_unreadable contains "site.approved_ca_issuers" if {
	v := input.site.approved_ca_issuers
	not type_name(v) in {"array"}
}

_unreadable contains "site.approved_ca_issuers[]" if {
	some v1 in input.site.approved_ca_issuers
	not type_name(v1) in {"string"}
}

_unreadable contains "site.approved_ca_issuers[]" if {
	some v1 in input.site.approved_ca_issuers
	trim_space(v1) == ""
}

_unreadable contains "site.approved_ocsp_responders" if {
	v := input.site.approved_ocsp_responders
	not type_name(v) in {"array"}
}

_unreadable contains "site.approved_ocsp_responders[]" if {
	some v1 in input.site.approved_ocsp_responders
	not type_name(v1) in {"string"}
}

_unreadable contains "site.approved_ocsp_responders[]" if {
	some v1 in input.site.approved_ocsp_responders
	trim_space(v1) == ""
}

_unreadable contains "site.backup_interval_days" if {
	v := input.site.backup_interval_days
	not type_name(v) in {"string"}
}

_unreadable contains "site.ppsm_approved_ports" if {
	v := input.site.ppsm_approved_ports
	not type_name(v) in {"array"}
}

_unreadable contains "site.ppsm_approved_ports[]" if {
	some v1 in input.site.ppsm_approved_ports
	not type_name(v1) in {"number"}
}

_unreadable contains "site.supported_tmos_versions" if {
	v := input.site.supported_tmos_versions
	not type_name(v) in {"array"}
}

_unreadable contains "site.supported_tmos_versions[]" if {
	some v1 in input.site.supported_tmos_versions
	not type_name(v1) in {"string"}
}

_unreadable contains "site.supported_tmos_versions[]" if {
	some v1 in input.site.supported_tmos_versions
	trim_space(v1) == ""
}

# the rules that read each of those places
_readers := {
	"bigip.auth.cert_ldap": {"F5BI-DM-300055", "F5BI-DM-300056"},
	"bigip.sys.ntp.keys_file_ids": {"F5BI-DM-300048"},
	"bigip.sys.ntp.keys_file_ids[]": {"F5BI-DM-300048"},
	"site": {"F5BI-DM-300001", "F5BI-DM-300041", "F5BI-DM-300044", "F5BI-DM-300045", "F5BI-DM-300056", "F5BI-DM-300060"},
	"site.approved_ca_issuers": {"F5BI-DM-300044"},
	"site.approved_ca_issuers[]": {"F5BI-DM-300044"},
	"site.approved_ocsp_responders": {"F5BI-DM-300056"},
	"site.approved_ocsp_responders[]": {"F5BI-DM-300056"},
	"site.backup_interval_days": {"F5BI-DM-300060"},
	"site.ppsm_approved_ports": {"F5BI-DM-300045"},
	"site.ppsm_approved_ports[]": {"F5BI-DM-300045"},
	"site.supported_tmos_versions": {"F5BI-DM-300041"},
	"site.supported_tmos_versions[]": {"F5BI-DM-300041"},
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
		finding_r_f5bi_dm_300001,
		finding_r_f5bi_dm_300003,
		finding_r_f5bi_dm_300009,
		finding_r_f5bi_dm_300010,
		finding_r_f5bi_dm_300012,
		finding_r_f5bi_dm_300013,
		finding_r_f5bi_dm_300014,
		finding_r_f5bi_dm_300033,
		finding_r_f5bi_dm_300034,
		finding_r_f5bi_dm_300037,
		finding_r_f5bi_dm_300039,
		finding_r_f5bi_dm_300040,
		finding_r_f5bi_dm_300041,
		finding_r_f5bi_dm_300044,
		finding_r_f5bi_dm_300045,
		finding_r_f5bi_dm_300046,
		finding_r_f5bi_dm_300048,
		finding_r_f5bi_dm_300049,
		finding_r_f5bi_dm_300050,
		finding_r_f5bi_dm_300051,
		finding_r_f5bi_dm_300052,
		finding_r_f5bi_dm_300053,
		finding_r_f5bi_dm_300054,
		finding_r_f5bi_dm_300055,
		finding_r_f5bi_dm_300056,
		finding_r_f5bi_dm_300057,
		finding_r_f5bi_dm_300060,
		finding_r_f5bi_dm_300098,
		finding_r_f5bi_dm_300099,
	]
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
