# METADATA
# title: "DISA STIG — F5 BIG-IP TMOS ALG Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_f5_big_ip_tmos_alg
#   source: disa
#   domains: [network]
#   coverage:
#     checks: 37
#     cited: 37
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.f5_big_ip_tmos_alg.core

# DISA STIG — F5 BIG-IP TMOS ALG Security Technical Implementation Guide
# V1R4 | Release: 4 Benchmark Date: 30 Sep 2026
# 37 rules — every rule in the catalog (9 CAT I): 29 machine-checked,
# 5 machine-checked plus an attestation, 3 attestation-only (DISA's check is a
# documentation review or human judgment); 21 carry DISA's Not Applicable clause.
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

# F5BI-AP-300001 | V-266137 | CAT II | machine
missing_r_f5bi_ap_300001 := [concat(".", p) | some p in [["bigip", "apm", "access_profiles"], ["site", "roles", "user_access_control"]]; not _collected(p)]

default r_f5bi_ap_300001 := false

_ok_r_f5bi_ap_300001(o) if {
	_num(o.max_sessions_per_user) >= 1
	_num(o.max_sessions_per_user) <= 1
}

_ok_r_f5bi_ap_300001(o) if {
	_num(o.max_sessions_per_user) >= 1
	_num(o.max_sessions_per_user) == _num(input.site.apm_max_sessions_per_user_odv)
}

r_f5bi_ap_300001 if {
	count(missing_r_f5bi_ap_300001) == 0
	_objmap(input.bigip.apm.access_profiles)
	every o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300001(o)
	}
	input.site.roles.user_access_control == true
}

na_missing_r_f5bi_ap_300001 := [concat(".", p) | some p in [["site", "roles", "user_access_control"]]; not _collected(p)]

default na_r_f5bi_ap_300001 := false

na_r_f5bi_ap_300001 if {
	count(na_missing_r_f5bi_ap_300001) == 0
	not r_f5bi_ap_300001
	input.site.roles.user_access_control == false
}

default detail_r_f5bi_ap_300001 := ""

detail_r_f5bi_ap_300001 := "F5BI-AP-300001: Not_a_Finding" if r_f5bi_ap_300001

detail_r_f5bi_ap_300001 := "F5BI-AP-300001: Not_Applicable — input.site.roles.user_access_control is false (does not provide user access control intermediary services)" if na_r_f5bi_ap_300001

detail_r_f5bi_ap_300001 := msg if {
	not r_f5bi_ap_300001
	not na_r_f5bi_ap_300001
	count(missing_r_f5bi_ap_300001) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300001", concat(", ", missing_r_f5bi_ap_300001)])
}

detail_r_f5bi_ap_300001 := msg if {
	not r_f5bi_ap_300001
	not na_r_f5bi_ap_300001
	count(missing_r_f5bi_ap_300001) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300001(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300001", "every APM access profile: Max Sessions Per User must be 1, or equal input.site.apm_max_sessions_per_user_odv (0 = unlimited fails) (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300001 := {
	"vuln_id": "V-266137",
	"stig_id": "F5BI-AP-300001",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance providing user access control intermediary services must limit the \"Max Sessions Per User\" to one or an organization-defined number for each access profile.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300001,
	"detail": detail_r_f5bi_ap_300001,
}

default status_r_f5bi_ap_300001 := "Open"

status_r_f5bi_ap_300001 := "Not_a_Finding" if r_f5bi_ap_300001

status_r_f5bi_ap_300001 := "Not_Applicable" if na_r_f5bi_ap_300001

# F5BI-AP-300002 | V-266138 | CAT II | machine
missing_r_f5bi_ap_300002 := [concat(".", p) | some p in [["site", "remote_access_virtual_servers"], ["bigip", "ltm", "virtual_servers"], ["site", "roles", "remote_access"]]; not _collected(p)]

default r_f5bi_ap_300002 := false

_ok_r_f5bi_ap_300002(o) if {
	_nonempty(o.asm_policy)
}

r_f5bi_ap_300002 if {
	count(missing_r_f5bi_ap_300002) == 0
	_scope(input.site.remote_access_virtual_servers)
	every n in input.site.remote_access_virtual_servers {
		_ok_r_f5bi_ap_300002(object.get(input.bigip.ltm.virtual_servers, n, null))
	}
	input.site.roles.remote_access == true
}

na_missing_r_f5bi_ap_300002 := [concat(".", p) | some p in [["site", "roles", "remote_access"]]; not _collected(p)]

default na_r_f5bi_ap_300002 := false

na_r_f5bi_ap_300002 if {
	count(na_missing_r_f5bi_ap_300002) == 0
	not r_f5bi_ap_300002
	input.site.roles.remote_access == false
}

default detail_r_f5bi_ap_300002 := ""

detail_r_f5bi_ap_300002 := "F5BI-AP-300002: Not_a_Finding" if r_f5bi_ap_300002

detail_r_f5bi_ap_300002 := "F5BI-AP-300002: Not_Applicable — input.site.roles.remote_access is false (does not serve as an intermediary for remote access traffic)" if na_r_f5bi_ap_300002

detail_r_f5bi_ap_300002 := msg if {
	not r_f5bi_ap_300002
	not na_r_f5bi_ap_300002
	count(missing_r_f5bi_ap_300002) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300002", concat(", ", missing_r_f5bi_ap_300002)])
}

detail_r_f5bi_ap_300002 := msg if {
	not r_f5bi_ap_300002
	not na_r_f5bi_ap_300002
	count(missing_r_f5bi_ap_300002) == 0
	bad := [n | some n in input.site.remote_access_virtual_servers; not _ok_r_f5bi_ap_300002(object.get(input.bigip.ltm.virtual_servers, n, null))]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300002", "an Application Security policy must be applied to the virtual server (every object named in site.remote_access_virtual_servers; an empty scope fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300002 := {
	"vuln_id": "V-266138",
	"stig_id": "F5BI-AP-300002",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance providing intermediary services for remote access communications traffic must ensure inbound and outbound traffic is monitored for compliance with remote access security policies.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300002,
	"detail": detail_r_f5bi_ap_300002,
}

default status_r_f5bi_ap_300002 := "Open"

status_r_f5bi_ap_300002 := "Not_a_Finding" if r_f5bi_ap_300002

status_r_f5bi_ap_300002 := "Not_Applicable" if na_r_f5bi_ap_300002

# F5BI-AP-300003 | V-266139 | CAT I | machine+attestation
missing_r_f5bi_ap_300003 := [concat(".", p) | some p in [["bigip", "ltm", "virtual_servers"], ["bigip", "ltm", "client_ssl_profiles"], ["site", "roles", "tls_intermediary"]]; not _collected(p)]

default r_f5bi_ap_300003 := false

_ok_r_f5bi_ap_300003(o) if {
	is_array(o.options)
	every x in ["no-sslv3", "no-tlsv1", "no-tlsv1.1"] {
		x in o.options
	}
}

r_f5bi_ap_300003 if {
	count(missing_r_f5bi_ap_300003) == 0
	used := {p | some v in input.bigip.ltm.virtual_servers; some p in v.client_ssl_profiles}
	count(used) > 0
	every p in used {
		_ok_r_f5bi_ap_300003(object.get(input.bigip.ltm.client_ssl_profiles, p, null))
	}
	input.attest.client_ssl_profiles_use_fips_validated_ciphers == true
	input.site.roles.tls_intermediary == true
}

na_missing_r_f5bi_ap_300003 := [concat(".", p) | some p in [["site", "roles", "tls_intermediary"]]; not _collected(p)]

default na_r_f5bi_ap_300003 := false

na_r_f5bi_ap_300003 if {
	count(na_missing_r_f5bi_ap_300003) == 0
	not r_f5bi_ap_300003
	input.site.roles.tls_intermediary == false
}

default detail_r_f5bi_ap_300003 := ""

detail_r_f5bi_ap_300003 := "F5BI-AP-300003: Not_a_Finding" if r_f5bi_ap_300003

detail_r_f5bi_ap_300003 := "F5BI-AP-300003: Not_Applicable — input.site.roles.tls_intermediary is false (does not provide remote access, TLS or TLS-based application intermediary services)" if na_r_f5bi_ap_300003

detail_r_f5bi_ap_300003 := msg if {
	not r_f5bi_ap_300003
	not na_r_f5bi_ap_300003
	count(missing_r_f5bi_ap_300003) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300003", concat(", ", missing_r_f5bi_ap_300003)])
}

detail_r_f5bi_ap_300003 := msg if {
	not r_f5bi_ap_300003
	not na_r_f5bi_ap_300003
	count(missing_r_f5bi_ap_300003) == 0
	bad := [p | some v in input.bigip.ltm.virtual_servers; some p in v.client_ssl_profiles; not _ok_r_f5bi_ap_300003(object.get(input.bigip.ltm.client_ssl_profiles, p, null))]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300003", "every client SSL profile attached to a virtual server must disable SSLv3, TLS 1.0 and TLS 1.1 (options no-sslv3, no-tlsv1, no-tlsv1.1), so TLS 1.2 is the minimum; input.attest.client_ssl_profiles_use_fips_validated_ciphers must be true (the Ciphers of every client SSL profile in use are NIST FIPS-validated)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300003 := {
	"vuln_id": "V-266139",
	"stig_id": "F5BI-AP-300003",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance providing intermediary services for remote access must use FIPS-validated cryptographic algorithms, including TLS 1.2 at a minimum.",
	"check_type": "machine+attestation",
	"status": status_r_f5bi_ap_300003,
	"detail": detail_r_f5bi_ap_300003,
}

default status_r_f5bi_ap_300003 := "Open"

status_r_f5bi_ap_300003 := "Not_a_Finding" if r_f5bi_ap_300003

status_r_f5bi_ap_300003 := "Not_Applicable" if na_r_f5bi_ap_300003

# F5BI-AP-300006 | V-266140 | CAT II | machine
missing_r_f5bi_ap_300006 := [concat(".", p) | some p in [["bigip", "asm", "policies"], ["site", "roles", "content_filtering"]]; not _collected(p)]

default r_f5bi_ap_300006 := false

_ok_r_f5bi_ap_300006(o) if {
	o.enforcement_mode == "blocking"
	every t in ["XPath Injection", "LDAP Injection"] {
		s := o.attack_types[t]
		_num(s.signatures) > 0
		_num(s.blocking_enforced) == _num(s.signatures)
	}
}

r_f5bi_ap_300006 if {
	count(missing_r_f5bi_ap_300006) == 0
	_objmap(input.bigip.asm.policies)
	every o in input.bigip.asm.policies {
		_ok_r_f5bi_ap_300006(o)
	}
	input.site.roles.content_filtering == true
}

na_missing_r_f5bi_ap_300006 := [concat(".", p) | some p in [["site", "roles", "content_filtering"]]; not _collected(p)]

default na_r_f5bi_ap_300006 := false

na_r_f5bi_ap_300006 if {
	count(na_missing_r_f5bi_ap_300006) == 0
	not r_f5bi_ap_300006
	input.site.roles.content_filtering == false
}

default detail_r_f5bi_ap_300006 := ""

detail_r_f5bi_ap_300006 := "F5BI-AP-300006: Not_a_Finding" if r_f5bi_ap_300006

detail_r_f5bi_ap_300006 := "F5BI-AP-300006: Not_Applicable — input.site.roles.content_filtering is false (does not perform content filtering)" if na_r_f5bi_ap_300006

detail_r_f5bi_ap_300006 := msg if {
	not r_f5bi_ap_300006
	not na_r_f5bi_ap_300006
	count(missing_r_f5bi_ap_300006) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300006", concat(", ", missing_r_f5bi_ap_300006)])
}

detail_r_f5bi_ap_300006 := msg if {
	not r_f5bi_ap_300006
	not na_r_f5bi_ap_300006
	count(missing_r_f5bi_ap_300006) == 0
	bad := [n | some n, o in input.bigip.asm.policies; not _ok_r_f5bi_ap_300006(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300006", "every ASM security policy: enforcement mode blocking, and every XPath Injection / LDAP Injection attack signature set to Block with status Enforced (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300006 := {
	"vuln_id": "V-266140",
	"stig_id": "F5BI-AP-300006",
	"severity": "CAT II",
	"rule_title": "To protect against data mining, the F5 BIG-IP appliance providing content filtering must prevent code injection attacks from being launched against data storage objects, including, at a minimum, databases, database recor",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300006,
	"detail": detail_r_f5bi_ap_300006,
}

default status_r_f5bi_ap_300006 := "Open"

status_r_f5bi_ap_300006 := "Not_a_Finding" if r_f5bi_ap_300006

status_r_f5bi_ap_300006 := "Not_Applicable" if na_r_f5bi_ap_300006

# F5BI-AP-300007 | V-266141 | CAT II | machine
missing_r_f5bi_ap_300007 := [concat(".", p) | some p in [["bigip", "asm", "policies"], ["site", "roles", "content_filtering"]]; not _collected(p)]

default r_f5bi_ap_300007 := false

_ok_r_f5bi_ap_300007(o) if {
	o.enforcement_mode == "blocking"
	every t in ["Buffer Overflow", "Server Side Code Injection"] {
		s := o.attack_types[t]
		_num(s.signatures) > 0
		_num(s.blocking_enforced) == _num(s.signatures)
	}
}

r_f5bi_ap_300007 if {
	count(missing_r_f5bi_ap_300007) == 0
	_objmap(input.bigip.asm.policies)
	every o in input.bigip.asm.policies {
		_ok_r_f5bi_ap_300007(o)
	}
	input.site.roles.content_filtering == true
}

na_missing_r_f5bi_ap_300007 := [concat(".", p) | some p in [["site", "roles", "content_filtering"]]; not _collected(p)]

default na_r_f5bi_ap_300007 := false

na_r_f5bi_ap_300007 if {
	count(na_missing_r_f5bi_ap_300007) == 0
	not r_f5bi_ap_300007
	input.site.roles.content_filtering == false
}

default detail_r_f5bi_ap_300007 := ""

detail_r_f5bi_ap_300007 := "F5BI-AP-300007: Not_a_Finding" if r_f5bi_ap_300007

detail_r_f5bi_ap_300007 := "F5BI-AP-300007: Not_Applicable — input.site.roles.content_filtering is false (does not perform content filtering)" if na_r_f5bi_ap_300007

detail_r_f5bi_ap_300007 := msg if {
	not r_f5bi_ap_300007
	not na_r_f5bi_ap_300007
	count(missing_r_f5bi_ap_300007) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300007", concat(", ", missing_r_f5bi_ap_300007)])
}

detail_r_f5bi_ap_300007 := msg if {
	not r_f5bi_ap_300007
	not na_r_f5bi_ap_300007
	count(missing_r_f5bi_ap_300007) == 0
	bad := [n | some n, o in input.bigip.asm.policies; not _ok_r_f5bi_ap_300007(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300007", "every ASM security policy: enforcement mode blocking, and every Buffer Overflow / Server Side Code Injection attack signature set to Block with status Enforced (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300007 := {
	"vuln_id": "V-266141",
	"stig_id": "F5BI-AP-300007",
	"severity": "CAT II",
	"rule_title": "To protect against data mining, the F5 BIG-IP appliance providing content filtering must prevent code injection attacks launched against application objects including, at a minimum, application URLs and application code.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300007,
	"detail": detail_r_f5bi_ap_300007,
}

default status_r_f5bi_ap_300007 := "Open"

status_r_f5bi_ap_300007 := "Not_a_Finding" if r_f5bi_ap_300007

status_r_f5bi_ap_300007 := "Not_Applicable" if na_r_f5bi_ap_300007

# F5BI-AP-300008 | V-266142 | CAT II | machine
missing_r_f5bi_ap_300008 := [concat(".", p) | some p in [["bigip", "asm", "policies"], ["site", "roles", "content_filtering"]]; not _collected(p)]

default r_f5bi_ap_300008 := false

_ok_r_f5bi_ap_300008(o) if {
	o.enforcement_mode == "blocking"
	every t in ["SQL-Injection"] {
		s := o.attack_types[t]
		_num(s.signatures) > 0
		_num(s.blocking_enforced) == _num(s.signatures)
	}
}

r_f5bi_ap_300008 if {
	count(missing_r_f5bi_ap_300008) == 0
	_objmap(input.bigip.asm.policies)
	every o in input.bigip.asm.policies {
		_ok_r_f5bi_ap_300008(o)
	}
	input.site.roles.content_filtering == true
}

na_missing_r_f5bi_ap_300008 := [concat(".", p) | some p in [["site", "roles", "content_filtering"]]; not _collected(p)]

default na_r_f5bi_ap_300008 := false

na_r_f5bi_ap_300008 if {
	count(na_missing_r_f5bi_ap_300008) == 0
	not r_f5bi_ap_300008
	input.site.roles.content_filtering == false
}

default detail_r_f5bi_ap_300008 := ""

detail_r_f5bi_ap_300008 := "F5BI-AP-300008: Not_a_Finding" if r_f5bi_ap_300008

detail_r_f5bi_ap_300008 := "F5BI-AP-300008: Not_Applicable — input.site.roles.content_filtering is false (does not perform content filtering)" if na_r_f5bi_ap_300008

detail_r_f5bi_ap_300008 := msg if {
	not r_f5bi_ap_300008
	not na_r_f5bi_ap_300008
	count(missing_r_f5bi_ap_300008) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300008", concat(", ", missing_r_f5bi_ap_300008)])
}

detail_r_f5bi_ap_300008 := msg if {
	not r_f5bi_ap_300008
	not na_r_f5bi_ap_300008
	count(missing_r_f5bi_ap_300008) == 0
	bad := [n | some n, o in input.bigip.asm.policies; not _ok_r_f5bi_ap_300008(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300008", "every ASM security policy: enforcement mode blocking, and every SQL-Injection attack signature set to Block with status Enforced (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300008 := {
	"vuln_id": "V-266142",
	"stig_id": "F5BI-AP-300008",
	"severity": "CAT II",
	"rule_title": "To protect against data mining, the F5 BIG-IP appliance providing content filtering must prevent SQL injection attacks launched against data storage objects, including, at a minimum, databases, database records, and data",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300008,
	"detail": detail_r_f5bi_ap_300008,
}

default status_r_f5bi_ap_300008 := "Open"

status_r_f5bi_ap_300008 := "Not_a_Finding" if r_f5bi_ap_300008

status_r_f5bi_ap_300008 := "Not_Applicable" if na_r_f5bi_ap_300008

# F5BI-AP-300012 | V-266143 | CAT I | machine
missing_r_f5bi_ap_300012 := [concat(".", p) | some p in [["bigip", "apm", "access_profiles"], ["collection_status", "apm_access_profiles"], ["site", "roles", "user_access_control"]]; not _collected(p)]

default r_f5bi_ap_300012 := false

_ok_r_f5bi_ap_300012(o) if {
	is_array(o.agents)
	every a in o.agents {
		_ok_r_f5bi_ap_300012_ra(a)
	}
}

_ok_r_f5bi_ap_300012_ra(a) if a.type != "resource-assign"

_ok_r_f5bi_ap_300012_ra(a) if {
	a.type == "resource-assign"
	count(a.expressions) > 0
	every e in a.expressions {
		count(e.acls) > 0
	}
}

r_f5bi_ap_300012 if {
	count(missing_r_f5bi_ap_300012) == 0
	is_object(input.bigip.apm.access_profiles)
	_ran("apm_access_profiles")
	every o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300012(o)
	}
	input.site.roles.user_access_control == true
}

na_missing_r_f5bi_ap_300012 := [concat(".", p) | some p in [["site", "roles", "user_access_control"]]; not _collected(p)]

default na_r_f5bi_ap_300012 := false

na_r_f5bi_ap_300012 if {
	count(na_missing_r_f5bi_ap_300012) == 0
	not r_f5bi_ap_300012
	input.site.roles.user_access_control == false
}

default detail_r_f5bi_ap_300012 := ""

detail_r_f5bi_ap_300012 := "F5BI-AP-300012: Not_a_Finding" if r_f5bi_ap_300012

detail_r_f5bi_ap_300012 := "F5BI-AP-300012: Not_Applicable — input.site.roles.user_access_control is false (does not provide user access control intermediary services)" if na_r_f5bi_ap_300012

detail_r_f5bi_ap_300012 := msg if {
	not r_f5bi_ap_300012
	not na_r_f5bi_ap_300012
	count(missing_r_f5bi_ap_300012) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300012", concat(", ", missing_r_f5bi_ap_300012)])
}

detail_r_f5bi_ap_300012 := msg if {
	not r_f5bi_ap_300012
	not na_r_f5bi_ap_300012
	count(missing_r_f5bi_ap_300012) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300012(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300012", "every APM access profile: every Advanced Resource Assign expression must name an authorization list (ACL); a profile with no Advanced Resource Assign agent passes", _names_or_none(bad)])
}

finding_r_f5bi_ap_300012 := {
	"vuln_id": "V-266143",
	"stig_id": "F5BI-AP-300012",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance providing user access control intermediary services must enforce approved authorizations for logical access to information and system resources by employing identity-based, role-based, and/or attr",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300012,
	"detail": detail_r_f5bi_ap_300012,
}

default status_r_f5bi_ap_300012 := "Open"

status_r_f5bi_ap_300012 := "Not_a_Finding" if r_f5bi_ap_300012

status_r_f5bi_ap_300012 := "Not_Applicable" if na_r_f5bi_ap_300012

# F5BI-AP-300013 | V-266144 | CAT I | machine+attestation
missing_r_f5bi_ap_300013 := [concat(".", p) | some p in [["bigip", "afm", "active_policies"]]; not _collected(p)]

default r_f5bi_ap_300013 := false

_ok_r_f5bi_ap_300013(o) if {
	o.policy_type == "enforced"
}

r_f5bi_ap_300013 if {
	count(missing_r_f5bi_ap_300013) == 0
	_objmap(input.bigip.afm.active_policies)
	every o in input.bigip.afm.active_policies {
		_ok_r_f5bi_ap_300013(o)
	}
	input.attest.afm_rules_enforce_approved_authorizations == true
}

default detail_r_f5bi_ap_300013 := ""

detail_r_f5bi_ap_300013 := "F5BI-AP-300013: Not_a_Finding" if r_f5bi_ap_300013

detail_r_f5bi_ap_300013 := msg if {
	not r_f5bi_ap_300013
	count(missing_r_f5bi_ap_300013) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300013", concat(", ", missing_r_f5bi_ap_300013)])
}

detail_r_f5bi_ap_300013 := msg if {
	not r_f5bi_ap_300013
	count(missing_r_f5bi_ap_300013) == 0
	bad := [n | some n, o in input.bigip.afm.active_policies; not _ok_r_f5bi_ap_300013(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300013", "every Network Firewall active-rules context: Policy Type Enforced (an empty list fails); input.attest.afm_rules_enforce_approved_authorizations must be true (the active rules in each context enforce the approved information-flow authorizations)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300013 := {
	"vuln_id": "V-266144",
	"stig_id": "F5BI-AP-300013",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance providing user access control intermediary services must implement attribute- and content-based inspection of the source, destination, headers, and/or content of the communications traffic.",
	"check_type": "machine+attestation",
	"status": status_r_f5bi_ap_300013,
	"detail": detail_r_f5bi_ap_300013,
}

default status_r_f5bi_ap_300013 := "Open"

status_r_f5bi_ap_300013 := "Not_a_Finding" if r_f5bi_ap_300013

# F5BI-AP-300015 | V-266145 | CAT II | machine
missing_r_f5bi_ap_300015 := [concat(".", p) | some p in [["bigip", "apm", "access_profiles"]]; not _collected(p)]

default r_f5bi_ap_300015 := false

_ok_r_f5bi_ap_300015(o) if {
	some a in o.agents
	a.type in {"message-box", "logon-page"}
	_ws(a.message) == "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. By using this IS (which includes any device attached to this IS), you consent to the following conditions: -The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations. -At any time, the USG may inspect and seize data stored on this IS. -Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose. -This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy. -Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details."
}

r_f5bi_ap_300015 if {
	count(missing_r_f5bi_ap_300015) == 0
	_objmap(input.bigip.apm.access_profiles)
	every o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300015(o)
	}
}

default detail_r_f5bi_ap_300015 := ""

detail_r_f5bi_ap_300015 := "F5BI-AP-300015: Not_a_Finding" if r_f5bi_ap_300015

detail_r_f5bi_ap_300015 := msg if {
	not r_f5bi_ap_300015
	count(missing_r_f5bi_ap_300015) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300015", concat(", ", missing_r_f5bi_ap_300015)])
}

detail_r_f5bi_ap_300015 := msg if {
	not r_f5bi_ap_300015
	count(missing_r_f5bi_ap_300015) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300015(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300015", "every APM access profile: the per-session policy displays the Standard Mandatory DoW Notice and Consent Banner (message box or logon page, exact text) (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300015 := {
	"vuln_id": "V-266145",
	"stig_id": "F5BI-AP-300015",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance providing user access control intermediary services must display the Standard Mandatory DoW-approved Notice and Consent Banner before granting access to the network.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300015,
	"detail": detail_r_f5bi_ap_300015,
}

default status_r_f5bi_ap_300015 := "Open"

status_r_f5bi_ap_300015 := "Not_a_Finding" if r_f5bi_ap_300015

# F5BI-AP-300018 | V-266146 | CAT II | machine
missing_r_f5bi_ap_300018 := [concat(".", p) | some p in [["bigip", "apm", "log_settings"], ["bigip", "apm", "access_profiles"]]; not _collected(p)]

default r_f5bi_ap_300018 := false

_ok_r_f5bi_ap_300018_leg1(o) if {
	"/Common/default-log-setting" in o.log_settings
}

r_f5bi_ap_300018 if {
	count(missing_r_f5bi_ap_300018) == 0
	input.bigip.apm.log_settings["/Common/default-log-setting"].access_system_logs == "enabled"
	levels := input.bigip.apm.log_settings["/Common/default-log-setting"].levels
	_objmap(levels)
	every l in levels {
		l == "notice"
	}
	_objmap(input.bigip.apm.access_profiles)
	every o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300018_leg1(o)
	}
}

default detail_r_f5bi_ap_300018 := ""

detail_r_f5bi_ap_300018 := "F5BI-AP-300018: Not_a_Finding" if r_f5bi_ap_300018

detail_r_f5bi_ap_300018 := msg if {
	not r_f5bi_ap_300018
	count(missing_r_f5bi_ap_300018) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300018", concat(", ", missing_r_f5bi_ap_300018)])
}

detail_r_f5bi_ap_300018 := msg if {
	not r_f5bi_ap_300018
	count(missing_r_f5bi_ap_300018) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300018_leg1(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300018", "default-log-setting has Access System Logs enabled with every item at Notice, and every access profile selects default-log-setting", _names_or_none(bad)])
}

finding_r_f5bi_ap_300018 := {
	"vuln_id": "V-266146",
	"stig_id": "F5BI-AP-300018",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must generate event log records that can be forwarded to the centralized events log.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300018,
	"detail": detail_r_f5bi_ap_300018,
}

default status_r_f5bi_ap_300018 := "Open"

status_r_f5bi_ap_300018 := "Not_a_Finding" if r_f5bi_ap_300018

# F5BI-AP-300041 | V-266147 | CAT II | machine
missing_r_f5bi_ap_300041 := [concat(".", p) | some p in [["site", "smtp_virtual_servers"], ["bigip", "ltm", "virtual_servers"], ["site", "roles", "smtp_proxy"], ["bigip", "ltm", "smtp_profiles"]]; not _collected(p)]

default r_f5bi_ap_300041 := false

_ok_r_f5bi_ap_300041(o) if {
	_nonempty(o.smtp_profile)
	_on(input.bigip.ltm.smtp_profiles[o.smtp_profile].protocol_security)
}

r_f5bi_ap_300041 if {
	count(missing_r_f5bi_ap_300041) == 0
	_scope(input.site.smtp_virtual_servers)
	every n in input.site.smtp_virtual_servers {
		_ok_r_f5bi_ap_300041(object.get(input.bigip.ltm.virtual_servers, n, null))
	}
	input.site.roles.smtp_proxy == true
}

na_missing_r_f5bi_ap_300041 := [concat(".", p) | some p in [["site", "roles", "smtp_proxy"]]; not _collected(p)]

default na_r_f5bi_ap_300041 := false

na_r_f5bi_ap_300041 if {
	count(na_missing_r_f5bi_ap_300041) == 0
	not r_f5bi_ap_300041
	input.site.roles.smtp_proxy == false
}

default detail_r_f5bi_ap_300041 := ""

detail_r_f5bi_ap_300041 := "F5BI-AP-300041: Not_a_Finding" if r_f5bi_ap_300041

detail_r_f5bi_ap_300041 := "F5BI-AP-300041: Not_Applicable — input.site.roles.smtp_proxy is false (does not provide SMTP intermediary services)" if na_r_f5bi_ap_300041

detail_r_f5bi_ap_300041 := msg if {
	not r_f5bi_ap_300041
	not na_r_f5bi_ap_300041
	count(missing_r_f5bi_ap_300041) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300041", concat(", ", missing_r_f5bi_ap_300041)])
}

detail_r_f5bi_ap_300041 := msg if {
	not r_f5bi_ap_300041
	not na_r_f5bi_ap_300041
	count(missing_r_f5bi_ap_300041) == 0
	bad := [n | some n in input.site.smtp_virtual_servers; not _ok_r_f5bi_ap_300041(object.get(input.bigip.ltm.virtual_servers, n, null))]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300041", "an SMTP profile with Protocol Security enabled must be selected on the SMTP virtual server (every object named in site.smtp_virtual_servers; an empty scope fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300041 := {
	"vuln_id": "V-266147",
	"stig_id": "F5BI-AP-300041",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance that provides intermediary services for SMTP must inspect inbound and outbound SMTP and Extended SMTP communications traffic for protocol compliance and protocol anomalies.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300041,
	"detail": detail_r_f5bi_ap_300041,
}

default status_r_f5bi_ap_300041 := "Open"

status_r_f5bi_ap_300041 := "Not_a_Finding" if r_f5bi_ap_300041

status_r_f5bi_ap_300041 := "Not_Applicable" if na_r_f5bi_ap_300041

# F5BI-AP-300042 | V-266148 | CAT II | machine
missing_r_f5bi_ap_300042 := [concat(".", p) | some p in [["site", "ftp_virtual_servers"], ["bigip", "ltm", "virtual_servers"], ["site", "roles", "ftp_proxy"], ["bigip", "ltm", "ftp_profiles"]]; not _collected(p)]

default r_f5bi_ap_300042 := false

_ok_r_f5bi_ap_300042(o) if {
	_nonempty(o.ftp_profile)
	_on(input.bigip.ltm.ftp_profiles[o.ftp_profile].protocol_security)
}

r_f5bi_ap_300042 if {
	count(missing_r_f5bi_ap_300042) == 0
	_scope(input.site.ftp_virtual_servers)
	every n in input.site.ftp_virtual_servers {
		_ok_r_f5bi_ap_300042(object.get(input.bigip.ltm.virtual_servers, n, null))
	}
	input.site.roles.ftp_proxy == true
}

na_missing_r_f5bi_ap_300042 := [concat(".", p) | some p in [["site", "roles", "ftp_proxy"]]; not _collected(p)]

default na_r_f5bi_ap_300042 := false

na_r_f5bi_ap_300042 if {
	count(na_missing_r_f5bi_ap_300042) == 0
	not r_f5bi_ap_300042
	input.site.roles.ftp_proxy == false
}

default detail_r_f5bi_ap_300042 := ""

detail_r_f5bi_ap_300042 := "F5BI-AP-300042: Not_a_Finding" if r_f5bi_ap_300042

detail_r_f5bi_ap_300042 := "F5BI-AP-300042: Not_Applicable — input.site.roles.ftp_proxy is false (does not provide FTP intermediary services)" if na_r_f5bi_ap_300042

detail_r_f5bi_ap_300042 := msg if {
	not r_f5bi_ap_300042
	not na_r_f5bi_ap_300042
	count(missing_r_f5bi_ap_300042) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300042", concat(", ", missing_r_f5bi_ap_300042)])
}

detail_r_f5bi_ap_300042 := msg if {
	not r_f5bi_ap_300042
	not na_r_f5bi_ap_300042
	count(missing_r_f5bi_ap_300042) == 0
	bad := [n | some n in input.site.ftp_virtual_servers; not _ok_r_f5bi_ap_300042(object.get(input.bigip.ltm.virtual_servers, n, null))]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300042", "an FTP profile with Protocol Security enabled must be selected on the FTP virtual server (every object named in site.ftp_virtual_servers; an empty scope fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300042 := {
	"vuln_id": "V-266148",
	"stig_id": "F5BI-AP-300042",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance that intermediary services for FTP must inspect inbound and outbound FTP communications traffic for protocol compliance and protocol anomalies.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300042,
	"detail": detail_r_f5bi_ap_300042,
}

default status_r_f5bi_ap_300042 := "Open"

status_r_f5bi_ap_300042 := "Not_a_Finding" if r_f5bi_ap_300042

status_r_f5bi_ap_300042 := "Not_Applicable" if na_r_f5bi_ap_300042

# F5BI-AP-300043 | V-266149 | CAT II | machine+attestation
missing_r_f5bi_ap_300043 := [concat(".", p) | some p in [["site", "http_virtual_servers"], ["bigip", "ltm", "virtual_servers"], ["site", "roles", "http_proxy"], ["bigip", "asm", "policies"]]; not _collected(p)]

default r_f5bi_ap_300043 := false

_ok_r_f5bi_ap_300043(o) if {
	_nonempty(o.asm_policy)
	_on(input.bigip.asm.policies[o.asm_policy].http_protocol_compliance)
}

r_f5bi_ap_300043 if {
	count(missing_r_f5bi_ap_300043) == 0
	_scope(input.site.http_virtual_servers)
	every n in input.site.http_virtual_servers {
		_ok_r_f5bi_ap_300043(object.get(input.bigip.ltm.virtual_servers, n, null))
	}
	input.attest.asm_http_compliance_criteria_appropriate == true
	input.site.roles.http_proxy == true
}

na_missing_r_f5bi_ap_300043 := [concat(".", p) | some p in [["site", "roles", "http_proxy"]]; not _collected(p)]

default na_r_f5bi_ap_300043 := false

na_r_f5bi_ap_300043 if {
	count(na_missing_r_f5bi_ap_300043) == 0
	not r_f5bi_ap_300043
	input.site.roles.http_proxy == false
}

default detail_r_f5bi_ap_300043 := ""

detail_r_f5bi_ap_300043 := "F5BI-AP-300043: Not_a_Finding" if r_f5bi_ap_300043

detail_r_f5bi_ap_300043 := "F5BI-AP-300043: Not_Applicable — input.site.roles.http_proxy is false (does not provide HTTP intermediary services)" if na_r_f5bi_ap_300043

detail_r_f5bi_ap_300043 := msg if {
	not r_f5bi_ap_300043
	not na_r_f5bi_ap_300043
	count(missing_r_f5bi_ap_300043) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300043", concat(", ", missing_r_f5bi_ap_300043)])
}

detail_r_f5bi_ap_300043 := msg if {
	not r_f5bi_ap_300043
	not na_r_f5bi_ap_300043
	count(missing_r_f5bi_ap_300043) == 0
	bad := [n | some n in input.site.http_virtual_servers; not _ok_r_f5bi_ap_300043(object.get(input.bigip.ltm.virtual_servers, n, null))]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300043", "an Application Security policy with HTTP protocol compliance checks enabled must be selected on the HTTP virtual server (every object named in site.http_virtual_servers; an empty scope fails); input.attest.asm_http_compliance_criteria_appropriate must be true (the HTTP protocol compliance inspection criteria selected are the proper ones)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300043 := {
	"vuln_id": "V-266149",
	"stig_id": "F5BI-AP-300043",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance that provides intermediary services for HTTP must inspect inbound and outbound HTTP traffic for protocol compliance and protocol anomalies.",
	"check_type": "machine+attestation",
	"status": status_r_f5bi_ap_300043,
	"detail": detail_r_f5bi_ap_300043,
}

default status_r_f5bi_ap_300043 := "Open"

status_r_f5bi_ap_300043 := "Not_a_Finding" if r_f5bi_ap_300043

status_r_f5bi_ap_300043 := "Not_Applicable" if na_r_f5bi_ap_300043

# F5BI-AP-300045 | V-266150 | CAT I | machine
missing_r_f5bi_ap_300045 := [concat(".", p) | some p in [["bigip", "ltm", "virtual_servers"], ["site", "ppsm_approved_ports"], ["collection_status", "virtual_servers"]]; not _collected(p)]

default r_f5bi_ap_300045 := false

_ok_r_f5bi_ap_300045(o) if {
	p := _num(o.port)
	p in {_num(x) | some x in input.site.ppsm_approved_ports}
}

r_f5bi_ap_300045 if {
	count(missing_r_f5bi_ap_300045) == 0
	is_object(input.bigip.ltm.virtual_servers)
	_ran("virtual_servers")
	every o in input.bigip.ltm.virtual_servers {
		_ok_r_f5bi_ap_300045(o)
	}
}

default detail_r_f5bi_ap_300045 := ""

detail_r_f5bi_ap_300045 := "F5BI-AP-300045: Not_a_Finding" if r_f5bi_ap_300045

detail_r_f5bi_ap_300045 := msg if {
	not r_f5bi_ap_300045
	count(missing_r_f5bi_ap_300045) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300045", concat(", ", missing_r_f5bi_ap_300045)])
}

detail_r_f5bi_ap_300045 := msg if {
	not r_f5bi_ap_300045
	count(missing_r_f5bi_ap_300045) == 0
	bad := [n | some n, o in input.bigip.ltm.virtual_servers; not _ok_r_f5bi_ap_300045(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300045", "every virtual server must listen only on a port approved in the PPSM CAL (input.site.ppsm_approved_ports)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300045 := {
	"vuln_id": "V-266150",
	"stig_id": "F5BI-AP-300045",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must be configured to prohibit or restrict the use of unnecessary or prohibited functions, ports, protocols, and/or services, including those defined in the PPSM CAL and vulnerability assessments.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300045,
	"detail": detail_r_f5bi_ap_300045,
}

default status_r_f5bi_ap_300045 := "Open"

status_r_f5bi_ap_300045 := "Not_a_Finding" if r_f5bi_ap_300045

# F5BI-AP-300047 | V-266152 | CAT I | machine
missing_r_f5bi_ap_300047 := [concat(".", p) | some p in [["bigip", "apm", "access_profiles"]]; not _collected(p)]

default r_f5bi_ap_300047 := false

_ok_r_f5bi_ap_300047(o) if {
	some a in o.agents
	a.type == "aaa"
	a.server_type in {"ldap", "radius", "tacacs", "active-directory"}
}

r_f5bi_ap_300047 if {
	count(missing_r_f5bi_ap_300047) == 0
	_objmap(input.bigip.apm.access_profiles)
	every o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300047(o)
	}
}

default detail_r_f5bi_ap_300047 := ""

detail_r_f5bi_ap_300047 := "F5BI-AP-300047: Not_a_Finding" if r_f5bi_ap_300047

detail_r_f5bi_ap_300047 := msg if {
	not r_f5bi_ap_300047
	count(missing_r_f5bi_ap_300047) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300047", concat(", ", missing_r_f5bi_ap_300047)])
}

detail_r_f5bi_ap_300047 := msg if {
	not r_f5bi_ap_300047
	count(missing_r_f5bi_ap_300047) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300047(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300047", "every APM access profile: the per-session policy authenticates users against an authentication server (LDAP, RADIUS, TACACS+ or Active Directory AAA agent) (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300047 := {
	"vuln_id": "V-266152",
	"stig_id": "F5BI-AP-300047",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance providing user authentication intermediary services must uniquely identify and authenticate users using redundant authentication servers and multifactor authentication (MFA).",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300047,
	"detail": detail_r_f5bi_ap_300047,
}

default status_r_f5bi_ap_300047 := "Open"

status_r_f5bi_ap_300047 := "Not_a_Finding" if r_f5bi_ap_300047

# F5BI-AP-300052 | V-266153 | CAT I | machine
missing_r_f5bi_ap_300052 := [concat(".", p) | some p in [["bigip", "apm", "access_profiles"], ["site", "roles", "tls_intermediary"]]; not _collected(p)]

default r_f5bi_ap_300052 := false

_ok_r_f5bi_ap_300052(o) if {
	some a in o.agents
	a.type == "ocsp-auth"
	a.cert_type == "machine"
}

_ok_r_f5bi_ap_300052(o) if {
	some a in o.agents
	a.type == "crldp"
}

r_f5bi_ap_300052 if {
	count(missing_r_f5bi_ap_300052) == 0
	_objmap(input.bigip.apm.access_profiles)
	every o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300052(o)
	}
	input.site.roles.tls_intermediary == true
}

na_missing_r_f5bi_ap_300052 := [concat(".", p) | some p in [["site", "roles", "tls_intermediary"]]; not _collected(p)]

default na_r_f5bi_ap_300052 := false

na_r_f5bi_ap_300052 if {
	count(na_missing_r_f5bi_ap_300052) == 0
	not r_f5bi_ap_300052
	input.site.roles.tls_intermediary == false
}

default detail_r_f5bi_ap_300052 := ""

detail_r_f5bi_ap_300052 := "F5BI-AP-300052: Not_a_Finding" if r_f5bi_ap_300052

detail_r_f5bi_ap_300052 := "F5BI-AP-300052: Not_Applicable — input.site.roles.tls_intermediary is false (does not provide TLS or TLS-based intermediary services)" if na_r_f5bi_ap_300052

detail_r_f5bi_ap_300052 := msg if {
	not r_f5bi_ap_300052
	not na_r_f5bi_ap_300052
	count(missing_r_f5bi_ap_300052) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300052", concat(", ", missing_r_f5bi_ap_300052)])
}

detail_r_f5bi_ap_300052 := msg if {
	not r_f5bi_ap_300052
	not na_r_f5bi_ap_300052
	count(missing_r_f5bi_ap_300052) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300052(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300052", "every APM access profile: an OCSP Auth agent of type Machine or a CRLDP agent is configured (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300052 := {
	"vuln_id": "V-266153",
	"stig_id": "F5BI-AP-300052",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must configure certification path validation to ensure revoked machine credentials are prohibited from establishing an allowed session.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300052,
	"detail": detail_r_f5bi_ap_300052,
}

default status_r_f5bi_ap_300052 := "Open"

status_r_f5bi_ap_300052 := "Not_a_Finding" if r_f5bi_ap_300052

status_r_f5bi_ap_300052 := "Not_Applicable" if na_r_f5bi_ap_300052

# F5BI-AP-300054 | V-266154 | CAT II | machine
missing_r_f5bi_ap_300054 := [concat(".", p) | some p in [["bigip", "apm", "access_profiles"], ["site", "roles", "pki_user_auth"]]; not _collected(p)]

default r_f5bi_ap_300054 := false

_ok_r_f5bi_ap_300054(o) if {
	revs := [a | some a in o.agents; a.type in {"ocsp-auth", "crldp"}]
	count(revs) > 0
	every a in revs {
		a.fallback == "deny"
	}
}

r_f5bi_ap_300054 if {
	count(missing_r_f5bi_ap_300054) == 0
	_objmap(input.bigip.apm.access_profiles)
	every o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300054(o)
	}
	input.site.roles.pki_user_auth == true
}

na_missing_r_f5bi_ap_300054 := [concat(".", p) | some p in [["site", "roles", "pki_user_auth"]]; not _collected(p)]

default na_r_f5bi_ap_300054 := false

na_r_f5bi_ap_300054 if {
	count(na_missing_r_f5bi_ap_300054) == 0
	not r_f5bi_ap_300054
	input.site.roles.pki_user_auth == false
}

default detail_r_f5bi_ap_300054 := ""

detail_r_f5bi_ap_300054 := "F5BI-AP-300054: Not_a_Finding" if r_f5bi_ap_300054

detail_r_f5bi_ap_300054 := "F5BI-AP-300054: Not_Applicable — input.site.roles.pki_user_auth is false (does not provide PKI-based user authentication intermediary services)" if na_r_f5bi_ap_300054

detail_r_f5bi_ap_300054 := msg if {
	not r_f5bi_ap_300054
	not na_r_f5bi_ap_300054
	count(missing_r_f5bi_ap_300054) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300054", concat(", ", missing_r_f5bi_ap_300054)])
}

detail_r_f5bi_ap_300054 := msg if {
	not r_f5bi_ap_300054
	not na_r_f5bi_ap_300054
	count(missing_r_f5bi_ap_300054) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300054(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300054", "every APM access profile: an OCSP Auth and/or CRLDP agent is configured and the fallback branch of every one ends in Deny (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300054 := {
	"vuln_id": "V-266154",
	"stig_id": "F5BI-AP-300054",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance providing user authentication intermediary services using PKI-based user authentication must implement a local cache of revocation data to support path discovery and validation in case of the inab",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300054,
	"detail": detail_r_f5bi_ap_300054,
}

default status_r_f5bi_ap_300054 := "Open"

status_r_f5bi_ap_300054 := "Not_a_Finding" if r_f5bi_ap_300054

status_r_f5bi_ap_300054 := "Not_Applicable" if na_r_f5bi_ap_300054

# F5BI-AP-300056 | V-266155 | CAT I | machine
missing_r_f5bi_ap_300056 := [concat(".", p) | some p in [["bigip", "apm", "access_profiles"]]; not _collected(p)]

default r_f5bi_ap_300056 := false

_ok_r_f5bi_ap_300056(o) if {
	_num(o.inactivity_timeout) >= 1
	_num(o.inactivity_timeout) <= 900
}

r_f5bi_ap_300056 if {
	count(missing_r_f5bi_ap_300056) == 0
	_objmap(input.bigip.apm.access_profiles)
	every o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300056(o)
	}
}

default detail_r_f5bi_ap_300056 := ""

detail_r_f5bi_ap_300056 := "F5BI-AP-300056: Not_a_Finding" if r_f5bi_ap_300056

detail_r_f5bi_ap_300056 := msg if {
	not r_f5bi_ap_300056
	count(missing_r_f5bi_ap_300056) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300056", concat(", ", missing_r_f5bi_ap_300056)])
}

detail_r_f5bi_ap_300056 := msg if {
	not r_f5bi_ap_300056
	count(missing_r_f5bi_ap_300056) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300056(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300056", "every APM access profile: Inactivity Timeout 1-900 seconds (0 = never times out fails) (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300056 := {
	"vuln_id": "V-266155",
	"stig_id": "F5BI-AP-300056",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must terminate all network connections associated with a communications session at the end of the session or after 15 minutes of inactivity.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300056,
	"detail": detail_r_f5bi_ap_300056,
}

default status_r_f5bi_ap_300056 := "Open"

status_r_f5bi_ap_300056 := "Not_a_Finding" if r_f5bi_ap_300056

# F5BI-AP-300059 | V-266156 | CAT II | machine
missing_r_f5bi_ap_300059 := [concat(".", p) | some p in [["site", "dos_families"], ["bigip", "dos", "device_protection"], ["site", "roles", "content_filtering"]]; not _collected(p)]

default r_f5bi_ap_300059 := false

_ok_r_f5bi_ap_300059(o) if {
	_objmap(o.vectors)
	every v in o.vectors {
		v.state == "mitigate"
	}
}

r_f5bi_ap_300059 if {
	count(missing_r_f5bi_ap_300059) == 0
	_scope(input.site.dos_families)
	every n in input.site.dos_families {
		_ok_r_f5bi_ap_300059(object.get(input.bigip.dos.device_protection, n, null))
	}
	input.site.roles.content_filtering == true
}

na_missing_r_f5bi_ap_300059 := [concat(".", p) | some p in [["site", "roles", "content_filtering"]]; not _collected(p)]

default na_r_f5bi_ap_300059 := false

na_r_f5bi_ap_300059 if {
	count(na_missing_r_f5bi_ap_300059) == 0
	not r_f5bi_ap_300059
	input.site.roles.content_filtering == false
}

default detail_r_f5bi_ap_300059 := ""

detail_r_f5bi_ap_300059 := "F5BI-AP-300059: Not_a_Finding" if r_f5bi_ap_300059

detail_r_f5bi_ap_300059 := "F5BI-AP-300059: Not_Applicable — input.site.roles.content_filtering is false (does not perform content filtering)" if na_r_f5bi_ap_300059

detail_r_f5bi_ap_300059 := msg if {
	not r_f5bi_ap_300059
	not na_r_f5bi_ap_300059
	count(missing_r_f5bi_ap_300059) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300059", concat(", ", missing_r_f5bi_ap_300059)])
}

detail_r_f5bi_ap_300059 := msg if {
	not r_f5bi_ap_300059
	not na_r_f5bi_ap_300059
	count(missing_r_f5bi_ap_300059) == 0
	bad := [n | some n in input.site.dos_families; not _ok_r_f5bi_ap_300059(object.get(input.bigip.dos.device_protection, n, null))]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300059", "DoS Device Protection: every signature (vector) of each applicable family (input.site.dos_families: Network, DNS, SIP as handled) must have state mitigate (every object named in site.dos_families; an empty scope fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300059 := {
	"vuln_id": "V-266156",
	"stig_id": "F5BI-AP-300059",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance providing content filtering must employ rate-based attack prevention behavior analysis.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300059,
	"detail": detail_r_f5bi_ap_300059,
}

default status_r_f5bi_ap_300059 := "Open"

status_r_f5bi_ap_300059 := "Not_a_Finding" if r_f5bi_ap_300059

status_r_f5bi_ap_300059 := "Not_Applicable" if na_r_f5bi_ap_300059

# F5BI-AP-300061 | V-266157 | CAT II | machine
missing_r_f5bi_ap_300061 := [concat(".", p) | some p in [["bigip", "dos", "device_protection", "network"], ["site", "dos_families"], ["site", "roles", "content_filtering"]]; not _collected(p)]

default r_f5bi_ap_300061 := false

_ok_r_f5bi_ap_300061_dns if {
	is_array(input.site.dos_families)
	not "dns" in input.site.dos_families
}

_ok_r_f5bi_ap_300061_dns if {
	"dns" in input.site.dos_families
	_on(input.bigip.dos.device_protection.dns.dynamic_signatures)
}

r_f5bi_ap_300061 if {
	count(missing_r_f5bi_ap_300061) == 0
	_on(input.bigip.dos.device_protection.network.dynamic_signatures)
	_ok_r_f5bi_ap_300061_dns
	input.site.roles.content_filtering == true
}

na_missing_r_f5bi_ap_300061 := [concat(".", p) | some p in [["site", "roles", "content_filtering"]]; not _collected(p)]

default na_r_f5bi_ap_300061 := false

na_r_f5bi_ap_300061 if {
	count(na_missing_r_f5bi_ap_300061) == 0
	not r_f5bi_ap_300061
	input.site.roles.content_filtering == false
}

default detail_r_f5bi_ap_300061 := ""

detail_r_f5bi_ap_300061 := "F5BI-AP-300061: Not_a_Finding" if r_f5bi_ap_300061

detail_r_f5bi_ap_300061 := "F5BI-AP-300061: Not_Applicable — input.site.roles.content_filtering is false (does not perform content filtering)" if na_r_f5bi_ap_300061

detail_r_f5bi_ap_300061 := msg if {
	not r_f5bi_ap_300061
	not na_r_f5bi_ap_300061
	count(missing_r_f5bi_ap_300061) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300061", concat(", ", missing_r_f5bi_ap_300061)])
}

detail_r_f5bi_ap_300061 := "F5BI-AP-300061: check failed — DoS Device Protection: Network Dynamic Signatures enabled, and DNS Dynamic Signatures enabled when DNS is in input.site.dos_families" if {
	not r_f5bi_ap_300061
	not na_r_f5bi_ap_300061
	count(missing_r_f5bi_ap_300061) == 0
}

finding_r_f5bi_ap_300061 := {
	"vuln_id": "V-266157",
	"stig_id": "F5BI-AP-300061",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance providing content filtering must protect against or limit the effects of known and unknown types of denial-of-service (DoS) attacks by employing pattern recognition pre-processors.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300061,
	"detail": detail_r_f5bi_ap_300061,
}

default status_r_f5bi_ap_300061 := "Open"

status_r_f5bi_ap_300061 := "Not_a_Finding" if r_f5bi_ap_300061

status_r_f5bi_ap_300061 := "Not_Applicable" if na_r_f5bi_ap_300061

# F5BI-AP-300064 | V-266158 | CAT II | attestation
missing_r_f5bi_ap_300064 := []

default r_f5bi_ap_300064 := false

r_f5bi_ap_300064 if {
	count(missing_r_f5bi_ap_300064) == 0
	input.attest.asm_parameters_validate_all_inputs == true
}

default detail_r_f5bi_ap_300064 := ""

detail_r_f5bi_ap_300064 := "F5BI-AP-300064: Not_a_Finding" if r_f5bi_ap_300064

detail_r_f5bi_ap_300064 := msg if {
	not r_f5bi_ap_300064
	count(missing_r_f5bi_ap_300064) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300064", concat(", ", missing_r_f5bi_ap_300064)])
}

detail_r_f5bi_ap_300064 := "F5BI-AP-300064: not attested — input.attest.asm_parameters_validate_all_inputs must be true (ASM parameter lists define character set, length, range and acceptable values for every application input except those the organization exempts)" if {
	not r_f5bi_ap_300064
	count(missing_r_f5bi_ap_300064) == 0
}

finding_r_f5bi_ap_300064 := {
	"vuln_id": "V-266158",
	"stig_id": "F5BI-AP-300064",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must check the validity of all data inputs except those specifically identified by the organization.",
	"check_type": "attestation",
	"status": status_r_f5bi_ap_300064,
	"detail": detail_r_f5bi_ap_300064,
}

default status_r_f5bi_ap_300064 := "Open"

status_r_f5bi_ap_300064 := "Not_a_Finding" if r_f5bi_ap_300064

# F5BI-AP-300065 | V-266159 | CAT II | machine
missing_r_f5bi_ap_300065 := [concat(".", p) | some p in [["bigip", "sys", "software_update", "auto_check"], ["bigip", "sys", "live_update"], ["site", "roles", "content_filtering"]]; not _collected(p)]

default r_f5bi_ap_300065 := false

_ok_r_f5bi_ap_300065_leg2(o) if {
	o.installation == "realtime"
}

r_f5bi_ap_300065 if {
	count(missing_r_f5bi_ap_300065) == 0
	input.bigip.sys.software_update.auto_check == "enabled"
	_objmap(input.bigip.sys.live_update)
	every o in input.bigip.sys.live_update {
		_ok_r_f5bi_ap_300065_leg2(o)
	}
	input.site.roles.content_filtering == true
}

na_missing_r_f5bi_ap_300065 := [concat(".", p) | some p in [["site", "roles", "content_filtering"]]; not _collected(p)]

default na_r_f5bi_ap_300065 := false

na_r_f5bi_ap_300065 if {
	count(na_missing_r_f5bi_ap_300065) == 0
	not r_f5bi_ap_300065
	input.site.roles.content_filtering == false
}

default detail_r_f5bi_ap_300065 := ""

detail_r_f5bi_ap_300065 := "F5BI-AP-300065: Not_a_Finding" if r_f5bi_ap_300065

detail_r_f5bi_ap_300065 := "F5BI-AP-300065: Not_Applicable — input.site.roles.content_filtering is false (does not perform content filtering)" if na_r_f5bi_ap_300065

detail_r_f5bi_ap_300065 := msg if {
	not r_f5bi_ap_300065
	not na_r_f5bi_ap_300065
	count(missing_r_f5bi_ap_300065) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300065", concat(", ", missing_r_f5bi_ap_300065)])
}

detail_r_f5bi_ap_300065 := msg if {
	not r_f5bi_ap_300065
	not na_r_f5bi_ap_300065
	count(missing_r_f5bi_ap_300065) == 0
	bad := [n | some n, o in input.bigip.sys.live_update; not _ok_r_f5bi_ap_300065_leg2(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300065", "Automatic Update Check enabled and every Live Update item set to Real-Time", _names_or_none(bad)])
}

finding_r_f5bi_ap_300065 := {
	"vuln_id": "V-266159",
	"stig_id": "F5BI-AP-300065",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance providing content filtering must automatically update malicious code protection mechanisms.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300065,
	"detail": detail_r_f5bi_ap_300065,
}

default status_r_f5bi_ap_300065 := "Open"

status_r_f5bi_ap_300065 := "Not_a_Finding" if r_f5bi_ap_300065

status_r_f5bi_ap_300065 := "Not_Applicable" if na_r_f5bi_ap_300065

# F5BI-AP-300068 | V-266160 | CAT II | machine+attestation
missing_r_f5bi_ap_300068 := [concat(".", p) | some p in [["bigip", "afm", "policies"], ["bigip", "security_log", "global_network", "classification_publisher"], ["site", "roles", "content_filtering"]]; not _collected(p)]

default r_f5bi_ap_300068 := false

r_f5bi_ap_300068 if {
	count(missing_r_f5bi_ap_300068) == 0
	some p in input.bigip.afm.policies
	some r in p.rules
	_nonempty(r.classification_policy)
	_nonempty(input.bigip.security_log.global_network.classification_publisher)
	input.attest.afm_rules_detect_unapproved_network_services == true
	input.site.roles.content_filtering == true
}

na_missing_r_f5bi_ap_300068 := [concat(".", p) | some p in [["site", "roles", "content_filtering"]]; not _collected(p)]

default na_r_f5bi_ap_300068 := false

na_r_f5bi_ap_300068 if {
	count(na_missing_r_f5bi_ap_300068) == 0
	not r_f5bi_ap_300068
	input.site.roles.content_filtering == false
}

default detail_r_f5bi_ap_300068 := ""

detail_r_f5bi_ap_300068 := "F5BI-AP-300068: Not_a_Finding" if r_f5bi_ap_300068

detail_r_f5bi_ap_300068 := "F5BI-AP-300068: Not_Applicable — input.site.roles.content_filtering is false (does not perform content filtering)" if na_r_f5bi_ap_300068

detail_r_f5bi_ap_300068 := msg if {
	not r_f5bi_ap_300068
	not na_r_f5bi_ap_300068
	count(missing_r_f5bi_ap_300068) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300068", concat(", ", missing_r_f5bi_ap_300068)])
}

detail_r_f5bi_ap_300068 := "F5BI-AP-300068: check failed — an AFM policy rule uses a Classification Policy and the global-network logging profile's Classification tab names a Log Publisher; input.attest.afm_rules_detect_unapproved_network_services must be true (the classification rules detect network services not authorized by the ISSM and ISSO)" if {
	not r_f5bi_ap_300068
	not na_r_f5bi_ap_300068
	count(missing_r_f5bi_ap_300068) == 0
}

finding_r_f5bi_ap_300068 := {
	"vuln_id": "V-266160",
	"stig_id": "F5BI-AP-300068",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance providing content filtering must detect use of network services that have not been authorized or approved by the information system security manager (ISSM) and information system security officer ",
	"check_type": "machine+attestation",
	"status": status_r_f5bi_ap_300068,
	"detail": detail_r_f5bi_ap_300068,
}

default status_r_f5bi_ap_300068 := "Open"

status_r_f5bi_ap_300068 := "Not_a_Finding" if r_f5bi_ap_300068

status_r_f5bi_ap_300068 := "Not_Applicable" if na_r_f5bi_ap_300068

# F5BI-AP-300069 | V-266161 | CAT II | machine+attestation
missing_r_f5bi_ap_300069 := [concat(".", p) | some p in [["bigip", "afm", "policies"], ["bigip", "security_log", "global_network", "classification_publisher"], ["site", "roles", "content_filtering"]]; not _collected(p)]

default r_f5bi_ap_300069 := false

r_f5bi_ap_300069 if {
	count(missing_r_f5bi_ap_300069) == 0
	some p in input.bigip.afm.policies
	some r in p.rules
	_nonempty(r.classification_policy)
	_nonempty(input.bigip.security_log.global_network.classification_publisher)
	input.attest.afm_rules_detect_unapproved_network_services == true
	input.site.roles.content_filtering == true
}

na_missing_r_f5bi_ap_300069 := [concat(".", p) | some p in [["site", "roles", "content_filtering"]]; not _collected(p)]

default na_r_f5bi_ap_300069 := false

na_r_f5bi_ap_300069 if {
	count(na_missing_r_f5bi_ap_300069) == 0
	not r_f5bi_ap_300069
	input.site.roles.content_filtering == false
}

default detail_r_f5bi_ap_300069 := ""

detail_r_f5bi_ap_300069 := "F5BI-AP-300069: Not_a_Finding" if r_f5bi_ap_300069

detail_r_f5bi_ap_300069 := "F5BI-AP-300069: Not_Applicable — input.site.roles.content_filtering is false (does not perform content filtering)" if na_r_f5bi_ap_300069

detail_r_f5bi_ap_300069 := msg if {
	not r_f5bi_ap_300069
	not na_r_f5bi_ap_300069
	count(missing_r_f5bi_ap_300069) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300069", concat(", ", missing_r_f5bi_ap_300069)])
}

detail_r_f5bi_ap_300069 := "F5BI-AP-300069: check failed — an AFM policy rule uses a Classification Policy and the global-network logging profile's Classification tab names a Log Publisher; input.attest.afm_rules_detect_unapproved_network_services must be true (the classification rules detect network services not authorized by the ISSM and ISSO)" if {
	not r_f5bi_ap_300069
	not na_r_f5bi_ap_300069
	count(missing_r_f5bi_ap_300069) == 0
}

finding_r_f5bi_ap_300069 := {
	"vuln_id": "V-266161",
	"stig_id": "F5BI-AP-300069",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance providing content filtering must generate a log record when unauthorized network services are detected.",
	"check_type": "machine+attestation",
	"status": status_r_f5bi_ap_300069,
	"detail": detail_r_f5bi_ap_300069,
}

default status_r_f5bi_ap_300069 := "Open"

status_r_f5bi_ap_300069 := "Not_a_Finding" if r_f5bi_ap_300069

status_r_f5bi_ap_300069 := "Not_Applicable" if na_r_f5bi_ap_300069

# F5BI-AP-300151 | V-266162 | CAT III | machine
missing_r_f5bi_ap_300151 := [concat(".", p) | some p in [["bigip", "apm", "access_profiles"]]; not _collected(p)]

default r_f5bi_ap_300151 := false

_ok_r_f5bi_ap_300151(o) if {
	_on(o.httponly_cookie)
}

_ok_r_f5bi_ap_300151(o) if {
	o.type != "ltm-apm"
	o.uses_connectivity_resources == true
}

r_f5bi_ap_300151 if {
	count(missing_r_f5bi_ap_300151) == 0
	_objmap(input.bigip.apm.access_profiles)
	every o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300151(o)
	}
}

default detail_r_f5bi_ap_300151 := ""

detail_r_f5bi_ap_300151 := "F5BI-AP-300151: Not_a_Finding" if r_f5bi_ap_300151

detail_r_f5bi_ap_300151 := msg if {
	not r_f5bi_ap_300151
	count(missing_r_f5bi_ap_300151) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300151", concat(", ", missing_r_f5bi_ap_300151)])
}

detail_r_f5bi_ap_300151 := msg if {
	not r_f5bi_ap_300151
	count(missing_r_f5bi_ap_300151) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300151(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300151", "every APM access profile: HTTP Only cookie option enabled, unless the profile is not LTM+APM and uses connectivity resources (DISA's not-a-finding clause) (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300151 := {
	"vuln_id": "V-266162",
	"stig_id": "F5BI-AP-300151",
	"severity": "CAT III",
	"rule_title": "When the Access Profile Type is LTM+APM and it is not using any connectivity resources (such as Network Access, Portal Access, etc.) in the VPE, the F5 BIG-IP appliance must be configured to enable the HTTP Only flag.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300151,
	"detail": detail_r_f5bi_ap_300151,
}

default status_r_f5bi_ap_300151 := "Open"

status_r_f5bi_ap_300151 := "Not_a_Finding" if r_f5bi_ap_300151

# F5BI-AP-300152 | V-266163 | CAT III | machine
missing_r_f5bi_ap_300152 := [concat(".", p) | some p in [["bigip", "apm", "access_profiles"]]; not _collected(p)]

default r_f5bi_ap_300152 := false

_ok_r_f5bi_ap_300152(o) if {
	_on(o.secure_cookie)
}

r_f5bi_ap_300152 if {
	count(missing_r_f5bi_ap_300152) == 0
	_objmap(input.bigip.apm.access_profiles)
	every o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300152(o)
	}
}

default detail_r_f5bi_ap_300152 := ""

detail_r_f5bi_ap_300152 := "F5BI-AP-300152: Not_a_Finding" if r_f5bi_ap_300152

detail_r_f5bi_ap_300152 := msg if {
	not r_f5bi_ap_300152
	count(missing_r_f5bi_ap_300152) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300152", concat(", ", missing_r_f5bi_ap_300152)])
}

detail_r_f5bi_ap_300152 := msg if {
	not r_f5bi_ap_300152
	count(missing_r_f5bi_ap_300152) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300152(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300152", "every APM access profile: Secure cookie option enabled (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300152 := {
	"vuln_id": "V-266163",
	"stig_id": "F5BI-AP-300152",
	"severity": "CAT III",
	"rule_title": "The F5 BIG-IP appliance must be configured to enable the secure cookie flag.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300152,
	"detail": detail_r_f5bi_ap_300152,
}

default status_r_f5bi_ap_300152 := "Open"

status_r_f5bi_ap_300152 := "Not_a_Finding" if r_f5bi_ap_300152

# F5BI-AP-300153 | V-266164 | CAT III | machine
missing_r_f5bi_ap_300153 := [concat(".", p) | some p in [["bigip", "apm", "access_profiles"]]; not _collected(p)]

default r_f5bi_ap_300153 := false

_ok_r_f5bi_ap_300153(_, o) if _off(o.persistent_cookie)

_ok_r_f5bi_ap_300153(n, _) if n in input.site.persistent_cookie_required_profiles

r_f5bi_ap_300153 if {
	count(missing_r_f5bi_ap_300153) == 0
	_objmap(input.bigip.apm.access_profiles)
	every n, o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300153(n, o)
	}
}

default detail_r_f5bi_ap_300153 := ""

detail_r_f5bi_ap_300153 := "F5BI-AP-300153: Not_a_Finding" if r_f5bi_ap_300153

detail_r_f5bi_ap_300153 := msg if {
	not r_f5bi_ap_300153
	count(missing_r_f5bi_ap_300153) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300153", concat(", ", missing_r_f5bi_ap_300153)])
}

detail_r_f5bi_ap_300153 := msg if {
	not r_f5bi_ap_300153
	count(missing_r_f5bi_ap_300153) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300153(n, o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300153", "every APM access profile: Persistent cookie option disabled, unless the profile is listed in input.site.persistent_cookie_required_profiles (applications that require cookie persistence) (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300153 := {
	"vuln_id": "V-266164",
	"stig_id": "F5BI-AP-300153",
	"severity": "CAT III",
	"rule_title": "The F5 BIG-IP appliance must be configured to disable the persistent cookie flag.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300153,
	"detail": detail_r_f5bi_ap_300153,
}

default status_r_f5bi_ap_300153 := "Open"

status_r_f5bi_ap_300153 := "Not_a_Finding" if r_f5bi_ap_300153

# F5BI-AP-300154 | V-266165 | CAT I | machine
missing_r_f5bi_ap_300154 := [concat(".", p) | some p in [["bigip", "apm", "access_profiles"], ["site", "roles", "tls_intermediary"]]; not _collected(p)]

default r_f5bi_ap_300154 := false

_ok_r_f5bi_ap_300154(o) if {
	some a in o.agents
	a.type == "ocsp-auth"
	a.cert_type == "user"
}

_ok_r_f5bi_ap_300154(o) if {
	some a in o.agents
	a.type == "crldp"
}

r_f5bi_ap_300154 if {
	count(missing_r_f5bi_ap_300154) == 0
	_objmap(input.bigip.apm.access_profiles)
	every o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300154(o)
	}
	input.site.roles.tls_intermediary == true
}

na_missing_r_f5bi_ap_300154 := [concat(".", p) | some p in [["site", "roles", "tls_intermediary"]]; not _collected(p)]

default na_r_f5bi_ap_300154 := false

na_r_f5bi_ap_300154 if {
	count(na_missing_r_f5bi_ap_300154) == 0
	not r_f5bi_ap_300154
	input.site.roles.tls_intermediary == false
}

default detail_r_f5bi_ap_300154 := ""

detail_r_f5bi_ap_300154 := "F5BI-AP-300154: Not_a_Finding" if r_f5bi_ap_300154

detail_r_f5bi_ap_300154 := "F5BI-AP-300154: Not_Applicable — input.site.roles.tls_intermediary is false (does not provide TLS or TLS-based intermediary services)" if na_r_f5bi_ap_300154

detail_r_f5bi_ap_300154 := msg if {
	not r_f5bi_ap_300154
	not na_r_f5bi_ap_300154
	count(missing_r_f5bi_ap_300154) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300154", concat(", ", missing_r_f5bi_ap_300154)])
}

detail_r_f5bi_ap_300154 := msg if {
	not r_f5bi_ap_300154
	not na_r_f5bi_ap_300154
	count(missing_r_f5bi_ap_300154) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300154(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300154", "every APM access profile: an OCSP Auth agent of type User or a CRLDP agent is configured (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300154 := {
	"vuln_id": "V-266165",
	"stig_id": "F5BI-AP-300154",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must configure certificate path validation to ensure revoked user credentials are prohibited from establishing an allowed session.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300154,
	"detail": detail_r_f5bi_ap_300154,
}

default status_r_f5bi_ap_300154 := "Open"

status_r_f5bi_ap_300154 := "Not_a_Finding" if r_f5bi_ap_300154

status_r_f5bi_ap_300154 := "Not_Applicable" if na_r_f5bi_ap_300154

# F5BI-AP-300155 | V-266166 | CAT II | machine
missing_r_f5bi_ap_300155 := [concat(".", p) | some p in [["bigip", "apm", "access_profiles"], ["collection_status", "apm_access_profiles"]]; not _collected(p)]

default r_f5bi_ap_300155 := false

_ok_r_f5bi_ap_300155(o) if {
	is_array(o.agents)
	every a in o.agents {
		a.type != "on-demand-cert-auth"
	}
}

r_f5bi_ap_300155 if {
	count(missing_r_f5bi_ap_300155) == 0
	is_object(input.bigip.apm.access_profiles)
	_ran("apm_access_profiles")
	every o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300155(o)
	}
}

default detail_r_f5bi_ap_300155 := ""

detail_r_f5bi_ap_300155 := "F5BI-AP-300155: Not_a_Finding" if r_f5bi_ap_300155

detail_r_f5bi_ap_300155 := msg if {
	not r_f5bi_ap_300155
	count(missing_r_f5bi_ap_300155) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300155", concat(", ", missing_r_f5bi_ap_300155)])
}

detail_r_f5bi_ap_300155 := msg if {
	not r_f5bi_ap_300155
	count(missing_r_f5bi_ap_300155) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300155(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300155", "every APM access profile: no On-Demand Cert Auth agent anywhere in the per-session policy", _names_or_none(bad)])
}

finding_r_f5bi_ap_300155 := {
	"vuln_id": "V-266166",
	"stig_id": "F5BI-AP-300155",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must not use the On-demand Cert Auth VPE agent as part of the APM Policy Profiles.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300155,
	"detail": detail_r_f5bi_ap_300155,
}

default status_r_f5bi_ap_300155 := "Open"

status_r_f5bi_ap_300155 := "Not_a_Finding" if r_f5bi_ap_300155

# F5BI-AP-300156 | V-266167 | CAT II | machine
missing_r_f5bi_ap_300156 := [concat(".", p) | some p in [["bigip", "sys", "httpd", "auth_pam_validate_ip"]]; not _collected(p)]

default r_f5bi_ap_300156 := false

r_f5bi_ap_300156 if {
	count(missing_r_f5bi_ap_300156) == 0
	input.bigip.sys.httpd.auth_pam_validate_ip == "on"
}

default detail_r_f5bi_ap_300156 := ""

detail_r_f5bi_ap_300156 := "F5BI-AP-300156: Not_a_Finding" if r_f5bi_ap_300156

detail_r_f5bi_ap_300156 := msg if {
	not r_f5bi_ap_300156
	count(missing_r_f5bi_ap_300156) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300156", concat(", ", missing_r_f5bi_ap_300156)])
}

detail_r_f5bi_ap_300156 := "F5BI-AP-300156: check failed — sys httpd auth-pam-validate-ip must be \"on\"" if {
	not r_f5bi_ap_300156
	count(missing_r_f5bi_ap_300156) == 0
}

finding_r_f5bi_ap_300156 := {
	"vuln_id": "V-266167",
	"stig_id": "F5BI-AP-300156",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance must be configured to restrict a consistent inbound IP for the entire management session.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300156,
	"detail": detail_r_f5bi_ap_300156,
}

default status_r_f5bi_ap_300156 := "Open"

status_r_f5bi_ap_300156 := "Not_a_Finding" if r_f5bi_ap_300156

# F5BI-AP-300157 | V-266168 | CAT III | machine
missing_r_f5bi_ap_300157 := [concat(".", p) | some p in [["bigip", "apm", "access_profiles"]]; not _collected(p)]

default r_f5bi_ap_300157 := false

_ok_r_f5bi_ap_300157(o) if {
	_on(o.restrict_to_single_client_ip)
}

r_f5bi_ap_300157 if {
	count(missing_r_f5bi_ap_300157) == 0
	_objmap(input.bigip.apm.access_profiles)
	every o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300157(o)
	}
}

r_f5bi_ap_300157 if {
	count(missing_r_f5bi_ap_300157) == 0
	input.attest.single_client_ip_adverse_impact_ao_approved == true
}

default detail_r_f5bi_ap_300157 := ""

detail_r_f5bi_ap_300157 := "F5BI-AP-300157: Not_a_Finding" if r_f5bi_ap_300157

detail_r_f5bi_ap_300157 := msg if {
	not r_f5bi_ap_300157
	count(missing_r_f5bi_ap_300157) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300157", concat(", ", missing_r_f5bi_ap_300157)])
}

detail_r_f5bi_ap_300157 := msg if {
	not r_f5bi_ap_300157
	count(missing_r_f5bi_ap_300157) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300157(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300157", "every access profile: Restrict to Single Client IP enabled; or input.attest.single_client_ip_adverse_impact_ao_approved (documented impact, AO approval)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300157 := {
	"vuln_id": "V-266168",
	"stig_id": "F5BI-AP-300157",
	"severity": "CAT III",
	"rule_title": "The F5 BIG-IP appliance must be configured to limit authenticated client sessions to initial session source IP.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300157,
	"detail": detail_r_f5bi_ap_300157,
}

default status_r_f5bi_ap_300157 := "Open"

status_r_f5bi_ap_300157 := "Not_a_Finding" if r_f5bi_ap_300157

# F5BI-AP-300159 | V-266170 | CAT I | attestation
missing_r_f5bi_ap_300159 := []

default r_f5bi_ap_300159 := false

r_f5bi_ap_300159 if {
	count(missing_r_f5bi_ap_300159) == 0
	input.attest.client_ssl_ciphers_nsa_approved_for_nss == true
}

default detail_r_f5bi_ap_300159 := ""

detail_r_f5bi_ap_300159 := "F5BI-AP-300159: Not_a_Finding" if r_f5bi_ap_300159

detail_r_f5bi_ap_300159 := msg if {
	not r_f5bi_ap_300159
	count(missing_r_f5bi_ap_300159) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300159", concat(", ", missing_r_f5bi_ap_300159)])
}

detail_r_f5bi_ap_300159 := "F5BI-AP-300159: not attested — input.attest.client_ssl_ciphers_nsa_approved_for_nss must be true (client SSL profile ciphers are only AES-256 or other CNSSP-15 algorithms for NSS remote access to a classified network)" if {
	not r_f5bi_ap_300159
	count(missing_r_f5bi_ap_300159) == 0
}

finding_r_f5bi_ap_300159 := {
	"vuln_id": "V-266170",
	"stig_id": "F5BI-AP-300159",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must be configured to use cryptographic algorithms approved by NSA to protect NSS for remote access to a classified network.",
	"check_type": "attestation",
	"status": status_r_f5bi_ap_300159,
	"detail": detail_r_f5bi_ap_300159,
}

default status_r_f5bi_ap_300159 := "Open"

status_r_f5bi_ap_300159 := "Not_a_Finding" if r_f5bi_ap_300159

# F5BI-AP-300160 | V-266171 | CAT II | attestation
missing_r_f5bi_ap_300160 := [concat(".", p) | some p in [["site", "roles", "remote_access"]]; not _collected(p)]

default r_f5bi_ap_300160 := false

r_f5bi_ap_300160 if {
	count(missing_r_f5bi_ap_300160) == 0
	input.attest.access_profiles_identify_endpoint_devices == true
	input.site.roles.remote_access == true
}

na_missing_r_f5bi_ap_300160 := [concat(".", p) | some p in [["site", "roles", "remote_access"]]; not _collected(p)]

default na_r_f5bi_ap_300160 := false

na_r_f5bi_ap_300160 if {
	count(na_missing_r_f5bi_ap_300160) == 0
	not r_f5bi_ap_300160
	input.site.roles.remote_access == false
}

default detail_r_f5bi_ap_300160 := ""

detail_r_f5bi_ap_300160 := "F5BI-AP-300160: Not_a_Finding" if r_f5bi_ap_300160

detail_r_f5bi_ap_300160 := "F5BI-AP-300160: Not_Applicable — input.site.roles.remote_access is false (does not provide remote access intermediary services)" if na_r_f5bi_ap_300160

detail_r_f5bi_ap_300160 := msg if {
	not r_f5bi_ap_300160
	not na_r_f5bi_ap_300160
	count(missing_r_f5bi_ap_300160) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300160", concat(", ", missing_r_f5bi_ap_300160)])
}

detail_r_f5bi_ap_300160 := "F5BI-AP-300160: not attested — input.attest.access_profiles_identify_endpoint_devices must be true (every remote access profile uniquely identifies and authenticates the endpoint device)" if {
	not r_f5bi_ap_300160
	not na_r_f5bi_ap_300160
	count(missing_r_f5bi_ap_300160) == 0
}

finding_r_f5bi_ap_300160 := {
	"vuln_id": "V-266171",
	"stig_id": "F5BI-AP-300160",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP must be configured to identify and authenticate all endpoint devices or peers before establishing a connection.",
	"check_type": "attestation",
	"status": status_r_f5bi_ap_300160,
	"detail": detail_r_f5bi_ap_300160,
}

default status_r_f5bi_ap_300160 := "Open"

status_r_f5bi_ap_300160 := "Not_a_Finding" if r_f5bi_ap_300160

status_r_f5bi_ap_300160 := "Not_Applicable" if na_r_f5bi_ap_300160

# F5BI-AP-300161 | V-266172 | CAT II | machine
missing_r_f5bi_ap_300161 := [concat(".", p) | some p in [["bigip", "apm", "network_access"], ["site", "roles", "remote_access"]]; not _collected(p)]

default r_f5bi_ap_300161 := false

_ok_r_f5bi_ap_300161(o) if {
	_off(o.split_tunneling)
}

r_f5bi_ap_300161 if {
	count(missing_r_f5bi_ap_300161) == 0
	_objmap(input.bigip.apm.network_access)
	every o in input.bigip.apm.network_access {
		_ok_r_f5bi_ap_300161(o)
	}
	input.site.roles.remote_access == true
}

na_missing_r_f5bi_ap_300161 := [concat(".", p) | some p in [["site", "roles", "remote_access"]]; not _collected(p)]

default na_r_f5bi_ap_300161 := false

na_r_f5bi_ap_300161 if {
	count(na_missing_r_f5bi_ap_300161) == 0
	not r_f5bi_ap_300161
	input.site.roles.remote_access == false
}

default detail_r_f5bi_ap_300161 := ""

detail_r_f5bi_ap_300161 := "F5BI-AP-300161: Not_a_Finding" if r_f5bi_ap_300161

detail_r_f5bi_ap_300161 := "F5BI-AP-300161: Not_Applicable — input.site.roles.remote_access is false (does not provide remote access intermediary services)" if na_r_f5bi_ap_300161

detail_r_f5bi_ap_300161 := msg if {
	not r_f5bi_ap_300161
	not na_r_f5bi_ap_300161
	count(missing_r_f5bi_ap_300161) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300161", concat(", ", missing_r_f5bi_ap_300161)])
}

detail_r_f5bi_ap_300161 := msg if {
	not r_f5bi_ap_300161
	not na_r_f5bi_ap_300161
	count(missing_r_f5bi_ap_300161) == 0
	bad := [n | some n, o in input.bigip.apm.network_access; not _ok_r_f5bi_ap_300161(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300161", "every Network Access resource: Force all traffic through tunnel (split-tunneling false) (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300161 := {
	"vuln_id": "V-266172",
	"stig_id": "F5BI-AP-300161",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance providing remote access intermediary services must disable split-tunneling for remote clients' VPNs.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300161,
	"detail": detail_r_f5bi_ap_300161,
}

default status_r_f5bi_ap_300161 := "Open"

status_r_f5bi_ap_300161 := "Not_a_Finding" if r_f5bi_ap_300161

status_r_f5bi_ap_300161 := "Not_Applicable" if na_r_f5bi_ap_300161

# F5BI-AP-300162 | V-266173 | CAT II | machine
missing_r_f5bi_ap_300162 := [concat(".", p) | some p in [["site", "remote_access_virtual_servers"], ["bigip", "ltm", "virtual_servers"], ["site", "roles", "remote_access"]]; not _collected(p)]

default r_f5bi_ap_300162 := false

_ok_r_f5bi_ap_300162(o) if {
	_nonempty(o.protocol_inspection_profile)
}

r_f5bi_ap_300162 if {
	count(missing_r_f5bi_ap_300162) == 0
	_scope(input.site.remote_access_virtual_servers)
	every n in input.site.remote_access_virtual_servers {
		_ok_r_f5bi_ap_300162(object.get(input.bigip.ltm.virtual_servers, n, null))
	}
	input.site.roles.remote_access == true
}

r_f5bi_ap_300162 if {
	count(missing_r_f5bi_ap_300162) == 0
	input.attest.remote_access_routed_inline_through_idps == true
	input.site.roles.remote_access == true
}

na_missing_r_f5bi_ap_300162 := [concat(".", p) | some p in [["site", "roles", "remote_access"]]; not _collected(p)]

default na_r_f5bi_ap_300162 := false

na_r_f5bi_ap_300162 if {
	count(na_missing_r_f5bi_ap_300162) == 0
	not r_f5bi_ap_300162
	input.site.roles.remote_access == false
}

default detail_r_f5bi_ap_300162 := ""

detail_r_f5bi_ap_300162 := "F5BI-AP-300162: Not_a_Finding" if r_f5bi_ap_300162

detail_r_f5bi_ap_300162 := "F5BI-AP-300162: Not_Applicable — input.site.roles.remote_access is false (does not provide remote access intermediary services)" if na_r_f5bi_ap_300162

detail_r_f5bi_ap_300162 := msg if {
	not r_f5bi_ap_300162
	not na_r_f5bi_ap_300162
	count(missing_r_f5bi_ap_300162) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300162", concat(", ", missing_r_f5bi_ap_300162)])
}

detail_r_f5bi_ap_300162 := msg if {
	not r_f5bi_ap_300162
	not na_r_f5bi_ap_300162
	count(missing_r_f5bi_ap_300162) == 0
	bad := [n | some n in input.site.remote_access_virtual_servers; not _ok_r_f5bi_ap_300162(object.get(input.bigip.ltm.virtual_servers, n, null))]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300162", "a Protocol Inspection Profile on every remote access virtual server; or input.attest.remote_access_routed_inline_through_idps", _names_or_none(bad)])
}

finding_r_f5bi_ap_300162 := {
	"vuln_id": "V-266173",
	"stig_id": "F5BI-AP-300162",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance providing remote access intermediary services must be configured to route sessions to an IDPS for inspection.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300162,
	"detail": detail_r_f5bi_ap_300162,
}

default status_r_f5bi_ap_300162 := "Open"

status_r_f5bi_ap_300162 := "Not_a_Finding" if r_f5bi_ap_300162

status_r_f5bi_ap_300162 := "Not_Applicable" if na_r_f5bi_ap_300162

# F5BI-AP-300163 | V-266174 | CAT II | machine
missing_r_f5bi_ap_300163 := [concat(".", p) | some p in [["bigip", "apm", "connectivity_profiles"]]; not _collected(p)]

default r_f5bi_ap_300163 := false

_ok_r_f5bi_ap_300163(o) if {
	_on(o.windows_always_connected_mode)
}

_ok_r_f5bi_ap_300163(o) if {
	_on(o.windows_machine_tunnel_service)
}

r_f5bi_ap_300163 if {
	count(missing_r_f5bi_ap_300163) == 0
	_objmap(input.bigip.apm.connectivity_profiles)
	every o in input.bigip.apm.connectivity_profiles {
		_ok_r_f5bi_ap_300163(o)
	}
}

default detail_r_f5bi_ap_300163 := ""

detail_r_f5bi_ap_300163 := "F5BI-AP-300163: Not_a_Finding" if r_f5bi_ap_300163

detail_r_f5bi_ap_300163 := msg if {
	not r_f5bi_ap_300163
	count(missing_r_f5bi_ap_300163) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300163", concat(", ", missing_r_f5bi_ap_300163)])
}

detail_r_f5bi_ap_300163 := msg if {
	not r_f5bi_ap_300163
	count(missing_r_f5bi_ap_300163) == 0
	bad := [n | some n, o in input.bigip.apm.connectivity_profiles; not _ok_r_f5bi_ap_300163(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300163", "every connectivity profile's Windows Edge Client package enables Always connected mode or the Machine Tunnel Service (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300163 := {
	"vuln_id": "V-266174",
	"stig_id": "F5BI-AP-300163",
	"severity": "CAT II",
	"rule_title": "The VPN Gateway must use Always On VPN connections for remote computing.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300163,
	"detail": detail_r_f5bi_ap_300163,
}

default status_r_f5bi_ap_300163 := "Open"

status_r_f5bi_ap_300163 := "Not_a_Finding" if r_f5bi_ap_300163

# F5BI-AP-300164 | V-266175 | CAT III | machine
missing_r_f5bi_ap_300164 := [concat(".", p) | some p in [["bigip", "apm", "access_profiles"]]; not _collected(p)]

default r_f5bi_ap_300164 := false

_ok_r_f5bi_ap_300164(o) if {
	_num(o.max_in_progress_sessions_per_ip) >= 1
	_num(o.max_in_progress_sessions_per_ip) <= 10
}

_ok_r_f5bi_ap_300164(o) if {
	_num(o.max_in_progress_sessions_per_ip) >= 1
	_num(o.max_in_progress_sessions_per_ip) == _num(input.site.apm_max_in_progress_per_ip_odv)
}

r_f5bi_ap_300164 if {
	count(missing_r_f5bi_ap_300164) == 0
	_objmap(input.bigip.apm.access_profiles)
	every o in input.bigip.apm.access_profiles {
		_ok_r_f5bi_ap_300164(o)
	}
}

default detail_r_f5bi_ap_300164 := ""

detail_r_f5bi_ap_300164 := "F5BI-AP-300164: Not_a_Finding" if r_f5bi_ap_300164

detail_r_f5bi_ap_300164 := msg if {
	not r_f5bi_ap_300164
	count(missing_r_f5bi_ap_300164) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-AP-300164", concat(", ", missing_r_f5bi_ap_300164)])
}

detail_r_f5bi_ap_300164 := msg if {
	not r_f5bi_ap_300164
	count(missing_r_f5bi_ap_300164) == 0
	bad := [n | some n, o in input.bigip.apm.access_profiles; not _ok_r_f5bi_ap_300164(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-AP-300164", "every APM access profile: Max In Progress Sessions per Client IP 1-10, or equal input.site.apm_max_in_progress_per_ip_odv (0 = unlimited fails) (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_ap_300164 := {
	"vuln_id": "V-266175",
	"stig_id": "F5BI-AP-300164",
	"severity": "CAT III",
	"rule_title": "The F5 BIG-IP appliance must be configured to set the \"Max In Progress Sessions per Client IP\" value to 10 or an organizational-defined number.",
	"check_type": "machine",
	"status": status_r_f5bi_ap_300164,
	"detail": detail_r_f5bi_ap_300164,
}

default status_r_f5bi_ap_300164 := "Open"

status_r_f5bi_ap_300164 := "Not_a_Finding" if r_f5bi_ap_300164

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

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

_unreadable contains "bigip.afm.policies[].rules[].classification_policy" if {
	some v1 in input.bigip.afm.policies
	some v2 in v1.rules
	not "classification_policy" in object.keys(v2)
}

_unreadable contains "bigip.apm.access_profiles[].agents" if {
	some v1 in input.bigip.apm.access_profiles
	v := v1.agents
	not type_name(v) in {"array"}
}

_unreadable contains "bigip.apm.access_profiles[].agents[]" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	not type_name(v2) in {"object"}
}

_unreadable contains "bigip.apm.access_profiles[].agents[].cert_type" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	v := v2.cert_type
	not type_name(v) in {"string"}
}

_unreadable contains "bigip.apm.access_profiles[].agents[].expressions" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	v := v2.expressions
	not type_name(v) in {"array"}
}

_unreadable contains "bigip.apm.access_profiles[].agents[].expressions[].acls" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	some v3 in v2.expressions
	v := v3.acls
	not type_name(v) in {"array"}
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
	trim_space(v2.type) == ""
}

_unreadable contains "bigip.apm.access_profiles[].agents[].type" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.agents
	not "type" in object.keys(v2)
}

_unreadable contains "bigip.apm.access_profiles[].httponly_cookie" if {
	some v1 in input.bigip.apm.access_profiles
	v := v1.httponly_cookie
	not type_name(v) in {"string"}
}

_unreadable contains "bigip.apm.access_profiles[].httponly_cookie" if {
	some v1 in input.bigip.apm.access_profiles
	not "httponly_cookie" in object.keys(v1)
}

_unreadable contains "bigip.apm.access_profiles[].log_settings" if {
	some v1 in input.bigip.apm.access_profiles
	v := v1.log_settings
	not type_name(v) in {"array"}
}

_unreadable contains "bigip.apm.access_profiles[].log_settings[]" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.log_settings
	not type_name(v2) in {"string"}
}

_unreadable contains "bigip.apm.access_profiles[].log_settings[]" if {
	some v1 in input.bigip.apm.access_profiles
	some v2 in v1.log_settings
	trim_space(v2) == ""
}

_unreadable contains "bigip.apm.access_profiles[].type" if {
	some v1 in input.bigip.apm.access_profiles
	v := v1.type
	not type_name(v) in {"string"}
}

_unreadable contains "bigip.apm.access_profiles[].type" if {
	some v1 in input.bigip.apm.access_profiles
	not "type" in object.keys(v1)
}

_unreadable contains "bigip.apm.access_profiles[].uses_connectivity_resources" if {
	some v1 in input.bigip.apm.access_profiles
	v := v1.uses_connectivity_resources
	not type_name(v) in {"boolean"}
}

_unreadable contains "bigip.apm.access_profiles[].uses_connectivity_resources" if {
	some v1 in input.bigip.apm.access_profiles
	not "uses_connectivity_resources" in object.keys(v1)
}

_unreadable contains "bigip.apm.connectivity_profiles[].windows_always_connected_mode" if {
	some v1 in input.bigip.apm.connectivity_profiles
	v := v1.windows_always_connected_mode
	not type_name(v) in {"string"}
}

_unreadable contains "bigip.apm.connectivity_profiles[].windows_always_connected_mode" if {
	some v1 in input.bigip.apm.connectivity_profiles
	not "windows_always_connected_mode" in object.keys(v1)
}

_unreadable contains "bigip.apm.connectivity_profiles[].windows_machine_tunnel_service" if {
	some v1 in input.bigip.apm.connectivity_profiles
	v := v1.windows_machine_tunnel_service
	not type_name(v) in {"string"}
}

_unreadable contains "bigip.apm.connectivity_profiles[].windows_machine_tunnel_service" if {
	some v1 in input.bigip.apm.connectivity_profiles
	not "windows_machine_tunnel_service" in object.keys(v1)
}

_unreadable contains "bigip.asm.policies[]" if {
	some v1 in input.bigip.asm.policies
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.asm.policies[].http_protocol_compliance" if {
	some v1 in input.bigip.asm.policies
	not "http_protocol_compliance" in object.keys(v1)
}

_unreadable contains "bigip.dos.device_protection[]" if {
	some v1 in input.bigip.dos.device_protection
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.dos.device_protection[].vectors" if {
	some v1 in input.bigip.dos.device_protection
	not "vectors" in object.keys(v1)
}

_unreadable contains "bigip.ltm.client_ssl_profiles[]" if {
	some v1 in input.bigip.ltm.client_ssl_profiles
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.ltm.client_ssl_profiles[].options" if {
	some v1 in input.bigip.ltm.client_ssl_profiles
	not "options" in object.keys(v1)
}

_unreadable contains "bigip.ltm.client_ssl_profiles[].options[]" if {
	some v1 in input.bigip.ltm.client_ssl_profiles
	some v2 in v1.options
	not type_name(v2) in {"string"}
}

_unreadable contains "bigip.ltm.client_ssl_profiles[].options[]" if {
	some v1 in input.bigip.ltm.client_ssl_profiles
	some v2 in v1.options
	trim_space(v2) == ""
}

_unreadable contains "bigip.ltm.ftp_profiles[]" if {
	some v1 in input.bigip.ltm.ftp_profiles
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.ltm.ftp_profiles[].protocol_security" if {
	some v1 in input.bigip.ltm.ftp_profiles
	not "protocol_security" in object.keys(v1)
}

_unreadable contains "bigip.ltm.smtp_profiles[]" if {
	some v1 in input.bigip.ltm.smtp_profiles
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.ltm.smtp_profiles[].protocol_security" if {
	some v1 in input.bigip.ltm.smtp_profiles
	not "protocol_security" in object.keys(v1)
}

_unreadable contains "bigip.ltm.virtual_servers[]" if {
	some v1 in input.bigip.ltm.virtual_servers
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.ltm.virtual_servers[].asm_policy" if {
	some v1 in input.bigip.ltm.virtual_servers
	v := v1.asm_policy
	not type_name(v) in {"string"}
}

_unreadable contains "bigip.ltm.virtual_servers[].asm_policy" if {
	some v1 in input.bigip.ltm.virtual_servers
	not "asm_policy" in object.keys(v1)
}

_unreadable contains "bigip.ltm.virtual_servers[].client_ssl_profiles" if {
	some v1 in input.bigip.ltm.virtual_servers
	v := v1.client_ssl_profiles
	not type_name(v) in {"array"}
}

_unreadable contains "bigip.ltm.virtual_servers[].client_ssl_profiles" if {
	some v1 in input.bigip.ltm.virtual_servers
	not "client_ssl_profiles" in object.keys(v1)
}

_unreadable contains "bigip.ltm.virtual_servers[].client_ssl_profiles[]" if {
	some v1 in input.bigip.ltm.virtual_servers
	some v2 in v1.client_ssl_profiles
	not type_name(v2) in {"number", "string"}
}

_unreadable contains "bigip.ltm.virtual_servers[].ftp_profile" if {
	some v1 in input.bigip.ltm.virtual_servers
	not "ftp_profile" in object.keys(v1)
}

_unreadable contains "bigip.ltm.virtual_servers[].protocol_inspection_profile" if {
	some v1 in input.bigip.ltm.virtual_servers
	v := v1.protocol_inspection_profile
	not type_name(v) in {"string"}
}

_unreadable contains "bigip.ltm.virtual_servers[].protocol_inspection_profile" if {
	some v1 in input.bigip.ltm.virtual_servers
	not "protocol_inspection_profile" in object.keys(v1)
}

_unreadable contains "bigip.ltm.virtual_servers[].smtp_profile" if {
	some v1 in input.bigip.ltm.virtual_servers
	v := v1.smtp_profile
	not type_name(v) in {"string"}
}

_unreadable contains "bigip.ltm.virtual_servers[].smtp_profile" if {
	some v1 in input.bigip.ltm.virtual_servers
	not "smtp_profile" in object.keys(v1)
}

_unreadable contains "site" if {
	v := input.site
	not type_name(v) in {"object"}
}

_unreadable contains "site.dos_families[]" if {
	some v1 in input.site.dos_families
	not type_name(v1) in {"string"}
}

_unreadable contains "site.dos_families[]" if {
	some v1 in input.site.dos_families
	trim_space(v1) == ""
}

_unreadable contains "site.ftp_virtual_servers[]" if {
	some v1 in input.site.ftp_virtual_servers
	not type_name(v1) in {"number", "string"}
}

_unreadable contains "site.http_virtual_servers[]" if {
	some v1 in input.site.http_virtual_servers
	not type_name(v1) in {"number", "string"}
}

_unreadable contains "site.persistent_cookie_required_profiles" if {
	v := input.site.persistent_cookie_required_profiles
	not type_name(v) in {"array"}
}

_unreadable contains "site.persistent_cookie_required_profiles[]" if {
	some v1 in input.site.persistent_cookie_required_profiles
	not type_name(v1) in {"string"}
}

_unreadable contains "site.persistent_cookie_required_profiles[]" if {
	some v1 in input.site.persistent_cookie_required_profiles
	trim_space(v1) == ""
}

_unreadable contains "site.ppsm_approved_ports" if {
	v := input.site.ppsm_approved_ports
	not type_name(v) in {"array"}
}

_unreadable contains "site.ppsm_approved_ports[]" if {
	some v1 in input.site.ppsm_approved_ports
	not type_name(v1) in {"number"}
}

_unreadable contains "site.remote_access_virtual_servers[]" if {
	some v1 in input.site.remote_access_virtual_servers
	not type_name(v1) in {"number", "string"}
}

_unreadable contains "site.smtp_virtual_servers[]" if {
	some v1 in input.site.smtp_virtual_servers
	not type_name(v1) in {"number", "string"}
}

# the rules that read each of those places
_readers := {
	"bigip.afm.policies[]": {"F5BI-AP-300068", "F5BI-AP-300069"},
	"bigip.afm.policies[].rules": {"F5BI-AP-300068", "F5BI-AP-300069"},
	"bigip.afm.policies[].rules[]": {"F5BI-AP-300068", "F5BI-AP-300069"},
	"bigip.afm.policies[].rules[].classification_policy": {"F5BI-AP-300068", "F5BI-AP-300069"},
	"bigip.apm.access_profiles[].agents": {"F5BI-AP-300012", "F5BI-AP-300015", "F5BI-AP-300047", "F5BI-AP-300052", "F5BI-AP-300054", "F5BI-AP-300154", "F5BI-AP-300155"},
	"bigip.apm.access_profiles[].agents[]": {"F5BI-AP-300012", "F5BI-AP-300015", "F5BI-AP-300047", "F5BI-AP-300052", "F5BI-AP-300054", "F5BI-AP-300154", "F5BI-AP-300155"},
	"bigip.apm.access_profiles[].agents[].cert_type": {"F5BI-AP-300052", "F5BI-AP-300154"},
	"bigip.apm.access_profiles[].agents[].expressions": {"F5BI-AP-300012"},
	"bigip.apm.access_profiles[].agents[].expressions[].acls": {"F5BI-AP-300012"},
	"bigip.apm.access_profiles[].agents[].expressions[].acls[]": {"F5BI-AP-300012"},
	"bigip.apm.access_profiles[].agents[].type": {"F5BI-AP-300012", "F5BI-AP-300015", "F5BI-AP-300047", "F5BI-AP-300052", "F5BI-AP-300054", "F5BI-AP-300154", "F5BI-AP-300155"},
	"bigip.apm.access_profiles[].httponly_cookie": {"F5BI-AP-300151"},
	"bigip.apm.access_profiles[].log_settings": {"F5BI-AP-300018"},
	"bigip.apm.access_profiles[].log_settings[]": {"F5BI-AP-300018"},
	"bigip.apm.access_profiles[].type": {"F5BI-AP-300151"},
	"bigip.apm.access_profiles[].uses_connectivity_resources": {"F5BI-AP-300151"},
	"bigip.apm.connectivity_profiles[].windows_always_connected_mode": {"F5BI-AP-300163"},
	"bigip.apm.connectivity_profiles[].windows_machine_tunnel_service": {"F5BI-AP-300163"},
	"bigip.asm.policies[]": {"F5BI-AP-300006", "F5BI-AP-300007", "F5BI-AP-300008", "F5BI-AP-300043"},
	"bigip.asm.policies[].http_protocol_compliance": {"F5BI-AP-300043"},
	"bigip.dos.device_protection[]": {"F5BI-AP-300059"},
	"bigip.dos.device_protection[].vectors": {"F5BI-AP-300059"},
	"bigip.ltm.client_ssl_profiles[]": {"F5BI-AP-300003"},
	"bigip.ltm.client_ssl_profiles[].options": {"F5BI-AP-300003"},
	"bigip.ltm.client_ssl_profiles[].options[]": {"F5BI-AP-300003"},
	"bigip.ltm.ftp_profiles[]": {"F5BI-AP-300042"},
	"bigip.ltm.ftp_profiles[].protocol_security": {"F5BI-AP-300042"},
	"bigip.ltm.smtp_profiles[]": {"F5BI-AP-300041"},
	"bigip.ltm.smtp_profiles[].protocol_security": {"F5BI-AP-300041"},
	"bigip.ltm.virtual_servers[]": {"F5BI-AP-300002", "F5BI-AP-300003", "F5BI-AP-300041", "F5BI-AP-300042", "F5BI-AP-300043", "F5BI-AP-300045", "F5BI-AP-300162"},
	"bigip.ltm.virtual_servers[].asm_policy": {"F5BI-AP-300002", "F5BI-AP-300043"},
	"bigip.ltm.virtual_servers[].client_ssl_profiles": {"F5BI-AP-300003"},
	"bigip.ltm.virtual_servers[].client_ssl_profiles[]": {"F5BI-AP-300003"},
	"bigip.ltm.virtual_servers[].ftp_profile": {"F5BI-AP-300042"},
	"bigip.ltm.virtual_servers[].protocol_inspection_profile": {"F5BI-AP-300162"},
	"bigip.ltm.virtual_servers[].smtp_profile": {"F5BI-AP-300041"},
	"site": {"F5BI-AP-300001", "F5BI-AP-300002", "F5BI-AP-300003", "F5BI-AP-300006", "F5BI-AP-300007", "F5BI-AP-300008", "F5BI-AP-300012", "F5BI-AP-300041", "F5BI-AP-300042", "F5BI-AP-300043", "F5BI-AP-300045", "F5BI-AP-300052", "F5BI-AP-300054", "F5BI-AP-300059", "F5BI-AP-300061", "F5BI-AP-300065", "F5BI-AP-300068", "F5BI-AP-300069", "F5BI-AP-300153", "F5BI-AP-300154", "F5BI-AP-300160", "F5BI-AP-300161", "F5BI-AP-300162", "F5BI-AP-300164"},
	"site.dos_families": {"F5BI-AP-300059", "F5BI-AP-300061"},
	"site.dos_families[]": {"F5BI-AP-300059", "F5BI-AP-300061"},
	"site.ftp_virtual_servers": {"F5BI-AP-300042"},
	"site.ftp_virtual_servers[]": {"F5BI-AP-300042"},
	"site.http_virtual_servers": {"F5BI-AP-300043"},
	"site.http_virtual_servers[]": {"F5BI-AP-300043"},
	"site.persistent_cookie_required_profiles": {"F5BI-AP-300153"},
	"site.persistent_cookie_required_profiles[]": {"F5BI-AP-300153"},
	"site.ppsm_approved_ports": {"F5BI-AP-300045"},
	"site.ppsm_approved_ports[]": {"F5BI-AP-300045"},
	"site.remote_access_virtual_servers": {"F5BI-AP-300002", "F5BI-AP-300162"},
	"site.remote_access_virtual_servers[]": {"F5BI-AP-300002", "F5BI-AP-300162"},
	"site.smtp_virtual_servers": {"F5BI-AP-300041"},
	"site.smtp_virtual_servers[]": {"F5BI-AP-300041"},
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
		finding_r_f5bi_ap_300001,
		finding_r_f5bi_ap_300002,
		finding_r_f5bi_ap_300003,
		finding_r_f5bi_ap_300006,
		finding_r_f5bi_ap_300007,
		finding_r_f5bi_ap_300008,
		finding_r_f5bi_ap_300012,
		finding_r_f5bi_ap_300013,
		finding_r_f5bi_ap_300015,
		finding_r_f5bi_ap_300018,
		finding_r_f5bi_ap_300041,
		finding_r_f5bi_ap_300042,
		finding_r_f5bi_ap_300043,
		finding_r_f5bi_ap_300045,
		finding_r_f5bi_ap_300047,
		finding_r_f5bi_ap_300052,
		finding_r_f5bi_ap_300054,
		finding_r_f5bi_ap_300056,
		finding_r_f5bi_ap_300059,
		finding_r_f5bi_ap_300061,
		finding_r_f5bi_ap_300064,
		finding_r_f5bi_ap_300065,
		finding_r_f5bi_ap_300068,
		finding_r_f5bi_ap_300069,
		finding_r_f5bi_ap_300151,
		finding_r_f5bi_ap_300152,
		finding_r_f5bi_ap_300153,
		finding_r_f5bi_ap_300154,
		finding_r_f5bi_ap_300155,
		finding_r_f5bi_ap_300156,
		finding_r_f5bi_ap_300157,
		finding_r_f5bi_ap_300159,
		finding_r_f5bi_ap_300160,
		finding_r_f5bi_ap_300161,
		finding_r_f5bi_ap_300162,
		finding_r_f5bi_ap_300163,
		finding_r_f5bi_ap_300164,
	]
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
