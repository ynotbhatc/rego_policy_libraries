# METADATA
# title: "DISA STIG — F5 BIG-IP TMOS VPN Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_f5_big_ip_tmos_vpn
#   source: disa
#   domains: [network]
#   coverage:
#     checks: 12
#     cited: 12
#     density: sized
#     basis: size
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package stig.f5_big_ip_tmos_vpn.core

# DISA STIG — F5 BIG-IP TMOS VPN Security Technical Implementation Guide
# V1R2 | Release: 2 Benchmark Date: 30 Sep 2026
# 12 rules — every rule in the catalog (8 CAT I): 11 machine-checked,
# 0 machine-checked plus an attestation, 1 attestation-only (DISA's check is a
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

# F5BI-VN-300004 | V-266277 | CAT I | machine
missing_r_f5bi_vn_300004 := [concat(".", p) | some p in [["bigip", "ipsec", "ike_peers"]]; not _collected(p)]

default r_f5bi_vn_300004 := false

_ok_r_f5bi_vn_300004(o) if {
	o.phase1_perfect_forward_secrecy in {"modp4096", "modp6144", "modp8192", "ecp256", "ecp384", "ecp521"}
}

r_f5bi_vn_300004 if {
	count(missing_r_f5bi_vn_300004) == 0
	_objmap(input.bigip.ipsec.ike_peers)
	every o in input.bigip.ipsec.ike_peers {
		_ok_r_f5bi_vn_300004(o)
	}
}

default detail_r_f5bi_vn_300004 := ""

detail_r_f5bi_vn_300004 := "F5BI-VN-300004: Not_a_Finding" if r_f5bi_vn_300004

detail_r_f5bi_vn_300004 := msg if {
	not r_f5bi_vn_300004
	count(missing_r_f5bi_vn_300004) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-VN-300004", concat(", ", missing_r_f5bi_vn_300004)])
}

detail_r_f5bi_vn_300004 := msg if {
	not r_f5bi_vn_300004
	count(missing_r_f5bi_vn_300004) == 0
	bad := [n | some n, o in input.bigip.ipsec.ike_peers; not _ok_r_f5bi_vn_300004(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-VN-300004", "every IKE peer: IKE Phase 1 Perfect Forward Secrecy DH group 16 or greater (modp4096, modp6144, modp8192, or the ECP groups 19-21) (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_vn_300004 := {
	"vuln_id": "V-266277",
	"stig_id": "F5BI-VN-300004",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance must be configured to use a Diffie-Hellman (DH) Group of 16 or greater for Internet Key Exchange (IKE) Phase 1.",
	"check_type": "machine",
	"status": status_r_f5bi_vn_300004,
	"detail": detail_r_f5bi_vn_300004,
}

default status_r_f5bi_vn_300004 := "Open"

status_r_f5bi_vn_300004 := "Not_a_Finding" if r_f5bi_vn_300004

# F5BI-VN-300005 | V-266278 | CAT I | machine
missing_r_f5bi_vn_300005 := [concat(".", p) | some p in [["bigip", "ipsec", "ike_peers"]]; not _collected(p)]

default r_f5bi_vn_300005 := false

_ok_r_f5bi_vn_300005(o) if {
	o.phase1_encrypt_algorithm in {"aes256", "aes-gcm256"}
}

r_f5bi_vn_300005 if {
	count(missing_r_f5bi_vn_300005) == 0
	_objmap(input.bigip.ipsec.ike_peers)
	every o in input.bigip.ipsec.ike_peers {
		_ok_r_f5bi_vn_300005(o)
	}
}

default detail_r_f5bi_vn_300005 := ""

detail_r_f5bi_vn_300005 := "F5BI-VN-300005: Not_a_Finding" if r_f5bi_vn_300005

detail_r_f5bi_vn_300005 := msg if {
	not r_f5bi_vn_300005
	count(missing_r_f5bi_vn_300005) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-VN-300005", concat(", ", missing_r_f5bi_vn_300005)])
}

detail_r_f5bi_vn_300005 := msg if {
	not r_f5bi_vn_300005
	count(missing_r_f5bi_vn_300005) == 0
	bad := [n | some n, o in input.bigip.ipsec.ike_peers; not _ok_r_f5bi_vn_300005(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-VN-300005", "every IKE peer: IKE Phase 1 encryption algorithm AES256 (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_vn_300005 := {
	"vuln_id": "V-266278",
	"stig_id": "F5BI-VN-300005",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance IPsec VPN Gateway must use AES256 or higher encryption for the Internet Key Exchange (IKE) proposal to protect confidentiality of remote access sessions.",
	"check_type": "machine",
	"status": status_r_f5bi_vn_300005,
	"detail": detail_r_f5bi_vn_300005,
}

default status_r_f5bi_vn_300005 := "Open"

status_r_f5bi_vn_300005 := "Not_a_Finding" if r_f5bi_vn_300005

# F5BI-VN-300006 | V-266279 | CAT I | machine
missing_r_f5bi_vn_300006 := [concat(".", p) | some p in [["bigip", "ipsec", "policies"]]; not _collected(p)]

default r_f5bi_vn_300006 := false

_ok_r_f5bi_vn_300006(o) if {
	o.ike_phase2_encrypt_algorithm in {"aes256", "aes-gcm256"}
}

r_f5bi_vn_300006 if {
	count(missing_r_f5bi_vn_300006) == 0
	_objmap(input.bigip.ipsec.policies)
	every o in input.bigip.ipsec.policies {
		_ok_r_f5bi_vn_300006(o)
	}
}

default detail_r_f5bi_vn_300006 := ""

detail_r_f5bi_vn_300006 := "F5BI-VN-300006: Not_a_Finding" if r_f5bi_vn_300006

detail_r_f5bi_vn_300006 := msg if {
	not r_f5bi_vn_300006
	count(missing_r_f5bi_vn_300006) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-VN-300006", concat(", ", missing_r_f5bi_vn_300006)])
}

detail_r_f5bi_vn_300006 := msg if {
	not r_f5bi_vn_300006
	count(missing_r_f5bi_vn_300006) == 0
	bad := [n | some n, o in input.bigip.ipsec.policies; not _ok_r_f5bi_vn_300006(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-VN-300006", "every IPsec policy: IKE Phase 2 encryption algorithm AES256 (AES-GMAC gives no confidentiality and fails) (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_vn_300006 := {
	"vuln_id": "V-266279",
	"stig_id": "F5BI-VN-300006",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance IPsec VPN must use AES256 or greater encryption for the IPsec proposal.",
	"check_type": "machine",
	"status": status_r_f5bi_vn_300006,
	"detail": detail_r_f5bi_vn_300006,
}

default status_r_f5bi_vn_300006 := "Open"

status_r_f5bi_vn_300006 := "Not_a_Finding" if r_f5bi_vn_300006

# F5BI-VN-300009 | V-266280 | CAT I | machine
missing_r_f5bi_vn_300009 := [concat(".", p) | some p in [["bigip", "ipsec", "policies"]]; not _collected(p)]

default r_f5bi_vn_300009 := false

_ok_r_f5bi_vn_300009(o) if {
	o.protocol == "esp"
}

r_f5bi_vn_300009 if {
	count(missing_r_f5bi_vn_300009) == 0
	_objmap(input.bigip.ipsec.policies)
	every o in input.bigip.ipsec.policies {
		_ok_r_f5bi_vn_300009(o)
	}
}

default detail_r_f5bi_vn_300009 := ""

detail_r_f5bi_vn_300009 := "F5BI-VN-300009: Not_a_Finding" if r_f5bi_vn_300009

detail_r_f5bi_vn_300009 := msg if {
	not r_f5bi_vn_300009
	count(missing_r_f5bi_vn_300009) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-VN-300009", concat(", ", missing_r_f5bi_vn_300009)])
}

detail_r_f5bi_vn_300009 := msg if {
	not r_f5bi_vn_300009
	count(missing_r_f5bi_vn_300009) == 0
	bad := [n | some n, o in input.bigip.ipsec.policies; not _ok_r_f5bi_vn_300009(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-VN-300009", "every IPsec policy: IPsec Protocol ESP (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_vn_300009 := {
	"vuln_id": "V-266280",
	"stig_id": "F5BI-VN-300009",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance IPsec VPN must ensure inbound and outbound traffic is configured with a security policy.",
	"check_type": "machine",
	"status": status_r_f5bi_vn_300009,
	"detail": detail_r_f5bi_vn_300009,
}

default status_r_f5bi_vn_300009 := "Open"

status_r_f5bi_vn_300009 := "Not_a_Finding" if r_f5bi_vn_300009

# F5BI-VN-300021 | V-266281 | CAT I | machine
missing_r_f5bi_vn_300021 := [concat(".", p) | some p in [["bigip", "ipsec", "manual_security_associations"], ["collection_status", "manual_security_associations"]]; not _collected(p)]

default r_f5bi_vn_300021 := false

r_f5bi_vn_300021 if {
	count(missing_r_f5bi_vn_300021) == 0
	is_object(input.bigip.ipsec.manual_security_associations)
	_ran("manual_security_associations")
	count(input.bigip.ipsec.manual_security_associations) == 0
}

default detail_r_f5bi_vn_300021 := ""

detail_r_f5bi_vn_300021 := "F5BI-VN-300021: Not_a_Finding" if r_f5bi_vn_300021

detail_r_f5bi_vn_300021 := msg if {
	not r_f5bi_vn_300021
	count(missing_r_f5bi_vn_300021) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-VN-300021", concat(", ", missing_r_f5bi_vn_300021)])
}

detail_r_f5bi_vn_300021 := "F5BI-VN-300021: check failed — no Manual Security Associations are configured (IKE negotiates every SA)" if {
	not r_f5bi_vn_300021
	count(missing_r_f5bi_vn_300021) == 0
}

finding_r_f5bi_vn_300021 := {
	"vuln_id": "V-266281",
	"stig_id": "F5BI-VN-300021",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance IPsec VPN Gateway must use Internet Key Exchange (IKE) for IPsec VPN Security Associations (SAs).",
	"check_type": "machine",
	"status": status_r_f5bi_vn_300021,
	"detail": detail_r_f5bi_vn_300021,
}

default status_r_f5bi_vn_300021 := "Open"

status_r_f5bi_vn_300021 := "Not_a_Finding" if r_f5bi_vn_300021

# F5BI-VN-300024 | V-266282 | CAT II | machine
missing_r_f5bi_vn_300024 := [concat(".", p) | some p in [["bigip", "ipsec", "ike_peers"]]; not _collected(p)]

default r_f5bi_vn_300024 := false

_ok_r_f5bi_vn_300024(o) if {
	o.version == ["v2"]
}

r_f5bi_vn_300024 if {
	count(missing_r_f5bi_vn_300024) == 0
	_objmap(input.bigip.ipsec.ike_peers)
	every o in input.bigip.ipsec.ike_peers {
		_ok_r_f5bi_vn_300024(o)
	}
}

default detail_r_f5bi_vn_300024 := ""

detail_r_f5bi_vn_300024 := "F5BI-VN-300024: Not_a_Finding" if r_f5bi_vn_300024

detail_r_f5bi_vn_300024 := msg if {
	not r_f5bi_vn_300024
	count(missing_r_f5bi_vn_300024) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-VN-300024", concat(", ", missing_r_f5bi_vn_300024)])
}

detail_r_f5bi_vn_300024 := msg if {
	not r_f5bi_vn_300024
	count(missing_r_f5bi_vn_300024) == 0
	bad := [n | some n, o in input.bigip.ipsec.ike_peers; not _ok_r_f5bi_vn_300024(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-VN-300024", "every IKE peer: Version 2 only (IKEv2) (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_vn_300024 := {
	"vuln_id": "V-266282",
	"stig_id": "F5BI-VN-300024",
	"severity": "CAT II",
	"rule_title": "The IPsec BIG-IP appliance must use IKEv2 for IPsec VPN security associations.",
	"check_type": "machine",
	"status": status_r_f5bi_vn_300024,
	"detail": detail_r_f5bi_vn_300024,
}

default status_r_f5bi_vn_300024 := "Open"

status_r_f5bi_vn_300024 := "Not_a_Finding" if r_f5bi_vn_300024

# F5BI-VN-300025 | V-266283 | CAT II | machine
missing_r_f5bi_vn_300025 := [concat(".", p) | some p in [["bigip", "ipsec", "ike_peers"]]; not _collected(p)]

default r_f5bi_vn_300025 := false

_ok_r_f5bi_vn_300025(o) if {
	_num(o.lifetime) >= 1
	_num(o.lifetime) <= 480
}

_ok_r_f5bi_vn_300025(o) if {
	_num(o.lifetime) >= 1
	_num(o.lifetime) == _num(input.site.ike_phase1_lifetime_odv)
}

r_f5bi_vn_300025 if {
	count(missing_r_f5bi_vn_300025) == 0
	_objmap(input.bigip.ipsec.ike_peers)
	every o in input.bigip.ipsec.ike_peers {
		_ok_r_f5bi_vn_300025(o)
	}
}

default detail_r_f5bi_vn_300025 := ""

detail_r_f5bi_vn_300025 := "F5BI-VN-300025: Not_a_Finding" if r_f5bi_vn_300025

detail_r_f5bi_vn_300025 := msg if {
	not r_f5bi_vn_300025
	count(missing_r_f5bi_vn_300025) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-VN-300025", concat(", ", missing_r_f5bi_vn_300025)])
}

detail_r_f5bi_vn_300025 := msg if {
	not r_f5bi_vn_300025
	count(missing_r_f5bi_vn_300025) == 0
	bad := [n | some n, o in input.bigip.ipsec.ike_peers; not _ok_r_f5bi_vn_300025(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-VN-300025", "every IKE peer: IKE Phase 1 Lifetime 1-480 minutes, or equal input.site.ike_phase1_lifetime_odv (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_vn_300025 := {
	"vuln_id": "V-266283",
	"stig_id": "F5BI-VN-300025",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance IPsec VPN Gateway must renegotiate the IPsec Phase 1 security association after eight hours or less.",
	"check_type": "machine",
	"status": status_r_f5bi_vn_300025,
	"detail": detail_r_f5bi_vn_300025,
}

default status_r_f5bi_vn_300025 := "Open"

status_r_f5bi_vn_300025 := "Not_a_Finding" if r_f5bi_vn_300025

# F5BI-VN-300026 | V-266284 | CAT II | machine
missing_r_f5bi_vn_300026 := [concat(".", p) | some p in [["bigip", "ipsec", "policies"]]; not _collected(p)]

default r_f5bi_vn_300026 := false

_ok_r_f5bi_vn_300026(o) if {
	_num(o.ike_phase2_lifetime) >= 1
	_num(o.ike_phase2_lifetime) <= 480
}

r_f5bi_vn_300026 if {
	count(missing_r_f5bi_vn_300026) == 0
	_objmap(input.bigip.ipsec.policies)
	every o in input.bigip.ipsec.policies {
		_ok_r_f5bi_vn_300026(o)
	}
}

default detail_r_f5bi_vn_300026 := ""

detail_r_f5bi_vn_300026 := "F5BI-VN-300026: Not_a_Finding" if r_f5bi_vn_300026

detail_r_f5bi_vn_300026 := msg if {
	not r_f5bi_vn_300026
	count(missing_r_f5bi_vn_300026) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-VN-300026", concat(", ", missing_r_f5bi_vn_300026)])
}

detail_r_f5bi_vn_300026 := msg if {
	not r_f5bi_vn_300026
	count(missing_r_f5bi_vn_300026) == 0
	bad := [n | some n, o in input.bigip.ipsec.policies; not _ok_r_f5bi_vn_300026(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-VN-300026", "every IPsec policy: IKE Phase 2 Lifetime 1-480 minutes (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_vn_300026 := {
	"vuln_id": "V-266284",
	"stig_id": "F5BI-VN-300026",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance IPsec VPN must renegotiate the IKE Phase 2 security association after eight hours or less.",
	"check_type": "machine",
	"status": status_r_f5bi_vn_300026,
	"detail": detail_r_f5bi_vn_300026,
}

default status_r_f5bi_vn_300026 := "Open"

status_r_f5bi_vn_300026 := "Not_a_Finding" if r_f5bi_vn_300026

# F5BI-VN-300033 | V-266285 | CAT I | machine
missing_r_f5bi_vn_300033 := [concat(".", p) | some p in [["bigip", "ipsec", "ike_peers"]]; not _collected(p)]

default r_f5bi_vn_300033 := false

_ok_r_f5bi_vn_300033(o) if {
	o.phase1_hash_algorithm in {"sha256", "sha384", "sha512"}
}

r_f5bi_vn_300033 if {
	count(missing_r_f5bi_vn_300033) == 0
	_objmap(input.bigip.ipsec.ike_peers)
	every o in input.bigip.ipsec.ike_peers {
		_ok_r_f5bi_vn_300033(o)
	}
}

default detail_r_f5bi_vn_300033 := ""

detail_r_f5bi_vn_300033 := "F5BI-VN-300033: Not_a_Finding" if r_f5bi_vn_300033

detail_r_f5bi_vn_300033 := msg if {
	not r_f5bi_vn_300033
	count(missing_r_f5bi_vn_300033) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-VN-300033", concat(", ", missing_r_f5bi_vn_300033)])
}

detail_r_f5bi_vn_300033 := msg if {
	not r_f5bi_vn_300033
	count(missing_r_f5bi_vn_300033) == 0
	bad := [n | some n, o in input.bigip.ipsec.ike_peers; not _ok_r_f5bi_vn_300033(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-VN-300033", "every IKE peer: IKE Phase 1 Authentication Algorithm SHA-256 or higher (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_vn_300033 := {
	"vuln_id": "V-266285",
	"stig_id": "F5BI-VN-300033",
	"severity": "CAT I",
	"rule_title": "For accounts using password authentication, the F5 BIG-IP appliance site-to-site IPsec VPN Gateway must use SHA-2 or later protocol to protect the integrity of the password authentication process.",
	"check_type": "machine",
	"status": status_r_f5bi_vn_300033,
	"detail": detail_r_f5bi_vn_300033,
}

default status_r_f5bi_vn_300033 := "Open"

status_r_f5bi_vn_300033 := "Not_a_Finding" if r_f5bi_vn_300033

# F5BI-VN-300040 | V-266286 | CAT I | attestation
missing_r_f5bi_vn_300040 := []

default r_f5bi_vn_300040 := false

r_f5bi_vn_300040 if {
	count(missing_r_f5bi_vn_300040) == 0
	input.attest.ipsec_algorithms_nsa_approved_for_nss == true
}

default detail_r_f5bi_vn_300040 := ""

detail_r_f5bi_vn_300040 := "F5BI-VN-300040: Not_a_Finding" if r_f5bi_vn_300040

detail_r_f5bi_vn_300040 := msg if {
	not r_f5bi_vn_300040
	count(missing_r_f5bi_vn_300040) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-VN-300040", concat(", ", missing_r_f5bi_vn_300040)])
}

detail_r_f5bi_vn_300040 := "F5BI-VN-300040: not attested — input.attest.ipsec_algorithms_nsa_approved_for_nss must be true (IKE Phase 1 and Phase 2 algorithms are NSA-approved (CNSSP-15) for classified traffic over an unclassified network)" if {
	not r_f5bi_vn_300040
	count(missing_r_f5bi_vn_300040) == 0
}

finding_r_f5bi_vn_300040 := {
	"vuln_id": "V-266286",
	"stig_id": "F5BI-VN-300040",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance IPsec VPN must use cryptographic algorithms approved by NSA to protect NSS when transporting classified traffic across an unclassified network.",
	"check_type": "attestation",
	"status": status_r_f5bi_vn_300040,
	"detail": detail_r_f5bi_vn_300040,
}

default status_r_f5bi_vn_300040 := "Open"

status_r_f5bi_vn_300040 := "Not_a_Finding" if r_f5bi_vn_300040

# F5BI-VN-300041 | V-266287 | CAT I | machine
missing_r_f5bi_vn_300041 := [concat(".", p) | some p in [["bigip", "ipsec", "ike_peers"], ["bigip", "ipsec", "policies"]]; not _collected(p)]

default r_f5bi_vn_300041 := false

_ok_r_f5bi_vn_300041(o) if {
	_nonempty(o.phase1_hash_algorithm)
	_nonempty(o.prf)
	not o.phase1_hash_algorithm in {"sha1", "md5"}
	not o.prf in {"sha1", "md5"}
}

_ok_r_f5bi_vn_300041_leg5(o) if {
	_nonempty(o.ike_phase2_auth_algorithm)
	o.ike_phase2_auth_algorithm != "sha1"
}

r_f5bi_vn_300041 if {
	count(missing_r_f5bi_vn_300041) == 0
	_objmap(input.bigip.ipsec.ike_peers)
	every o in input.bigip.ipsec.ike_peers {
		_ok_r_f5bi_vn_300041(o)
	}
	_objmap(input.bigip.ipsec.policies)
	every o in input.bigip.ipsec.policies {
		_ok_r_f5bi_vn_300041_leg5(o)
	}
}

default detail_r_f5bi_vn_300041 := ""

detail_r_f5bi_vn_300041 := "F5BI-VN-300041: Not_a_Finding" if r_f5bi_vn_300041

detail_r_f5bi_vn_300041 := msg if {
	not r_f5bi_vn_300041
	count(missing_r_f5bi_vn_300041) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-VN-300041", concat(", ", missing_r_f5bi_vn_300041)])
}

detail_r_f5bi_vn_300041 := msg if {
	not r_f5bi_vn_300041
	count(missing_r_f5bi_vn_300041) == 0
	bad := [n | some n, o in input.bigip.ipsec.ike_peers; not _ok_r_f5bi_vn_300041(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-VN-300041", "every IKE peer: Phase 1 Authentication Algorithm and Pseudo-Random Function are not SHA-1 or MD5 (an empty list fails); every IPsec policy: Phase 2 Authentication Algorithm is not SHA-1 (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_vn_300041 := {
	"vuln_id": "V-266287",
	"stig_id": "F5BI-VN-300041",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP appliance IPsec VPN must be configured to use FIPS-validated SHA-2 or higher for Internet Key Exchange (IKE).",
	"check_type": "machine",
	"status": status_r_f5bi_vn_300041,
	"detail": detail_r_f5bi_vn_300041,
}

default status_r_f5bi_vn_300041 := "Open"

status_r_f5bi_vn_300041 := "Not_a_Finding" if r_f5bi_vn_300041

# F5BI-VN-300044 | V-266288 | CAT II | machine
missing_r_f5bi_vn_300044 := [concat(".", p) | some p in [["bigip", "ipsec", "policies"]]; not _collected(p)]

default r_f5bi_vn_300044 := false

_ok_r_f5bi_vn_300044(o) if {
	_nonempty(o.ike_phase2_perfect_forward_secrecy)
	o.ike_phase2_perfect_forward_secrecy != "none"
}

r_f5bi_vn_300044 if {
	count(missing_r_f5bi_vn_300044) == 0
	_objmap(input.bigip.ipsec.policies)
	every o in input.bigip.ipsec.policies {
		_ok_r_f5bi_vn_300044(o)
	}
}

default detail_r_f5bi_vn_300044 := ""

detail_r_f5bi_vn_300044 := "F5BI-VN-300044: Not_a_Finding" if r_f5bi_vn_300044

detail_r_f5bi_vn_300044 := msg if {
	not r_f5bi_vn_300044
	count(missing_r_f5bi_vn_300044) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-VN-300044", concat(", ", missing_r_f5bi_vn_300044)])
}

detail_r_f5bi_vn_300044 := msg if {
	not r_f5bi_vn_300044
	count(missing_r_f5bi_vn_300044) == 0
	bad := [n | some n, o in input.bigip.ipsec.policies; not _ok_r_f5bi_vn_300044(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-VN-300044", "every IPsec policy: IKE Phase 2 Perfect Forward Secrecy not NONE (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_vn_300044 := {
	"vuln_id": "V-266288",
	"stig_id": "F5BI-VN-300044",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP appliance IPsec VPN Gateway must specify Perfect Forward Secrecy (PFS) during Internet Key Exchange (IKE) negotiation.",
	"check_type": "machine",
	"status": status_r_f5bi_vn_300044,
	"detail": detail_r_f5bi_vn_300044,
}

default status_r_f5bi_vn_300044 := "Open"

status_r_f5bi_vn_300044 := "Not_a_Finding" if r_f5bi_vn_300044

findings := [
	finding_r_f5bi_vn_300004,
	finding_r_f5bi_vn_300005,
	finding_r_f5bi_vn_300006,
	finding_r_f5bi_vn_300009,
	finding_r_f5bi_vn_300021,
	finding_r_f5bi_vn_300024,
	finding_r_f5bi_vn_300025,
	finding_r_f5bi_vn_300026,
	finding_r_f5bi_vn_300033,
	finding_r_f5bi_vn_300040,
	finding_r_f5bi_vn_300041,
	finding_r_f5bi_vn_300044,
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
