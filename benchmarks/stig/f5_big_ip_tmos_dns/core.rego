# METADATA
# title: "DISA STIG — F5 BIG-IP TMOS DNS Security Technical Implementation Guide"
# custom:
#   class: security
#   framework: stig_f5_big_ip_tmos_dns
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
package stig.f5_big_ip_tmos_dns.core

# DISA STIG — F5 BIG-IP TMOS DNS Security Technical Implementation Guide
# V1R2 | Release: 2 Benchmark Date: 30 Sep 2026
# 12 rules — every rule in the catalog (2 CAT I): 12 machine-checked,
# 0 machine-checked plus an attestation, 0 attestation-only (DISA's check is a
# documentation review or human judgment); 3 carry DISA's Not Applicable clause.
# IDs/severities/titles verified against the DISA XCCDF on 2026-12-05
# (tools/stig_generators/gen_f5.py; regenerate, don't hand-edit).
# FAIL-CLOSED: a rule whose evidence is absent is Open with detail
# "<STIG-ID>: evidence missing — <field> not collected"; attestations are Open until
# input.attest.<key> is true; Not_Applicable only on an explicit collected fact.
# Not_Applicable by the library's reading, where DISA's check text states no N/A clause: the rule's
# precondition (a feature or role) is declared or collected as absent, from evidence that is present and
# correctly typed. A Not_a_Finding would count toward 'satisfied' on the 800-53 spine although nothing
# was evidenced; absent or wrongly typed evidence stays Open. Rules: F5BI-DN-300014, F5BI-DN-300036.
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

# F5BI-DN-300011 | V-265980 | CAT II | machine
missing_r_f5bi_dn_300011 := [concat(".", p) | some p in [["site", "authoritative_listeners"], ["bigip", "dns", "listeners"], ["site", "roles", "authoritative_dns"], ["bigip", "dns", "profiles"]]; not _collected(p)]

default r_f5bi_dn_300011 := false

_ok_r_f5bi_dn_300011(o) if {
	p := input.bigip.dns.profiles[o.profile]
	_off(p.use_local_bind)
	_off(p.enable_cache)
}

r_f5bi_dn_300011 if {
	count(missing_r_f5bi_dn_300011) == 0
	_scope(input.site.authoritative_listeners)
	every n in input.site.authoritative_listeners {
		_ok_r_f5bi_dn_300011(object.get(input.bigip.dns.listeners, n, null))
	}
	input.site.roles.authoritative_dns == true
}

na_missing_r_f5bi_dn_300011 := [concat(".", p) | some p in [["site", "roles", "authoritative_dns"]]; not _collected(p)]

default na_r_f5bi_dn_300011 := false

na_r_f5bi_dn_300011 if {
	count(na_missing_r_f5bi_dn_300011) == 0
	not r_f5bi_dn_300011
	input.site.roles.authoritative_dns == false
}

default detail_r_f5bi_dn_300011 := ""

detail_r_f5bi_dn_300011 := "F5BI-DN-300011: Not_a_Finding" if r_f5bi_dn_300011

detail_r_f5bi_dn_300011 := "F5BI-DN-300011: Not_Applicable — input.site.roles.authoritative_dns is false (does not have the role of authoritative DNS server)" if na_r_f5bi_dn_300011

detail_r_f5bi_dn_300011 := msg if {
	not r_f5bi_dn_300011
	not na_r_f5bi_dn_300011
	count(missing_r_f5bi_dn_300011) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DN-300011", concat(", ", missing_r_f5bi_dn_300011)])
}

detail_r_f5bi_dn_300011 := msg if {
	not r_f5bi_dn_300011
	not na_r_f5bi_dn_300011
	count(missing_r_f5bi_dn_300011) == 0
	bad := [n | some n in input.site.authoritative_listeners; not _ok_r_f5bi_dn_300011(object.get(input.bigip.dns.listeners, n, null))]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-DN-300011", "the DNS profile of the authoritative listener: Use BIND Server on BIG-IP disabled and DNS Cache disabled (every object named in site.authoritative_listeners; an empty scope fails)", _names_or_none(bad)])
}

finding_r_f5bi_dn_300011 := {
	"vuln_id": "V-265980",
	"stig_id": "F5BI-DN-300011",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP DNS implementation must prohibit recursion on authoritative name servers.",
	"check_type": "machine",
	"status": status_r_f5bi_dn_300011,
	"detail": detail_r_f5bi_dn_300011,
}

default status_r_f5bi_dn_300011 := "Open"

status_r_f5bi_dn_300011 := "Not_a_Finding" if r_f5bi_dn_300011

status_r_f5bi_dn_300011 := "Not_Applicable" if na_r_f5bi_dn_300011

# F5BI-DN-300012 | V-265981 | CAT II | machine
missing_r_f5bi_dn_300012 := [concat(".", p) | some p in [["bigip", "dns", "dnssec_keys"]]; not _collected(p)]

default r_f5bi_dn_300012 := false

_ok_r_f5bi_dn_300012(o) if {
	p := _num(o.signature_validity_period)
	p >= 172800
	p <= 604800
}

r_f5bi_dn_300012 if {
	count(missing_r_f5bi_dn_300012) == 0
	_objmap(input.bigip.dns.dnssec_keys)
	every o in input.bigip.dns.dnssec_keys {
		_ok_r_f5bi_dn_300012(o)
	}
	"ksk" in {k.key_type | some k in input.bigip.dns.dnssec_keys}
	"zsk" in {k.key_type | some k in input.bigip.dns.dnssec_keys}
}

default detail_r_f5bi_dn_300012 := ""

detail_r_f5bi_dn_300012 := "F5BI-DN-300012: Not_a_Finding" if r_f5bi_dn_300012

detail_r_f5bi_dn_300012 := msg if {
	not r_f5bi_dn_300012
	count(missing_r_f5bi_dn_300012) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DN-300012", concat(", ", missing_r_f5bi_dn_300012)])
}

detail_r_f5bi_dn_300012 := msg if {
	not r_f5bi_dn_300012
	count(missing_r_f5bi_dn_300012) == 0
	bad := [n | some n, o in input.bigip.dns.dnssec_keys; not _ok_r_f5bi_dn_300012(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-DN-300012", "every DNSSEC key (KSK and ZSK): Signature Validity Period between two and seven days (172800-604800 seconds) (an empty list fails); at least one KSK and one ZSK", _names_or_none(bad)])
}

finding_r_f5bi_dn_300012 := {
	"vuln_id": "V-265981",
	"stig_id": "F5BI-DN-300012",
	"severity": "CAT II",
	"rule_title": "The validity period for the RRSIGs covering a zone's DNSKEY RRSet must be no less than two days and no more than one week.",
	"check_type": "machine",
	"status": status_r_f5bi_dn_300012,
	"detail": detail_r_f5bi_dn_300012,
}

default status_r_f5bi_dn_300012 := "Open"

status_r_f5bi_dn_300012 := "Not_a_Finding" if r_f5bi_dn_300012

# F5BI-DN-300013 | V-265982 | CAT II | machine
missing_r_f5bi_dn_300013 := [concat(".", p) | some p in [["bigip", "dns", "dnssec_zones"], ["bigip", "dns", "nameservers"]]; not _collected(p)]

default r_f5bi_dn_300013 := false

_ok_r_f5bi_dn_300013(o) if {
	is_array(o.zone_signing_keys)
	count(o.zone_signing_keys) > 0
	is_array(o.key_signing_keys)
	count(o.key_signing_keys) > 0
}

_ok_r_f5bi_dn_300013_leg4(o) if {
	_nonempty(o.tsig_key)
	o.tsig_key != "none"
}

r_f5bi_dn_300013 if {
	count(missing_r_f5bi_dn_300013) == 0
	_objmap(input.bigip.dns.dnssec_zones)
	every o in input.bigip.dns.dnssec_zones {
		_ok_r_f5bi_dn_300013(o)
	}
	_objmap(input.bigip.dns.nameservers)
	every o in input.bigip.dns.nameservers {
		_ok_r_f5bi_dn_300013_leg4(o)
	}
}

default detail_r_f5bi_dn_300013 := ""

detail_r_f5bi_dn_300013 := "F5BI-DN-300013: Not_a_Finding" if r_f5bi_dn_300013

detail_r_f5bi_dn_300013 := msg if {
	not r_f5bi_dn_300013
	count(missing_r_f5bi_dn_300013) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DN-300013", concat(", ", missing_r_f5bi_dn_300013)])
}

detail_r_f5bi_dn_300013 := msg if {
	not r_f5bi_dn_300013
	count(missing_r_f5bi_dn_300013) == 0
	bad := [n | some n, o in input.bigip.dns.dnssec_zones; not _ok_r_f5bi_dn_300013(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-DN-300013", "every DNSSEC zone selects a Zone Signing Key and a Key Signing Key (an empty list fails); every nameserver selects a TSIG Key (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_dn_300013 := {
	"vuln_id": "V-265982",
	"stig_id": "F5BI-DN-300013",
	"severity": "CAT II",
	"rule_title": "An authoritative name server must be configured to enable DNSSEC Resource Records.",
	"check_type": "machine",
	"status": status_r_f5bi_dn_300013,
	"detail": detail_r_f5bi_dn_300013,
}

default status_r_f5bi_dn_300013 := "Open"

status_r_f5bi_dn_300013 := "Not_a_Finding" if r_f5bi_dn_300013

# F5BI-DN-300014 | V-265983 | CAT II | machine
missing_r_f5bi_dn_300014 := [concat(".", p) | some p in [["site", "zone_transfer_from_non_bigip"], ["bigip", "dns", "zones"]]; not _collected(p)]

default r_f5bi_dn_300014 := false

_ok_r_f5bi_dn_300014(o) if {
	is_array(o.transfer_clients)
	every c in o.transfer_clients {
		c in input.site.approved_zone_transfer_clients
	}
}

r_f5bi_dn_300014 if {
	count(missing_r_f5bi_dn_300014) == 0
	_objmap(input.bigip.dns.zones)
	every o in input.bigip.dns.zones {
		_ok_r_f5bi_dn_300014(o)
	}
	input.site.zone_transfer_from_non_bigip == true
}

na_missing_r_f5bi_dn_300014 := [concat(".", p) | some p in [["site", "zone_transfer_from_non_bigip"], ["bigip", "dns", "zones"]]; not _collected(p)]

default na_r_f5bi_dn_300014 := false

na_r_f5bi_dn_300014 if {
	count(na_missing_r_f5bi_dn_300014) == 0
	not r_f5bi_dn_300014
	input.site.zone_transfer_from_non_bigip == false
	is_object(input.bigip.dns.zones)
}

default detail_r_f5bi_dn_300014 := ""

detail_r_f5bi_dn_300014 := "F5BI-DN-300014: Not_a_Finding" if r_f5bi_dn_300014

detail_r_f5bi_dn_300014 := "F5BI-DN-300014: Not_Applicable — zone transfer from a non-BIG-IP DNS server (input.site.zone_transfer_from_non_bigip false) not configured: requirement not applicable" if na_r_f5bi_dn_300014

detail_r_f5bi_dn_300014 := msg if {
	not r_f5bi_dn_300014
	not na_r_f5bi_dn_300014
	count(missing_r_f5bi_dn_300014) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DN-300014", concat(", ", missing_r_f5bi_dn_300014)])
}

detail_r_f5bi_dn_300014 := msg if {
	not r_f5bi_dn_300014
	not na_r_f5bi_dn_300014
	count(missing_r_f5bi_dn_300014) == 0
	bad := [n | some n, o in input.bigip.dns.zones; not _ok_r_f5bi_dn_300014(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-DN-300014", "when zones are transferred from a non-BIG-IP DNS server (input.site.zone_transfer_from_non_bigip true): every zone's active Zone Transfer Clients are approved secondaries (input.site.approved_zone_transfer_clients)", _names_or_none(bad)])
}

finding_r_f5bi_dn_300014 := {
	"vuln_id": "V-265983",
	"stig_id": "F5BI-DN-300014",
	"severity": "CAT II",
	"rule_title": "Primary authoritative name servers must be configured to only receive zone transfer requests from specified secondary name servers.",
	"check_type": "machine",
	"status": status_r_f5bi_dn_300014,
	"detail": detail_r_f5bi_dn_300014,
}

default status_r_f5bi_dn_300014 := "Open"

status_r_f5bi_dn_300014 := "Not_a_Finding" if r_f5bi_dn_300014

status_r_f5bi_dn_300014 := "Not_Applicable" if na_r_f5bi_dn_300014

# F5BI-DN-300015 | V-265984 | CAT II | machine
missing_r_f5bi_dn_300015 := [concat(".", p) | some p in [["bigip", "dns", "zonerunner_zones"], ["site", "roles", "dns_recursion"], ["site", "custom_root_hints"]]; not _collected(p)]

default r_f5bi_dn_300015 := false

r_f5bi_dn_300015 if {
	count(missing_r_f5bi_dn_300015) == 0
	is_array(input.bigip.dns.zonerunner_zones)
	_ran("zonerunner_zones")
	not "." in input.bigip.dns.zonerunner_zones
	input.site.roles.dns_recursion == true
	input.site.custom_root_hints == true
}

r_f5bi_dn_300015 if {
	count(missing_r_f5bi_dn_300015) == 0
	"." in input.bigip.dns.zonerunner_zones
	is_array(input.bigip.dns.root_hints_ns)
	count(input.bigip.dns.root_hints_ns) > 0
	every h in input.bigip.dns.root_hints_ns {
		lower(trim_suffix(h, ".")) in ["a.root-servers.net", "b.root-servers.net", "c.root-servers.net", "d.root-servers.net", "e.root-servers.net", "f.root-servers.net", "g.root-servers.net", "h.root-servers.net", "i.root-servers.net", "j.root-servers.net", "k.root-servers.net", "l.root-servers.net", "m.root-servers.net"]
	}
	input.site.roles.dns_recursion == true
	input.site.custom_root_hints == true
}

na_missing_r_f5bi_dn_300015 := []

default na_r_f5bi_dn_300015 := false

na_r_f5bi_dn_300015 if {
	count(na_missing_r_f5bi_dn_300015) == 0
	not r_f5bi_dn_300015
	input.site.roles.dns_recursion == false
}

na_r_f5bi_dn_300015 if {
	count(na_missing_r_f5bi_dn_300015) == 0
	not r_f5bi_dn_300015
	input.site.custom_root_hints == false
}

default detail_r_f5bi_dn_300015 := ""

detail_r_f5bi_dn_300015 := "F5BI-DN-300015: Not_a_Finding" if r_f5bi_dn_300015

detail_r_f5bi_dn_300015 := "F5BI-DN-300015: Not_Applicable — applies only when the BIG-IP performs recursion AND a custom root hint list is defined" if na_r_f5bi_dn_300015

detail_r_f5bi_dn_300015 := msg if {
	not r_f5bi_dn_300015
	not na_r_f5bi_dn_300015
	count(missing_r_f5bi_dn_300015) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DN-300015", concat(", ", missing_r_f5bi_dn_300015)])
}

detail_r_f5bi_dn_300015 := "F5BI-DN-300015: check failed — no ZoneRunner zone named \".\", or every name server in db.external.named.root is an IANA root server (a-m.root-servers.net)" if {
	not r_f5bi_dn_300015
	not na_r_f5bi_dn_300015
	count(missing_r_f5bi_dn_300015) == 0
}

finding_r_f5bi_dn_300015 := {
	"vuln_id": "V-265984",
	"stig_id": "F5BI-DN-300015",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP DNS must use valid root name servers in the local root zone file.",
	"check_type": "machine",
	"status": status_r_f5bi_dn_300015,
	"detail": detail_r_f5bi_dn_300015,
}

default status_r_f5bi_dn_300015 := "Open"

status_r_f5bi_dn_300015 := "Not_a_Finding" if r_f5bi_dn_300015

status_r_f5bi_dn_300015 := "Not_Applicable" if na_r_f5bi_dn_300015

# F5BI-DN-300016 | V-265985 | CAT II | machine
missing_r_f5bi_dn_300016 := [concat(".", p) | some p in [["bigip", "ltm", "virtual_servers"], ["collection_status", "virtual_servers"], ["site", "roles", "authoritative_dns"]]; not _collected(p)]

default r_f5bi_dn_300016 := false

_ok_r_f5bi_dn_300016(o) if {
	_num(o.port) == 53
}

r_f5bi_dn_300016 if {
	count(missing_r_f5bi_dn_300016) == 0
	is_object(input.bigip.ltm.virtual_servers)
	_ran("virtual_servers")
	every o in input.bigip.ltm.virtual_servers {
		_ok_r_f5bi_dn_300016(o)
	}
	input.site.roles.authoritative_dns == true
}

na_missing_r_f5bi_dn_300016 := [concat(".", p) | some p in [["site", "roles", "authoritative_dns"]]; not _collected(p)]

default na_r_f5bi_dn_300016 := false

na_r_f5bi_dn_300016 if {
	count(na_missing_r_f5bi_dn_300016) == 0
	not r_f5bi_dn_300016
	input.site.roles.authoritative_dns == false
}

default detail_r_f5bi_dn_300016 := ""

detail_r_f5bi_dn_300016 := "F5BI-DN-300016: Not_a_Finding" if r_f5bi_dn_300016

detail_r_f5bi_dn_300016 := "F5BI-DN-300016: Not_Applicable — input.site.roles.authoritative_dns is false (does not have the role of authoritative DNS server)" if na_r_f5bi_dn_300016

detail_r_f5bi_dn_300016 := msg if {
	not r_f5bi_dn_300016
	not na_r_f5bi_dn_300016
	count(missing_r_f5bi_dn_300016) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DN-300016", concat(", ", missing_r_f5bi_dn_300016)])
}

detail_r_f5bi_dn_300016 := msg if {
	not r_f5bi_dn_300016
	not na_r_f5bi_dn_300016
	count(missing_r_f5bi_dn_300016) == 0
	bad := [n | some n, o in input.bigip.ltm.virtual_servers; not _ok_r_f5bi_dn_300016(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-DN-300016", "every virtual server listens for DNS (port 53) only", _names_or_none(bad)])
}

finding_r_f5bi_dn_300016 := {
	"vuln_id": "V-265985",
	"stig_id": "F5BI-DN-300016",
	"severity": "CAT II",
	"rule_title": "The platform on which the name server software is hosted must be configured to respond to DNS traffic only.",
	"check_type": "machine",
	"status": status_r_f5bi_dn_300016,
	"detail": detail_r_f5bi_dn_300016,
}

default status_r_f5bi_dn_300016 := "Open"

status_r_f5bi_dn_300016 := "Not_a_Finding" if r_f5bi_dn_300016

status_r_f5bi_dn_300016 := "Not_Applicable" if na_r_f5bi_dn_300016

# F5BI-DN-300017 | V-265986 | CAT I | machine
missing_r_f5bi_dn_300017 := [concat(".", p) | some p in [["bigip", "dns", "dnssec_keys"]]; not _collected(p)]

default r_f5bi_dn_300017 := false

_ok_r_f5bi_dn_300017(o) if {
	o.algorithm in {"rsasha256", "rsasha512"}
}

r_f5bi_dn_300017 if {
	count(missing_r_f5bi_dn_300017) == 0
	_objmap(input.bigip.dns.dnssec_keys)
	every o in input.bigip.dns.dnssec_keys {
		_ok_r_f5bi_dn_300017(o)
	}
}

default detail_r_f5bi_dn_300017 := ""

detail_r_f5bi_dn_300017 := "F5BI-DN-300017: Not_a_Finding" if r_f5bi_dn_300017

detail_r_f5bi_dn_300017 := msg if {
	not r_f5bi_dn_300017
	count(missing_r_f5bi_dn_300017) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DN-300017", concat(", ", missing_r_f5bi_dn_300017)])
}

detail_r_f5bi_dn_300017 := msg if {
	not r_f5bi_dn_300017
	count(missing_r_f5bi_dn_300017) == 0
	bad := [n | some n, o in input.bigip.dns.dnssec_keys; not _ok_r_f5bi_dn_300017(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-DN-300017", "every DNSSEC key uses algorithm RSA/SHA256 or RSA/SHA512 (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_dn_300017 := {
	"vuln_id": "V-265986",
	"stig_id": "F5BI-DN-300017",
	"severity": "CAT I",
	"rule_title": "The digital signature algorithm used for DNSSEC-enabled zones must be set to use RSA/SHA256 or RSA/SHA512.",
	"check_type": "machine",
	"status": status_r_f5bi_dn_300017,
	"detail": detail_r_f5bi_dn_300017,
}

default status_r_f5bi_dn_300017 := "Open"

status_r_f5bi_dn_300017 := "Not_a_Finding" if r_f5bi_dn_300017

# F5BI-DN-300020 | V-265987 | CAT II | machine
missing_r_f5bi_dn_300020 := [concat(".", p) | some p in [["bigip", "dns", "nameservers"]]; not _collected(p)]

default r_f5bi_dn_300020 := false

_ok_r_f5bi_dn_300020(o) if {
	_nonempty(o.tsig_key)
	o.tsig_key != "none"
}

r_f5bi_dn_300020 if {
	count(missing_r_f5bi_dn_300020) == 0
	_objmap(input.bigip.dns.nameservers)
	every o in input.bigip.dns.nameservers {
		_ok_r_f5bi_dn_300020(o)
	}
}

default detail_r_f5bi_dn_300020 := ""

detail_r_f5bi_dn_300020 := "F5BI-DN-300020: Not_a_Finding" if r_f5bi_dn_300020

detail_r_f5bi_dn_300020 := msg if {
	not r_f5bi_dn_300020
	count(missing_r_f5bi_dn_300020) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DN-300020", concat(", ", missing_r_f5bi_dn_300020)])
}

detail_r_f5bi_dn_300020 := msg if {
	not r_f5bi_dn_300020
	count(missing_r_f5bi_dn_300020) == 0
	bad := [n | some n, o in input.bigip.dns.nameservers; not _ok_r_f5bi_dn_300020(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-DN-300020", "every nameserver selects a TSIG Key (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_dn_300020 := {
	"vuln_id": "V-265987",
	"stig_id": "F5BI-DN-300020",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP DNS server implementation must validate the binding of the other DNS server's identity to the DNS information for a server-to-server transaction (e.g., zone transfer).",
	"check_type": "machine",
	"status": status_r_f5bi_dn_300020,
	"detail": detail_r_f5bi_dn_300020,
}

default status_r_f5bi_dn_300020 := "Open"

status_r_f5bi_dn_300020 := "Not_a_Finding" if r_f5bi_dn_300020

# F5BI-DN-300028 | V-265988 | CAT II | machine
missing_r_f5bi_dn_300028 := [concat(".", p) | some p in [["bigip", "dns", "listeners"], ["bigip", "dns", "profiles"]]; not _collected(p)]

default r_f5bi_dn_300028 := false

_ok_r_f5bi_dn_300028(o) if {
	_on(input.bigip.dns.profiles[o.profile].enable_dnssec)
}

r_f5bi_dn_300028 if {
	count(missing_r_f5bi_dn_300028) == 0
	_objmap(input.bigip.dns.listeners)
	every o in input.bigip.dns.listeners {
		_ok_r_f5bi_dn_300028(o)
	}
}

default detail_r_f5bi_dn_300028 := ""

detail_r_f5bi_dn_300028 := "F5BI-DN-300028: Not_a_Finding" if r_f5bi_dn_300028

detail_r_f5bi_dn_300028 := msg if {
	not r_f5bi_dn_300028
	count(missing_r_f5bi_dn_300028) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DN-300028", concat(", ", missing_r_f5bi_dn_300028)])
}

detail_r_f5bi_dn_300028 := msg if {
	not r_f5bi_dn_300028
	count(missing_r_f5bi_dn_300028) == 0
	bad := [n | some n, o in input.bigip.dns.listeners; not _ok_r_f5bi_dn_300028(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-DN-300028", "the DNS profile of every listener has DNSSEC enabled (an empty list fails)", _names_or_none(bad)])
}

finding_r_f5bi_dn_300028 := {
	"vuln_id": "V-265988",
	"stig_id": "F5BI-DN-300028",
	"severity": "CAT II",
	"rule_title": "A BIG-IP DNS server implementation must provide additional data origin artifacts along with the authoritative data the system returns in response to external name/address resolution queries.",
	"check_type": "machine",
	"status": status_r_f5bi_dn_300028,
	"detail": detail_r_f5bi_dn_300028,
}

default status_r_f5bi_dn_300028 := "Open"

status_r_f5bi_dn_300028 := "Not_a_Finding" if r_f5bi_dn_300028

# F5BI-DN-300030 | V-265989 | CAT II | machine
missing_r_f5bi_dn_300030 := [concat(".", p) | some p in [["bigip", "dns", "dnssec_keys"]]; not _collected(p)]

default r_f5bi_dn_300030 := false

_ok_r_f5bi_dn_300030(o) if {
	p := _num(o.signature_validity_period)
	p >= 172800
	p <= 604800
}

r_f5bi_dn_300030 if {
	count(missing_r_f5bi_dn_300030) == 0
	_objmap(input.bigip.dns.dnssec_keys)
	every o in input.bigip.dns.dnssec_keys {
		_ok_r_f5bi_dn_300030(o)
	}
	"ksk" in {k.key_type | some k in input.bigip.dns.dnssec_keys}
	"zsk" in {k.key_type | some k in input.bigip.dns.dnssec_keys}
}

default detail_r_f5bi_dn_300030 := ""

detail_r_f5bi_dn_300030 := "F5BI-DN-300030: Not_a_Finding" if r_f5bi_dn_300030

detail_r_f5bi_dn_300030 := msg if {
	not r_f5bi_dn_300030
	count(missing_r_f5bi_dn_300030) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DN-300030", concat(", ", missing_r_f5bi_dn_300030)])
}

detail_r_f5bi_dn_300030 := msg if {
	not r_f5bi_dn_300030
	count(missing_r_f5bi_dn_300030) == 0
	bad := [n | some n, o in input.bigip.dns.dnssec_keys; not _ok_r_f5bi_dn_300030(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-DN-300030", "every DNSSEC key (KSK and ZSK): Signature Validity Period between two and seven days (172800-604800 seconds) (an empty list fails); at least one KSK and one ZSK", _names_or_none(bad)])
}

finding_r_f5bi_dn_300030 := {
	"vuln_id": "V-265989",
	"stig_id": "F5BI-DN-300030",
	"severity": "CAT II",
	"rule_title": "The validity period for the RRSIGs covering the DS RR for a zones delegated children must be no less than two days and no more than one week.",
	"check_type": "machine",
	"status": status_r_f5bi_dn_300030,
	"detail": detail_r_f5bi_dn_300030,
}

default status_r_f5bi_dn_300030 := "Open"

status_r_f5bi_dn_300030 := "Not_a_Finding" if r_f5bi_dn_300030

# F5BI-DN-300036 | V-265990 | CAT I | machine
missing_r_f5bi_dn_300036 := [concat(".", p) | some p in [["site", "zone_transfer_from_non_bigip"], ["bigip", "dns", "zones"]]; not _collected(p)]

default r_f5bi_dn_300036 := false

_ok_r_f5bi_dn_300036(o) if {
	_nonempty(o.server_tsig_key)
	o.server_tsig_key != "none"
}

r_f5bi_dn_300036 if {
	count(missing_r_f5bi_dn_300036) == 0
	_objmap(input.bigip.dns.zones)
	every o in input.bigip.dns.zones {
		_ok_r_f5bi_dn_300036(o)
	}
	input.site.zone_transfer_from_non_bigip == true
}

na_missing_r_f5bi_dn_300036 := [concat(".", p) | some p in [["site", "zone_transfer_from_non_bigip"], ["bigip", "dns", "zones"]]; not _collected(p)]

default na_r_f5bi_dn_300036 := false

na_r_f5bi_dn_300036 if {
	count(na_missing_r_f5bi_dn_300036) == 0
	not r_f5bi_dn_300036
	input.site.zone_transfer_from_non_bigip == false
	is_object(input.bigip.dns.zones)
}

default detail_r_f5bi_dn_300036 := ""

detail_r_f5bi_dn_300036 := "F5BI-DN-300036: Not_a_Finding" if r_f5bi_dn_300036

detail_r_f5bi_dn_300036 := "F5BI-DN-300036: Not_Applicable — zone transfer from a non-BIG-IP DNS server (input.site.zone_transfer_from_non_bigip false) not configured: requirement not applicable" if na_r_f5bi_dn_300036

detail_r_f5bi_dn_300036 := msg if {
	not r_f5bi_dn_300036
	not na_r_f5bi_dn_300036
	count(missing_r_f5bi_dn_300036) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DN-300036", concat(", ", missing_r_f5bi_dn_300036)])
}

detail_r_f5bi_dn_300036 := msg if {
	not r_f5bi_dn_300036
	not na_r_f5bi_dn_300036
	count(missing_r_f5bi_dn_300036) == 0
	bad := [n | some n, o in input.bigip.dns.zones; not _ok_r_f5bi_dn_300036(o)]
	msg := sprintf("%s: check failed — %s; failing: %s", ["F5BI-DN-300036", "when zones are transferred from a non-BIG-IP DNS server: every zone's server-tsig-key is set (not \"none\")", _names_or_none(bad)])
}

finding_r_f5bi_dn_300036 := {
	"vuln_id": "V-265990",
	"stig_id": "F5BI-DN-300036",
	"severity": "CAT I",
	"rule_title": "The F5 BIG-IP DNS implementation must protect the authenticity of communications sessions for zone transfers.",
	"check_type": "machine",
	"status": status_r_f5bi_dn_300036,
	"detail": detail_r_f5bi_dn_300036,
}

default status_r_f5bi_dn_300036 := "Open"

status_r_f5bi_dn_300036 := "Not_a_Finding" if r_f5bi_dn_300036

status_r_f5bi_dn_300036 := "Not_Applicable" if na_r_f5bi_dn_300036

# F5BI-DN-300039 | V-265991 | CAT II | machine
missing_r_f5bi_dn_300039 := [concat(".", p) | some p in [["bigip", "dos", "device_protection", "dns"]]; not _collected(p)]

default r_f5bi_dn_300039 := false

r_f5bi_dn_300039 if {
	count(missing_r_f5bi_dn_300039) == 0
	fam := input.bigip.dos.device_protection.dns
	_objmap(fam.vectors)
	every v in fam.vectors {
		v.state == "mitigate"
	}
}

default detail_r_f5bi_dn_300039 := ""

detail_r_f5bi_dn_300039 := "F5BI-DN-300039: Not_a_Finding" if r_f5bi_dn_300039

detail_r_f5bi_dn_300039 := msg if {
	not r_f5bi_dn_300039
	count(missing_r_f5bi_dn_300039) > 0
	msg := sprintf("%s: evidence missing — %s not collected", ["F5BI-DN-300039", concat(", ", missing_r_f5bi_dn_300039)])
}

detail_r_f5bi_dn_300039 := "F5BI-DN-300039: check failed — DoS Device Protection: every DNS signature (vector) has state mitigate" if {
	not r_f5bi_dn_300039
	count(missing_r_f5bi_dn_300039) == 0
}

finding_r_f5bi_dn_300039 := {
	"vuln_id": "V-265991",
	"stig_id": "F5BI-DN-300039",
	"severity": "CAT II",
	"rule_title": "The F5 BIG-IP DNS server implementation must manage excess capacity, bandwidth, or other redundancy to limit the effects of information flooding types of denial-of-service (DoS) attacks.",
	"check_type": "machine",
	"status": status_r_f5bi_dn_300039,
	"detail": detail_r_f5bi_dn_300039,
}

default status_r_f5bi_dn_300039 := "Open"

status_r_f5bi_dn_300039 := "Not_a_Finding" if r_f5bi_dn_300039

# ── evidence that cannot be read (written by tools/stig_generators/evidence_guard.py) ──
# Every place below decides a rule, and a value of another kind there used to make the rule pass. A finding whose rule
# reads such a place is Open when the value cannot be read, whichever branch of the rule would have passed.

_unreadable contains "bigip.dns.dnssec_zones[].key_signing_keys[]" if {
	some v1 in input.bigip.dns.dnssec_zones
	some v2 in v1.key_signing_keys
	not type_name(v2) in {"string"}
}

_unreadable contains "bigip.dns.dnssec_zones[].key_signing_keys[]" if {
	some v1 in input.bigip.dns.dnssec_zones
	some v2 in v1.key_signing_keys
	trim_space(v2) == ""
}

_unreadable contains "bigip.dns.dnssec_zones[].key_signing_keys[]" if {
	some v1 in input.bigip.dns.dnssec_zones
	count(v1.key_signing_keys) > 0
	every x in v1.key_signing_keys {
		is_string(x)
		trim_space(x) == ""
	}
}

_unreadable contains "bigip.dns.dnssec_zones[].zone_signing_keys[]" if {
	some v1 in input.bigip.dns.dnssec_zones
	some v2 in v1.zone_signing_keys
	not type_name(v2) in {"string"}
}

_unreadable contains "bigip.dns.dnssec_zones[].zone_signing_keys[]" if {
	some v1 in input.bigip.dns.dnssec_zones
	some v2 in v1.zone_signing_keys
	trim_space(v2) == ""
}

_unreadable contains "bigip.dns.dnssec_zones[].zone_signing_keys[]" if {
	some v1 in input.bigip.dns.dnssec_zones
	count(v1.zone_signing_keys) > 0
	every x in v1.zone_signing_keys {
		is_string(x)
		trim_space(x) == ""
	}
}

_unreadable contains "bigip.dns.listeners[]" if {
	some v1 in input.bigip.dns.listeners
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.dns.listeners[].profile" if {
	some v1 in input.bigip.dns.listeners
	not "profile" in object.keys(v1)
}

_unreadable contains "bigip.dns.profiles[]" if {
	some v1 in input.bigip.dns.profiles
	not type_name(v1) in {"object"}
}

_unreadable contains "bigip.dns.profiles[].enable_cache" if {
	some v1 in input.bigip.dns.profiles
	not "enable_cache" in object.keys(v1)
}

_unreadable contains "bigip.dns.profiles[].enable_dnssec" if {
	some v1 in input.bigip.dns.profiles
	not "enable_dnssec" in object.keys(v1)
}

_unreadable contains "bigip.dns.profiles[].use_local_bind" if {
	some v1 in input.bigip.dns.profiles
	not "use_local_bind" in object.keys(v1)
}

_unreadable contains "bigip.dns.root_hints_ns" if {
	v := input.bigip.dns.root_hints_ns
	not type_name(v) in {"array"}
}

_unreadable contains "bigip.dns.root_hints_ns[]" if {
	some v1 in input.bigip.dns.root_hints_ns
	not type_name(v1) in {"string"}
}

_unreadable contains "bigip.dns.root_hints_ns[]" if {
	some v1 in input.bigip.dns.root_hints_ns
	trim_space(v1) == ""
}

_unreadable contains "bigip.dns.zonerunner_zones[]" if {
	some v1 in input.bigip.dns.zonerunner_zones
	not type_name(v1) in {"string"}
}

_unreadable contains "bigip.dns.zonerunner_zones[]" if {
	some v1 in input.bigip.dns.zonerunner_zones
	trim_space(v1) == ""
}

_unreadable contains "site.approved_zone_transfer_clients" if {
	v := input.site.approved_zone_transfer_clients
	not type_name(v) in {"array"}
}

_unreadable contains "site.approved_zone_transfer_clients[]" if {
	some v1 in input.site.approved_zone_transfer_clients
	not type_name(v1) in {"string"}
}

_unreadable contains "site.approved_zone_transfer_clients[]" if {
	some v1 in input.site.approved_zone_transfer_clients
	trim_space(v1) == ""
}

_unreadable contains "site.authoritative_listeners[]" if {
	some v1 in input.site.authoritative_listeners
	not type_name(v1) in {"number", "string"}
}

# the rules that read each of those places
_readers := {
	"bigip.dns.dnssec_zones[].key_signing_keys": {"F5BI-DN-300013"},
	"bigip.dns.dnssec_zones[].key_signing_keys[]": {"F5BI-DN-300013"},
	"bigip.dns.dnssec_zones[].zone_signing_keys": {"F5BI-DN-300013"},
	"bigip.dns.dnssec_zones[].zone_signing_keys[]": {"F5BI-DN-300013"},
	"bigip.dns.listeners[]": {"F5BI-DN-300011", "F5BI-DN-300028"},
	"bigip.dns.listeners[].profile": {"F5BI-DN-300011", "F5BI-DN-300028"},
	"bigip.dns.profiles[]": {"F5BI-DN-300011", "F5BI-DN-300028"},
	"bigip.dns.profiles[].enable_cache": {"F5BI-DN-300011"},
	"bigip.dns.profiles[].enable_dnssec": {"F5BI-DN-300028"},
	"bigip.dns.profiles[].use_local_bind": {"F5BI-DN-300011"},
	"bigip.dns.root_hints_ns": {"F5BI-DN-300015"},
	"bigip.dns.root_hints_ns[]": {"F5BI-DN-300015"},
	"bigip.dns.zonerunner_zones": {"F5BI-DN-300015"},
	"bigip.dns.zonerunner_zones[]": {"F5BI-DN-300015"},
	"site.approved_zone_transfer_clients": {"F5BI-DN-300014"},
	"site.approved_zone_transfer_clients[]": {"F5BI-DN-300014"},
	"site.authoritative_listeners": {"F5BI-DN-300011"},
	"site.authoritative_listeners[]": {"F5BI-DN-300011"},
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
		finding_r_f5bi_dn_300011,
		finding_r_f5bi_dn_300012,
		finding_r_f5bi_dn_300013,
		finding_r_f5bi_dn_300014,
		finding_r_f5bi_dn_300015,
		finding_r_f5bi_dn_300016,
		finding_r_f5bi_dn_300017,
		finding_r_f5bi_dn_300020,
		finding_r_f5bi_dn_300028,
		finding_r_f5bi_dn_300030,
		finding_r_f5bi_dn_300036,
		finding_r_f5bi_dn_300039,
	]
]

default compliant := false

compliant if count([f | some f in findings; f.status == "Open"]) == 0
