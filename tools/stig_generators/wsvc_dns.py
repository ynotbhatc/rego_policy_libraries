"""Microsoft Windows Server DNS STIG (V2R6) logic table for gen_windows_services.py.

Every entry was written against the rule's own check text in catalogs/ms_windows_server_dns.json.
"""
from gen_windows_services import R, attest, or_attest, with_attest, setv, mutate, U
from evidence_guard import P

CONTRACT = """
Windows Server DNS input contract (one evaluation per DNS server; DnsServer PowerShell module via
ansible.windows.win_powershell, community.windows.win_dns_* where they apply, ansible.windows.win_reg_stat):
  input.dns.server.recursion_enabled     : Get-DnsServerRecursion .Enable (bool)
  input.dns.server.forwarders            : Get-DnsServerForwarder .IPAddress (list; [] when none)
  input.dns.server.use_root_hint         : Get-DnsServerForwarder .UseRootHint (bool)
  input.dns.server.root_hints            : Get-DnsServerRootHint -> [{name_server}] ([] when empty)
  input.dns.server.event_log_level       : Get-DnsServerDiagnostics .EventLogLevel (0 none, 1 errors, 2 errors and
                                           warnings, 4 all events)
  input.dns.server.enable_version_query  : Get-DnsServerSetting -All .EnableVersionQuery (0 = version queries refused)
  input.dns.server.enable_dnssec         : Get-DnsServerSetting -All .EnableDnsSec (1 = DNSSEC aware)
  input.dns.server.rrl_mode              : Get-DnsServerResponseRateLimiting .Mode ("Enable" / "Disable" / "LogOnly")
  input.dns.zones                        : Get-DnsServerZone (+ per-zone queries) -> [{name, zone_type, is_ds_integrated,
                                           is_auto_created, dynamic_update ("None"|"NonsecureAndSecure"|"Secure"),
                                           secure_secondaries ("NoTransfer"|"TransferToZoneNameServer"|"TransferToSecureServers"|
                                           "TransferAnyServer"), notify ("NoNotify"|"Notify"|"NotifyServers"),
                                           wins_lookup (bool, a WINS record is configured), rr_types (record types present,
                                           Get-DnsServerResourceRecord), aaaa_addresses (AAAA record data),
                                           rrsig_query_ok (bool: Resolve-DnsName <host in zone> -Server <this server> -DnssecOk
                                           returned RRSIG records), soa_serial, ns_soa_serials [{server, serial}],
                                           ns_checks [{server, responded (bool), authoritative (bool)}] (each NS queried for a
                                           host record), delegated_children [names], ds_owners [names] (Get-DnsServerResourceRecord
                                           -RRType DS), dnssec {ds_validity_hours, ksk_dnskey_validity_hours, zsk_dnskey_validity_hours
                                           (Get-DnsServerDnsSecZoneSetting / Get-DnsServerSigningKey), algorithms [..],
                                           ksk_auto_rollover [bool per KSK], nsec3param_inception, dnskey_inception}}]
                                           Auto-created zones and TrustAnchors are out of scope; a zone whose is_ds_integrated is
                                           not true is treated as file-backed.
  input.dns.trust_anchors                : Get-DnsServerTrustAnchor per hosted zone -> [{zone, type ("DNSKEY"|"DS")}]
  input.dns.nrpt_policies                : Get-DnsClientNrptPolicy -> [{namespace, dnssec_validation_required (bool)}]
  input.dns.ipsec_rules                  : connection security rules (Get-NetIPsecRule + auth sets) -> [{name, protocol,
                                           local_ports [..], inbound_security, outbound_security ("Request"),
                                           signing_algorithm ("RSA"), first_auth_methods [{method ("MachineCert"), ca_issuer}],
                                           remote_addresses [..]}]
  input.dns.log_acl                      : Get-Acl "DNS Server.evtx" .Access -> [{identity, access_type, rights}]
  input.dns.crypto_keys_folder_exists    : bool, %ALLUSERSPROFILE%\\Microsoft\\Crypto\\Keys exists
  input.dns.crypto_keys_acl              : Get-Acl (recurse) of that folder -> [{path, identity, access_type, rights}]
  input.dns.crypto_folder_exists         : bool, %ALLUSERSPROFILE%\\Microsoft\\Crypto exists
  input.dns.crypto_owners                : owners of that folder, subfolders and files -> [{path, owner}]
  input.dns.service_account              : the account the DNS Server service runs as (Win32_Service StartName)
  input.network.adapters                 : enabled adapters with an IP address -> [{name, dhcp_enabled (bool),
                                           ip_addresses [..], gateways [..]}]
  input.user_rights[<constant>]          : accounts holding a user right (secedit export; an unassigned right is absent)
  input.dns.environment                  : explicit facts the N/A clauses read: classified (bool), caching_only (bool,
                                           serves no zones authoritatively), caching_server (bool, standalone caching role),
                                           sinkhole_not_authoritative (bool), all_dns_servers_ad_integrated (bool),
                                           all_zone_name_servers_are_dcs (bool), non_ad_secondaries (bool)
  input.dns.designations                 : organization data: internal_root_servers [names], auditors_group,
                                           security_log_app_accounts [names], dns_server_ips [..], internal_ca (issuer)
  input.collection_status.<query>        : "ok" when a list query ran to completion (zones, trust_anchors,
                                           nrpt_policies, ipsec_rules, adapters)
  input.attest.<key>                     : organizational attestations (see each rule)
"""

_FILE_ZONE = {
    "name": "ext.example.com", "zone_type": "Primary", "is_ds_integrated": False, "is_auto_created": False,
    "dynamic_update": "None", "secure_secondaries": "TransferToZoneNameServer", "notify": "Notify", "wins_lookup": False,
    "rr_types": ["SOA", "NS", "A", "AAAA", "RRSIG", "DNSKEY", "NSEC3", "NSEC3PARAM", "DS"],
    "aaaa_addresses": ["2001:db8::10"], "rrsig_query_ok": True, "soa_serial": 2026120501,
    "ns_soa_serials": [{"server": "ns2.example.com", "serial": 2026120501}],
    "ns_checks": [{"server": "ns1.example.com", "responded": True, "authoritative": True},
                  {"server": "ns2.example.com", "responded": True, "authoritative": True}],
    "delegated_children": ["corp.ext.example.com"], "ds_owners": ["corp.ext.example.com"],
    "dnssec": {"ds_validity_hours": 168, "ksk_dnskey_validity_hours": 168, "zsk_dnskey_validity_hours": 168,
               "algorithms": ["RsaSha256"], "ksk_auto_rollover": [True],
               "nsec3param_inception": "2026-12-01T00:00:00Z", "dnskey_inception": "2026-12-01T00:00:00Z"},
}
_AD_ZONE = {
    "name": "example.com", "zone_type": "Primary", "is_ds_integrated": True, "is_auto_created": False,
    "dynamic_update": "Secure", "secure_secondaries": "NoTransfer", "notify": "NoNotify", "wins_lookup": False,
    "rr_types": ["SOA", "NS", "A", "AAAA", "SRV"], "aaaa_addresses": [], "rrsig_query_ok": False,
    "ns_checks": [{"server": "dc01.example.com", "responded": True, "authoritative": True}],
}
_RULE = {"name": "DNS-TCP-53", "protocol": "TCP", "local_ports": ["53"], "inbound_security": "Request",
         "outbound_security": "Request", "signing_algorithm": "RSA",
         "first_auth_methods": [{"method": "MachineCert", "ca_issuer": "CN=Example Issuing CA, DC=example, DC=com"}],
         "remote_addresses": ["192.0.2.10", "192.0.2.11"]}

GREEN = {
    # no system_info: the report names the host from it, but no rule reads it, so it is not evidence
    "dns": {
        "server": {"recursion_enabled": True, "forwarders": ["192.0.2.53"], "use_root_hint": False, "root_hints": [],
                   "event_log_level": 4, "enable_version_query": 0, "enable_dnssec": 1, "rrl_mode": "Enable"},
        "zones": [_AD_ZONE, _FILE_ZONE],
        "trust_anchors": [{"zone": "ext.example.com", "type": "DNSKEY"}, {"zone": "ext.example.com", "type": "DNSKEY"}],
        "nrpt_policies": [{"namespace": ".example.com", "dnssec_validation_required": True}],
        "ipsec_rules": [_RULE],
        "log_acl": [{"identity": "NT SERVICE\\EventLog", "access_type": "Allow", "rights": "FullControl"},
                    {"identity": "NT AUTHORITY\\SYSTEM", "access_type": "Allow", "rights": "FullControl"},
                    {"identity": "BUILTIN\\Administrators", "access_type": "Allow", "rights": "FullControl"}],
        "crypto_keys_folder_exists": True,
        "crypto_keys_acl": [{"path": "C:\\ProgramData\\Microsoft\\Crypto\\Keys", "identity": "NT AUTHORITY\\SYSTEM", "access_type": "Allow", "rights": "FullControl"},
                            {"path": "C:\\ProgramData\\Microsoft\\Crypto\\Keys", "identity": "BUILTIN\\Administrators", "access_type": "Allow", "rights": "FullControl"},
                            {"path": "C:\\ProgramData\\Microsoft\\Crypto\\Keys", "identity": "Everyone", "access_type": "Allow", "rights": "Read, Synchronize"}],
        "crypto_folder_exists": True,
        "crypto_owners": [{"path": "C:\\ProgramData\\Microsoft\\Crypto", "owner": "NT AUTHORITY\\SYSTEM"}],
        "service_account": "LocalSystem",
        "environment": {"classified": False, "caching_only": False, "caching_server": True, "sinkhole_not_authoritative": False,
                        "all_dns_servers_ad_integrated": False, "all_zone_name_servers_are_dcs": False, "non_ad_secondaries": True},
        "designations": {"internal_root_servers": [], "auditors_group": "Auditors", "security_log_app_accounts": [],
                         "dns_server_ips": ["192.0.2.10", "192.0.2.11"], "internal_ca": "CN=Example Issuing CA, DC=example, DC=com"},
    },
    "network": {"adapters": [{"name": "Ethernet0", "dhcp_enabled": False, "ip_addresses": ["192.0.2.10"], "gateways": ["192.0.2.1"]}]},
    "user_rights": {"SeSecurityPrivilege": ["BUILTIN\\Administrators"], "SeRemoteInteractiveLogonRight": ["BUILTIN\\Administrators"],
                    "SeDenyNetworkLogonRight": ["BUILTIN\\Guests"], "SeDenyInteractiveLogonRight": ["BUILTIN\\Guests"]},
    "collection_status": {"zones": "ok", "trust_anchors": "ok", "nrpt_policies": "ok", "ipsec_rules": "ok", "adapters": "ok"},
}

HELPERS = r'''
# ── DNS helpers ────────────────────────────────────────────────────────────────────────────────
# zones in scope: not auto-created, not the TrustAnchors zone
_in_scope(z) if {
	not z.is_auto_created == true
	z.name != "TrustAnchors"
}

# file-backed (non-AD-integrated) zone; a zone not positively AD-integrated counts as file-backed
_file(z) if {
	_in_scope(z)
	not z.is_ds_integrated == true
}

_zones_ran if {
	is_array(input.dns.zones)
	input.collection_status.zones == "ok"
}

# the server hosts only Active Directory-integrated zones (the N/A clause of most DNSSEC checks)
_only_ad if {
	_zones_ran
	count([z | some z in input.dns.zones; _file(z)]) == 0
}

_classified if input.dns.environment.classified == true

_read_rights := {"Read", "ReadAndExecute", "ReadData", "ListDirectory", "ReadAttributes", "ReadExtendedAttributes",
	"ReadPermissions", "Synchronize", "ExecuteFile", "Traverse", "GenericRead", "-2147483648"}

_read_only(a) if a.access_type == "Deny"

_read_only(a) if {
	a.access_type == "Allow"
	every r in _rights(a.rights) {
		r in _read_rights
	}
}

_hours_in(v, lo, hi) if {
	n := _num(v)
	n >= lo
	n <= hi
}

_fips_algs := {"RsaSha1", "RsaSha1NSec3", "RsaSha256", "RsaSha512", "ECDsaP256Sha256", "ECDsaP384Sha384"}

_link_local(a) if {
	is_string(a)
	some p in ["fe8", "fe9", "fea", "feb"]
	startswith(lower(trim_space(a)), p)
}

_right(c) := v if {
	is_object(input.user_rights)
	v := object.get(input.user_rights, c, [])
	is_array(v)
}

# a connection security rule that authenticates DNS server-to-server traffic as the checks describe
_ipsec_auth_ok(r) if {
	r.inbound_security == "Request"
	r.outbound_security == "Request"
	r.signing_algorithm == "RSA"
}

_ipsec_tcp53(r) if {
	_ipsec_auth_ok(r)
	upper(r.protocol) == "TCP"
	"53" in {sprintf("%v", [p]) | some p in r.local_ports}
	every ip in input.dns.designations.dns_server_ips {
		ip in {a | some a in r.remote_addresses}
	}
}

_ipsec_cert(r) if {
	_ipsec_auth_ok(r)
	some m in r.first_auth_methods
	m.method == "MachineCert"
	m.ca_issuer == input.dns.designations.internal_ca
}

_trust_points(name) := count([t | some t in input.dns.trust_anchors; lower(t.zone) == lower(name); t.type == "DNSKEY"])
'''

NA_DNSSEC = dict(na=[["_only_ad"], ["_classified"]], na_patch={"dns": {"environment": {"classified": True}}},
                 na_expect="the server hosts only AD-integrated zones, or is on a classified network")
NA_ONLY_AD = dict(na=[["_only_ad"]], na_patch=lambda g: setv(g, "dns.zones", [_AD_ZONE]),
                  na_expect="the server hosts only AD-integrated zones")
Z = "dns.zones"


def per_file(ok, bad_path, bad_value, expect, na=NA_DNSSEC):
    """every file-backed zone must satisfy ok (AD-integrated zones are out of the check's scope)."""
    return R([], [Z, "collection_status.zones"], lambda g: setv(g, f"dns.zones.1.{bad_path}", bad_value), expect,
             per={"list": Z, "ok": [["not _file(x)"], ok], "empty": "zones"}, **(na or {}))


def per_zone(ok, bad_path, bad_value, expect, **kw):
    """every hosted zone (AD-integrated or file-backed) must satisfy ok."""
    return R([], [Z, "collection_status.zones"], lambda g: setv(g, f"dns.zones.0.{bad_path}", bad_value), expect,
             per={"list": Z, "ok": [["not _in_scope(x)"], ok], "empty": "zones"}, **kw)


def signed_query(expect_suffix="", na=NA_DNSSEC):
    return per_file(["x.rrsig_query_ok == true"], "rrsig_query_ok", False,
                    "Resolve-DnsName -DnssecOk against this server must return RRSIG records for a host in every "
                    "file-backed zone" + expect_suffix, na=na)


NA_AD_DC = dict(na=[["_only_ad", "input.dns.environment.all_zone_name_servers_are_dcs == true"]],
                na_patch=lambda g: {"dns": {"zones": [_AD_ZONE], "environment": dict(g["dns"]["environment"], all_zone_name_servers_are_dcs=True)}},
                na_expect="the server hosts only AD-integrated zones and every other name server for them is a domain controller")
NA_ALL_AD_SERVERS = dict(na=[["input.dns.environment.all_dns_servers_ad_integrated == true"]],
                         na_patch={"dns": {"environment": {"all_dns_servers_ad_integrated": True}}},
                         na_expect="all Windows DNS servers are AD integrated")
NA_NO_NONAD_SECONDARY = dict(na=[["_only_ad", "input.dns.environment.non_ad_secondaries == false"]],
                             na_patch=lambda g: {"dns": {"zones": [_AD_ZONE], "environment": dict(g["dns"]["environment"], non_ad_secondaries=False)}},
                             na_expect="the server hosts only AD-integrated zones and no non-AD-integrated server is a secondary for them")
NA_ONLY_AD_OR_CACHING = dict(na=[["_only_ad"], ["input.dns.environment.caching_only == true"]],
                             na_patch=lambda g: setv(g, "dns.zones", [_AD_ZONE]),
                             na_expect="the server hosts only AD-integrated zones, or has only a caching role")

EVENT_LOG = R([["input.dns.server.event_log_level in {2, 4}"]], ["dns.server.event_log_level"],
              {"dns": {"server": {"event_log_level": 1}}},
              'DNS Event Logging must be "Errors and warnings" (2) or "All events" (4)')

SEC = "dns.server"

RULES = {
    "WDNS-22-000001": R([], [Z, "collection_status.zones"], lambda g: setv(g, "dns.zones.0.dynamic_update", "NonsecureAndSecure"),
                    'every AD-integrated zone must allow only "Secure only" dynamic updates',
                    per={"list": Z, "ok": [["not _in_scope(x)"], ["x.is_ds_integrated == false"],
                                            ['x.dynamic_update == "Secure"']], "empty": "zones"}),
    "WDNS-22-000002": EVENT_LOG,
    "WDNS-22-000003": attest("dns_identity_validation_errors_notified",
                             "a third-party event monitoring system notifies the administrator, or a documented procedure requires daily DNS log review",
                             **NA_AD_DC),
    "WDNS-22-000004": R([["input.dns.server.event_log_level in {2, 4}"]], ["dns.server.event_log_level"],
                        {"dns": {"server": {"event_log_level": 0}}},
                        'DNS Event Logging must be "Errors and warnings" (2) or "All events" (4)'),
    "WDNS-22-000006": R([["allowed := {\"administrators\", lower(input.dns.designations.auditors_group)} | {lower(a) | some a in input.dns.designations.security_log_app_accounts}",
                          "every a in _right(\"SeSecurityPrivilege\") {\n\t\t_short(a) in {_short(x) | some x in allowed}\n\t}",
                          "count(input.dns.log_acl) > 0",
                          "every e in input.dns.log_acl {\n\t\t_log_ace_ok(e)\n\t}"]],
                        ["user_rights", "dns.log_acl", "dns.designations.auditors_group", "dns.designations.security_log_app_accounts"],
                        {"user_rights": {"SeSecurityPrivilege": ["BUILTIN\\Administrators", "EXAMPLE\\Help Desk"]}},
                        '"Manage auditing and security log" only for Administrators, the Auditors group or documented application accounts, '
                        "and no account other than EventLog, SYSTEM and Administrators above READ on DNS Server.evtx"),
    "WDNS-22-000007": per_file(["_hours_in(x.dnssec.ds_validity_hours, 48, 168)"], "dnssec.ds_validity_hours", 336,
                               "the DS RRSIG validity period of every file-backed zone must be 48 to 168 hours"),
    "WDNS-22-000008": attest("name_servers_geographically_dispersed",
                             "authoritative name servers are not in the same building as the primary unless the primary is hidden",
                             **NA_ALL_AD_SERVERS),
    "WDNS-22-000009": R([["input.dns.server.recursion_enabled == false"]], ["dns.server.recursion_enabled", "dns.server.forwarders"],
                        {"dns": {"server": {"recursion_enabled": True}}},
                        '"Disable recursion" must be selected when forwarders are not enabled and configured',
                        na=[["is_array(input.dns.server.forwarders)", "count(input.dns.server.forwarders) > 0"], ["_classified"]],
                        na_patch={"dns": {"server": {"forwarders": ["192.0.2.53"], "recursion_enabled": True}}},
                        na_expect="forwarders are enabled and configured, or the network is classified",
                        base={"dns": {"server": {"forwarders": [], "recursion_enabled": False}}}),
    "WDNS-22-000010": with_attest(R([["input.dns.server.use_root_hint == false"]], ["dns.server.use_root_hint", "dns.server.forwarders"],
                                    {"dns": {"server": {"use_root_hint": True}}},
                                    '"Use root hints if no forwarders are available" must not be selected',
                                    na=[["is_array(input.dns.server.forwarders)", "count(input.dns.server.forwarders) == 0"], ["_classified"]],
                                    na_patch={"dns": {"server": {"forwarders": []}}},
                                    na_expect="forwarders are not used, or the network is classified",
                                    green={}),
                                  "forwarders_dow_managed_or_ers", "every forwarder is a DoW-managed DNS server or the DoW ERS"),
    "WDNS-22-000011": R([["_num(input.dns.server.enable_dnssec) == 1"]], ["dns.server.enable_dnssec"],
                        {"dns": {"server": {"enable_dnssec": 0}}},
                        "the standalone caching DNS server must be DNSSEC aware (EnableDnsSec = 1)",
                        na=[["input.dns.environment.sinkhole_not_authoritative == true"], ["input.dns.environment.caching_server == false"]],
                        na_patch={"dns": {"environment": {"caching_server": False}}},
                        na_expect="not a non-AD-integrated standalone caching server, or a sinkhole name server that is not authoritative for any zone"),
    "WDNS-22-000013": signed_query(),
    "WDNS-22-000014": per_file(["_hours_in(x.dnssec.ksk_dnskey_validity_hours, 48, 168)", "_hours_in(x.dnssec.zsk_dnskey_validity_hours, 48, 168)"],
                               "dnssec.zsk_dnskey_validity_hours", 24,
                               "the KSK and ZSK DNSKEY signature validity period of every file-backed zone must be 48 to 168 hours"),
    "WDNS-22-000015": per_file(['"NSEC3" in x.rr_types'], "rr_types", ["SOA", "NS", "A", "RRSIG", "DNSKEY"],
                               "NSEC3 records must be returned for every file-backed zone"),
    "WDNS-22-000016": R([], [Z, "collection_status.zones"], lambda g: setv(g, "dns.zones.1.ns_checks.1.authoritative", False),
                        "every NS of every hosted zone must respond with an authoritative answer",
                        per={"list": Z, "ok": [["not _in_scope(x)"], ["count(x.ns_checks) > 0",
                                                                     "every c in x.ns_checks {\n\t\tc.responded == true\n\t\tc.authoritative == true\n\t}"]],
                             "empty": "zones"},
                        na=[["input.dns.environment.caching_only == true"]], na_patch={"dns": {"environment": {"caching_only": True}}},
                        na_expect="the server is only a caching server and hosts no zone authoritatively"),
    "WDNS-22-000017": attest("name_servers_on_different_segments", "authoritative name servers are not all on one network segment unless the primary is hidden",
                             **NA_ALL_AD_SERVERS),
    "WDNS-22-000018": per_file(["count(x.ns_soa_serials) > 0", "every s in x.ns_soa_serials {\n\t\t_num(s.serial) == _num(x.soa_serial)\n\t}"],
                               "ns_soa_serials.0.serial", 2026110101,
                               "the SOA serial number of every file-backed zone must be the same on all its authoritative name servers",
                               na=NA_ONLY_AD),
    "WDNS-22-000019": per_file(['every t in {"RRSIG", "DNSKEY", "NSEC3"} {\n\t\tt in x.rr_types\n\t}'], "rr_types", ["SOA", "NS", "A", "NSEC3"],
                               "every file-backed zone must contain RRSIG, DNSKEY and NSEC3 records"),
    "WDNS-22-000020": per_file(["count(x.dnssec.algorithms) > 0", "every a in x.dnssec.algorithms {\n\t\ta in _fips_algs\n\t}"],
                               "dnssec.algorithms", ["RsaMd5"],
                               "the DNSKEY algorithm of every file-backed zone must be RsaSha1 or stronger"),
    "WDNS-22-000021": attest("split_zone_records_separated", "internal servers hold no records resolving outside, external servers none resolving inside"),
    "WDNS-22-000022": attest("external_ns_unreachable_from_inside", "the host or network firewall blocks internal hosts from querying the external DNS server"),
    "WDNS-22-000024": R([], [Z, "collection_status.zones"],
                        lambda g: setv(g, "dns.zones.1.secure_secondaries", "TransferAnyServer"),
                        'no zone may allow zone transfers "To any server"',
                        per={"list": Z, "ok": [["not _in_scope(x)"], ["input.dns.environment.all_dns_servers_ad_integrated == true"],
                                               ['x.secure_secondaries in {"NoTransfer", "TransferToZoneNameServer", "TransferToSecureServers"}']],
                             "empty": "zones"}),
    "WDNS-22-000025": attest("file_zone_permissions_restricted", "no account other than DNS administrators and the DNS service account has more than READ on the zone data",
                             **NA_ONLY_AD),
    "WDNS-22-000026": attest("internal_external_dns_separated", "zones that need both internal and external resolution are served by separate internal and external DNS servers"),
    "WDNS-22-000027": R([["is_array(input.dns.server.root_hints)",
                          "every h in input.dns.server.root_hints {\n\t\tlower(h.name_server) in {lower(n) | some n in input.dns.designations.internal_root_servers}\n\t}"]],
                        ["dns.server.root_hints", "dns.designations.internal_root_servers"],
                        {"dns": {"server": {"root_hints": [{"name_server": "a.root-servers.net"}]}}},
                        "Root Hints must be empty or hold only the internal root servers",
                        na=[["_classified"]], na_patch={"dns": {"environment": {"classified": True}}},
                        na_expect="the server is on a classified network"),
    "WDNS-22-000029": attest("no_records_resolving_to_other_zones", "records resolving to an FQDN in another zone are only the exceptions the check lists"),
    "WDNS-22-000030": attest("no_stale_zone_spanning_cnames", "no zone-spanning CNAME older than six months outside the listed exceptions"),
    "WDNS-22-000031": per_zone(["every a in x.aaaa_addresses {\n\t\tregex.match(`^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(%.+)?$`, trim_space(a))\n\t\tnot _link_local(a)\n\t}"], "aaaa_addresses", ["fe80::1"],
                               'no zone may hold an IPv6 link-local address (prefix FE8, FE9, FEA or FEB)'),
    "WDNS-22-000032": attest("aaaa_hosts_dual_stack", "every host with both A and AAAA records is dual stack"),
    "WDNS-22-000035": R([["is_array(input.dns.ipsec_rules)", "count(input.dns.designations.dns_server_ips) > 0",
                          "some r in input.dns.ipsec_rules\n\t_ipsec_tcp53(r)"]],
                        ["dns.ipsec_rules", "dns.designations.dns_server_ips"],
                        lambda g: setv(g, "dns.ipsec_rules.0.local_ports", ["443"]),
                        "a connection security rule for TCP 53 must request authentication inbound and outbound, sign with RSA "
                        "and name every DNS server address",
                        **NA_ONLY_AD),
    "WDNS-22-000036": signed_query(" (zones that are completely AD-integrated are not a finding)", na=None),
    "WDNS-22-000037": R([], [Z, "collection_status.zones"], lambda g: setv(g, "dns.zones.1.secure_secondaries", "TransferAnyServer"),
                        'no zone may allow zone transfers "To any server"',
                        per={"list": Z, "ok": [["not _in_scope(x)"], ['x.secure_secondaries in {"NoTransfer", "TransferToZoneNameServer", "TransferToSecureServers"}']],
                             "empty": "zones"}, **NA_NO_NONAD_SECONDARY),
    "WDNS-22-000038": signed_query(),
    "WDNS-22-000039": R([["count(input.dns.crypto_keys_acl) > 0", "every e in input.dns.crypto_keys_acl {\n\t\t_keys_ace_ok(e)\n\t}"]],
                        ["dns.crypto_keys_acl"],
                        lambda g: mutate(g, "dns.crypto_keys_acl", lambda l: l + [{"path": "C:\\ProgramData\\Microsoft\\Crypto\\Keys", "identity": "BUILTIN\\Users", "access_type": "Allow", "rights": "Modify, Synchronize"}]),
                        "no account other than SYSTEM and Administrators may have more than READ on Crypto\\Keys, its subfolders and files",
                        na=[["_only_ad"], ["_classified"], ["input.dns.crypto_keys_folder_exists == false"]],
                        na_patch={"dns": {"crypto_keys_folder_exists": False}},
                        na_expect="AD-integrated zones only, classified network, or the Crypto\\Keys folder does not exist"),
    "WDNS-22-000040": R([["count(input.dns.crypto_owners) > 0",
                          "every o in input.dns.crypto_owners {\n\t\t_owner_is_service(o.owner)\n\t}"]],
                        ["dns.crypto_owners", "dns.service_account"],
                        lambda g: setv(g, "dns.crypto_owners", [{"path": "C:\\ProgramData\\Microsoft\\Crypto\\RSA", "owner": "BUILTIN\\Administrators"}]),
                        "the owner of the Crypto folder, its subfolders and files must be the DNS Server service account",
                        na=[["_only_ad"], ["_classified"], ["input.dns.crypto_folder_exists == false"]],
                        na_patch={"dns": {"crypto_folder_exists": False}},
                        na_expect="AD-integrated zones only, classified network, or the Crypto folder does not exist"),
    "WDNS-22-000042": attest("zsk_private_key_only_on_dynamic_update_server",
                             "no non-AD-integrated server with file-backed zones that refuses dynamic updates holds the ZSK private key",
                             na=[["_only_ad"], ["_classified"], ["input.dns.environment.caching_only == true"]],
                             na_patch={"dns": {"environment": {"caching_only": True}}},
                             na_expect="AD-integrated zones only, classified network, or caching role only"),
    "WDNS-22-000043": attest("revocation_data_cached_locally", "a local cache of revocation data (e.g. a local OCSP responder) is in place", **NA_DNSSEC),
    "WDNS-22-000044": per_file(["_nonempty(x.dnssec.nsec3param_inception)", "x.dnssec.nsec3param_inception == x.dnssec.dnskey_inception"],
                               "dnssec.nsec3param_inception", "2026-11-01T00:00:00Z",
                               "the RRSIG NSEC3PARAM inception of every file-backed zone must equal the RRSIG DNSKEY inception"),
    "WDNS-22-000045": signed_query(),
    "WDNS-22-000046": R([["is_array(input.network.adapters)", "count(input.network.adapters) > 0",
                          "every a in input.network.adapters {\n\t\ta.dhcp_enabled == false\n\t\tcount(a.ip_addresses) > 0\n\t\tcount(a.gateways) > 0\n\t}"]],
                        ["network.adapters", "collection_status.adapters"],
                        lambda g: setv(g, "network.adapters.0.dhcp_enabled", True),
                        "every adapter must use a statically configured IP address, mask/prefix and default gateway"),
    "WDNS-22-000047": signed_query(),
    "WDNS-22-000048": signed_query(),
    "WDNS-22-000049": per_zone(["x.wins_lookup == false"], "wins_lookup", True, '"Use WINS forward lookup" must not be selected on any zone'),
    "WDNS-22-000050": signed_query(),
    "WDNS-22-000051": signed_query(),
    "WDNS-22-000052": per_file(['every t in {"RRSIG", "NSEC3", "DNSKEY"} {\n\t\tt in x.rr_types\n\t}'], "rr_types", ["SOA", "NS", "A", "RRSIG"],
                               "the RRSet of every file-backed zone must include RRSIG, NSEC3 and DNSKEY records"),
    "WDNS-22-000053": R([["is_array(input.dns.nrpt_policies)", "count(input.dns.nrpt_policies) > 0",
                          "every p in input.dns.nrpt_policies {\n\t\tp.dnssec_validation_required == true\n\t}"]],
                        ["dns.nrpt_policies", "collection_status.nrpt_policies"],
                        lambda g: setv(g, "dns.nrpt_policies.0.dnssec_validation_required", False),
                        "Get-DnsClientNrptPolicy must return entries and DnsSecValidationRequired must be True", **NA_DNSSEC),
    "WDNS-22-000054": per_file(["every c in x.delegated_children {\n\t\tlower(c) in {lower(o) | some o in x.ds_owners}\n\t}"],
                               "ds_owners", [], "every delegated child zone of a file-backed zone must have DS records in the parent"),
    "WDNS-22-000055": per_file(["_trust_points(x.name) >= 2"], "name", "other.example.com",
                               "each hosted file-backed zone must show its DNSKEY trust points (active and standby) on the validating server"),
    "WDNS-22-000056": per_file(["count(x.dnssec.ksk_auto_rollover) > 0", "every k in x.dnssec.ksk_auto_rollover {\n\t\tk == true\n\t}"],
                               "dnssec.ksk_auto_rollover", [True, False],
                               '"Enable automatic rollover" must be selected for every KSK of every file-backed zone'),
    "WDNS-22-000057": signed_query(),
    "WDNS-22-000058": signed_query(),
    "WDNS-22-000059": signed_query(),
    "WDNS-22-000060": signed_query(),
    "WDNS-22-000061": R([["is_array(input.dns.ipsec_rules)", "some r in input.dns.ipsec_rules\n\t_ipsec_cert(r)"]],
                        ["dns.ipsec_rules", "dns.designations.internal_ca"],
                        lambda g: setv(g, "dns.ipsec_rules.0.first_auth_methods", [{"method": "Kerberos"}]),
                        "a connection security rule must request authentication inbound and outbound, sign with RSA and use a computer "
                        "certificate from the internally managed AD CS CA", **NA_ONLY_AD),
    "WDNS-22-000062": signed_query(),
    "WDNS-22-000063": signed_query(),
    "WDNS-22-000064": R([["is_array(input.dns.ipsec_rules)", "some r in input.dns.ipsec_rules\n\t_ipsec_cert(r)"]],
                        ["dns.ipsec_rules", "dns.designations.internal_ca"],
                        lambda g: setv(g, "dns.ipsec_rules.0.first_auth_methods.0.ca_issuer", "CN=Unknown CA"),
                        "the DNSSEC server-to-server rule must use a computer certificate issued by the internally managed AD CS CA",
                        **NA_ONLY_AD_OR_CACHING),
    "WDNS-22-000065": attest("dns_key_backups_protected", "the backup policy protects the backup medium of the keys at or above the server's level", **NA_DNSSEC),
    "WDNS-22-000066": attest("file_zone_records_validated_annually", "a separate record database is kept and every non-AD zone record was validated within a year",
                             **NA_ONLY_AD),
    "WDNS-22-000067": R([['every a in _right("SeRemoteInteractiveLogonRight") {\n\t\t_short(a) == "administrators"\n\t}',
                          '"guests" in {_short(a) | some a in _right("SeDenyNetworkLogonRight")}',
                          '"guests" in {_short(a) | some a in _right("SeDenyInteractiveLogonRight")}']],
                        ["user_rights"],
                        {"user_rights": {"SeRemoteInteractiveLogonRight": ["BUILTIN\\Administrators", "BUILTIN\\Remote Desktop Users"]}},
                        '"Allow log on through Remote Desktop Services" only Administrators; Guests in "Deny access to this computer from the network" '
                        'and "Deny log on locally"'),
    "WDNS-22-000068": R([], [Z, "collection_status.zones"], lambda g: setv(g, "dns.zones.1.notify", "NoNotify"),
                        "every zone that allows zone transfers must have Notify enabled",
                        per={"list": Z, "ok": [["not _in_scope(x)"], ['x.secure_secondaries == "NoTransfer"'], ['x.notify in {"Notify", "NotifyServers"}']],
                             "empty": "zones"}, **NA_NO_NONAD_SECONDARY),
    "WDNS-22-000069": signed_query(),
    "WDNS-22-000070": signed_query(),
    "WDNS-22-000071": signed_query(),
    "WDNS-22-000072": signed_query(na=NA_ONLY_AD),
    "WDNS-22-000073": attest("zone_data_matches_environment", "no zone information is for a different IP range or domain than the environment"),
    "WDNS-22-000074": R([["input.dns.environment.all_dns_servers_ad_integrated == true"],
                         ["input.dns.environment.all_dns_servers_ad_integrated == false", "input.attest.secondary_reroling_procedure_documented == true"]],
                        ["dns.environment.all_dns_servers_ad_integrated"],
                        {"attest": {"secondary_reroling_procedure_documented": False}},
                        "all DNS servers are AD integrated, or procedures to re-role a non-AD-integrated secondary to primary are documented "
                        "(input.attest.secondary_reroling_procedure_documented)", "machine+attestation",
                        green={"attest": {"secondary_reroling_procedure_documented": True}}),
    "WDNS-22-000075": R([["_num(input.dns.server.enable_version_query) == 0"]], ["dns.server.enable_version_query"],
                        {"dns": {"server": {"enable_version_query": 1}}},
                        "the server must refuse version.bind CHAOS TXT queries (EnableVersionQuery = 0)"),
    "WDNS-22-000076": with_attest(per_zone(['count({t | some t in x.rr_types} & {"HINFO", "RP", "LOC"}) == 0'], "rr_types", ["SOA", "NS", "HINFO"],
                                           "no zone may hold HINFO, RP or LOC records"),
                                  "txt_records_not_revealing", "no TXT record reveals information about the organization"),
    "WDNS-22-000077": attest("component_failure_notification", "a third-party monitor notifies the SA of component failures, or a documented daily diagnostic-log review"),
    "WDNS-22-000078": signed_query(na=NA_ONLY_AD),
    "WDNS-22-000079": attest("dow_system_monitoring_installed", "all required DoW system monitoring products are installed and enabled"),
    "WDNS-22-000080": attest("signed_zone_transfer_anomalies_notified", "a third-party monitor notifies on DNSSEC/TSIG anomalies, or a documented daily diagnostic-log review",
                             **NA_ONLY_AD),
    "WDNS-22-000081": attest("dnssec_tsig_breakage_notified", "a third-party monitor notifies the ISSO/ISSM/DNS admin when secure updates break, or a documented daily review",
                             **NA_DNSSEC),
    "WDNS-22-000090": attest("unique_tsig_key_per_host_pair", "each pair of communicating hosts has a unique TSIG key",
                             na=[["_only_ad"], ["_classified"], ["_dnssec_used"]],
                             na_patch={"dns": {"environment": {"classified": True}}},
                             na_expect="AD-integrated zones only, classified network, or DNSSEC is used",
                             base={"dns": {"zones": [_AD_ZONE, dict(_FILE_ZONE, rrsig_query_ok=False)]}}),
    "WDNS-22-000092": attest("nonlocal_maintenance_mfa", "multifactor authentication is used for nonlocal maintenance and diagnostic access"),
    "WDNS-22-000107": attest("no_private_keys_on_static_primary", "a primary that refuses dynamic updates holds neither the ZSK nor the KSK private key",
                             **NA_DNSSEC),
    "WDNS-22-000115": attest("dns_audit_records_backed_up_weekly", "audit records are backed up to another system at least every seven days"),
    "WDNS-22-000119": attest("internal_ns_unreachable_from_outside", "the host or network firewall blocks external hosts from querying the internal DNS server"),
    "WDNS-22-000120": R([['input.dns.server.rrl_mode == "Enable"']], ["dns.server.rrl_mode"], {"dns": {"server": {"rrl_mode": "LogOnly"}}},
                        'Response Rate Limiting Mode must be "Enable"'),
}

HELPERS += r'''
_log_ace_ok(e) if _short(e.identity) in {"eventlog", "system", "administrators"}

_log_ace_ok(e) if {
	not _short(e.identity) in {"eventlog", "system", "administrators"}
	_read_only(e)
}

_keys_ace_ok(e) if _short(e.identity) in {"system", "administrators"}

_keys_ace_ok(e) if {
	not _short(e.identity) in {"system", "administrators"}
	_read_only(e)
}

# LocalSystem is reported as the owner NT AUTHORITY\SYSTEM
_owner_is_service(o) if _short(o) == _short(input.dns.service_account)

_owner_is_service(o) if {
	lower(input.dns.service_account) == "localsystem"
	_short(o) == "system"
}

_dnssec_used if {
	some z in input.dns.zones
	_file(z)
	z.rrsig_query_ok == true
}
'''

PROBES = [
    ("WDNS-22-000001", lambda g: U(setv(g, "dns.zones.1.dynamic_update", "NonsecureAndSecure")), "Not_a_Finding"),
    ("WDNS-22-000001", lambda g: U(setv(g, "dns.zones.0.dynamic_update", "NonsecureAndSecure")), "Open", "example.com"),
    ("WDNS-22-000001", U({"dns": {"zones": []}}), "Not_a_Finding"),
    ("WDNS-22-000001", "json.remove(object.union(green_fixture, {\"dns\": {\"zones\": []}}), [\"collection_status/zones\"])", "Open"),
    ("WDNS-22-000013", lambda g: U(setv(g, "dns.zones.1.is_ds_integrated", None)), "Not_a_Finding"),
    ("WDNS-22-000013", lambda g: U(mutate(g, "dns.zones", lambda l: l + [dict(_FILE_ZONE, name="unsigned.example.com", rrsig_query_ok=False)])), "Open", "unsigned.example.com"),
    # the classified flag selects the Not Applicable branch: absent, it is evidence missing (not "unclassified")
    ("WDNS-22-000013", "json.remove(green_fixture, [\"dns/environment/classified\"])", "Open"),
    ("WDNS-22-000013", lambda g: U(setv(g, "dns.zones", [_AD_ZONE])), "Not_Applicable"),
    ("WDNS-22-000036", lambda g: U(setv(g, "dns.zones", [_AD_ZONE])), "Not_a_Finding"),
    ("WDNS-22-000007", lambda g: U(setv(g, "dns.zones.1.dnssec.ds_validity_hours", 47)), "Open"),
    ("WDNS-22-000007", lambda g: U(setv(g, "dns.zones.1.dnssec.ds_validity_hours", "48")), "Not_a_Finding"),
    ("WDNS-22-000007", lambda g: U(setv(g, "dns.zones.1.dnssec.ds_validity_hours", 169)), "Open"),
    ("WDNS-22-000009", U({"dns": {"server": {"forwarders": "192.0.2.53", "recursion_enabled": True}}}), "Open"),
    ("WDNS-22-000006", U({"user_rights": {"SeSecurityPrivilege": ["EXAMPLE\\Auditors"]}}), "Not_a_Finding"),
    ("WDNS-22-000006", lambda g: U(mutate(g, "dns.log_acl", lambda l: l + [{"identity": "BUILTIN\\Users", "access_type": "Allow", "rights": "Write"}])), "Open"),
    ("WDNS-22-000031", lambda g: U(setv(g, "dns.zones.1.aaaa_addresses", ["FEB0::1"])), "Open"),
    ("WDNS-22-000067", U({"user_rights": {"SeDenyNetworkLogonRight": []}}), "Open"),
    ("WDNS-22-000075", U({"dns": {"server": {"enable_version_query": "0"}}}), "Not_a_Finding"),
    ("WDNS-22-000075", U({"dns": {"server": {"enable_version_query": None}}}), "Open"),
    ("WDNS-22-000068", lambda g: U(mutate(g, "dns.zones.1", lambda z: dict(z, secure_secondaries="NoTransfer", notify="NoNotify"))), "Not_a_Finding"),
]


PROBES += [
    # evidence that cannot be read; a zone that cannot be read is not "Active Directory-integrated" either
    ("WDNS-22-000031", P(("dns", "zones", 0, "aaaa_addresses"), ["unreadable"]), "Open"),
    ("WDNS-22-000031", P(("dns", "zones", 1), "unreadable"), "Open"),
    ("WDNS-22-000015", P(("dns", "zones", 0, "rr_types"), None), "Open"),
    ("WDNS-22-000015", P(("dns", "zones", 0, "rr_types", 0), ""), "Open"),
    ("WDNS-22-000015", P(("dns", "zones"), ["unreadable"]), "Open"),
    ("WDNS-22-000046", P(("network", "adapters", 0, "gateways"), "192.0.2.1"), "Open"),
    ("WDNS-22-000046", P(("network", "adapters", 0, "ip_addresses"), {"0": "192.0.2.53"}), "Open"),
]

PLATFORMS = {
    "ms_windows_server_dns": {"pkg": "windows_server_dns", "dir": "windows_server_dns",
                              "platform": "Microsoft Windows Server DNS", "domains": "[windows, network]",
                              "rules": RULES, "green": GREEN, "green_na": ["WDNS-22-000009", "WDNS-22-000090"],
                              # WDNS-22-000090 applies only where DNSSEC is not used, which fails the DNSSEC rules: no all-pass fixture
                              "base_not_green": ["WDNS-22-000090"], "contract": CONTRACT, "helpers": HELPERS, "probes": PROBES},
}
