#!/usr/bin/env python3
"""F5 BIG-IP TMOS STIGs (NDM V1R3, ALG V1R4, Firewall V1R2, DNS V1R2, VPN V1R2): every rule, hand-reviewed logic.

    python3 tools/stig_generators/gen_f5.py [f5_big_ip_tmos_ndm f5_big_ip_tmos_alg ...]   (default: all five)

Each logic entry was written against that rule's own check text in catalogs/<key>.json (two-way catalog gate,
see stig_emit.py). DISA writes these checks as GUI navigation and `tmsh` commands; each rule reads the underlying
setting as `tmsh list <object> all-properties` / iControl REST (`/mgmt/tm/...`) / f5networks.f5_modules.bigip_device_info
return it, with tmsh property names in snake_case ("max-clients" -> max_clients). Values are the tmsh/REST strings
("enabled", "on", "drop", "v2", "aes256", "modp4096"); numbers may arrive as numbers or numeric strings and are
converted explicitly (an unconvertible value fails). Named collections are OBJECTS keyed by full object name
("/Common/vs_https") so every object is checked and the failing one is named in the detail. A collection that must
contain something fails when empty; a collection that must be empty passes only with input.collection_status.<name>
== "ok". What is in scope (which virtual servers carry remote access, which VLANs are internal, which DoS families
apply, the device's ALG/DNS roles behind DISA's Not Applicable clauses) is site knowledge: declared under
input.site and Open when absent.
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from stig_emit import R, attest, emit, na, with_line, U, RM  # noqa: F401
from stig_emit import allof as _allof, anyof as _anyof
from gen_k8s import nest


def _carry(out, specs, every_leg):
    """keep per-rule predicates, the failing-object list, boundary cases and (allof) one fail patch per leg"""
    out["pre"] = [p for s in specs for p in s.get("pre", [])]
    legs = specs if every_leg else specs[:1]
    out["bads"] = [b for s in legs for b in ([s["bad"]] if s is not specs[0] else []) + s.get("bads", []) if b]
    out["cases"] = [c for s in legs for c in s.get("cases", [])]
    who = [s["who"] for s in specs if s.get("who")]
    if who:
        out["who"] = who[0]
    return out


_LEG = [0]


def _own_fn(specs):
    """every leg after the first gets its own per-object predicate name: two each()/scoped() legs sharing __FN__
    would merge their predicates into one OR (an object passing EITHER leg's test would pass BOTH legs)"""
    out = [specs[0]]
    for s in specs[1:]:
        if not any("__FN__(" in p for p in s.get("pre", [])):
            out.append(s)
            continue
        _LEG[0] += 1
        fn = f"__FN___leg{_LEG[0]}("
        s = dict(s)
        s["alts"] = [[l.replace("__FN__(", fn) for l in a] for a in s["alts"]]
        s["pre"] = [p.replace("__FN__(", fn) for p in s.get("pre", [])]
        if s.get("who"):
            s["who"] = s["who"].replace("__FN__(", fn)
        out.append(s)
    return out


def allof(*specs, expect=None):
    specs = _own_fn(specs)
    return _carry(_allof(*specs, expect=expect), specs, True)


def anyof(*specs, bad, expect):
    specs = _own_fn(specs)
    return _carry(_anyof(*specs, bad=bad, expect=expect), specs, False)

def lib_na(spec, alts, ev, green, what):
    """Not_Applicable by the library's reading where DISA's text states no N/A clause: the rule's precondition (a
    feature or role) is absent, read from evidence that is present and correctly typed (header names these rules)"""
    s = na(spec, alts, ev, green, f"{what} not configured: requirement not applicable")
    s["na_lib"] = True
    return s


HERE = os.path.dirname(os.path.abspath(__file__))
CATS = os.path.join(HERE, "catalogs")

HELPERS = r'''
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
'''


# ── spec builders ─────────────────────────────────────────────────────────────────────────────────
def fact(lines, ev, green, bad, expect):
    return R([lines], ev, green, bad, expect)


def P(dotted):
    return tuple(dotted.split("."))


def eq(path, val, bad=None, expect=None):
    """input.<path> == val (string compare; tmsh value)"""
    bad = bad if bad is not None else "__wrong__"
    return fact([f"input.{path} == {json.dumps(val)}"], [P(path)], nest(path, val), nest(path, bad),
                expect or f"{path} must be {json.dumps(val)}")


def num(path, lo=None, hi=None, green=None, bad=None, expect=None):
    """lo <= _num(input.<path>) <= hi (bounds inclusive; None = open)"""
    ln = [f"is_number(_num(input.{path}))"]
    if lo is not None:
        ln.append(f"_num(input.{path}) >= {lo}")
    if hi is not None:
        ln.append(f"_num(input.{path}) <= {hi}")
    s = fact(ln, [P(path)], nest(path, green), nest(path, bad), expect)
    s["cases"] = bounds(lambda v: nest(path, v), lo, hi)
    return s


def bounds(patch, lo, hi, step=1):
    """pass at each bound, Open one step outside it"""
    c = []
    if lo is not None:
        c += [(patch(lo), "Not_a_Finding"), (patch(lo - step), "Open")]
    if hi is not None:
        c += [(patch(hi), "Not_a_Finding"), (patch(hi + step), "Open")]
    return c


def each(coll, pred, sample, green_obj, bad_obj, expect, empty_ok=None, ev_extra=(), green_extra=None):
    """every object of the named collection input.<coll> satisfies pred (Rego lines over `o`).
    empty_ok=<status name>: an empty collection passes only if input.collection_status[<name>] == "ok"."""
    body = (["is_object(input.%s)" % coll, f'_ran("{empty_ok}")'] if empty_ok else [f"_objmap(input.{coll})"])
    body.append(f"every o in input.{coll} {{\n\t\t__FN__(o)\n\t}}")
    s = R([body], [P(coll)] + [P(e) for e in ev_extra], nest(coll, {sample: green_obj}), nest(coll, {sample: bad_obj}),
          expect + ("" if empty_ok else " (an empty list fails)"))
    s["pre"] = fn_bodies(pred)
    s["who"] = f"[n | some n, o in input.{coll}; not __FN__(o)]"
    if green_extra:
        deep(s["green"], green_extra)
    if empty_ok:
        deep(s["green"], {"collection_status": {empty_ok: "ok"}})
        s["ev"].append(("collection_status", empty_ok))
    return s


def scoped(scope, coll, pred, names, green_obj, bad_obj, expect):
    """every object NAMED in the declared scope list input.<scope> exists in input.<coll> and satisfies pred.
    A missing object is passed to pred as null and fails."""
    body = [f"_scope(input.{scope})",
            f"every n in input.{scope} {{\n\t\t__FN__(object.get(input.{coll}, n, null))\n\t}}"]
    s = R([body], [P(scope), P(coll)], deep(nest(scope, names), nest(coll, {n: green_obj for n in names})),
          nest(coll, {names[0]: bad_obj}), expect + f" (every object named in {scope}; an empty scope fails)")
    s["pre"] = fn_bodies(pred)
    s["who"] = f"[n | some n in input.{scope}; not __FN__(object.get(input.{coll}, n, null))]"
    return s


def fn_bodies(pred):
    """per-object predicate __FN__(o): one body, or several (OR) when pred is a list of lists"""
    alts = pred if pred and isinstance(pred[0], list) else [pred]
    return ["__FN__(o) if {\n" + "\n".join("\t" + l for l in a) + "\n}" for a in alts]


def deep(a, b):
    from gen_k8s import deep_merge
    return deep_merge(a, b)


def role_na(spec, role, what):
    """DISA: 'If the BIG-IP <does not ...>, this is not applicable.' -> N/A only when input.site.roles.<role> is
    explicitly false; the rule's own check runs when it is true; absent -> Open."""
    path = f"site.roles.{role}"
    spec = with_line(spec, f"input.{path} == true", [P(path)], nest(path, True))
    return na(spec, [[f"input.{path} == false"]], [P(path)], nest(path, False), f"input.{path} is false ({what})")


def att(key, what):
    return attest(key, what)


def mix(spec, key, what):
    """machine check AND a named attestation for the part DISA leaves to judgment"""
    return allof(spec, attest(key, what))


def banner_of(check):
    """the quoted DoW banner exactly as this rule's own check text gives it"""
    a = check.index('"You are accessing')
    b = check.index('See User Agreement for details."', a) + len('See User Agreement for details.')
    return " ".join(check[a + 1:b].split())


def cat_rules(key):
    return {r["stig_id"]: r for r in json.load(open(os.path.join(CATS, f"{key}.json")))["rules"]}


CONTRACT = """
One evaluation per BIG-IP device. Sources: f5networks.f5_modules.bigip_device_info (gather_subset as named),
iControl REST GET /mgmt/tm/<path> (ansible.builtin.uri) or `tmsh list <path> all-properties` (bigip_command);
tmsh property names in snake_case. Named collections are objects keyed by full object name.
  bigip.sys.httpd {max_clients, auth_pam_idle_timeout, auth_pam_dashboard_timeout, auth_pam_validate_ip}  /sys/httpd
  bigip.sys.global_settings {gui_security_banner, gui_security_banner_text, console_inactivity_timeout}
                                                                       /sys/global-settings
  bigip.sys.sshd {banner, banner_text, inactivity_timeout}             /sys/sshd
  bigip.cli.global_settings.idle_timeout (minutes)                     /cli/global-settings
  bigip.sys.daemon_log_settings.tmm {os_log_level, ssl_log_level}, .mcpd {audit, log_level}  /sys/daemon-log-settings
  bigip.sys.db {log_ssl_level, liveinstall_checksig, password_difok}   /sys/db (key dots -> underscores)
  bigip.sys.ntp {timezone, include_servers {server: {key, trustedkey}} parsed from `ntp include`,
                 keys_file_ids [key ids in /etc/ntp/keys]}            /sys/ntp + ansible.builtin.slurp
  bigip.sys.syslog.remote_servers {name: {host, remote_port}}          /sys/syslog
  bigip.sys.version                                                    /cm/device version (bigip_device_info devices)
  bigip.sys.ucs_archives {name: {created_epoch}}; collected_at_epoch   /sys/ucs; collection time (seconds)
  bigip.sys.software_update.auto_check; bigip.sys.live_update {name: {installation}}  /sys/software/update, live-update
  bigip.sys.log_config.hsl_destinations {name: {protocol, pool_name}}  /sys/log-config/destination/remote-high-speed-log
  bigip.sys.log_publishers {name: {destinations []}}; bigip.sys.log_destinations {name: {type}}
  bigip.auth.users {name: {...}}                                       /auth/user (bigip_device_info users)
  bigip.auth.source.type; bigip.auth.radius.servers {name: {host}}; bigip.auth.tacacs {servers [], authentication};
  bigip.auth.ldap.servers []; bigip.auth.cert_ldap {ocsp_response_max_age, ocsp_responder}  /auth/source, radius-server,
                                                                       tacacs, ldap, cert-ldap
  bigip.auth.password_policy {policy_enforcement, minimum_length, required_uppercase|lowercase|numeric|special,
                              max_login_failures, lockout_duration}   /auth/password-policy
  bigip.device_certificate.issuer                                      openssl x509 of /config/httpd/conf/ssl.crt/server.crt
  bigip.ltm.virtual_servers {name: {port, ip_protocol, asm_policy, client_ssl_profiles [], smtp_profile, ftp_profile,
                                    protocol_inspection_profile}}     /ltm/virtual (bigip_device_info virtual-servers)
  bigip.ltm.client_ssl_profiles {name: {options [], ciphers}}; smtp_profiles / ftp_profiles {name: {protocol_security}};
  bigip.ltm.pools {name: {queue_on_connection_limit}}
  bigip.apm.access_profiles {name: {type, max_sessions_per_user, max_in_progress_sessions_per_ip, inactivity_timeout,
      restrict_to_single_client_ip, httponly_cookie, secure_cookie, persistent_cookie, uses_connectivity_resources,
      log_settings [], agents [{type: message-box|logon-page|aaa|ocsp-auth|crldp|resource-assign|on-demand-cert-auth,
      message, server_type, cert_type, fallback, expressions [{acls []}]}]}}  /apm/profile/access + the per-session
      policy items (/apm/policy/policy-item, /apm/policy/agent/*), one entry per VPE agent
  bigip.apm.log_settings {name: {access_system_logs, levels {item: level}}}; bigip.apm.network_access {name:
      {split_tunneling}}; bigip.apm.connectivity_profiles {name: {windows_always_connected_mode,
      windows_machine_tunnel_service}}
  bigip.asm.policies {name: {enforcement_mode, http_protocol_compliance, attack_types {<DISA attack type>:
      {signatures, blocking_enforced}}}}                               /asm/policies (+ signatures, blocking-settings)
  bigip.afm.policies {name: {rules [{name, classification_policy}]}}; bigip.afm.active_policies {context:
      {policy_type}}; bigip.afm.firewall_options {virtual_server_self_ip_context, global_context}  /security/firewall
  bigip.security_log.global_network {log_acl_match_accept|drop|reject, classification_publisher,
      dos_publishers {dos type: publisher}}                            /security/log/profile/global-network
  bigip.dos.device_protection {family: {dynamic_signatures, vectors {name: {state}}}}  /security/dos/device-config
  bigip.net.vlans {name: {auto_lasthop, source_checking}}              /net/vlan
  bigip.dns.listeners {name: {profile}}; bigip.dns.profiles {name: {use_local_bind, enable_cache, enable_dnssec}};
  bigip.dns.dnssec_keys {name: {key_type ksk|zsk, algorithm, signature_validity_period (seconds)}};
  bigip.dns.dnssec_zones {name: {zone_signing_keys [], key_signing_keys []}}; bigip.dns.nameservers {name: {tsig_key}};
  bigip.dns.zones {name: {transfer_clients [], server_tsig_key}}; bigip.dns.zonerunner_zones [];
  bigip.dns.root_hints_ns [NS names in /var/named/config/namedb/db.external.named.root]  /ltm/dns, /gtm
  bigip.ipsec.ike_peers {name: {version [], phase1_encrypt_algorithm, phase1_hash_algorithm,
      phase1_perfect_forward_secrecy, prf, lifetime (minutes)}}; bigip.ipsec.policies {name: {protocol,
      ike_phase2_encrypt_algorithm, ike_phase2_auth_algorithm, ike_phase2_perfect_forward_secrecy,
      ike_phase2_lifetime (minutes)}}; bigip.ipsec.manual_security_associations {}  /net/ipsec
  collection_status.{virtual_servers, apm_access_profiles, zonerunner_zones, manual_security_associations} == "ok"
      when the query ran (an empty result then means none)
  site.* (declared site knowledge, Open when absent): roles {user_access_control, remote_access, tls_intermediary,
      content_filtering, pki_user_auth, smtp_proxy, ftp_proxy, http_proxy, authoritative_dns, dns_recursion} (false =
      DISA's Not Applicable clause), supported_tmos_versions, approved_ca_issuers, approved_ocsp_responders,
      ppsm_approved_ports, remote_access_virtual_servers, smtp_/ftp_/http_virtual_servers, vpn_terminated_on_bigip,
      vpn_access_profiles, internal_vlans, dos_families, authoritative_listeners, zone_transfer_from_non_bigip,
      approved_zone_transfer_clients, custom_root_hints, persistent_cookie_required_profiles, and the
      organization-defined values *_odv / backup_interval_days
  attest.<key>                                                         named attestations (see each rule)
"""

# __RULES__
# ── NDM V1R3 (29 rules) ───────────────────────────────────────────────────────────────────────────
NDM_C = cat_rules("f5_big_ip_tmos_ndm")
BAN_GUI = banner_of(NDM_C["F5BI-DM-300014"]["check"])
BAN_SSH = banner_of(NDM_C["F5BI-DM-300098"]["check"])
PP = "bigip.auth.password_policy"


def pw_req(field, lo, green, bad, expect):
    return allof(eq(f"{PP}.policy_enforcement", "enabled", "disabled"), num(f"{PP}.{field}", lo, None, green, bad, expect),
                 expect=f"{PP}.policy_enforcement must be enabled and {expect}")


def two_hosts(path):   # at least two distinct, non-empty server hosts
    return [f"_objmap(input.{path})",
            f"hosts := {{lower(trim_space(s.host)) | some s in input.{path}; _nonempty(s.host)}}",
            f"count(hosts) == count(input.{path})", "count(hosts) >= 2"]


NDM = {
    "F5BI-DM-300001": anyof(
        num("bigip.sys.httpd.max_clients", 1, 10, 10, 11, "sys httpd max-clients must be 1-10"),
        fact(["x := _num(input.bigip.sys.httpd.max_clients)", "x >= 1",
              "x == _num(input.site.httpd_max_clients_odv)"], [], {}, {}, ""),
        bad={"bigip": {"sys": {"httpd": {"max_clients": 50}}}},
        expect="sys httpd max-clients must be 1-10, or equal the organization-defined input.site.httpd_max_clients_odv"),
    "F5BI-DM-300003": att("no_inactive_shared_accounts_active",
                          "tmsh list auth user reviewed: no shared/group account remains active after members leave"),
    "F5BI-DM-300009": fact(["_objmap(input.bigip.auth.users)", "count(input.bigip.auth.users) == 1"],
                           [P("bigip.auth.users")], {"bigip": {"auth": {"users": {"admin": {"role": "admin"}}}}},
                           {"bigip": {"auth": {"users": {"localadmin2": {"role": "admin"}}}}},
                           "tmsh list auth user must list exactly one local account (the account of last resort)"),
    "F5BI-DM-300010": att("remote_role_groups_assigned_appropriate_roles",
                          "tmsh list auth remote-role reviewed: every configured group maps to its appropriate role"),
    "F5BI-DM-300012": allof(
        eq("bigip.sys.daemon_log_settings.tmm.os_log_level", "informational", "notice"),
        eq("bigip.sys.daemon_log_settings.tmm.ssl_log_level", "informational", "warning"),
        eq("bigip.sys.daemon_log_settings.mcpd.audit", "enabled", "disabled"),
        eq("bigip.sys.daemon_log_settings.mcpd.log_level", "notice", "error"),
        eq("bigip.sys.db.log_ssl_level", "informational", "warning"),
        expect="tmm os-log-level and ssl-log-level informational, mcpd audit enabled, mcpd log-level notice, "
               "sys db log.ssl.level informational"),
    "F5BI-DM-300013": allof(
        num(f"{PP}.max_login_failures", 1, 3, 3, 4, ""), num(f"{PP}.lockout_duration", 900, None, 900, 899, ""),
        expect="auth password-policy max-login-failures 1-3 (0 = no lockout fails) and lockout-duration >= 900 seconds"),
    "F5BI-DM-300014": fact(['input.bigip.sys.global_settings.gui_security_banner == "enabled"',
                            f"_ws(input.bigip.sys.global_settings.gui_security_banner_text) == {json.dumps(BAN_GUI)}"],
                           [P("bigip.sys.global_settings.gui_security_banner"),
                            P("bigip.sys.global_settings.gui_security_banner_text")],
                           {"bigip": {"sys": {"global_settings": {"gui_security_banner": "enabled",
                                                                  "gui_security_banner_text": BAN_GUI}}}},
                           {"bigip": {"sys": {"global_settings": {"gui_security_banner_text": "Authorized use only."}}}},
                           "sys global-settings gui-security-banner enabled with the Standard Mandatory DoW banner text "
                           "(whitespace-normalised exact match)"),
    "F5BI-DM-300033": att("audit_storage_capacity_managed_per_ssp",
                          "log rotation / retention / archive count / alertd settings set per the SSP and documented"),
    "F5BI-DM-300034": fact(two_hosts("bigip.sys.syslog.remote_servers"), [P("bigip.sys.syslog.remote_servers")],
                           {"bigip": {"sys": {"syslog": {"remote_servers": {
                               "/Common/syslog1": {"host": "192.0.2.21", "remote_port": 514},
                               "/Common/syslog2": {"host": "192.0.2.22", "remote_port": 514}}}}}},
                           {"bigip": {"sys": {"syslog": {"remote_servers": {
                               "/Common/syslog2": {"host": "192.0.2.21", "remote_port": 514}}}}}},
                           "sys syslog remote-servers must name at least two distinct remote hosts"),
    "F5BI-DM-300037": eq("bigip.sys.ntp.timezone", "UTC", "America/New_York"),
    "F5BI-DM-300039": eq("bigip.sys.db.liveinstall_checksig", "enable", "disable",
                         "sys db liveinstall.checksig must be \"enable\""),
    "F5BI-DM-300040": R([
        ['input.bigip.auth.source.type == "radius"'] + two_hosts("bigip.auth.radius.servers"),
        ['input.bigip.auth.source.type == "tacacs"', 'input.bigip.auth.tacacs.authentication == "use-all-servers"',
         "is_array(input.bigip.auth.tacacs.servers)",
         "hosts := {lower(trim_space(h)) | some h in input.bigip.auth.tacacs.servers; _nonempty(h)}",
         "count(hosts) == count(input.bigip.auth.tacacs.servers)", "count(hosts) >= 2"],
        ['input.bigip.auth.source.type in {"ldap", "cert-ldap", "active-directory"}',
         "is_array(input.bigip.auth.ldap.servers)",
         "hosts := {lower(trim_space(h)) | some h in input.bigip.auth.ldap.servers; _nonempty(h)}",
         "count(hosts) == count(input.bigip.auth.ldap.servers)", "count(hosts) >= 2"]],
        [P("bigip.auth.source.type")],
        {"bigip": {"auth": {"source": {"type": "radius"}, "radius": {"servers": {
            "/Common/system_auth_name1": {"host": "192.0.2.31"}, "/Common/system_auth_name2": {"host": "192.0.2.32"}}}}}},
        {"bigip": {"auth": {"radius": {"servers": {"/Common/system_auth_name2": {"host": "192.0.2.31"}}}}}},
        "remote authentication with two distinct servers: RADIUS primary and secondary hosts differ; TACACS+ lists "
        "at least two servers with authentication use-all-servers; LDAP/ClientCert LDAP at least two servers"),
    "F5BI-DM-300041": fact(["v := input.bigip.sys.version", "_nonempty(v)", "some s in input.site.supported_tmos_versions",
                            "_nonempty(s)", "_ver_in(v, s)"],
                           [P("bigip.sys.version"), P("site.supported_tmos_versions")],
                           {"bigip": {"sys": {"version": "17.1.1.3"}}, "site": {"supported_tmos_versions": ["17.1", "17.5"]}},
                           {"bigip": {"sys": {"version": "15.1.10"}}},
                           "the running TMOS version (tmsh list cm device version) must be in the declared list of "
                           "vendor-supported releases input.site.supported_tmos_versions (from F5's support lifecycle)"),
    "F5BI-DM-300044": fact(["_nonempty(input.bigip.device_certificate.issuer)",
                            "input.bigip.device_certificate.issuer in input.site.approved_ca_issuers"],
                           [P("bigip.device_certificate.issuer"), P("site.approved_ca_issuers")],
                           {"bigip": {"device_certificate": {"issuer": "CN=Example Issuing CA 1,O=Example,C=US"}},
                            "site": {"approved_ca_issuers": ["CN=Example Issuing CA 1,O=Example,C=US"]}},
                           {"bigip": {"device_certificate": {"issuer": "CN=localhost.localdomain"}}},
                           "the device certificate (/config/httpd/conf/ssl.crt/server.crt) issuer must be an approved CA "
                           "listed in input.site.approved_ca_issuers"),
    "F5BI-DM-300045": each("bigip.ltm.virtual_servers",
                           ["p := _num(o.port)", "p in {_num(x) | some x in input.site.ppsm_approved_ports}"],
                           "/Common/vs_https", {"port": 443, "ip_protocol": "tcp"}, {"port": 23},
                           "every virtual server must listen only on a port in input.site.ppsm_approved_ports",
                           empty_ok="virtual_servers", ev_extra=["site.ppsm_approved_ports"],
                           green_extra={"site": {"ppsm_approved_ports": [443]}}),
    "F5BI-DM-300046": fact(['input.bigip.auth.source.type in {"cert-ldap", "radius", "tacacs"}'],
                           [P("bigip.auth.source.type")], {}, {"bigip": {"auth": {"source": {"type": "local"}}}},
                           "tmsh list auth source type must be cert-ldap, radius or tacacs"),
    "F5BI-DM-300048": mix(each("bigip.sys.ntp.include_servers",
                               ["k := _num(o.key)", "_num(o.trustedkey) == k",
                                "k in {_num(x) | some x in input.bigip.sys.ntp.keys_file_ids}"],
                               "192.0.2.41", {"key": 1, "trustedkey": 1}, {"key": 2},
                               "every server line in sys ntp include must carry a key that is also its trustedkey and "
                               "is defined in /etc/ntp/keys", ev_extra=["bigip.sys.ntp.keys_file_ids"],
                               green_extra={"bigip": {"sys": {"ntp": {"keys_file_ids": [1]}}}}),
                          "ntp_keys_installed_on_all_ntp_peers",
                          "the /etc/ntp/keys key is installed on every NTP server and client in the synchronisation"),
    "F5BI-DM-300049": pw_req("minimum_length", 15, 15, 14, "minimum-length >= 15"),
    "F5BI-DM-300050": pw_req("required_uppercase", 1, 1, 0, "required-uppercase >= 1"),
    "F5BI-DM-300051": pw_req("required_lowercase", 1, 1, 0, "required-lowercase >= 1"),
    "F5BI-DM-300052": pw_req("required_numeric", 1, 1, 0, "required-numeric >= 1"),
    "F5BI-DM-300053": pw_req("required_special", 1, 1, 0, "required-special >= 1"),
    "F5BI-DM-300054": num("bigip.sys.db.password_difok", 8, None, 8, 7, "sys db password.difok must be at least 8"),
    "F5BI-DM-300055": R([['is_string(input.bigip.auth.source.type)', 'input.bigip.auth.source.type != "cert-ldap"'],
                         ['input.bigip.auth.source.type == "cert-ldap"',
                          "x := _num(input.bigip.auth.cert_ldap.ocsp_response_max_age)", "x > 0", "x <= 28800"]],
                        [P("bigip.auth.source.type")], {},
                        {"bigip": {"auth": {"source": {"type": "cert-ldap"}, "cert_ldap": {"ocsp_response_max_age": 86400}}}},
                        "when the user directory is Remote - ClientCert LDAP, OCSP Response Max Age must be set, "
                        "1-28800 seconds (eight hours)"),
    "F5BI-DM-300056": R([['is_string(input.bigip.auth.source.type)', 'input.bigip.auth.source.type != "cert-ldap"'],
                         ['input.bigip.auth.source.type == "cert-ldap"', "_nonempty(input.bigip.auth.cert_ldap.ocsp_responder)",
                          "input.bigip.auth.cert_ldap.ocsp_responder in input.site.approved_ocsp_responders"]],
                        [P("bigip.auth.source.type")], {},
                        {"bigip": {"auth": {"source": {"type": "cert-ldap"},
                                            "cert_ldap": {"ocsp_responder": "http://ocsp.unapproved.example.com"}}}},
                        "when the user directory is Remote - ClientCert LDAP, the OCSP responder must be in "
                        "input.site.approved_ocsp_responders (DoW-approved)"),
    "F5BI-DM-300057": anyof(
        allof(num("bigip.sys.httpd.auth_pam_idle_timeout", 1, 300, 300, 301, ""),
              eq("bigip.sys.httpd.auth_pam_dashboard_timeout", "on", "off"),
              num("bigip.sys.global_settings.console_inactivity_timeout", 1, 300, 300, 301, ""),
              num("bigip.cli.global_settings.idle_timeout", 1, 5, 5, 6, ""),
              num("bigip.sys.sshd.inactivity_timeout", 1, 300, 300, 0, "")),
        attest("idle_timeout_exception_documented_and_validated", ""),
        bad={"bigip": {"sys": {"sshd": {"inactivity_timeout": 0}}}},
        expect="httpd auth-pam-idle-timeout 1-300 s, auth-pam-dashboard-timeout on, global-settings "
               "console-inactivity-timeout 1-300 s, cli global-settings idle-timeout 1-5 minutes, sshd "
               "inactivity-timeout 1-300 s (0 = never times out fails); or input.attest."
               "idle_timeout_exception_documented_and_validated"),
    "F5BI-DM-300060": allof(R([["_objmap(input.bigip.sys.ucs_archives)",
                                "ages := [_num(a.created_epoch) | some a in input.bigip.sys.ucs_archives]",
                                "count(ages) == count(input.bigip.sys.ucs_archives)",
                                "_num(input.collected_at_epoch) - max(ages) <= __FN___days * 86400",
                                "max(ages) <= _num(input.collected_at_epoch)"]],
                              [P("bigip.sys.ucs_archives"), P("collected_at_epoch")],
                              {"bigip": {"sys": {"ucs_archives": {"weekly.ucs": {"created_epoch": 1796256000}}}},
                               "collected_at_epoch": 1796428800},
                              {"bigip": {"sys": {"ucs_archives": {"weekly.ucs": {"created_epoch": 1762000000}}}}}, ""),
                            attest("config_backups_stored_on_separate_device", ""),
                            expect="the newest UCS archive (tmsh list sys ucs) must be no older than seven days, or "
                                   "input.site.backup_interval_days when declared; input.attest."
                                   "config_backups_stored_on_separate_device"),
    "F5BI-DM-300098": fact(['input.bigip.sys.sshd.banner == "enabled"',
                            f"_ws(input.bigip.sys.sshd.banner_text) == {json.dumps(BAN_SSH)}"],
                           [P("bigip.sys.sshd.banner"), P("bigip.sys.sshd.banner_text")],
                           {"bigip": {"sys": {"sshd": {"banner": "enabled", "banner_text": BAN_SSH}}}},
                           {"bigip": {"sys": {"sshd": {"banner": "disabled"}}}},
                           "sys sshd banner enabled with the Standard Mandatory DoW banner text"),
    "F5BI-DM-300099": eq("bigip.sys.httpd.auth_pam_validate_ip", "on", "off",
                         "sys httpd auth-pam-validate-ip must be \"on\""),
}
# DM-300055 / DM-300056: "If User Directory is configured for Remote - ClientCert LDAP, verify ..." -- another directory
# type is Not_Applicable by the library's reading (DISA states no N/A clause); the rule is tested in its cert-ldap state.
# N/A only on positive evidence of another directory: `tmsh list auth source` type is one of the other user directory
# types BIG-IP offers (Local, Remote - LDAP / Active Directory / RADIUS / TACACS+). A blank, unknown, mis-cased or
# wrongly typed value is not evidence of another directory and leaves the rule Open.
_CL = 'input.bigip.auth.source.type != "cert-ldap"'
_OTHER_DIRECTORY = 'input.bigip.auth.source.type in {"local", "ldap", "active-directory", "radius", "tacacs"}'
for _r, _pp in (("F5BI-DM-300055", {"bigip": {"auth": {"source": {"type": "cert-ldap"},
                                                       "cert_ldap": {"ocsp_response_max_age": 28800}}}}),
                ("F5BI-DM-300056", {"bigip": {"auth": {"source": {"type": "cert-ldap"},
                                                       "cert_ldap": {"ocsp_responder": "http://ocsp.example.mil"}}},
                                    "site": {"approved_ocsp_responders": ["http://ocsp.example.mil"]}})):
    NDM[_r]["alts"] = [a for a in NDM[_r]["alts"] if _CL not in a]
    NDM[_r]["pass_patch"] = _pp
    lib_na(NDM[_r], [[_OTHER_DIRECTORY]], [P("bigip.auth.source.type")],
           {"bigip": {"auth": {"source": {"type": "radius"}}}}, "Remote - ClientCert LDAP user directory")

NDM["F5BI-DM-300060"]["pre"] += ["__FN___days := d if {\n\td := _num(input.site.backup_interval_days)\n\td > 0\n}",
                                "__FN___days := 7 if not _collected([\"site\", \"backup_interval_days\"])"]


# ── ALG V1R4 (37 rules) ───────────────────────────────────────────────────────────────────────────
ALG_C = cat_rules("f5_big_ip_tmos_alg")
BAN_APM = banner_of(ALG_C["F5BI-AP-300015"]["check"])
AP = "bigip.apm.access_profiles"
VS = "bigip.ltm.virtual_servers"
PROFILE = {"type": "all", "max_sessions_per_user": 1, "max_in_progress_sessions_per_ip": 10, "inactivity_timeout": 900,
           "restrict_to_single_client_ip": "true", "httponly_cookie": "true", "secure_cookie": "true",
           "persistent_cookie": "false", "uses_connectivity_resources": True,
           "log_settings": ["/Common/default-log-setting"],
           "agents": [{"type": "message-box", "message": BAN_APM},
                      {"type": "aaa", "server_type": "radius"},
                      {"type": "ocsp-auth", "cert_type": "user", "fallback": "deny"},
                      {"type": "ocsp-auth", "cert_type": "machine", "fallback": "deny"},
                      {"type": "resource-assign", "expressions": [{"acls": ["/Common/acl_vpn_users"]}]}]}
AP_NAME = "/Common/ap_remote_access"
VS_OBJ = {"port": 443, "ip_protocol": "tcp", "asm_policy": "/Common/asm_app", "client_ssl_profiles": ["/Common/clientssl_dod"],
          "smtp_profile": "/Common/smtp_sec", "ftp_profile": "/Common/ftp_sec",
          "protocol_inspection_profile": "/Common/pi_default"}
ASM_POLICY = {"enforcement_mode": "blocking", "http_protocol_compliance": "enabled", "attack_types": {
    t: {"signatures": 40, "blocking_enforced": 40} for t in
    ("XPath Injection", "LDAP Injection", "Buffer Overflow", "Server Side Code Injection", "SQL-Injection")}}
DOS_FAMILY = {"dynamic_signatures": "enabled", "vectors": {"tcp-syn-flood": {"state": "mitigate"},
                                                           "udp-flood": {"state": "mitigate"}}}


def prof(pred, bad, expect, empty_ok=None):
    return each(AP, pred, AP_NAME, PROFILE, bad, "every APM access profile: " + expect, empty_ok=empty_ok)


def custom(body, ev, green, bad, expect, pred, who):
    s = R([body], [P(e) for e in ev], green, bad, expect)
    s["pre"], s["who"] = fn_bodies(pred), who
    return s


def asm_sig(types):
    tl = json.dumps(types)
    return each("bigip.asm.policies",
                ['o.enforcement_mode == "blocking"',
                 f"every t in {tl} {{\n\t\ts := o.attack_types[t]\n\t\t_num(s.signatures) > 0\n"
                 "\t\t_num(s.blocking_enforced) == _num(s.signatures)\n\t}"],
                "/Common/asm_app", ASM_POLICY, {"attack_types": {types[0]: {"signatures": 40, "blocking_enforced": 39}}},
                f"every ASM security policy: enforcement mode blocking, and every {' / '.join(types)} attack signature "
                "set to Block with status Enforced")


def dos_all(scope_note):
    return scoped("site.dos_families", "bigip.dos.device_protection",
                  ["_objmap(o.vectors)", "every v in o.vectors {\n\t\tv.state == \"mitigate\"\n\t}"],
                  ["network"], DOS_FAMILY, {"vectors": {"udp-flood": {"state": "detect-only"}}},
                  "DoS Device Protection: every signature (vector) of each applicable family "
                  f"({scope_note}) must have state mitigate")


def vs_ports(expect):
    return each(VS, ["p := _num(o.port)", "p in {_num(x) | some x in input.site.ppsm_approved_ports}"],
                "/Common/vs_https", VS_OBJ, {"port": 23}, expect, empty_ok="virtual_servers",
                ev_extra=["site.ppsm_approved_ports"], green_extra={"site": {"ppsm_approved_ports": [443]}})


def afm_classification():
    return mix(fact(["some p in input.bigip.afm.policies", "some r in p.rules", "_nonempty(r.classification_policy)",
                     "_nonempty(input.bigip.security_log.global_network.classification_publisher)"],
                    [P("bigip.afm.policies"), P("bigip.security_log.global_network.classification_publisher")],
                    {"bigip": {"afm": {"policies": {"/Common/afm_enforced": {"rules": [
                        {"name": "classify", "classification_policy": "/Common/cp_unapproved"}]}}},
                        "security_log": {"global_network": {"classification_publisher": "/Common/pub_remote_hsl"}}}},
                    {"bigip": {"security_log": {"global_network": {"classification_publisher": ""}}}},
                    "an AFM policy rule uses a Classification Policy and the global-network logging profile's "
                    "Classification tab names a Log Publisher"),
               "afm_rules_detect_unapproved_network_services",
               "the classification rules detect network services not authorized by the ISSM and ISSO")


ALG = {
    "F5BI-AP-300001": role_na(prof([["_num(o.max_sessions_per_user) >= 1", "_num(o.max_sessions_per_user) <= 1"],
                                    ["_num(o.max_sessions_per_user) >= 1",
                                     "_num(o.max_sessions_per_user) == _num(input.site.apm_max_sessions_per_user_odv)"]],
                                   {"max_sessions_per_user": 0},
                                   "Max Sessions Per User must be 1, or equal input.site.apm_max_sessions_per_user_odv "
                                   "(0 = unlimited fails)"),
                              "user_access_control", "does not provide user access control intermediary services"),
    "F5BI-AP-300002": role_na(scoped("site.remote_access_virtual_servers", VS, ["_nonempty(o.asm_policy)"],
                                     ["/Common/vs_https"], VS_OBJ, {"asm_policy": ""},
                                     "an Application Security policy must be applied to the virtual server"),
                              "remote_access", "does not serve as an intermediary for remote access traffic"),
    "F5BI-AP-300003": role_na(mix(custom(
        ["used := {p | some v in input.bigip.ltm.virtual_servers; some p in v.client_ssl_profiles}", "count(used) > 0",
         "every p in used {\n\t\t__FN__(object.get(input.bigip.ltm.client_ssl_profiles, p, null))\n\t}"],
        [VS, "bigip.ltm.client_ssl_profiles"],
        {"bigip": {"ltm": {"virtual_servers": {"/Common/vs_https": VS_OBJ}, "client_ssl_profiles": {
            "/Common/clientssl_dod": {"options": ["no-sslv3", "no-tlsv1", "no-tlsv1.1", "no-dtls"],
                                      "ciphers": "ECDHE+AES-GCM"}}}}},
        {"bigip": {"ltm": {"client_ssl_profiles": {"/Common/clientssl_dod": {"options": ["no-sslv3"]}}}}},
        "every client SSL profile attached to a virtual server must disable SSLv3, TLS 1.0 and TLS 1.1 "
        "(options no-sslv3, no-tlsv1, no-tlsv1.1), so TLS 1.2 is the minimum",
        ["is_array(o.options)", 'every x in ["no-sslv3", "no-tlsv1", "no-tlsv1.1"] {\n\t\tx in o.options\n\t}'],
        "[p | some v in input.bigip.ltm.virtual_servers; some p in v.client_ssl_profiles; "
        "not __FN__(object.get(input.bigip.ltm.client_ssl_profiles, p, null))]"),
        "client_ssl_profiles_use_fips_validated_ciphers",
        "the Ciphers of every client SSL profile in use are NIST FIPS-validated"),
        "tls_intermediary", "does not provide remote access, TLS or TLS-based application intermediary services"),
    "F5BI-AP-300006": role_na(asm_sig(["XPath Injection", "LDAP Injection"]), "content_filtering",
                              "does not perform content filtering"),
    "F5BI-AP-300007": role_na(asm_sig(["Buffer Overflow", "Server Side Code Injection"]), "content_filtering",
                              "does not perform content filtering"),
    "F5BI-AP-300008": role_na(asm_sig(["SQL-Injection"]), "content_filtering", "does not perform content filtering"),
    "F5BI-AP-300012": role_na(prof(["is_array(o.agents)", 'every a in o.agents {\n\t\t__FN___ra(a)\n\t}'],
                                   {"agents": [{"type": "resource-assign", "expressions": [{"acls": []}]}]},
                                   "every Advanced Resource Assign expression must name an authorization list (ACL); "
                                   "a profile with no Advanced Resource Assign agent passes", empty_ok="apm_access_profiles"),
                              "user_access_control", "does not provide user access control intermediary services"),
    "F5BI-AP-300013": mix(each("bigip.afm.active_policies", ['o.policy_type == "enforced"'], "global",
                               {"policy_type": "enforced"}, {"policy_type": "staged"},
                               "every Network Firewall active-rules context: Policy Type Enforced"),
                          "afm_rules_enforce_approved_authorizations",
                          "the active rules in each context enforce the approved information-flow authorizations"),
    "F5BI-AP-300015": prof(["some a in o.agents", 'a.type in {"message-box", "logon-page"}',
                            f"_ws(a.message) == {json.dumps(BAN_APM)}"],
                           {"agents": [{"type": "message-box", "message": "Welcome"}]},
                           "the per-session policy displays the Standard Mandatory DoW Notice and Consent Banner "
                           "(message box or logon page, exact text)"),
    "F5BI-AP-300018": allof(
        fact(['input.bigip.apm.log_settings["/Common/default-log-setting"].access_system_logs == "enabled"',
              'levels := input.bigip.apm.log_settings["/Common/default-log-setting"].levels', "_objmap(levels)",
              'every l in levels {\n\t\tl == "notice"\n\t}'],
             [P("bigip.apm.log_settings")],
             {"bigip": {"apm": {"log_settings": {"/Common/default-log-setting": {
                 "access_system_logs": "enabled", "levels": {"access_control": "notice", "access_per_request": "notice",
                                                             "sso": "notice", "secure_web_gateway": "notice"}}}}}},
             {"bigip": {"apm": {"log_settings": {"/Common/default-log-setting": {"levels": {"sso": "error"}}}}}}, ""),
        prof(['"/Common/default-log-setting" in o.log_settings'], {"log_settings": []}, ""),
        expect="default-log-setting has Access System Logs enabled with every item at Notice, and every access profile "
               "selects default-log-setting"),
    "F5BI-AP-300041": role_na(scoped("site.smtp_virtual_servers", VS,
                                     ["_nonempty(o.smtp_profile)",
                                      "_on(input.bigip.ltm.smtp_profiles[o.smtp_profile].protocol_security)"],
                                     ["/Common/vs_smtp"], VS_OBJ, {"smtp_profile": ""},
                                     "an SMTP profile with Protocol Security enabled must be selected on the SMTP "
                                     "virtual server"), "smtp_proxy", "does not provide SMTP intermediary services"),
    "F5BI-AP-300042": role_na(scoped("site.ftp_virtual_servers", VS,
                                     ["_nonempty(o.ftp_profile)",
                                      "_on(input.bigip.ltm.ftp_profiles[o.ftp_profile].protocol_security)"],
                                     ["/Common/vs_ftp"], VS_OBJ, {"ftp_profile": ""},
                                     "an FTP profile with Protocol Security enabled must be selected on the FTP "
                                     "virtual server"), "ftp_proxy", "does not provide FTP intermediary services"),
    "F5BI-AP-300043": role_na(mix(scoped("site.http_virtual_servers", VS,
                                         ["_nonempty(o.asm_policy)",
                                          "_on(input.bigip.asm.policies[o.asm_policy].http_protocol_compliance)"],
                                         ["/Common/vs_https"], VS_OBJ, {"asm_policy": ""},
                                         "an Application Security policy with HTTP protocol compliance checks enabled "
                                         "must be selected on the HTTP virtual server"),
                                  "asm_http_compliance_criteria_appropriate",
                                  "the HTTP protocol compliance inspection criteria selected are the proper ones"),
                              "http_proxy", "does not provide HTTP intermediary services"),
    "F5BI-AP-300045": vs_ports("every virtual server must listen only on a port approved in the PPSM CAL "
                               "(input.site.ppsm_approved_ports)"),
    "F5BI-AP-300047": prof(["some a in o.agents", 'a.type == "aaa"',
                            'a.server_type in {"ldap", "radius", "tacacs", "active-directory"}'],
                           {"agents": [{"type": "logon-page", "message": ""}]},
                           "the per-session policy authenticates users against an authentication server "
                           "(LDAP, RADIUS, TACACS+ or Active Directory AAA agent)"),
    "F5BI-AP-300052": role_na(prof([["some a in o.agents", 'a.type == "ocsp-auth"', 'a.cert_type == "machine"'],
                                    ["some a in o.agents", 'a.type == "crldp"']],
                                   {"agents": [{"type": "ocsp-auth", "cert_type": "user", "fallback": "deny"}]},
                                   "an OCSP Auth agent of type Machine or a CRLDP agent is configured"),
                              "tls_intermediary", "does not provide TLS or TLS-based intermediary services"),
    "F5BI-AP-300054": role_na(prof(['revs := [a | some a in o.agents; a.type in {"ocsp-auth", "crldp"}]',
                                    "count(revs) > 0", 'every a in revs {\n\t\ta.fallback == "deny"\n\t}'],
                                   {"agents": [{"type": "ocsp-auth", "cert_type": "user", "fallback": "allow"}]},
                                   "an OCSP Auth and/or CRLDP agent is configured and the fallback branch of every one "
                                   "ends in Deny"),
                              "pki_user_auth", "does not provide PKI-based user authentication intermediary services"),
    "F5BI-AP-300056": prof(["_num(o.inactivity_timeout) >= 1", "_num(o.inactivity_timeout) <= 900"],
                           {"inactivity_timeout": 901},
                           "Inactivity Timeout 1-900 seconds (0 = never times out fails)"),
    "F5BI-AP-300059": role_na(dos_all("input.site.dos_families: Network, DNS, SIP as handled"), "content_filtering",
                              "does not perform content filtering"),
    "F5BI-AP-300061": role_na(fact(["_on(input.bigip.dos.device_protection.network.dynamic_signatures)",
                                    "__FN___dns"], [P("bigip.dos.device_protection.network"), P("site.dos_families")],
                                   {"bigip": {"dos": {"device_protection": {"network": DOS_FAMILY}}},
                                    "site": {"dos_families": ["network"]}},
                                   {"bigip": {"dos": {"device_protection": {"network": {"dynamic_signatures": "disabled"}}}}},
                                   "DoS Device Protection: Network Dynamic Signatures enabled, and DNS Dynamic "
                                   "Signatures enabled when DNS is in input.site.dos_families"),
                              "content_filtering", "does not perform content filtering"),
    "F5BI-AP-300064": att("asm_parameters_validate_all_inputs",
                          "ASM parameter lists define character set, length, range and acceptable values for every "
                          "application input except those the organization exempts"),
    "F5BI-AP-300065": role_na(allof(eq("bigip.sys.software_update.auto_check", "enabled", "disabled"),
                                    each("bigip.sys.live_update", ['o.installation == "realtime"'], "/Common/asm-sigs",
                                         {"installation": "realtime"}, {"installation": "manual"},
                                         "every Live Update item installs automatically downloaded updates Real-Time"),
                                    expect="Automatic Update Check enabled and every Live Update item set to Real-Time"),
                              "content_filtering", "does not perform content filtering"),
    "F5BI-AP-300068": role_na(afm_classification(), "content_filtering", "does not perform content filtering"),
    "F5BI-AP-300069": role_na(afm_classification(), "content_filtering", "does not perform content filtering"),
    "F5BI-AP-300151": prof([["_on(o.httponly_cookie)"],
                            ['o.type != "ltm-apm"', "o.uses_connectivity_resources == true"]],
                           {"type": "ltm-apm", "uses_connectivity_resources": False, "httponly_cookie": "false"},
                           "HTTP Only cookie option enabled, unless the profile is not LTM+APM and uses connectivity "
                           "resources (DISA's not-a-finding clause)"),
    "F5BI-AP-300152": prof(["_on(o.secure_cookie)"], {"secure_cookie": "false"}, "Secure cookie option enabled"),
    "F5BI-AP-300153": custom([f"_objmap(input.{AP})", f"every n, o in input.{AP} {{\n\t\t__FN__(n, o)\n\t}}"], [AP],
                             nest(AP, {AP_NAME: PROFILE}), nest(AP, {AP_NAME: {"persistent_cookie": "true"}}),
                             "every APM access profile: Persistent cookie option disabled, unless the profile is listed "
                             "in input.site.persistent_cookie_required_profiles (applications that require cookie "
                             "persistence) (an empty list fails)", [],
                             f"[n | some n, o in input.{AP}; not __FN__(n, o)]"),
    "F5BI-AP-300154": role_na(prof([["some a in o.agents", 'a.type == "ocsp-auth"', 'a.cert_type == "user"'],
                                    ["some a in o.agents", 'a.type == "crldp"']],
                                   {"agents": [{"type": "ocsp-auth", "cert_type": "machine", "fallback": "deny"}]},
                                   "an OCSP Auth agent of type User or a CRLDP agent is configured"),
                              "tls_intermediary", "does not provide TLS or TLS-based intermediary services"),
    "F5BI-AP-300155": prof(["is_array(o.agents)", 'every a in o.agents {\n\t\ta.type != "on-demand-cert-auth"\n\t}'],
                           {"agents": [{"type": "on-demand-cert-auth"}]},
                           "no On-Demand Cert Auth agent anywhere in the per-session policy",
                           empty_ok="apm_access_profiles"),
    "F5BI-AP-300156": eq("bigip.sys.httpd.auth_pam_validate_ip", "on", "off",
                         "sys httpd auth-pam-validate-ip must be \"on\""),
    "F5BI-AP-300157": anyof(prof(["_on(o.restrict_to_single_client_ip)"], {"restrict_to_single_client_ip": "false"}, ""),
                            attest("single_client_ip_adverse_impact_ao_approved", ""),
                            bad={"bigip": {"apm": {"access_profiles": {AP_NAME: {"restrict_to_single_client_ip": "false"}}}}},
                            expect="every access profile: Restrict to Single Client IP enabled; or input.attest."
                                   "single_client_ip_adverse_impact_ao_approved (documented impact, AO approval)"),
    "F5BI-AP-300159": att("client_ssl_ciphers_nsa_approved_for_nss",
                          "client SSL profile ciphers are only AES-256 or other CNSSP-15 algorithms for NSS remote access "
                          "to a classified network"),
    "F5BI-AP-300160": role_na(att("access_profiles_identify_endpoint_devices",
                                  "every remote access profile uniquely identifies and authenticates the endpoint device"),
                              "remote_access", "does not provide remote access intermediary services"),
    "F5BI-AP-300161": role_na(each("bigip.apm.network_access", ["_off(o.split_tunneling)"], "/Common/na_vpn",
                                   {"split_tunneling": "false"}, {"split_tunneling": "true"},
                                   "every Network Access resource: Force all traffic through tunnel (split-tunneling false)"),
                              "remote_access", "does not provide remote access intermediary services"),
    "F5BI-AP-300162": role_na(anyof(scoped("site.remote_access_virtual_servers", VS,
                                           ["_nonempty(o.protocol_inspection_profile)"], ["/Common/vs_https"], VS_OBJ,
                                           {"protocol_inspection_profile": ""}, ""),
                                    attest("remote_access_routed_inline_through_idps", ""),
                                    bad={"bigip": {"ltm": {"virtual_servers": {"/Common/vs_https": {
                                        "protocol_inspection_profile": ""}}}}},
                                    expect="a Protocol Inspection Profile on every remote access virtual server; or "
                                           "input.attest.remote_access_routed_inline_through_idps"),
                              "remote_access", "does not provide remote access intermediary services"),
    "F5BI-AP-300163": each("bigip.apm.connectivity_profiles",
                           [["_on(o.windows_always_connected_mode)"], ["_on(o.windows_machine_tunnel_service)"]],
                           "/Common/cp_vpn", {"windows_always_connected_mode": "true", "windows_machine_tunnel_service": "true"},
                           {"windows_always_connected_mode": "false", "windows_machine_tunnel_service": "false"},
                           "every connectivity profile's Windows Edge Client package enables Always connected mode or the "
                           "Machine Tunnel Service"),
    "F5BI-AP-300164": prof([["_num(o.max_in_progress_sessions_per_ip) >= 1", "_num(o.max_in_progress_sessions_per_ip) <= 10"],
                            ["_num(o.max_in_progress_sessions_per_ip) >= 1",
                             "_num(o.max_in_progress_sessions_per_ip) == _num(input.site.apm_max_in_progress_per_ip_odv)"]],
                           {"max_in_progress_sessions_per_ip": 11},
                           "Max In Progress Sessions per Client IP 1-10, or equal input.site.apm_max_in_progress_per_ip_odv "
                           "(0 = unlimited fails)"),
}
ALG["F5BI-AP-300153"]["pre"] = ["__FN__(_, o) if _off(o.persistent_cookie)",
                                "__FN__(n, _) if n in input.site.persistent_cookie_required_profiles"]
deep(ALG["F5BI-AP-300041"]["green"], {"bigip": {"ltm": {"smtp_profiles": {"/Common/smtp_sec": {"protocol_security": "enabled"}}}}})
deep(ALG["F5BI-AP-300042"]["green"], {"bigip": {"ltm": {"ftp_profiles": {"/Common/ftp_sec": {"protocol_security": "enabled"}}}}})
deep(ALG["F5BI-AP-300043"]["green"], {"bigip": {"asm": {"policies": {"/Common/asm_app": ASM_POLICY}}}})
ALG["F5BI-AP-300012"]["pre"] += ['__FN___ra(a) if a.type != "resource-assign"',
                                 '__FN___ra(a) if {\n\ta.type == "resource-assign"\n\tcount(a.expressions) > 0\n'
                                 '\tevery e in a.expressions {\n\t\tcount(e.acls) > 0\n\t}\n}']
ALG["F5BI-AP-300061"]["pre"] = ['__FN___dns if {\n\tis_array(input.site.dos_families)\n\tnot "dns" in input.site.dos_families\n}',
                                '__FN___dns if {\n\t"dns" in input.site.dos_families\n'
                                '\t_on(input.bigip.dos.device_protection.dns.dynamic_signatures)\n}']


# ── Firewall V1R2 (14 rules) ──────────────────────────────────────────────────────────────────────
AFM_POLICIES = {"bigip": {"afm": {"policies": {"/Common/afm_enforced": {"rules": [
    {"name": "allow_https", "classification_policy": "/Common/cp_unapproved"}]}}}}}


def afm_review(key, what):
    return mix(fact(["_objmap(input.bigip.afm.policies)",
                     "every p in input.bigip.afm.policies {\n\t\tis_array(p.rules)\n\t\tcount(p.rules) > 0\n\t}"],
                    [P("bigip.afm.policies")], AFM_POLICIES,
                    {"bigip": {"afm": {"policies": {"/Common/afm_enforced": {"rules": []}}}}},
                    "Network Firewall policies exist and every policy has rules"), key, what)


HSL = "bigip.sys.log_config.hsl_destinations"
HSL_GREEN = {"/Common/hsl_remote": {"protocol": "tcp", "pool_name": "/Common/pool_syslog"}}
REMOTE_TYPES = '{"remote-high-speed-log", "remote-syslog", "splunk", "arcsight", "ipfix"}'

FW = {
    "F5BI-FW-300001": dict(anyof(
        allof(eq("site.vpn_terminated_on_bigip", True, False),
              scoped("site.vpn_access_profiles", AP,
                     ["some a in o.agents", 'a.type == "resource-assign"', "some e in a.expressions", "count(e.acls) > 0"],
                     [AP_NAME], PROFILE, {"agents": []}, "")),
        allof(fact(["input.site.vpn_terminated_on_bigip == false", "_objmap(input.bigip.afm.policies)",
                    "some p in input.bigip.afm.policies", "count(p.rules) > 0"], [], {}, {}, ""),
              attest("afm_rules_monitor_remote_access_traffic", "")),
        bad={"bigip": {"apm": {"access_profiles": {AP_NAME: {"agents": []}}}}},
        expect="VPN terminated on the BIG-IP (input.site.vpn_terminated_on_bigip true): every VPN access profile in "
               "input.site.vpn_access_profiles assigns an Access Control List in an Advanced Resource Assign agent; "
               "otherwise: Network Firewall policy rules exist and input.attest.afm_rules_monitor_remote_access_traffic"),
        ev=[P("site.vpn_terminated_on_bigip")], kind="machine+attestation"),
    "F5BI-FW-300002": afm_review("afm_rules_filter_on_packet_headers_and_attributes",
                                 "policy rules use source/destination addresses and ports to stop unauthorized traffic "
                                 "between networks with different security policies"),
    "F5BI-FW-300005": allof(*[eq(f"bigip.security_log.global_network.log_acl_match_{a}", "enabled", "disabled")
                              for a in ("accept", "drop", "reject")],
                            expect="global-network log profile: log-acl-match-accept, -drop and -reject enabled"),
    "F5BI-FW-300012": custom([f"_objmap(input.{HSL})",
                              f"every d in input.{HSL} {{\n\t\t__FN__(object.get(input.bigip.ltm.pools, d.pool_name, null))\n\t}}"],
                             [HSL, "bigip.ltm.pools"],
                             deep(nest(HSL, HSL_GREEN), {"bigip": {"ltm": {"pools": {"/Common/pool_syslog": {
                                 "queue_on_connection_limit": "enabled"}}}}}),
                             {"bigip": {"ltm": {"pools": {"/Common/pool_syslog": {"queue_on_connection_limit": "disabled"}}}}},
                             "every remote high-speed logging pool (the pool of each remote-high-speed-log destination) "
                             "has queue-on-connection-limit (Enable Request Queueing) enabled",
                             ["_on(o.queue_on_connection_limit)"],
                             f"[d.pool_name | some d in input.{HSL}; not __FN__(object.get(input.bigip.ltm.pools, d.pool_name, null))]"),
    "F5BI-FW-300013": each(HSL, ['o.protocol == "tcp"'], "/Common/hsl_remote", HSL_GREEN["/Common/hsl_remote"],
                           {"protocol": "udp"}, "every remote-high-speed-log destination: protocol tcp"),
    "F5BI-FW-300015": scoped("site.internal_vlans", "bigip.net.vlans",
                             ['o.auto_lasthop == "disabled"', 'o.source_checking == "enabled"'], ["/Common/internal"],
                             {"auto_lasthop": "disabled", "source_checking": "enabled"}, {"auto_lasthop": "default"},
                             "internal VLAN: auto-lasthop disabled and source-checking enabled"),
    "F5BI-FW-300017": dos_all("input.site.dos_families: Network, DNS, SIP as handled"),
    "F5BI-FW-300020": fact(['input.bigip.afm.firewall_options.virtual_server_self_ip_context in {"drop", "reject"}',
                            'input.bigip.afm.firewall_options.global_context in {"drop", "reject"}'],
                           [P("bigip.afm.firewall_options.virtual_server_self_ip_context"),
                            P("bigip.afm.firewall_options.global_context")],
                           {"bigip": {"afm": {"firewall_options": {"virtual_server_self_ip_context": "drop",
                                                                   "global_context": "reject"}}}},
                           {"bigip": {"afm": {"firewall_options": {"global_context": "accept"}}}},
                           "Firewall Options: Virtual Server & Self IP Contexts and Global Context default action Drop "
                           "or Reject"),
    "F5BI-FW-300021": custom(["_objmap(input.bigip.security_log.global_network.dos_publishers)",
                              "every p in input.bigip.security_log.global_network.dos_publishers {\n\t\t__FN__(p)\n\t}"],
                             ["bigip.security_log.global_network.dos_publishers"],
                             {"bigip": {"security_log": {"global_network": {"dos_publishers": {
                                 "network": "/Common/pub_remote_hsl", "dns": "/Common/pub_remote_hsl"}}},
                                 "sys": {"log_publishers": {"/Common/pub_remote_hsl": {"destinations": ["/Common/hsl_remote"]}},
                                         "log_destinations": {"/Common/hsl_remote": {"type": "remote-high-speed-log"}}}}},
                             {"bigip": {"security_log": {"global_network": {"dos_publishers": {"dns": "/Common/local-db-publisher"}}}}},
                             "every DoS type in the global-network log profile publishes to a publisher with a remote "
                             "log destination (remote-high-speed-log, remote-syslog, splunk, arcsight, ipfix)",
                             ["pub := input.bigip.sys.log_publishers[o]", "some d in pub.destinations",
                              f"input.bigip.sys.log_destinations[d].type in {REMOTE_TYPES}"],
                             "[t | some t, p in input.bigip.security_log.global_network.dos_publishers; not __FN__(p)]"),
    "F5BI-FW-300028": afm_review("afm_rules_inspect_application_layer",
                                 "policy rules inspect all inbound and outbound traffic at the application layer"),
    "F5BI-FW-300029": afm_review("afm_rules_filter_inbound_on_all_external_interfaces",
                                 "policy rules filter inbound traffic on every active external interface"),
    "F5BI-FW-300030": afm_review("afm_rules_filter_outbound_on_all_internal_interfaces",
                                 "policy rules filter outbound traffic on every internal interface"),
    "F5BI-FW-300031": afm_review("afm_rules_block_outbound_management_traffic",
                                 "policy rules block all outbound management traffic"),
    "F5BI-FW-300033": afm_review("afm_inbound_rules_match_ppsm_cal",
                                 "policy rules allow inbound traffic only as registered in the PPSM CAL"),
}

# ── DNS V1R2 (12 rules) ───────────────────────────────────────────────────────────────────────────
DK = "bigip.dns.dnssec_keys"
KEYS = {"/Common/ksk_example": {"key_type": "ksk", "algorithm": "rsasha256", "signature_validity_period": 604800},
        "/Common/zsk_example": {"key_type": "zsk", "algorithm": "rsasha256", "signature_validity_period": 604800}}
BOTH_KEYS = ['"ksk" in {k.key_type | some k in input.bigip.dns.dnssec_keys}',
             '"zsk" in {k.key_type | some k in input.bigip.dns.dnssec_keys}']
LISTENERS = {"bigip": {"dns": {"listeners": {"/Common/dns_listener": {"profile": "/Common/dns_auth"}},
                               "profiles": {"/Common/dns_auth": {"use_local_bind": "no", "enable_cache": "no",
                                                                 "enable_dnssec": "yes"}}}}}
ZONES = {"example.com": {"transfer_clients": ["/Common/ns_secondary"], "server_tsig_key": "/Common/tsig_xfr"}}
IANA_ROOTS = json.dumps([f"{c}.root-servers.net" for c in "abcdefghijklm"])


def validity():
    s = each(DK, ["p := _num(o.signature_validity_period)", "p >= 172800", "p <= 604800"], "/Common/ksk_example",
             KEYS["/Common/ksk_example"], {"signature_validity_period": 172799},
             "every DNSSEC key (KSK and ZSK): Signature Validity Period between two and seven days "
             "(172800-604800 seconds)")
    for l in BOTH_KEYS:
        s = with_line(s, l)
    deep(s["green"], nest(DK, KEYS))
    s["expect"] += "; at least one KSK and one ZSK"
    return s


def xfer_gate(spec, expect):
    """DISA: 'If the BIG-IP is transferring zones from another non-BIG-IP DNS server perform the following' —
    the check applies when input.site.zone_transfer_from_non_bigip is true; explicitly false (with the zone list
    collected) is Not_Applicable by the library's reading (DISA states no N/A clause; absence is not evidence)."""
    s = with_line(spec, "input.site.zone_transfer_from_non_bigip == true", [P("site.zone_transfer_from_non_bigip")],
                  {"site": {"zone_transfer_from_non_bigip": True}})
    s["expect"] = expect
    s["ev"] = [P("site.zone_transfer_from_non_bigip")] + [e for e in s["ev"] if e != P("site.zone_transfer_from_non_bigip")]
    return lib_na(s, [["input.site.zone_transfer_from_non_bigip == false", "is_object(input.bigip.dns.zones)"]],
                  [P("site.zone_transfer_from_non_bigip"), P("bigip.dns.zones")],
                  {"site": {"zone_transfer_from_non_bigip": False}},
                  "zone transfer from a non-BIG-IP DNS server (input.site.zone_transfer_from_non_bigip false)")


DNS = {
    "F5BI-DN-300011": role_na(scoped("site.authoritative_listeners", "bigip.dns.listeners",
                                     ["p := input.bigip.dns.profiles[o.profile]", "_off(p.use_local_bind)",
                                      "_off(p.enable_cache)"], ["/Common/dns_listener"], {"profile": "/Common/dns_auth"},
                                     {"profile": "/Common/dns_recursive"},
                                     "the DNS profile of the authoritative listener: Use BIND Server on BIG-IP disabled "
                                     "and DNS Cache disabled"),
                              "authoritative_dns", "does not have the role of authoritative DNS server"),
    "F5BI-DN-300012": validity(),
    "F5BI-DN-300013": allof(each("bigip.dns.dnssec_zones",
                                 ["is_array(o.zone_signing_keys)", "count(o.zone_signing_keys) > 0",
                                  "is_array(o.key_signing_keys)", "count(o.key_signing_keys) > 0"], "example.com",
                                 {"zone_signing_keys": ["/Common/zsk_example"], "key_signing_keys": ["/Common/ksk_example"]},
                                 {"key_signing_keys": []}, "every DNSSEC zone selects a Zone Signing Key and a Key Signing Key"),
                            each("bigip.dns.nameservers", ["_nonempty(o.tsig_key)", 'o.tsig_key != "none"'],
                                 "/Common/ns_secondary", {"tsig_key": "/Common/tsig_xfr"}, {"tsig_key": "none"},
                                 "every nameserver selects a TSIG Key")),
    "F5BI-DN-300014": xfer_gate(each("bigip.dns.zones",
                                     ["is_array(o.transfer_clients)",
                                      "every c in o.transfer_clients {\n\t\tc in input.site.approved_zone_transfer_clients\n\t}"],
                                     "example.com", ZONES["example.com"], {"transfer_clients": ["/Common/ns_any"]},
                                     "every zone's active Zone Transfer Clients are in input.site.approved_zone_transfer_clients",
                                     green_extra={"site": {"approved_zone_transfer_clients": ["/Common/ns_secondary"]}}),
                                "when zones are transferred from a non-BIG-IP DNS server (input.site.zone_transfer_from_"
                                "non_bigip true): every zone's active Zone Transfer Clients are approved secondaries "
                                "(input.site.approved_zone_transfer_clients)"),
    "F5BI-DN-300015": na(with_line(with_line(R(
        [["is_array(input.bigip.dns.zonerunner_zones)", '_ran("zonerunner_zones")', 'not "." in input.bigip.dns.zonerunner_zones'],
         ['"." in input.bigip.dns.zonerunner_zones', "is_array(input.bigip.dns.root_hints_ns)",
          "count(input.bigip.dns.root_hints_ns) > 0",
          f"every h in input.bigip.dns.root_hints_ns {{\n\t\tlower(trim_suffix(h, \".\")) in {IANA_ROOTS}\n\t}}"]],
        [P("bigip.dns.zonerunner_zones")],
        {"bigip": {"dns": {"zonerunner_zones": ["example.com"]}}, "collection_status": {"zonerunner_zones": "ok"}},
        {"bigip": {"dns": {"zonerunner_zones": [".", "example.com"], "root_hints_ns": ["a.root.example.com"]}}},
        "no ZoneRunner zone named \".\", or every name server in db.external.named.root is an IANA root server "
        "(a-m.root-servers.net)"),
        "input.site.roles.dns_recursion == true", [P("site.roles.dns_recursion")], {"site": {"roles": {"dns_recursion": True}}}),
        "input.site.custom_root_hints == true", [P("site.custom_root_hints")], {"site": {"custom_root_hints": True}}),
        [["input.site.roles.dns_recursion == false"], ["input.site.custom_root_hints == false"]], [],
        {"site": {"custom_root_hints": False}},
        "applies only when the BIG-IP performs recursion AND a custom root hint list is defined"),
    "F5BI-DN-300016": role_na(each(VS, ["_num(o.port) == 53"], "/Common/dns_listener_vs", {"port": 53, "ip_protocol": "udp"},
                                   {"port": 443}, "every virtual server listens for DNS (port 53) only",
                                   empty_ok="virtual_servers"),
                              "authoritative_dns", "does not have the role of authoritative DNS server"),
    "F5BI-DN-300017": each(DK, ['o.algorithm in {"rsasha256", "rsasha512"}'], "/Common/zsk_example",
                           KEYS["/Common/zsk_example"], {"algorithm": "rsasha1"},
                           "every DNSSEC key uses algorithm RSA/SHA256 or RSA/SHA512"),
    "F5BI-DN-300020": each("bigip.dns.nameservers", ["_nonempty(o.tsig_key)", 'o.tsig_key != "none"'],
                           "/Common/ns_secondary", {"tsig_key": "/Common/tsig_xfr"}, {"tsig_key": ""},
                           "every nameserver selects a TSIG Key"),
    "F5BI-DN-300028": each("bigip.dns.listeners", ["_on(input.bigip.dns.profiles[o.profile].enable_dnssec)"],
                           "/Common/dns_listener", {"profile": "/Common/dns_auth"}, {"profile": "/Common/dns_nodnssec"},
                           "the DNS profile of every listener has DNSSEC enabled", green_extra=LISTENERS),
    "F5BI-DN-300030": validity(),
    "F5BI-DN-300036": xfer_gate(each("bigip.dns.zones", ["_nonempty(o.server_tsig_key)", 'o.server_tsig_key != "none"'],
                                     "example.com", ZONES["example.com"], {"server_tsig_key": "none"},
                                     "every zone's server-tsig-key is set (not \"none\")"),
                                "when zones are transferred from a non-BIG-IP DNS server: every zone's server-tsig-key "
                                "is set (not \"none\")"),
    "F5BI-DN-300039": fact(["fam := input.bigip.dos.device_protection.dns", "_objmap(fam.vectors)",
                            'every v in fam.vectors {\n\t\tv.state == "mitigate"\n\t}'],
                           [P("bigip.dos.device_protection.dns")],
                           {"bigip": {"dos": {"device_protection": {"dns": DOS_FAMILY}}}},
                           {"bigip": {"dos": {"device_protection": {"dns": {"vectors": {"udp-flood": {"state": "detect-only"}}}}}}},
                           "DoS Device Protection: every DNS signature (vector) has state mitigate"),
}
deep(DNS["F5BI-DN-300011"]["green"], LISTENERS)

# ── VPN V1R2 (12 rules) ───────────────────────────────────────────────────────────────────────────
PEERS, POLS = "bigip.ipsec.ike_peers", "bigip.ipsec.policies"
PEER = {"version": ["v2"], "phase1_encrypt_algorithm": "aes256", "phase1_hash_algorithm": "sha384",
        "phase1_perfect_forward_secrecy": "modp4096", "prf": "sha384", "lifetime": 480}
POL = {"protocol": "esp", "ike_phase2_encrypt_algorithm": "aes256", "ike_phase2_auth_algorithm": "sha384",
       "ike_phase2_perfect_forward_secrecy": "modp4096", "ike_phase2_lifetime": 480}


def peer(pred, bad, expect):
    return each(PEERS, pred, "/Common/peer_site_b", PEER, bad, "every IKE peer: " + expect)


def pol(pred, bad, expect):
    return each(POLS, pred, "/Common/ipsec_site_b", POL, bad, "every IPsec policy: " + expect)


VPN = {
    "F5BI-VN-300004": peer(['o.phase1_perfect_forward_secrecy in {"modp4096", "modp6144", "modp8192", "ecp256", '
                            '"ecp384", "ecp521"}'], {"phase1_perfect_forward_secrecy": "modp2048"},
                           "IKE Phase 1 Perfect Forward Secrecy DH group 16 or greater (modp4096, modp6144, modp8192, "
                           "or the ECP groups 19-21)"),
    "F5BI-VN-300005": peer(['o.phase1_encrypt_algorithm in {"aes256", "aes-gcm256"}'], {"phase1_encrypt_algorithm": "aes128"},
                           "IKE Phase 1 encryption algorithm AES256"),
    "F5BI-VN-300006": pol(['o.ike_phase2_encrypt_algorithm in {"aes256", "aes-gcm256"}'],
                          {"ike_phase2_encrypt_algorithm": "aes-gmac256"},
                          "IKE Phase 2 encryption algorithm AES256 (AES-GMAC gives no confidentiality and fails)"),
    "F5BI-VN-300009": pol(['o.protocol == "esp"'], {"protocol": "ah"}, "IPsec Protocol ESP"),
    "F5BI-VN-300021": fact(["is_object(input.bigip.ipsec.manual_security_associations)", '_ran("manual_security_associations")',
                            "count(input.bigip.ipsec.manual_security_associations) == 0"],
                           [P("bigip.ipsec.manual_security_associations"), ("collection_status", "manual_security_associations")],
                           {"bigip": {"ipsec": {"manual_security_associations": {}}},
                            "collection_status": {"manual_security_associations": "ok"}},
                           {"bigip": {"ipsec": {"manual_security_associations": {"/Common/manual_sa": {"spi": 4096}}}}},
                           "no Manual Security Associations are configured (IKE negotiates every SA)"),
    "F5BI-VN-300024": peer(['o.version == ["v2"]'], {"version": ["v1", "v2"]}, "Version 2 only (IKEv2)"),
    "F5BI-VN-300025": peer([["_num(o.lifetime) >= 1", "_num(o.lifetime) <= 480"],
                            ["_num(o.lifetime) >= 1", "_num(o.lifetime) == _num(input.site.ike_phase1_lifetime_odv)"]],
                           {"lifetime": 481},
                           "IKE Phase 1 Lifetime 1-480 minutes, or equal input.site.ike_phase1_lifetime_odv"),
    "F5BI-VN-300026": pol(["_num(o.ike_phase2_lifetime) >= 1", "_num(o.ike_phase2_lifetime) <= 480"],
                          {"ike_phase2_lifetime": 481}, "IKE Phase 2 Lifetime 1-480 minutes"),
    "F5BI-VN-300033": peer(['o.phase1_hash_algorithm in {"sha256", "sha384", "sha512"}'], {"phase1_hash_algorithm": "sha1"},
                           "IKE Phase 1 Authentication Algorithm SHA-256 or higher"),
    "F5BI-VN-300040": att("ipsec_algorithms_nsa_approved_for_nss",
                          "IKE Phase 1 and Phase 2 algorithms are NSA-approved (CNSSP-15) for classified traffic over an "
                          "unclassified network"),
    "F5BI-VN-300041": allof(peer(["_nonempty(o.phase1_hash_algorithm)", "_nonempty(o.prf)",
                                  'not o.phase1_hash_algorithm in {"sha1", "md5"}', 'not o.prf in {"sha1", "md5"}'],
                                 {"prf": "sha1"}, "Phase 1 Authentication Algorithm and Pseudo-Random Function are not "
                                                  "SHA-1 or MD5"),
                            pol(["_nonempty(o.ike_phase2_auth_algorithm)", 'o.ike_phase2_auth_algorithm != "sha1"'],
                                {"ike_phase2_auth_algorithm": "sha1"}, "Phase 2 Authentication Algorithm is not SHA-1")),
    "F5BI-VN-300044": pol(["_nonempty(o.ike_phase2_perfect_forward_secrecy)", 'o.ike_phase2_perfect_forward_secrecy != "none"'],
                          {"ike_phase2_perfect_forward_secrecy": "none"}, "IKE Phase 2 Perfect Forward Secrecy not NONE"),
}



# ── boundary cases for per-object numbers (pass at each bound, Open one step outside) ─────────────
def _obj_bounds(coll, name, field, lo, hi, step=1):
    return bounds(lambda v: nest(coll, {name: {field: v}}), lo, hi, step)


ALG["F5BI-AP-300001"]["cases"] = _obj_bounds(AP, AP_NAME, "max_sessions_per_user", 1, 1)
ALG["F5BI-AP-300056"]["cases"] = _obj_bounds(AP, AP_NAME, "inactivity_timeout", 1, 900)
ALG["F5BI-AP-300164"]["cases"] = _obj_bounds(AP, AP_NAME, "max_in_progress_sessions_per_ip", 1, 10)
VPN["F5BI-VN-300025"]["cases"] = _obj_bounds(PEERS, "/Common/peer_site_b", "lifetime", 1, 480)
VPN["F5BI-VN-300026"]["cases"] = _obj_bounds(POLS, "/Common/ipsec_site_b", "ike_phase2_lifetime", 1, 480)
for _r in ("F5BI-DN-300012", "F5BI-DN-300030"):
    DNS[_r]["cases"] = _obj_bounds(DK, "/Common/ksk_example", "signature_validity_period", 172800, 604800)
NDM["F5BI-DM-300060"]["cases"] = [({"bigip": {"sys": {"ucs_archives": {"weekly.ucs": {"created_epoch": 1796428800 - 7 * 86400}}}}},
                                   "Not_a_Finding"),
                                  ({"bigip": {"sys": {"ucs_archives": {"weekly.ucs": {"created_epoch": 1796428800 - 7 * 86400 - 1}}}}},
                                   "Open")]

# evidence the rule body reads in every branch (absent -> "evidence missing", naming it)
for _r, _paths in {
        ("FW", "F5BI-FW-300021"): ["bigip.sys.log_publishers", "bigip.sys.log_destinations"],
        ("ALG", "F5BI-AP-300041"): ["bigip.ltm.smtp_profiles"], ("ALG", "F5BI-AP-300042"): ["bigip.ltm.ftp_profiles"],
        ("ALG", "F5BI-AP-300043"): ["bigip.asm.policies"], ("DNS", "F5BI-DN-300011"): ["bigip.dns.profiles"],
        ("DNS", "F5BI-DN-300028"): ["bigip.dns.profiles"], ("FW", "F5BI-FW-300012"): [],
        ("NDM", "F5BI-DM-300041"): [], ("ALG", "F5BI-AP-300018"): ["bigip.apm.access_profiles"]}.items():
    _spec = {"FW": FW, "ALG": ALG, "DNS": DNS, "NDM": NDM}[_r[0]][_r[1]]
    _spec["ev"] += [P(x) for x in _paths if P(x) not in _spec["ev"]]

PROBES = {
    "f5_big_ip_tmos_ndm": [
        ("F5BI-DM-300057", U({"bigip": {"cli": {"global_settings": {"idle_timeout": 0}}}}), "Open"),
        ("F5BI-DM-300057", U({"bigip": {"sys": {"httpd": {"auth_pam_idle_timeout": "300"}}}}), "Not_a_Finding"),
        ("F5BI-DM-300057", U({"bigip": {"sys": {"httpd": {"auth_pam_idle_timeout": "300s"}}}}), "Open"),
        ("F5BI-DM-300057", U({"bigip": {"sys": {"sshd": {"inactivity_timeout": 0}}},
                              "attest": {"idle_timeout_exception_documented_and_validated": True}}), "Not_a_Finding"),
        ("F5BI-DM-300046", U({"bigip": {"auth": {"source": {"type": "ldap"}}}}), "Open"),
        ("F5BI-DM-300013", U({"bigip": {"auth": {"password_policy": {"max_login_failures": 4}}}}), "Open"),
        ("F5BI-DM-300034", U({"bigip": {"sys": {"syslog": {"remote_servers": {"/Common/syslog2": {"host": "192.0.2.21 "}}}}}}), "Open"),
        ("F5BI-DM-300001", U({"bigip": {"sys": {"httpd": {"max_clients": 20}}}, "site": {"httpd_max_clients_odv": 20}}),
         "Not_a_Finding"),
        ("F5BI-DM-300001", U({"bigip": {"sys": {"httpd": {"max_clients": 0}}}}), "Open"),
        ("F5BI-DM-300045", RM(["collection_status/virtual_servers"]), "Open"),
        ("F5BI-DM-300060", U({"site": {"backup_interval_days": "weekly"}}), "Open"),
        ("F5BI-DM-300056", U({"bigip": {"auth": {"source": {"type": 5}}}}), "Open"),          # wrongly typed: not N/A
        ("F5BI-DM-300055", U({"bigip": {"auth": {"source": {"type": ["radius"]}}}}), "Open"),
        ("F5BI-DM-300056", "green_fixture", "Not_Applicable"),                              # radius directory
        # N/A only on a recognised non-ClientCert-LDAP directory type: blank, unknown, mis-cased or null is Open
        *[(_r, U({"bigip": {"auth": {"source": {"type": _t}}}}), "Open")
          for _r in ("F5BI-DM-300055", "F5BI-DM-300056") for _t in ("", "  ", "unknown", "Cert-LDAP", "RADIUS", None)],
        *[(_r, U({"bigip": {"auth": {"source": {"type": _t}}}}), "Not_Applicable")
          for _r in ("F5BI-DM-300055", "F5BI-DM-300056") for _t in ("local", "ldap", "active-directory", "tacacs")],
        ("F5BI-DM-300060", RM(["bigip/sys/ucs_archives"], {"bigip": {"sys": {"ucs_archives": {
            "future.ucs": {"created_epoch": 1796428800 + 86400}}}}}), "Open"),   # future-dated: not evidence of a backup
        ("F5BI-DM-300041", U({"bigip": {"sys": {"version": "17.10.1"}}}), "Open"),
    ],
    "f5_big_ip_tmos_alg": [
        ("F5BI-AP-300001", RM(["site/roles/user_access_control"]), "Open"),
        ("F5BI-AP-300002", U({"site": {"remote_access_virtual_servers": ["/Common/vs_missing"]}}), "Open"),
        ("F5BI-AP-300002", U({"site": {"remote_access_virtual_servers": []}}), "Open"),
        ("F5BI-AP-300056", U({"bigip": {"apm": {"access_profiles": {"/Common/ap_second": dict(PROFILE, inactivity_timeout=1800)}}}}),
         "Open"),
        ("F5BI-AP-300153", U({"bigip": {"apm": {"access_profiles": {AP_NAME: {"persistent_cookie": "true"}}}},
                              "site": {"persistent_cookie_required_profiles": [AP_NAME]}}), "Not_a_Finding"),
        ("F5BI-AP-300155", RM(["bigip/apm/access_profiles"], {"bigip": {"apm": {"access_profiles": {}}}}), "Not_a_Finding"),
        ("F5BI-AP-300152", RM(["bigip/apm/access_profiles"], {"bigip": {"apm": {"access_profiles": {}}}}), "Open"),
        ("F5BI-AP-300151", U({"bigip": {"apm": {"access_profiles": {AP_NAME: {"httponly_cookie": "false", "type": "all"}}}}}),
         "Not_a_Finding"),
        ("F5BI-AP-300155", U({"bigip": {"apm": {"access_profiles": {"/Common/ap_noagents": {"type": "all"}}}}}), "Open"),
        ("F5BI-AP-300012", U({"bigip": {"apm": {"access_profiles": {"/Common/ap_noagents": {"type": "all"}}}}}), "Open"),
        ("F5BI-AP-300012", U({"bigip": {"apm": {"access_profiles": {AP_NAME: {"agents": [{"type": "logon-page"}]}}}}}),
         "Not_a_Finding"),
    ],
    "f5_big_ip_tmos_dns": [
        ("F5BI-DN-300036", U({"site": {"zone_transfer_from_non_bigip": "false"}}), "Open"),   # wrongly typed: not N/A
        ("F5BI-DN-300036", RM(["bigip/dns/zones"], {"site": {"zone_transfer_from_non_bigip": False}}), "Open"),  # zones not collected
        ("F5BI-DN-300014", RM(["bigip/dns/zones"], {"site": {"zone_transfer_from_non_bigip": False}}), "Open"),  # zones not collected
        ("F5BI-DN-300036", U({"site": {"zone_transfer_from_non_bigip": False}}), "Not_Applicable"),
        # each leg its own predicate: a TSIG key on a DNSSEC zone does not stand in for its signing keys
        ("F5BI-DN-300013", U({"bigip": {"dns": {"dnssec_zones": {"example.com": {"key_signing_keys": [],
                                                                                 "tsig_key": "/Common/tsig_xfr"}}}}}), "Open"),
        ("F5BI-DN-300012", U({"bigip": {"dns": {"dnssec_keys": {"/Common/zsk_example": {"signature_validity_period": 604801}}}}}),
         "Open"),
        ("F5BI-DN-300012", U({"bigip": {"dns": {"dnssec_keys": {"/Common/zsk_example": {"signature_validity_period": "172800"}}}}}),
         "Not_a_Finding"),
        ("F5BI-DN-300014", U({"site": {"zone_transfer_from_non_bigip": False}, "bigip": {"dns": {"zones": {
            "example.com": {"transfer_clients": ["/Common/ns_any"]}}}}}), "Not_Applicable"),
        ("F5BI-DN-300015", U({"bigip": {"dns": {"zonerunner_zones": [".", "example.com"],
                                                "root_hints_ns": ["a.root-servers.net.", "m.root-servers.net"]}}}),
         "Not_a_Finding"),
    ],
    "f5_big_ip_tmos_vpn": [
        # each leg its own predicate: a peer with a SHA-1 PRF does not pass on a phase-2 field
        ("F5BI-VN-300041", U({"bigip": {"ipsec": {"ike_peers": {"/Common/peer_site_b": {
            "prf": "sha1", "ike_phase2_auth_algorithm": "sha256"}}}}}), "Open"),
        ("F5BI-VN-300004", U({"bigip": {"ipsec": {"ike_peers": {"/Common/peer_site_b": {"phase1_perfect_forward_secrecy": "ecp384"}}}}}),
         "Not_a_Finding"),
        ("F5BI-VN-300025", U({"bigip": {"ipsec": {"ike_peers": {"/Common/peer_site_b": {"lifetime": 0}}}}}), "Open"),
        ("F5BI-VN-300021", RM(["collection_status/manual_security_associations"]), "Open"),
        ("F5BI-VN-300005", U({"bigip": {"ipsec": {"ike_peers": {"/Common/peer_c": dict(PEER, phase1_encrypt_algorithm="3des")}}}}),
         "Open"),
    ],
    "f5_big_ip_tmos_fw": [
        ("F5BI-FW-300015", U({"site": {"internal_vlans": ["/Common/internal", "/Common/internal2"]}}), "Open"),
        ("F5BI-FW-300013", RM(["bigip/sys/log_config/hsl_destinations"], {"bigip": {"sys": {"log_config": {"hsl_destinations": {}}}}}),
         "Open"),
    ],
}

PLATFORMS = {
    "f5_big_ip_tmos_ndm": {"pkg": "f5_big_ip_tmos_ndm", "platform": "F5 BIG-IP TMOS (NDM)", "rules": NDM},
    "f5_big_ip_tmos_alg": {"pkg": "f5_big_ip_tmos_alg", "platform": "F5 BIG-IP TMOS (ALG / APM, ASM, AFM)", "rules": ALG},
    "f5_big_ip_tmos_fw": {"pkg": "f5_big_ip_tmos_fw", "platform": "F5 BIG-IP TMOS (Firewall / AFM)", "rules": FW},
    "f5_big_ip_tmos_dns": {"pkg": "f5_big_ip_tmos_dns", "platform": "F5 BIG-IP TMOS (DNS)", "rules": DNS},
    "f5_big_ip_tmos_vpn": {"pkg": "f5_big_ip_tmos_vpn", "platform": "F5 BIG-IP TMOS (IPsec VPN)", "rules": VPN},
}

if __name__ == "__main__":
    for key in (sys.argv[1:] or list(PLATFORMS)):
        cfg = dict(PLATFORMS[key], domains="[network]", generator="gen_f5.py", contract=CONTRACT, helpers=HELPERS,
                   partial={"bigip": {"sys": {"version": "17.1.1.3"}}}, probes=PROBES.get(key, []))
        emit(key, cfg)
