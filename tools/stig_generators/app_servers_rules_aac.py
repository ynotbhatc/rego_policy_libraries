"""Logic tables: Red Hat Ansible Automation Controller Application Server (APAS) and Web Server (APWS) STIG V2R4.

Read by gen_app_servers.py. Every entry was written against the rule's own check text in
catalogs/rh_ansible_automation_controller_{as,ws}.json.
"""
import json, os, re
from gen_app_servers import R, allof, anyof, attest, fact, na, exempt, ran, U, RM, CATS

# ── DoW Notice and Consent banner, taken verbatim from the APAS-AT-000015 check text ───────────────
_c = json.load(open(os.path.join(CATS, "rh_ansible_automation_controller_as.json")))
_chk = next(r["check"] for r in _c["rules"] if r["stig_id"] == "APAS-AT-000015")
BANNER = " ".join(re.search(r'"(You are accessing.*?See User Agreement for details\.)"', _chk, re.S).group(1).split())

AS_CONTRACT = """
One evaluation per Automation Controller host. Controller settings are keyed by SETTING NAME, merged by the
collector from whichever endpoint family the release serves: /api/v2/settings/<category>/ (AAP 2.4),
/api/controller/v2/settings/<category>/ and /api/gateway/v1/settings/ (AAP 2.5+), read with
ansible.builtin.uri or ansible.controller/awx.awx (controller_api lookup). Host facts come from the host.
  input.controller.settings.authentication.SESSIONS_PER_USER      : number (-1 = unlimited)
  input.controller.settings.ui.CUSTOM_LOGIN_INFO                   : string (login page text)
  input.controller.settings.logging.LOG_AGGREGATOR_*               : ENABLED (bool), LEVEL (string), HOST (string),
                                                                     PORT (number|null), TCP_TIMEOUT (number),
                                                                     VERIFY_CERT (bool)
  input.controller.ping.ha                                         : GET /api/v2/ping/ "ha" (bool)
  input.controller.http_redirect                                   : ansible.builtin.uri GET http://<host>/ with
                                                                     follow_redirects: none -> {status, location}
  input.controller.authenticators                                  : [{name, type, enabled}] configured
                                                                     authentication sources (gateway
                                                                     /api/gateway/v1/authenticators/ or the 2.4
                                                                     LDAP/SAML/OIDC/RADIUS/TACACS settings)
  input.controller.users                                           : [{username, auth_source}] every user;
                                                                     auth_source "local" when no external source
  input.controller.ldap_server_uris                                : every configured LDAP server URI setting
                                                                     value (AUTH_LDAP_SERVER_URI, _1.._5, gateway
                                                                     LDAP SERVER_URI), [] when none configured
  input.host.sysctl["crypto.fips_enabled"]                         : sysctl value (number or "1")
  input.host.luks.awx_volume                                       : cryptsetup status of the device holding
                                                                     /var/lib/awx -> {type, cipher, keysize}
  input.host.files[<path>]                                         : ansible.builtin.stat -> {mode ("0750"),
                                                                     owner (pw_name), group (gr_name)}
  input.host.var_log.available_bytes                               : free bytes on the file system of /var/log
                                                                     (ansible_facts.mounts size_available)
  input.host.rpm_verify_nofiles                                    : output lines of rpm -Va --nofiles --noconfig
  input.host.chrony.sources / activity_ok                          : chronyc -n sources addresses; chronyc
                                                                     activity first line is "200 OK"
  input.host.services[<unit>].state                                : ansible.builtin.service_facts
  input.host.systemd_units[<unit>].ActiveState                     : ansible.builtin.systemd_service status
  input.host.dnf_automatic.apply_updates                           : [commands] apply_updates in
                                                                     /etc/dnf/automatic.conf (string)
  input.host.pki.{tower_cert_chain_verified_dow,                   : openssl verify of /etc/tower/tower.cert
       org_intermediate_present, org_intermediate_in_ca_trust}     against the DoW PKI bundle plus the
                                                                     organization's intermediate (rc == 0), the
                                                                     intermediate file exists, and it is in the
                                                                     system CA trust (bools)
  input.org_policy.*                                               : organization-defined values the check
                                                                     compares to: max_sessions_per_user,
                                                                     log_aggregator_tcp_timeout (optional),
                                                                     log_buffer_min_bytes, ntp_servers
  input.collection_status.<query>                                  : "ok" when a list query ran to completion
                                                                     (controller_users, ldap_server_uris)
  input.attest.<key>                                               : organizational attestations (see each rule)
"""

AS_HELPERS = r'''
# ── Automation Controller helpers ──────────────────────────────────────────────────────────────
_ws(s) := trim_space(regex.replace(s, `\s+`, " "))

_dow_banner := "@BANNER@"

# TCP Connection Timeout = 5 (default) or the organizational timeout
_tcp_timeout_ok if _int(input.controller.settings.logging.LOG_AGGREGATOR_TCP_TIMEOUT) == 5

_tcp_timeout_ok if {
	org := _int(input.org_policy.log_aggregator_tcp_timeout)
	org > 0
	_int(input.controller.settings.logging.LOG_AGGREGATOR_TCP_TIMEOUT) == org
}

# LDAP server URI settings may hold several URIs separated by spaces or commas
_ldap_uris := [u |
	some v in input.controller.ldap_server_uris
	some u in regex.split(`[\s,]+`, trim_space(v))
	u != ""
]

_aggregator_port_ok if {
	p := _int(input.controller.settings.logging.LOG_AGGREGATOR_PORT)
	p >= 1
	p <= 65535
}

# an HTTPS aggregator may carry its port in the URL (LOG_AGGREGATOR_PORT is then null)
_aggregator_port_ok if regex.match(`^https?://[^/\s]+:[0-9]{1,5}(/.*)?$`, input.controller.settings.logging.LOG_AGGREGATOR_HOST)
'''.replace("@BANNER@", BANNER.replace("\\", "\\\\").replace('"', '\\"'))

S = ("controller", "settings")


def setting(cat, k):
    return (*S, cat, k)


def hfile(path, mode, owner, group):
    return fact([f'_file_is(input.host.files["{path}"], "{mode}", "{owner}", "{group}")'], [("host", "files", path)],
                {"host": {"files": {path: {"mode": "0" + mode, "owner": owner, "group": group}}}},
                {"host": {"files": {path: {"mode": "0777", "owner": owner, "group": group}}}},
                f"{path} must be mode {mode} owned by {owner}:{group}")


LOG = {"LOG_AGGREGATOR_ENABLED": True, "LOG_AGGREGATOR_LEVEL": "DEBUG", "LOG_AGGREGATOR_HOST": "logs.example.com",
       "LOG_AGGREGATOR_PORT": 514, "LOG_AGGREGATOR_TCP_TIMEOUT": 5, "LOG_AGGREGATOR_VERIFY_CERT": True,
       "LOG_AGGREGATOR_TYPE": "other"}
L = "input.controller.settings.logging"

AS_RULES = {
    "APAS-AT-000010": fact(["v := _int(input.controller.settings.authentication.SESSIONS_PER_USER)",
                            "org := _int(input.org_policy.max_sessions_per_user)", "org >= 1", "v == org"],
                           [setting("authentication", "SESSIONS_PER_USER"), ("org_policy", "max_sessions_per_user")],
                           {"controller": {"settings": {"authentication": {"SESSIONS_PER_USER": 5}}},
                            "org_policy": {"max_sessions_per_user": 5}},
                           {"controller": {"settings": {"authentication": {"SESSIONS_PER_USER": -1}}}},
                           "SESSIONS_PER_USER (Maximum number of simultaneous logged in sessions) must equal the "
                           "organization-defined maximum (a whole number of at least 1); -1 (unlimited) is a finding"),
    "APAS-AT-000011": fact(["input.controller.http_redirect.status in {301, 302, 303, 307, 308}",
                            'startswith(lower(input.controller.http_redirect.location), "https://")'],
                           [("controller", "http_redirect")],
                           {"controller": {"http_redirect": {"status": 301, "location": "https://controller.example.com/"}}},
                           {"controller": {"http_redirect": {"status": 200, "location": ""}}},
                           "http://<controller>/ must redirect to https://"),
    "APAS-AT-000012": fact(['_int(input.host.sysctl["crypto.fips_enabled"]) == 1',
                            "v := input.host.luks.awx_volume", 'contains(lower(v.type), "luks")',
                            'contains(lower(v.cipher), "aes")', "_int(v.keysize) in {256, 384, 512}"],
                           [("host", "sysctl", "crypto.fips_enabled"), ("host", "luks", "awx_volume")],
                           {"host": {"sysctl": {"crypto.fips_enabled": 1},
                                     "luks": {"awx_volume": {"type": "LUKS2", "cipher": "aes-xts-plain64", "keysize": 512}}}},
                           {"host": {"sysctl": {"crypto.fips_enabled": 0}}},
                           "crypto.fips_enabled must be 1, and /var/lib/awx must be on a LUKS volume using an AES cipher "
                           "with a 256, 384 or 512-bit key"),
    "APAS-AT-000015": fact(["_nonempty(input.controller.settings.ui.CUSTOM_LOGIN_INFO)",
                            "contains(_ws(input.controller.settings.ui.CUSTOM_LOGIN_INFO), _dow_banner)"],
                           [setting("ui", "CUSTOM_LOGIN_INFO")],
                           {"controller": {"settings": {"ui": {"CUSTOM_LOGIN_INFO": BANNER}}}},
                           {"controller": {"settings": {"ui": {"CUSTOM_LOGIN_INFO": "Authorized use only."}}}},
                           "CUSTOM_LOGIN_INFO must contain the full Standard Mandatory DoW Notice and Consent Banner text"),
    "APAS-AT-000017": fact([f"{L}.LOG_AGGREGATOR_ENABLED == true", f'{L}.LOG_AGGREGATOR_LEVEL == "DEBUG"',
                            "_tcp_timeout_ok", f"{L}.LOG_AGGREGATOR_VERIFY_CERT == true",
                            f"_nonempty({L}.LOG_AGGREGATOR_HOST)"],
                           [setting("logging", k) for k in ("LOG_AGGREGATOR_ENABLED", "LOG_AGGREGATOR_LEVEL", "LOG_AGGREGATOR_TCP_TIMEOUT",
                                                            "LOG_AGGREGATOR_VERIFY_CERT", "LOG_AGGREGATOR_HOST")],
                           {"controller": {"settings": {"logging": LOG}}},
                           {"controller": {"settings": {"logging": {"LOG_AGGREGATOR_LEVEL": "INFO"}}}},
                           "external logging enabled, level threshold DEBUG, TCP timeout 5 or the organizational value, "
                           "HTTPS certificate verification on, a logging aggregator configured"),
    "APAS-AT-000031": fact([f"{L}.LOG_AGGREGATOR_ENABLED == true", f"_nonempty({L}.LOG_AGGREGATOR_HOST)",
                            "_aggregator_port_ok",
                            "org := _int(input.org_policy.log_buffer_min_bytes)", "org > 0",
                            "_int(input.host.var_log.available_bytes) >= org"],
                           [setting("logging", "LOG_AGGREGATOR_ENABLED"), setting("logging", "LOG_AGGREGATOR_HOST"),
                            ("host", "var_log", "available_bytes"), ("org_policy", "log_buffer_min_bytes")],
                           {"host": {"var_log": {"available_bytes": 10737418240}}, "org_policy": {"log_buffer_min_bytes": 5368709120}},
                           {"host": {"var_log": {"available_bytes": 1048576}}},
                           "external logging configured (LOG_AGGREGATOR_ENABLED true, HOST and PORT set) and free space on "
                           "/var/log at least the organization-defined log buffer requirement"),
    "APAS-AT-000032": fact(["input.controller.ping.ha == true"], [("controller", "ping", "ha")],
                           {"controller": {"ping": {"ha": True}}}, {"controller": {"ping": {"ha": False}}},
                           "/api/v2/ping/ must report ha: true"),
    "APAS-AT-000034": allof(hfile("/var/log/nginx", "770", "nginx", "root"), hfile("/var/log/tower", "750", "awx", "awx"),
                            hfile("/var/log/supervisor", "770", "root", "root")),
    "APAS-AT-000044": attest("controller_last_known_good_backup_stored",
                             "a backup of the last known good controller configuration was made and stored per the "
                             "backup/restore documentation and organizational policy"),
    "APAS-AT-000047": allof(fact(["some a in input.controller.authenticators", "a.enabled == true", "is_string(a.type)",
                                  'not endswith(lower(a.type), "local")'],
                                 [("controller", "authenticators")],
                                 {"controller": {"authenticators": [{"name": "Enterprise LDAP", "type": "ansible_base.authentication.authenticator_plugins.ldap", "enabled": True}]}},
                                 {"controller": {"authenticators": [{"name": "Local", "type": "ansible_base.authentication.authenticator_plugins.local", "enabled": True}]}},
                                 "an enabled external (non-local) authentication provider must be configured"),
                            attest("controller_org_identity_provider_complete",
                                   "the configured provider is the organization-defined identity provider and its fields are complete and accurate")),
    "APAS-AT-000050": ran(fact(["is_array(input.controller.users)", "count(input.controller.users) > 0",
                                'every u in input.controller.users {\n\t\t_external_or_admin(u)\n\t}'],
                               [("controller", "users")],
                               {"controller": {"users": [{"username": "admin", "auth_source": "local"},
                                                         {"username": "jdoe", "auth_source": "ldap"}]}},
                               {"controller": {"users": [{"username": "admin", "auth_source": "local"},
                                                         {"username": "ops", "auth_source": "local"}]}},
                               "the only local user may be the default/break-glass admin; every other user must come from an external source"),
                          "controller_users"),
    "APAS-AT-000055": ran(fact(["is_array(input.controller.ldap_server_uris)",
                            "every v in input.controller.ldap_server_uris {\n\t\tis_string(v)\n\t}",
                            'every u in _ldap_uris {\n\t\tstartswith(lower(u), "ldaps://")\n\t}'],
                           [("controller", "ldap_server_uris")],
                           {"controller": {"ldap_server_uris": ["ldaps://ldap.example.com:636"]}},
                           {"controller": {"ldap_server_uris": ["ldap://ldap.example.com:389"]}},
                           "every configured LDAP SERVER URI must start with ldaps:// (no LDAP server configured is not a finding)"),
                       "ldap_server_uris"),   # an empty list proves "no LDAP server" only when the settings query ran
    "APAS-AT-000078": allof(anyof(fact(["is_array(input.host.rpm_verify_nofiles)", "count(input.host.rpm_verify_nofiles) == 0"],
                                       [("host", "rpm_verify_nofiles")], {"host": {"rpm_verify_nofiles": []}},
                                       {"host": {"rpm_verify_nofiles": ["S.5....T.  /usr/bin/awx-manage"]}}, ""),
                                  R([["is_array(input.host.rpm_verify_nofiles)", "input.attest.rpm_verify_changes_authorized == true"]],
                                    [], {}, {}, ""),
                                  bad={"host": {"rpm_verify_nofiles": ["S.5....T.  /usr/bin/awx-manage"]}},
                                  expect="rpm -Va --nofiles --noconfig reports no changes, or every reported change was investigated "
                                         "and is authorized (input.attest.rpm_verify_changes_authorized)"),
                            attest("redhat_rpm_signing_keys_verified",
                                   "the installed gpg-pubkey keys were compared with Red Hat's published signing keys and match")),
    "APAS-AT-000093": fact(["some s in input.host.chrony.sources", "s in input.org_policy.ntp_servers",
                            "input.host.chrony.activity_ok == true",
                            'input.host.services["chronyd.service"].state == "running"'],
                           [("host", "chrony", "sources"), ("host", "chrony", "activity_ok"),
                            ("host", "services", "chronyd.service"), ("org_policy", "ntp_servers")],
                           {"host": {"chrony": {"sources": ["192.0.2.123"], "activity_ok": True},
                                     "services": {"chronyd.service": {"state": "running", "status": "enabled"}}},
                            "org_policy": {"ntp_servers": ["192.0.2.123"]}},
                           {"host": {"chrony": {"sources": ["198.51.100.7"], "activity_ok": True}}},
                           "chrony must use an organization-defined NTP server, chronyc activity must report 200 OK and "
                           "chronyd must be active"),
    "APAS-AT-000110": fact(["input.host.pki.org_intermediate_present == true",
                            "input.host.pki.tower_cert_chain_verified_dow == true",
                            "input.host.pki.org_intermediate_in_ca_trust == true"],
                           [("host", "pki", "org_intermediate_present"), ("host", "pki", "tower_cert_chain_verified_dow"),
                            ("host", "pki", "org_intermediate_in_ca_trust")],
                           {"host": {"pki": {"org_intermediate_present": True, "tower_cert_chain_verified_dow": True,
                                             "org_intermediate_in_ca_trust": True}}},
                           {"host": {"pki": {"tower_cert_chain_verified_dow": False}}},
                           "the organization's intermediate certificate must exist and be in the CA trust, and "
                           "/etc/tower/tower.cert must verify (x509_strict) to the DoW PKI root through it"),
    "APAS-AT-000122": fact(['input.host.systemd_units["dnf-automatic.timer"].ActiveState == "active"',
                            'trim_space(input.host.dnf_automatic.apply_updates) == "yes"'],
                           [("host", "systemd_units", "dnf-automatic.timer"), ("host", "dnf_automatic", "apply_updates")],
                           {"host": {"systemd_units": {"dnf-automatic.timer": {"ActiveState": "active"}},
                                     "dnf_automatic": {"apply_updates": "yes"}}},
                           {"host": {"dnf_automatic": {"apply_updates": "no"}}},
                           "dnf-automatic.timer must be active and /etc/dnf/automatic.conf must set apply_updates = yes"),
}

AS_HELPERS += r'''
_external_or_admin(u) if {
	_nonempty(u.auth_source)
	u.auth_source != "local"
}

_external_or_admin(u) if {
	u.auth_source == "local"
	u.username == "admin"
}
'''

AS_PROBES = [
    ("APAS-AT-000010", U({"controller": {"settings": {"authentication": {"SESSIONS_PER_USER": "5"}}}}), "Not_a_Finding"),
    ("APAS-AT-000010", U({"controller": {"settings": {"authentication": {"SESSIONS_PER_USER": True}}},
                          "org_policy": {"max_sessions_per_user": 1}}), "Open"),          # to_number(true) == 1 trap
    ("APAS-AT-000010", U({"controller": {"settings": {"authentication": {"SESSIONS_PER_USER": -1}}},
                          "org_policy": {"max_sessions_per_user": -1}}), "Open"),
    ("APAS-AT-000010", U({"controller": {"settings": {"authentication": {"SESSIONS_PER_USER": 0}}},
                          "org_policy": {"max_sessions_per_user": 0}}), "Open"),
    ("APAS-AT-000010", U({"controller": {"settings": {"authentication": {"SESSIONS_PER_USER": 10}}}}), "Open"),
    ("APAS-AT-000011", U({"controller": {"http_redirect": {"status": 301, "location": "http://controller.example.com/"}}}), "Open"),
    ("APAS-AT-000012", U({"host": {"sysctl": {"crypto.fips_enabled": True}}}), "Open"),
    ("APAS-AT-000012", U({"host": {"sysctl": {"crypto.fips_enabled": "1"}}}), "Not_a_Finding"),
    ("APAS-AT-000012", U({"host": {"luks": {"awx_volume": {"type": "LUKS2", "cipher": "aes-cbc-essiv:sha256", "keysize": 128}}}}), "Open"),
    ("APAS-AT-000012", U({"host": {"luks": {"awx_volume": {"type": "PLAIN", "cipher": "aes-xts-plain64", "keysize": 512}}}}), "Open"),
    ("APAS-AT-000015", U({"controller": {"settings": {"ui": {"CUSTOM_LOGIN_INFO": BANNER[:200]}}}}), "Open"),
    ("APAS-AT-000015", U({"controller": {"settings": {"ui": {"CUSTOM_LOGIN_INFO": BANNER.replace(" ", "\n  ")}}}}), "Not_a_Finding"),
    ("APAS-AT-000017", U({"controller": {"settings": {"logging": {"LOG_AGGREGATOR_TCP_TIMEOUT": 30}}}}), "Open"),
    ("APAS-AT-000017", U({"controller": {"settings": {"logging": {"LOG_AGGREGATOR_TCP_TIMEOUT": 30}}},
                          "org_policy": {"log_aggregator_tcp_timeout": 30}}), "Not_a_Finding"),
    ("APAS-AT-000017", U({"controller": {"settings": {"logging": {"LOG_AGGREGATOR_VERIFY_CERT": False}}}}), "Open"),
    ("APAS-AT-000017", U({"controller": {"settings": {"logging": {"LOG_AGGREGATOR_HOST": ""}}}}), "Open"),
    ("APAS-AT-000031", U({"controller": {"settings": {"logging": {"LOG_AGGREGATOR_PORT": None}}}}), "Open"),
    ("APAS-AT-000031", U({"controller": {"settings": {"logging": {"LOG_AGGREGATOR_PORT": None,
                                                                  "LOG_AGGREGATOR_HOST": "https://logs.example.com:8088/services"}}}}), "Not_a_Finding"),
    ("APAS-AT-000034", U({"host": {"files": {"/var/log/nginx": {"mode": "02770", "owner": "nginx", "group": "root"}}}}), "Open"),
    ("APAS-AT-000034", U({"host": {"files": {"/var/log/tower": {"mode": "0700", "owner": "awx", "group": "awx"}}}}), "Open"),
    ("APAS-AT-000034", U({"host": {"files": {"/var/log/tower": {"mode": 750, "owner": "awx", "group": "awx"}}}}), "Open"),
    ("APAS-AT-000050", RM([("collection_status", "controller_users")]), "Open"),
    ("APAS-AT-000050", U({"controller": {"users": []}}), "Open"),
    ("APAS-AT-000050", U({"controller": {"users": [{"username": "admin", "auth_source": "local"}, {"username": "ops", "auth_source": None}]}}), "Open"),
    ("APAS-AT-000047", U({"controller": {"authenticators": [{"name": "x", "type": None, "enabled": True}]}}), "Open"),
    ("APAS-AT-000055", U({"controller": {"ldap_server_uris": ["ldaps://a.example.com ldap://b.example.com"]}}), "Open"),
    ("APAS-AT-000055", U({"controller": {"ldap_server_uris": []}}), "Not_a_Finding"),
    ("APAS-AT-000055", RM([("collection_status", "ldap_server_uris")], {"controller": {"ldap_server_uris": []}}), "Open"),
    ("APAS-AT-000055", U({"controller": {"ldap_server_uris": [{"uri": "ldap://b.example.com"}]}}), "Open"),
    ("APAS-AT-000047", U({"controller": {"authenticators": [{"name": "LDAP", "type": "ansible_base.authentication.authenticator_plugins.ldap", "enabled": False}]}}), "Open"),
    ("APAS-AT-000078", U({"host": {"rpm_verify_nofiles": ["S.5....T.  /usr/bin/awx-manage"]},
                          "attest": {"rpm_verify_changes_authorized": True}}), "Not_a_Finding"),
    ("APAS-AT-000093", U({"host": {"services": {"chronyd.service": {"state": "stopped", "status": "enabled"}}}}), "Open"),
    ("APAS-AT-000122", U({"host": {"systemd_units": {"dnf-automatic.timer": {"ActiveState": "inactive"}}}}), "Open"),
]

PLATFORMS = {
    "rh_ansible_automation_controller_as": {
        "dir": "ansible_automation_controller_as", "platform": "Red Hat Ansible Automation Controller (Application Server)",
        "domains": "[aap, ansible, linux]", "rules": AS_RULES, "contract": AS_CONTRACT, "helpers": AS_HELPERS,
        "probes": AS_PROBES},
}
