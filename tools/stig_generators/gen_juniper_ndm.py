"""Juniper NDM STIG logic tables (EX switch NDM V2R5, Router NDM V3R2, SRX NDM V3R3) for gen_juniper.py.

The three STIGs share subjects but each rule here was written against its own check text; the builders
take the values each text states (they are not shared defaults).
"""
import copy
from gen_juniper_lib import (A, AND, C, D, FULL, Fx, M, MA, NA_AAA, NA_FEATURE, OR, P, S, inactive, num_bads, seq)

SSH = "system.services.ssh"
PW = "system.login.password"
RETRY = "system.login.retry-options"
FIPS_MACS = ["hmac-sha2-512", "hmac-sha2-256"]
FIPS_KEX = ["ecdh-sha2-nistp521", "ecdh-sha2-nistp384", "ecdh-sha2-nistp256"]

DOD_BANNER = (
    "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only. "
    "By using this IS (which includes any device attached to this IS), you consent to the following conditions:\\n\\n"
    "-The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, "
    "penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement "
    "(LE), and counterintelligence (CI) investigations.\\n\\n-At any time, the USG may inspect and seize data stored on "
    "this IS.\\n\\n-Communications using, or data stored on, this IS are not private, are subject to routine monitoring, "
    "interception, and search, and may be disclosed or used for any USG-authorized purpose.\\n\\n-This IS includes "
    "security measures (e.g., authentication and access controls) to protect USG interests--not for your personal "
    "benefit or privacy.\\n\\n-Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI "
    "investigative searching or monitoring of the content of privileged communications, or work product, related to "
    "personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such "
    "communications and work product are private and confidential. See User Agreement for details.")

AUDIT_CONTENTS = [{"name": "any", "info": [None]}]


def base_config(mgmt_if="me0"):
    """a compliant Junos configuration tree (RFC 5737 addresses, placeholder hashes)"""
    return {"config": {
        "version": "23.4R2",
        "system": {
            "host-name": "jnpr-01",
            "time-zone": "UTC",
            "authentication-order": ["radius", "password"],
            "radius-server": [{"name": "192.0.2.21", "secret": "$9$placeholder"},
                              {"name": "192.0.2.22", "secret": "$9$placeholder"}],
            "root-authentication": {"encrypted-password": "$6$placeholder$hash"},
            "login": {
                "message": DOD_BANNER,
                "retry-options": {"tries-before-disconnect": 3, "lockout-period": 15},
                "password": {"minimum-length": 15, "minimum-upper-cases": 1, "minimum-lower-cases": 1,
                             "minimum-numerics": 1, "minimum-punctuations": 1, "minimum-character-changes": 8,
                             "format": "sha512"},
                "class": [{"name": "sec-admin", "idle-timeout": 5, "permissions": ["all"],
                           "deny-commands": "^clear (log|security log)|^rollback"},
                          {"name": "auditor", "idle-timeout": 5, "permissions": ["view-configuration"],
                           "security-role": "audit-administrator"}],
                "user": [{"name": "lastresort", "uid": 2000, "class": "sec-admin",
                          "authentication": {"encrypted-password": "$6$placeholder$hash"}},
                         {"name": "remote-auditor", "uid": 2015, "class": "auditor"}],
            },
            "services": {
                "ssh": {"root-login": "deny", "protocol-version": ["v2"], "ciphers": ["aes256-ctr"],
                        "macs": list(FIPS_MACS), "key-exchange": list(FIPS_KEX),
                        "connection-limit": 1, "rate-limit": 4},
                "netconf": {"ssh": {"connection-limit": 1, "rate-limit": 4}, "rfc-compliant": [None]},
            },
            "syslog": {
                "host": [{"name": "192.0.2.10", "contents": copy.deepcopy(AUDIT_CONTENTS), "structured-data": {}},
                         {"name": "192.0.2.11", "contents": copy.deepcopy(AUDIT_CONTENTS), "structured-data": {}}],
                "file": [{"name": "messages", "contents": copy.deepcopy(AUDIT_CONTENTS)}],
                "time-format": {"year": [None], "millisecond": [None]},
                "archive": {"no-world-readable": [None]},
            },
            "ntp": {"authentication-key": [{"name": 1, "type": "sha256", "value": "$9$placeholder"},
                                           {"name": 2, "type": "sha256", "value": "$9$placeholder"}],
                    "server": [{"name": "192.0.2.31", "key": 1, "prefer": [None]},
                               {"name": "192.0.2.32", "key": 2}],
                    "trusted-key": [1, 2]},
            "archival": {"configuration": {"transfer-on-commit": [None],
                                           "archive-sites": [{"name": "sftp://backup@192.0.2.40/configs"}]}},
            "rng": {"hmac-drbg": [None]},
        },
        "snmp": {"v3": {"usm": {"local-engine": {"user": [
            {"name": "nms", "authentication-sha256": {"authentication-key": "$9$placeholder"},
             "privacy-aes128": {"privacy-key": "$9$placeholder"}}]}}},
            "health-monitor": {"interval": 300, "rising-threshold": 75, "falling-threshold": 74}},
        "interfaces": {"interface": [
            {"name": mgmt_if, "unit": [{"name": 0, "family": {"inet": {
                "filter": {"input": {"filter-name": "protect-mgmt"}},
                "address": [{"name": "192.0.2.2/24"}]}}}]}]},
        "firewall": {"family": {"inet": {"filter": [{"name": "protect-mgmt", "term": [
            {"name": "1", "from": {"source-address": [{"name": "192.0.2.0/24"}], "protocol": ["tcp"],
                                   "destination-port": ["22"]},
             "then": {"policer": "policer-32k", "syslog": [None], "accept": [None]}},
            {"name": "default", "then": {"syslog": [None], "discard": [None]}}]}]}},
            "policer": [{"name": "policer-32k", "if-exceeding": {"bandwidth-limit": "32k", "burst-size-limit": "1500"},
                         "then": {"discard": [None]}}]},
    }, "collection_status": {"config": "ok"}}


# ── builders (values are passed in from each rule's own text) ──────────────────────────────────────
def num_range(path, lo, hi, expect, **kw):
    lines = [f"_n({P(path)}) >= {lo}"] + ([f"_n({P(path)}) <= {hi}"] if hi is not None else [])
    return M([lines], expect, num_bads(path, lo, hi), reads=path, **kw)


def eq_str(path, vals, expect, bad="__wrong__"):
    s = ", ".join(f'"{v}"' for v in vals)
    return M([[f"_str({P(path)}) in {{{s}}}"]], expect, [S(path, bad), D(path)], reads=path)


def subset(path, allowed, expect, bad):
    s = ", ".join(f'"{v}"' for v in allowed)
    return M([[f"_subset_of({P(path)}, {{{s}}})"]], expect, [S(path, bad), S(path, []), D(path)], reads=path)


def ssh_v2():
    return M([["_ssh_v2_only"]], "system services ssh protocol-version must be [v2] only",
             [S(f"{SSH}.protocol-version", ["v1", "v2"]), D(f"{SSH}.protocol-version")],
             reads=f"{SSH}.protocol-version")


def ssh_crypto(ciphers):
    return AND(ssh_v2(),
               subset(f"{SSH}.ciphers", ciphers, f"ssh ciphers must be only {', '.join(ciphers)}", ["aes128-cbc"]),
               subset(f"{SSH}.macs", FIPS_MACS, f"ssh macs must be only {', '.join(FIPS_MACS)}", ["hmac-sha1"]),
               subset(f"{SSH}.key-exchange", FIPS_KEX, f"ssh key-exchange must be only {', '.join(FIPS_KEX)}",
                      ["dh-group14-sha1"]))


SNMP_BADS = [S("snmp.community", [{"name": "public", "authorization": "read-only"}]),
             S("snmp.trap-group", [{"name": "nms", "targets": [{"name": "192.0.2.50"}]}]),
             S("snmp.v3.target-parameters", [{"name": "tp", "parameters": {"message-processing-model": "v2c",
                                                                           "security-level": "none"}}]),
             S("snmp.v3.usm.local-engine.user", [{"name": "nms", "authentication-md5": {"authentication-key": "x"}}]),
             S("snmp.v3.usm.local-engine.user", [{"name": "nms", "authentication-none": [None]}])]


def snmp_sha(expect="SNMP, if used, must be SNMPv3 only with every USM user on authentication-sha/sha224/256/384/512"):
    return M([["_snmp_ok_if_used"]], expect, list(SNMP_BADS), full=True,
             reads="snmp.community, snmp.v3.usm.local-engine.user[].authentication-*",
             pass_cases=[D("snmp")])


def snmp_sha_na(expect="SNMP must be SNMPv3 only with every USM user on authentication-sha/sha224/256/384/512"):
    """the rule governs SNMP alone: with SNMP not configured it is Not_Applicable (library reading), not a pass"""
    s = M([["_snmp_v3_sha"]], expect, list(SNMP_BADS), full=True,
          reads="snmp.community, snmp.trap-group, snmp.v3.usm.local-engine.user[].authentication-*")
    return NA_FEATURE(s, "SNMP", ["_snmp_absent"], [D("snmp")])


def logging(fac, expect):
    return M([[f'_some_dest_logs("{fac}")']], expect,
             [Fx(lambda c: [d.__setitem__("contents", [{"name": "any", "notice": [None]}])
                            for k in ("host", "file") for d in c["system"]["syslog"][k]]),
              D("system.syslog")], reads="system.syslog.host[]/file[].contents")


def logging_all(facs, expect):
    return M([[f'_some_dest_logs("{f}")' for f in facs]], expect,
             [Fx(lambda c: [d.__setitem__("contents", [{"name": "firewall", "info": [None]}])
                            for k in ("host", "file") for d in c["system"]["syslog"][k]]),
              D("system.syslog")], reads="system.syslog.host[]/file[].contents",
             pass_cases=[Fx(lambda c: [d.__setitem__("contents", [{"name": f, "info": [None]} for f in facs])
                                       for k in ("host", "file") for d in c["system"]["syslog"][k]])])


def ext_syslog(n, expect):
    return M([[f"count({{_name(h) | some h in _audit_hosts}}) >= {n}"]], expect,
             [Fx(lambda c: c["system"]["syslog"].__setitem__("host", c["system"]["syslog"]["host"][:n - 1])),
              Fx(lambda c: [h.__setitem__("contents", [{"name": "any", "warning": [None]}])
                            for h in c["system"]["syslog"]["host"]]),
              S("system.syslog.host", [{"name": "other-routing-engine", "contents": AUDIT_CONTENTS}] * 1)],
             reads="system.syslog.host[] (other-routing-engine / scc-master excluded)")


def classes_assigned(key, what):
    m = M([["_users_have_class"]], "every account in system login user must be assigned a login class",
          [Fx(lambda c: c["system"]["login"]["user"][1].pop("class")),
           Fx(lambda c: c["system"]["login"]["user"][1].__setitem__("class", "no-such-class"))],
          reads="system.login.user[].class, system.login.class[]")
    return MA(m, key, what)


def idle_timeout(mx):
    return M([[f"_idle_timeout_le({mx})"]],
             f"every login class must set idle-timeout 1..{mx} minutes and every account must use a configured class",
             [S("system.login.class.auditor.idle-timeout", mx + 1), S("system.login.class.auditor.idle-timeout", 0),
              D("system.login.class.auditor.idle-timeout"),
              S("system.login.user.remote-auditor.class", "super-user")],
             reads="system.login.class[].idle-timeout, system.login.user[].class")


def retry(tries, lockout):
    return M([[f"_n({P(RETRY + '.tries-before-disconnect')}) >= 1",
               f"_n({P(RETRY + '.tries-before-disconnect')}) <= {tries}",
               f"_n({P(RETRY + '.lockout-period')}) >= {lockout}"]],
             f"retry-options tries-before-disconnect must be {tries} or fewer (not 0) and lockout-period at least {lockout} minutes",
             [S(RETRY + ".tries-before-disconnect", tries + 1), S(RETRY + ".tries-before-disconnect", 0),
              D(RETRY + ".tries-before-disconnect"), S(RETRY + ".lockout-period", lockout - 1),
              D(RETRY + ".lockout-period"), inactive(RETRY)], reads=RETRY)


def banner():
    return M([['_banner_ok(["system", "login", "message"])']],
             "system login message must be the Standard Mandatory DoD Notice and Consent Banner",
             [S("system.login.message", "Authorized use only."), D("system.login.message")],
             reads="system.login.message")


def aaa_server():
    return M([["_aaa_first"]],
             "a RADIUS or TACACS+ server must be configured and first in system authentication-order",
             [S("system.authentication-order", ["password", "radius"]), D("system.radius-server"),
              D("system.authentication-order")],
             reads="system.authentication-order, system.radius-server[], system.tacplus-server[]")


def ntp_two():
    return M([["count({_name(s) | some s in _ntp_servers}) >= 2"]], "at least two NTP servers (primary and secondary) must be configured",
             [Fx(lambda c: c["system"]["ntp"].__setitem__("server", c["system"]["ntp"]["server"][:1])),
              D("system.ntp")], reads="system.ntp.server[]")


def ntp_auth(types):
    s = ", ".join(f'"{t}"' for t in types)
    return M([[f"_ntp_authenticated({{{s}}})"],
              ['_ntp_authenticated({"md5"} | {' + s + '})', "input.declared.ntp_fips_auth_unsupported == true"]],
             f"every NTP server must use an authentication key of type {', '.join(types)} that is a trusted-key "
             "(md5 only where declared.ntp_fips_auth_unsupported is true)",
             [S("system.ntp.trusted-key", [1]), D("system.ntp.server.192.0.2.32.key"), D("system.ntp.authentication-key")]
             + ([] if "md5" in types else [S("system.ntp.authentication-key", [{"name": 1, "type": "md5", "value": "x"},
                                                                                {"name": 2, "type": "md5", "value": "x"}])]),
             reads="system.ntp.server[].key, system.ntp.authentication-key[].type, system.ntp.trusted-key",
             pass_cases=[seq(S("system.ntp.authentication-key", [{"name": 1, "type": "md5", "value": "x"},
                                                                 {"name": 2, "type": "md5", "value": "x"}]),
                             lambda g: {**g, "declared": {**g.get("declared", {}), "ntp_fips_auth_unsupported": True}})])


NONSECURE = ["telnet", "ftp", "finger", "rlogin", "rsh", "tftp-server", "xnm-clear-text"]


def no_nonsecure_services(extra=()):
    svcs = NONSECURE + list(extra)
    lines = [f'not _set(["system", "services", "{s}"])' for s in svcs] + [
        'not _set(["system", "services", "web-management", "http"])']
    return M([lines], "no nonsecure management service (" + ", ".join(svcs) + ", web-management http) may be enabled",
             [S("system.services.telnet", [None]), S("system.services.ftp", [None]),
              S("system.services.web-management", {"http": [None]})], full=True,
             reads="system.services.*", pass_cases=[seq(S("system.services.telnet", {"@": {"inactive": True}}))])


def mgmt_filter():
    """an existing input firewall filter is applied on the management or loopback interface (inet, and inet6 where
    a management unit carries inet6)"""
    return M([["_mgmt_filtered"]],
             "an existing input firewall filter must be applied to the management (or lo0) interface for inet, and for "
             "inet6 where that interface carries inet6",
             [Fx(lambda c: c["interfaces"]["interface"][0]["unit"][0]["family"]["inet"].pop("filter")),
              S("firewall.family.inet.filter", [{"name": "other", "term": []}]),
              Fx(lambda c: c["interfaces"]["interface"][0]["unit"][0]["family"].__setitem__("inet6", {"address": [{"name": "2001:db8::2/64"}]}))],
             reads="interfaces.interface[fxp0|me0|em0|vme|lo0|declared.management_interfaces].unit[].family.inet/inet6.filter.input(-list), firewall.family.<fam>.filter[]")


def session_limit(path_list, expect):
    """connection-limit equal to 1, or to declared.max_concurrent_management_sessions (documented in the SSP)"""
    lines = []
    for p in path_list:
        lines.append(f"_limit_ok(_n({P(p)}))")
    return M([lines], expect, [S(path_list[0], 2), D(path_list[0])], reads=", ".join(path_list),
             pass_cases=[seq(S(path_list[0], 3),
                             lambda g: {**g, "declared": {**g.get("declared", {}), "max_concurrent_management_sessions": 3}})])


# ── EX switch NDM V2R5 ────────────────────────────────────────────────────────────────────────────
def ex_rules():
    pw = lambda leaf, n, what: num_range(f"{PW}.{leaf}", n, None, f"system login password {leaf} must be at least {n} ({what})")
    syslog_ctx = "a syslog destination must record facility any at severity info (logging enabled)"
    r = {
        # connection-limit 1 or the SSP value, for SSH and (when configured) NETCONF over SSH
        "JUEX-NM-000010": M([[f"_limit_ok(_n({P(SSH + '.connection-limit')}))", "_netconf_session_limit_ok"]],
                            "ssh connection-limit (and netconf ssh connection-limit, when NETCONF over SSH is configured) must be 1 "
                            "or declared.max_concurrent_management_sessions",
                            [S(f"{SSH}.connection-limit", 2), D(f"{SSH}.connection-limit"),
                             S("system.services.netconf.ssh.connection-limit", 5)],
                            reads="system.services.ssh.connection-limit, system.services.netconf.ssh.connection-limit",
                            pass_cases=[seq(S(f"{SSH}.connection-limit", 3), S("system.services.netconf.ssh.connection-limit", 3),
                                            lambda g: {**g, "declared": {**g.get("declared", {}), "max_concurrent_management_sessions": 3}}),
                                        D("system.services.netconf")]),
        "JUEX-NM-000020": OR(logging("any", "x"), logging_all(["change-log", "interactive-commands"], "x"),
                             expect="syslog must record facility any, or change-log and interactive-commands, at info"),
        "JUEX-NM-000060": NA_AAA(classes_assigned("login_classes_grant_appropriate_privilege",
                                                  "each login class grants the access level appropriate to its accounts")),
        "JUEX-NM-000070": MA(mgmt_filter(), "management_filter_permits_only_authorized_networks",
                             "the management filter terms admit only the authorized management networks and account for all management traffic"),
        "JUEX-NM-000080": retry(3, 15),
        "JUEX-NM-000090": banner(),
        "JUEX-NM-000120": M([["_logging_enabled"]], syslog_ctx, logging("any", "")["bads"], reads="system.syslog"),
        "JUEX-NM-000130": M([["_logging_enabled", "_syslog_has_year"]],
                            syslog_ctx + "; and time-format year (or structured-data on a destination)",
                            logging("any", "")["bads"] + [seq(D("system.syslog.time-format"),
                              Fx(lambda c: [h.pop("structured-data", None) for h in c["system"]["syslog"]["host"]]))],
                            reads="system.syslog.time-format, system.syslog.host[].structured-data"),
        "JUEX-NM-000140": M([["_logging_enabled"]], syslog_ctx, logging("any", "")["bads"], reads="system.syslog"),
        "JUEX-NM-000150": M([["_logging_enabled"]], syslog_ctx, logging("any", "")["bads"], reads="system.syslog"),
        "JUEX-NM-000160": M([["_logging_enabled"]], syslog_ctx, logging("any", "")["bads"], reads="system.syslog"),
        "JUEX-NM-000170": M([["_logging_enabled"]], syslog_ctx, logging("any", "")["bads"], reads="system.syslog"),
        "JUEX-NM-000190": classes_assigned("audit_logs_protected_from_modification_by_class_permissions",
                                           "login class permissions keep audit configuration and logs from unauthorized modification"),
        "JUEX-NM-000200": classes_assigned("audit_logs_protected_from_deletion_by_class_permissions",
                                           "login class permissions keep audit logs from unauthorized deletion"),
        "JUEX-NM-000210": classes_assigned("audit_tools_restricted_by_class_permissions",
                                           "login class permissions (and deny-commands) restrict show/clear log to authorized accounts"),
        "JUEX-NM-000220": classes_assigned("software_change_privilege_restricted_by_class",
                                           "only authorized login classes hold maintenance / request system software"),
        "JUEX-NM-000230": MA(no_nonsecure_services(), "unnecessary_services_disabled",
                             "every enabled function, port, protocol and service is necessary"),
        "JUEX-NM-000240": MA(M([["count(_local_users) == 1", "_aaa_first", "_ssh_root_login_denied"]],
                               "exactly one account with an authentication stanza (the account of last resort), "
                               "external AAA first in authentication-order, and ssh root-login deny (or unset)",
                               [S("system.login.user.remote-auditor.authentication", {"encrypted-password": "$6$x"}),
                                Fx(lambda c: c["system"]["login"]["user"][0].pop("authentication")),
                                S("system.authentication-order", ["password"]), S(f"{SSH}.root-login", "allow")],
                               reads="system.login.user[].authentication, system.authentication-order, system.services.ssh.root-login",
                               pass_cases=[D(f"{SSH}.root-login")]),
                             "last_resort_and_root_credentials_sealed_in_safe",
                             "the root and last-resort account credentials are in sealed envelopes kept in a safe"),
        "JUEX-NM-000260": ssh_v2(),
        "JUEX-NM-000270": pw("minimum-length", 15, "15-character minimum"),
        "JUEX-NM-000280": pw("minimum-upper-cases", 1, "one uppercase"),
        "JUEX-NM-000290": pw("minimum-lower-cases", 1, "one lowercase"),
        "JUEX-NM-000300": pw("minimum-numerics", 1, "one numeric"),
        "JUEX-NM-000310": pw("minimum-punctuations", 1, "one special character"),
        "JUEX-NM-000320": pw("minimum-character-changes", 8, "eight changed positions; four remains a finding"),
        "JUEX-NM-000330": M([[f'_str({P(PW + ".format")}) in {{"sha1", "sha256", "sha512"}}', "_no_md5_hashes"]],
                            "system login password format must be set and not md5, and no stored hash may be MD5-crypt ($1$) or plain text",
                            [S(f"{PW}.format", "md5"), D(f"{PW}.format"),
                             S("system.root-authentication.encrypted-password", "$1$abc$def")],
                            reads="system.login.password.format, system.login.user[].authentication, system.root-authentication"),
        "JUEX-NM-000340": AND(eq_str(f"{PW}.format", ["sha256", "sha512"], "password format must be sha256 or sha512", "sha1"),
                              ssh_crypto(["aes256-ctr", "aes256-cbc"]),
                              M([['_on(["system", "rng", "hmac-drbg"])']], "system rng hmac-drbg must be set",
                                [D("system.rng")], reads="system.rng.hmac-drbg")),
        "JUEX-NM-000360": idle_timeout(5),
        "JUEX-NM-000370": MA(M([['_on(["system", "syslog", "archive", "no-world-readable"])', "_no_world_readable_files",
                                 "_users_have_class"]],
                               "system syslog archive no-world-readable must be set, no file archive may be world-readable, "
                               "and every account must be assigned a login class",
                               [D("system.syslog.archive"), Fx(lambda c: c["system"]["login"]["user"][1].pop("class")),
                                S("system.syslog.file.messages.archive", {"world-readable": [None]})],
                               reads="system.syslog.archive, system.syslog.file[].archive"),
                             "file_access_restricted_by_class_permissions",
                             "login class permissions restrict configuration, system and audit files to authorized administrators"),
        "JUEX-NM-000390": classes_assigned("rbac_policy_enforced_by_login_classes",
                                           "login classes implement the organization-defined role-based access control policy"),
        "JUEX-NM-000410": ext_syslog(1, "at least one external syslog host must receive the audit facilities at info"),
        "JUEX-NM-000420": MA(M([["_health_monitor_ok"], ["_var_partition_ok"]],
                               "snmp health-monitor with falling-threshold below rising-threshold, or chassis disk-partition /var "
                               "levels high and full with high free-space >= full free-space (percent)",
                               [D("snmp.health-monitor"), S("snmp.health-monitor.falling-threshold", 80)],
                               reads="snmp.health-monitor, chassis.disk-partition[/var].level[]",
                               pass_cases=[seq(D("snmp.health-monitor"), S("chassis", {"disk-partition": [{"name": "/var", "level": [
                                   {"name": "full", "free-space": {"thres-free": 10, "percent": [None]}},
                                   {"name": "high", "free-space": {"value": 20, "percent": [None]}}]}]}))]),
                             "audit_storage_alert_thresholds_appropriate",
                             "the alert thresholds suit the environment and alerts reach the administrators"),
        "JUEX-NM-000430": ntp_two(),
        "JUEX-NM-000440": eq_str("system.time-zone", ["UTC", "GMT"], "system time-zone must be UTC (or GMT)", "America/New_York"),
        "JUEX-NM-000450": classes_assigned("software_install_restricted_by_class",
                                           "only privileged login classes can install software (maintenance bit / deny-commands)"),
        "JUEX-NM-000460": classes_assigned("config_change_restricted_by_class",
                                           "login class permissions restrict configuration changes to authorized administrators"),
        "JUEX-NM-000480": snmp_sha_na(),
        "JUEX-NM-000490": MA(ntp_auth(["sha1", "sha256"]), "ntp_servers_trusted_dod_sources",
                             "the NTP servers are a trusted source or DoD-compliant enterprise/local servers"),
        "JUEX-NM-000510": AND(snmp_sha(), ssh_crypto(["aes256-ctr"])),
        "JUEX-NM-000520": AND(snmp_sha(), ssh_crypto(["aes256-ctr"])),
        "JUEX-NM-000530": MA(M([[f"_n({P(SSH + '.connection-limit')}) >= 1", f"_n({P(SSH + '.rate-limit')}) >= 1",
                                 f"_n({P(SSH + '.connection-limit')}) <= 250", f"_n({P(SSH + '.rate-limit')}) <= 250",
                                 "_netconf_limits_ok"]],
                               "ssh (and netconf ssh, when configured) connection-limit and rate-limit must be set (1..250)",
                               [D(f"{SSH}.rate-limit"), D(f"{SSH}.connection-limit"),
                                D("system.services.netconf.ssh.rate-limit")],
                               reads="system.services.ssh.connection-limit/rate-limit, system.services.netconf.ssh"),
                             "management_plane_policers_applied",
                             "policers and filters limit management traffic per the organization-defined safeguards"),
        "JUEX-NM-000560": logging("authorization", "a syslog destination must record facility authorization (or any) at info"),
        "JUEX-NM-000570": logging_all(["authorization", "change-log", "interactive-commands"],
                                      "syslog must record authorization, change-log and interactive-commands (or any) at info"),
        "JUEX-NM-000580": logging("authorization", "a syslog destination must record facility authorization (or any) at info"),
        "JUEX-NM-000590": logging("authorization", "a syslog destination must record facility authorization (or any) at info"),
        "JUEX-NM-000600": ext_syslog(1, "an external syslog host must receive the audit facilities at info"),
        "JUEX-NM-000620": MA(M([["_logging_enabled"]], syslog_ctx, logging("any", "")["bads"], reads="system.syslog"),
                             "audit_events_cover_local_list",
                             "the logged facilities/match conditions capture the locally developed list of auditable events"),
        "JUEX-NM-000630": MA(classes_assigned("component_change_restricted_by_class",
                                              "only authorized administrators hold change/delete/update permissions"),
                             "maintenance_log_shows_only_admin_changes",
                             "the maintenance log shows changes made only by system administrators"),
        "JUEX-NM-000640": aaa_server(),
        "JUEX-NM-000650": MA(M([['_on(["system", "archival", "configuration", "transfer-on-commit"])',
                                 'count(_entries(["system", "archival", "configuration", "archive-sites"])) > 0'],
                                ['_set(["system", "services", "netconf", "ssh"])']],
                               "configuration transferred on commit to an archive site, or NETCONF over SSH enabled for central retrieval",
                               [seq(D("system.archival"), D("system.services.netconf"))],
                               reads="system.archival.configuration, system.services.netconf.ssh",
                               pass_cases=[D("system.archival")]),
                             "central_backup_retrieves_config_and_holds_install_packages",
                             "the central backup system retrieves the configuration on change and holds the installation packages"),
        "JUEX-NM-000660": A("pki_certificates_from_approved_ca",
                            "show security pki local-certificate shows certificates signed by an approved CA"),
        "JUEX-NM-000670": ext_syslog(2, "at least two external syslog hosts must receive the audit facilities at info"),
        "JUEX-NM-000680": A("junos_release_vendor_supported", "show version reports a Junos release the vendor still supports"),
        "JUEX-NM-000910": A("last_resort_credentials_changed_on_admin_departure",
                            "the SSP requires, and practice shows, root/last-resort passwords changed when an administrator who knows them leaves"),
        "JUEX-NM-000930": NA_AAA(classes_assigned("nonprivileged_classes_cannot_alter_safeguards",
                                                  "nonprivileged login classes cannot disable, circumvent or alter security safeguards")),
    }
    # anyof bads must defeat both alternatives
    r["JUEX-NM-000020"]["bads"] = logging("any", "")["bads"]
    r["JUEX-NM-000020"]["kind"] = "machine"
    return r


EXTRA_HELPERS = r'''
_mgmt_names := {"fxp0", "me0", "em0", "vme", "lo0"} | {x | some x in object.get(input, ["declared", "management_interfaces"], [])}

_mgmt_units := [u | some i in _ifaces; _name(i) in _mgmt_names; some u in _units(i)]

_unit_filtered(u, fam) if {
	some fname in _in_filters(u, fam)
	fname in _fw_filters(fam)
}

_mgmt_filtered if {
	some u in _mgmt_units
	_unit_filtered(u, "inet")
	every v in _mgmt_units {
		_inet6_ok(v)
	}
}

_inet6_ok(u) if not _get(u, ["family", "inet6"])

_inet6_ok(u) if _unit_filtered(u, "inet6")
_syslog_has_year if _on(["system", "syslog", "time-format", "year"])

_syslog_has_year if {
	some d in _syslog_dests
	_set_in(d, ["structured-data"])
}

_set_in(obj, path) if _get(obj, path)

_ssh_root_login_denied if {
	is_object(_at(["system", "services", "ssh"]))
	not _at(["system", "services", "ssh", "root-login"])
}

_ssh_root_login_denied if _str(["system", "services", "ssh", "root-login"]) == "deny"

_no_world_readable_files if {
	every f in _syslog_files {
		not _get(f, ["archive", "world-readable"])
	}
}

# connection limit 1, or the organization-defined value documented in the SSP
_limit_ok(n) if n == 1

_limit_ok(n) if {
	is_number(n)
	n >= 1
	n == input.declared.max_concurrent_management_sessions
}

_netconf_session_limit_ok if {
	_full
	not _set(["system", "services", "netconf", "ssh"])
}

_netconf_session_limit_ok if _limit_ok(_n(["system", "services", "netconf", "ssh", "connection-limit"]))

# NETCONF over SSH, when configured, carries its own connection-limit and rate-limit (1..250)
_netconf_limits_ok if {
	_full
	not _set(["system", "services", "netconf", "ssh"])
}

_netconf_limits_ok if {
	every k in ["connection-limit", "rate-limit"] {
		v := _n(["system", "services", "netconf", "ssh", k])
		is_number(v)
		v >= 1
		v <= 250
	}
}

_health_monitor_ok if {
	r := _n(["snmp", "health-monitor", "rising-threshold"])
	f := _n(["snmp", "health-monitor", "falling-threshold"])
	f < r
}

# chassis disk-partition /var: free-space <n> percent at levels high and full, high >= full.
# free-space is {"thres-free": <n>, "percent": [null]} in display json ("mb" instead of "percent": no share of the
# partition can be told from it, so it does not satisfy the rule), {"value": <n>, "percent": ...} in the simplified form.
_free_pct(l) := n if {
	fs := _get(l, ["free-space"])
	_on_in(fs, ["percent"])
	ns := [x | some k in ["thres-free", "value"]; x := _n_in(fs, [k])]
	count(ns) == 1
	n := ns[0]
}

_var_partition_ok if {
	some p in _entries(["chassis", "disk-partition"])
	_name(p) == "/var"
	some hi in _entries_in(p, ["level"])
	_name(hi) == "high"
	some fu in _entries_in(p, ["level"])
	_name(fu) == "full"
	_free_pct(hi) >= _free_pct(fu)
	_free_pct(fu) >= 1
}
'''


def ex_probes():
    return [
        ("JUEX-NM-000080", S(RETRY + ".tries-before-disconnect", "3"), "Not_a_Finding"),     # number as text
        ("JUEX-NM-000080", S(RETRY + ".tries-before-disconnect", "three"), "Open"),
        ("JUEX-NM-000080", S(RETRY + ".tries-before-disconnect", True), "Open"),
        ("JUEX-NM-000490", S("system.ntp.@trusted-key", {"inactive": True}), "Open"),       # no key is trusted
        ("JUEX-NM-000270", inactive(PW + ".minimum-length"), "Open"),                       # inactive leaf
        ("JUEX-NM-000270", S(PW + ".minimum-length", "15"), "Not_a_Finding"),
        ("JUEX-NM-000360", S("system.login.class.sec-admin.idle-timeout", 0), "Open"),
        ("JUEX-NM-000360", Fx(lambda c: c["system"]["login"]["class"][0].__setitem__("@", {"inactive": True})), "Open"),
        ("JUEX-NM-000230", S("system.services.telnet", {}), "Open"),
        ("JUEX-NM-000230", lambda g: {**g, "collection_status": {"config": "partial"}}, "Open"),
        ("JUEX-NM-000480", lambda g: {**g, "collection_status": {"config": "partial"}}, "Open"),
        ("JUEX-NM-000480", S("snmp.trap-group", [{"name": "nms"}]), "Open"),          # trap-group = v1/v2c traps
        ("JUEX-NM-000480", seq(D("snmp.v3"), S("snmp.trap-group", [{"name": "nms"}])), "Open"),
        # a wrongly typed community list (an object, not a list) must not read as "SNMP not used"
        ("JUEX-NM-000480", seq(D("snmp.v3"), S("snmp.community", {"name": "public"})), "Open"),
        ("JUEX-NM-000480", S("snmp", {"community": ["public"]}), "Open"),        # list of strings, not of objects
        # NETCONF absent passes only on a whole-tree fetch
        ("JUEX-NM-000010", seq(D("system.services.netconf"),
                               lambda g: {**g, "collection_status": {"config": "partial"}}), "Open"),
        ("JUEX-NM-000420", seq(D("snmp.health-monitor"), S("chassis", {"disk-partition": [{"name": "/var", "level": [
            {"name": "full", "free-space": {"thres-free": 500, "mb": [None]}},
            {"name": "high", "free-space": {"thres-free": 1000, "mb": [None]}}]}]})), "Open"),
        # the same server twice is one server; an empty login stanza assigns no class
        ("JUEX-NM-000430", S("system.ntp.server", [{"name": "192.0.2.31", "key": 1}, {"name": "192.0.2.31", "key": 2}]), "Open"),
        ("JUEX-NM-000670", S("system.syslog.host", [{"name": "192.0.2.10", "contents": AUDIT_CONTENTS}] * 2), "Open"),
        ("JUEX-NM-000450", S("system.login", {}), "Open"),
        ("JUEX-NM-000450", S("system.login", [None]), "Open"),
        # free-space 0 percent at level full alerts only once the disk is already full (a disabling value)
        ("JUEX-NM-000420", seq(D("snmp.health-monitor"), S("chassis", {"disk-partition": [{"name": "/var", "level": [
            {"name": "full", "free-space": {"value": 0, "percent": [None]}},
            {"name": "high", "free-space": {"value": 20, "percent": [None]}}]}]})), "Open"),
        ("JUEX-NM-000420", seq(D("snmp.health-monitor"), S("chassis", {"disk-partition": [{"name": "/var", "level": [
            {"name": "full", "free-space": "10 percent"},
            {"name": "high", "free-space": {"value": 20, "percent": [None]}}]}]})), "Open"),
        ("JUEX-NM-000090", S("system.login.message", DOD_BANNER.replace("\\n", " ").upper()), "Not_a_Finding"),
        ("JUEX-NM-000090", S("system.login.message", DOD_BANNER[:-40]), "Open"),
        ("JUEX-NM-000090", seq(D("system.login.message"), S("system.login.announcement", DOD_BANNER)), "Open"),
        ("JUEX-NM-000640", lambda g: {**g, "config": {**g["config"], "groups": [{"name": "aaa", "system": {
            "authentication-order": ["radius"]}}]}}, "Not_a_Finding"),
        ("JUEX-NM-000640", seq(D("system.authentication-order"),
                               lambda g: {**g, "config": {**g["config"], "groups": [{"name": "aaa", "system": {
                                   "authentication-order": ["radius"]}}]}}), "Open"),     # in groups only, not inherited
        ("JUEX-NM-000670", S("system.syslog.host.192.0.2.11.contents", [{"name": "any", "info": [None]}, {"name": "any", "@": {"inactive": True}}]), "Not_a_Finding"),
        ("JUEX-NM-000670", S("system.syslog.host.192.0.2.11.@", {"inactive": True}), "Open"),
        ("JUEX-NM-000010", S(f"{SSH}.connection-limit", "1"), "Not_a_Finding"),
        ("JUEX-NM-000010", D("system.services.netconf.ssh.connection-limit"), "Open"),
        ("JUEX-NM-000010", D("system.services.netconf"), "Not_a_Finding"),
        ("JUEX-NM-000330", S("system.login.user.lastresort.authentication", {"encrypted-password": "$1$a$b"}), "Open"),
        # a wrongly typed or null N/A declaration is neither N/A nor a pass (gen_juniper.py typed_selectors)
        ("JUEX-NM-000060", lambda g: {**g, "declared": {"aaa_broker_assigns_authorization": "yes"}}, "Open"),
        ("JUEX-NM-000060", lambda g: {**g, "declared": {"aaa_broker_assigns_authorization": None}}, "Open"),
        ("JUEX-NM-000060", seq(D("system.radius-server"), lambda g: {**g, "declared": {"aaa_broker_assigns_authorization": True}}),
         "Not_a_Finding"),                                                           # no AAA server: no NA, evaluated
        ("JUEX-NM-000930", seq(D("system.radius-server"), D("system.login.user.remote-auditor.class"),
                               lambda g: {**g, "declared": {"aaa_broker_assigns_authorization": True}}), "Open"),
    ]


PLATFORMS = {
    "juniper_ex_switches_ndm": {"pkg": "juniper_ex_switches_ndm", "platform": "Juniper EX Series Switches (NDM)",
                                "domains": "[network]", "helpers": EXTRA_HELPERS, "rules": None, "base": None, "probes": None,
                                "header": ["EX NDM declared facts: aaa_broker_assigns_authorization, max_concurrent_management_sessions,",
                                           "ntp_fips_auth_unsupported, management_interfaces"]},
}


def _finish():
    cfg = PLATFORMS["juniper_ex_switches_ndm"]
    cfg["rules"], cfg["base"], cfg["probes"] = ex_rules(), base_config("me0"), ex_probes()


_finish()


# ── Router NDM V3R2 ───────────────────────────────────────────────────────────────────────────────
ROUTER_HELPERS = r'''
# loopback (lo0) units carrying an existing inet input filter
_lo0_filters := {fname |
	some i in _ifaces
	_name(i) == "lo0"
	some u in _units(i)
	some fname in _in_filters(u, "inet")
	fname in _fw_filters("inet")
}

_lo0_filtered if count(_lo0_filters) > 0

_policers := {_name(p) | some p in _entries(["firewall", "policer"])}

# a lo0 input filter has a term whose action is a configured policer
_lo0_policed if {
	some fname in _lo0_filters
	some f in array.concat(_entries(["firewall", "family", "inet", "filter"]), _entries(["firewall", "filter"]))
	_name(f) == fname
	some t in _entries_in(f, ["term"])
	_str_in(t, ["then", "policer"]) in _policers
}

# severity at least as verbose as <floor> (critical .. info, or any = debug)
_sev_rank := {"emergency": 0, "alert": 1, "critical": 2, "error": 3, "warning": 4, "notice": 5, "info": 6, "any": 7}

_host_logs_any_at(level) if {
	some h in _syslog_hosts
	some c in _entries_in(h, ["contents"])
	_name(c) == "any"
	some s in object.keys(_sev_rank)
	_on_in(c, [s])
	_sev_rank[s] >= _sev_rank[level]
}

# external authentication: the first method in authentication-order has at least <n> servers configured
_aaa_first_n(n) if {
	order := _strs(["system", "authentication-order"])
	k := order[0]
	k in object.keys(_aaa_kinds)
	count({_name(s) | some s in _entries(["system", _aaa_kinds[k]])}) >= n
}

# syslog archive size and files set (global, or on a file)
_archive_sized if {
	_n(["system", "syslog", "archive", "size"]) > 0
	_n(["system", "syslog", "archive", "files"]) > 0
}

_archive_sized if {
	some f in _syslog_files
	_n_in(f, ["archive", "size"]) > 0
	_n_in(f, ["archive", "files"]) > 0
}

# SNMP, when used, is SNMPv3 only with every USM user on privacy-aes128 and every target at security-level privacy
_snmp_v3_priv if {
	_snmp_v3_sha
	every u in _entries(["snmp", "v3", "usm", "local-engine", "user"]) {
		_get(u, ["privacy-aes128"])
	}
	every tp in _entries(["snmp", "v3", "target-parameters"]) {
		_str_in(tp, ["parameters", "security-level"]) == "privacy"
	}
}

_snmp_priv_ok_if_used if {
	_full
	not _snmp_used
}

_snmp_priv_ok_if_used if _snmp_v3_priv

_tz_utc if _str(["system", "time-zone"]) in {"UTC", "GMT"}

_tz_utc if {
	_full
	is_object(_at(["system"]))
	not _at(["system", "time-zone"])
}
'''

R_SSH_CIPHERS = ["aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-cbc", "aes192-cbc", "aes256-cbc",
                 "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"]
R_MACS = ["hmac-sha2-256", "hmac-sha2-512"]


def router_rules():
    pw = lambda leaf, n, what: num_range(f"{PW}.{leaf}", n, None, f"system login password {leaf} must be at least {n} ({what})")
    chg = lambda: logging("change-log", "a syslog destination must record facility change-log (or any) at info")
    auth = lambda: logging("authorization", "a syslog destination must record facility authorization (or any) at info")
    cls = lambda key, what: A(key, what)
    macs = lambda: AND(ssh_v2(), subset(f"{SSH}.macs", R_MACS, f"ssh macs must be only {', '.join(R_MACS)}", ["hmac-sha1"]))
    r = {
        "JUNI-ND-000010": M([[f"_n({P(SSH + '.connection-limit')}) >= 1"]],
                            "system services ssh connection-limit must be set (limits concurrent sessions)",
                            [D(f"{SSH}.connection-limit"), S(f"{SSH}.connection-limit", 0)],
                            reads="system.services.ssh.connection-limit"),
        "JUNI-ND-000090": chg(), "JUNI-ND-000100": chg(), "JUNI-ND-000110": chg(), "JUNI-ND-000120": chg(),
        "JUNI-ND-000140": MA(M([["_lo0_filtered"]], "an existing input filter must be applied to lo0 (family inet)",
                               [Fx(lambda c: c["interfaces"]["interface"][0]["unit"][0]["family"]["inet"].pop("filter")),
                                S("firewall.family.inet.filter", [{"name": "other", "term": []}])],
                               reads="interfaces.interface[lo0].unit[].family.inet.filter.input, firewall filters"),
                             "lo0_filter_restricts_management_access",
                             "the lo0 filter admits management protocols only from authorized addresses and discards the rest"),
        "JUNI-ND-000150": retry(3, 15),
        "JUNI-ND-000160": banner(),
        "JUNI-ND-000210": chg(),
        "JUNI-ND-000250": auth(),
        "JUNI-ND-000330": chg(),
        "JUNI-ND-000380": cls("audit_config_restricted_by_class", "only authorized login classes may configure system syslog"),
        "JUNI-ND-000390": cls("audit_deletion_restricted_by_class", "login classes deny file delete / syslog changes to unauthorized users"),
        "JUNI-ND-000460": cls("software_change_restricted_by_class", "login classes deny request system software to unauthorized users"),
        "JUNI-ND-000470": MA(M([['not _set(["system", "services", "finger"])', 'not _set(["system", "services", "telnet"])',
                                 'not _set(["system", "services", "xnm-clear-text"])']],
                               "finger, telnet and xnm-clear-text must not be enabled",
                               [S("system.services.finger", [None]), S("system.services.telnet", [None]),
                                S("system.services.xnm-clear-text", [None])], full=True, reads="system.services.*"),
                             "enabled_services_operationally_required",
                             "every other enabled service (NETCONF, FTP, DHCP, xnm-ssl, ...) is operationally required"),
        "JUNI-ND-000490": M([["count(_local_users) == 1", "_aaa_first"]],
                            "exactly one account with an authentication stanza (last resort) and an authentication server first in authentication-order",
                            [S("system.login.user.remote-auditor.authentication", {"encrypted-password": "$6$x"}),
                             Fx(lambda c: c["system"]["login"]["user"][0].pop("authentication")),
                             S("system.authentication-order", ["password"])],
                            reads="system.login.user[].authentication, system.authentication-order"),
        "JUNI-ND-000530": macs(),
        "JUNI-ND-000550": pw("minimum-length", 15, "15-character minimum"),
        "JUNI-ND-000570": pw("minimum-upper-cases", 1, "one uppercase"),
        "JUNI-ND-000580": pw("minimum-lower-cases", 1, "one lowercase"),
        "JUNI-ND-000590": pw("minimum-numerics", 1, "one numeric"),
        "JUNI-ND-000600": pw("minimum-punctuations", 1, "one special character"),
        "JUNI-ND-000710": idle_timeout(5),
        "JUNI-ND-000870": chg(),
        "JUNI-ND-000930": logging_all(["interactive-commands", "change-log"],
                                      "syslog must record interactive-commands and change-log (or any) at info"),
        "JUNI-ND-000970": MA(M([["_archive_sized"]], "syslog archive size and files must be set (globally or on a file)",
                               [D("system.syslog.file.messages.archive"), S("system.syslog.file.messages.archive.size", 0)],
                               reads="system.syslog.archive / system.syslog.file[].archive size, files"),
                             "audit_storage_meets_org_requirements",
                             "the archive size and file count meet the organization-defined audit storage requirement"),
        "JUNI-ND-000990": M([['_host_logs_any_at("critical")']],
                            "a syslog host must receive facility any at severity critical or lower (error, warning, notice, info)",
                            [Fx(lambda c: [h.__setitem__("contents", [{"name": "any", "alert": [None]}]) for h in c["system"]["syslog"]["host"]]),
                             D("system.syslog.host")], reads="system.syslog.host[].contents"),
        "JUNI-ND-001020": ntp_two(),
        "JUNI-ND-001030": M([["_tz_utc"]], "system time-zone must be UTC/GMT or unset (UTC is the default)",
                            [S("system.time-zone", "America/Chicago"),
                             seq(D("system.time-zone"), lambda g: {**g, "collection_status": {"config": "partial"}})],
                            extra_ev=[], reads="system.time-zone", pass_cases=[D("system.time-zone")]),
        "JUNI-ND-001060": cls("software_install_restricted_by_class", "only explicitly privileged classes can install software"),
        "JUNI-ND-001120": snmp_sha_na(),
        "JUNI-ND-001130": NA_FEATURE(M([["_snmp_v3_priv"]],
                            "SNMP must be SNMPv3 only with every USM user on SHA authentication and privacy-aes128, every target-parameters at security-level privacy",
                            list(SNMP_BADS) + [D("snmp.v3.usm.local-engine.user.nms.privacy-aes128"),
                                               S("snmp.v3.target-parameters", [{"name": "TP1", "parameters": {"security-level": "authentication"}}])],
                            full=True, reads="snmp.community, snmp.v3.usm.local-engine.user[], snmp.v3.target-parameters[]"),
                            "SNMP", ["_snmp_absent"], [D("snmp")]),
        "JUNI-ND-001140": ntp_auth(["md5", "sha1", "sha256"]),
        "JUNI-ND-001190": macs(),
        "JUNI-ND-001200": AND(ssh_v2(), subset(f"{SSH}.ciphers", R_SSH_CIPHERS, "ssh ciphers must be FIPS-approved AES modes only", ["3des-cbc"])),
        "JUNI-ND-001210": MA(M([["_lo0_policed"]], "a lo0 input filter must police traffic with a configured policer",
                               [Fx(lambda c: c["firewall"]["family"]["inet"]["filter"][0]["term"][0]["then"].pop("policer")),
                                D("firewall.policer")], reads="lo0 input filter terms, firewall.policer[]"),
                             "copp_policers_appropriate",
                             "the control-plane filter and policers protect against known DoS attacks per organization-defined safeguards"),
        "JUNI-ND-001230": chg(), "JUNI-ND-001240": chg(),
        "JUNI-ND-001250": auth(),
        "JUNI-ND-001260": logging_all(["change-log", "interactive-commands"],
                                      "syslog must record change-log and interactive-commands (or any) at info"),
        "JUNI-ND-001280": auth(),
        "JUNI-ND-001300": ext_syslog(1, "an external syslog host must receive the audit facilities at info"),
        "JUNI-ND-001340": MA(M([["_logging_enabled"]], "a syslog destination must record facility any at info",
                               logging("any", "")["bads"], reads="system.syslog"),
                             "audit_events_cover_local_list", "the logged facilities capture the locally developed list of auditable events"),
        "JUNI-ND-001360": M([["_aaa_first_n(2)"]],
                            "the first authentication-order method must be radius or tacplus with at least two servers configured",
                            [Fx(lambda c: c["system"].__setitem__("radius-server", c["system"]["radius-server"][:1])),
                             S("system.authentication-order", ["password", "radius"])],
                            reads="system.authentication-order, system.radius-server[], system.tacplus-server[]"),
        "JUNI-ND-001400": M([['_on(["system", "archival", "configuration", "transfer-on-commit"])',
                              'count(_entries(["system", "archival", "configuration", "archive-sites"])) > 0']],
                            "system archival configuration transfer-on-commit with at least one archive-site",
                            [D("system.archival.configuration.transfer-on-commit"), D("system.archival")],
                            reads="system.archival.configuration"),
        "JUNI-ND-001430": MA(M([['count(_entries(["security", "pki", "ca-profile"])) > 0']],
                               "a security pki ca-profile must be configured",
                               [D("security.pki")], reads="security.pki.ca-profile[]"),
                             "pki_ca_profile_is_approved_provider", "the CA profile names an approved DoD certificate service provider"),
        "JUNI-ND-001440": ext_syslog(2, "at least two syslog hosts must receive the audit facilities at info"),
        "JUNI-ND-001460": M([['_set(["system", "master-password"])']], "system master-password must be configured",
                            [D("system.master-password")], reads="system.master-password"),
        "JUNI-ND-001470": A("junos_release_vendor_supported",
                            "show version reports a Junos release that is not past Juniper's end-of-support date"),
    }
    return r


def drop_unread(c):
    """the numbers of the shared base that only the EX rules read: a pass fixture holds no fact its rules do not judge"""
    del c["snmp"]["health-monitor"], c["system"]["services"]["ssh"]["rate-limit"]
    c["system"]["services"]["netconf"] = {"ssh": [None], "rfc-compliant": [None]}


def router_base():
    b = base_config("lo0")
    c = b["config"]
    drop_unread(c)
    c["system"]["master-password"] = {"password-configured": [None]}
    c["system"]["syslog"]["file"][0]["archive"] = {"size": 1000000, "files": 12}
    c["security"] = {"pki": {"ca-profile": [{"name": "DOD_CA", "ca-identity": "ca.example.com"}]}}
    c["snmp"]["v3"]["target-parameters"] = [{"name": "TP1", "parameters": {"message-processing-model": "v3",
                                                                           "security-model": "usm", "security-level": "privacy",
                                                                           "security-name": "nms"}}]
    return b


def router_probes():
    return [
        ("JUNI-ND-001120", S("snmp", {"community": ["public"]}), "Open"),        # wrongly typed: not "SNMP absent"
        ("JUNI-ND-001130", S("snmp", {"community": {"name": "public"}}), "Open"),
        ("JUNI-ND-001020", S("system.ntp.server", [{"name": "192.0.2.31"}, {"name": "192.0.2.31"}]), "Open"),
        ("JUNI-ND-001440", S("system.syslog.host", [{"name": "192.0.2.10", "contents": AUDIT_CONTENTS}] * 2), "Open"),
        ("JUNI-ND-001030", lambda g: {**g, "config": {**g["config"], "system": {k: v for k, v in g["config"]["system"].items() if k != "time-zone"}}}, "Not_a_Finding"),
        ("JUNI-ND-000990", Fx(lambda c: [h.__setitem__("contents", [{"name": "any", "error": [None]}]) for h in c["system"]["syslog"]["host"]]), "Not_a_Finding"),
        ("JUNI-ND-000990", Fx(lambda c: [h.__setitem__("contents", [{"name": "authorization", "info": [None]}]) for h in c["system"]["syslog"]["host"]]), "Open"),
        ("JUNI-ND-001360", S("system.authentication-order", ["tacplus", "radius"]), "Open"),
        ("JUNI-ND-001130", lambda g: {**g, "collection_status": {"config": "partial"}}, "Open"),
        ("JUNI-ND-000150", S(RETRY + ".lockout-period", "15"), "Not_a_Finding"),
        ("JUNI-ND-000710", S("system.login.class.auditor.idle-timeout", "6"), "Open"),
    ]


PLATFORMS["juniper_router_ndm"] = {"pkg": "juniper_router_ndm", "platform": "Juniper Router (NDM)",
                                   "domains": "[network]", "helpers": EXTRA_HELPERS + ROUTER_HELPERS,
                                   "rules": router_rules(), "base": router_base(), "probes": router_probes(),
                                   "header": ["Router NDM declared facts: ntp_fips_auth_unsupported (not used: md5 keys are accepted by this STIG)"]}


# ── SRX Services Gateway NDM V3R3 ────────────────────────────────────────────────────────────────
SRX_HELPERS = r'''
_sev_rank := {"emergency": 0, "alert": 1, "critical": 2, "error": 3, "warning": 4, "notice": 5, "info": 6, "any": 7}

# destination d records facility fac (exactly, or "any") at a severity at least as verbose as <floor>
_logs_at(d, fac, floor) if {
	some c in _entries_in(d, ["contents"])
	_name(c) in {fac, "any"}
	some s in object.keys(_sev_rank)
	_on_in(c, [s])
	_sev_rank[s] >= _sev_rank[floor]
}

# facility any at severity any (every event)
_logs_any_any(d) if {
	some c in _entries_in(d, ["contents"])
	_name(c) == "any"
	_on_in(c, ["any"])
}

_host_logs(fac, floor) if {
	some h in _syslog_hosts
	_logs_at(h, fac, floor)
}

_file_logs(fac, floor) if {
	some f in _syslog_files
	_logs_at(f, fac, floor)
}

# the management console: syslog user * (every logged-in administrator) or the console destination
_console_dests := array.concat(
	[u | some u in _entries(["system", "syslog", "user"]); _name(u) == "*"],
	[c | c := _at(["system", "syslog", "console"]); is_object(c)],
)

_console_logs(fac, floor) if {
	some d in _console_dests
	_logs_at(d, fac, floor)
}

_console_logs(fac, floor) if {
	# console written as a bare facility list
	cl := _at(["system", "syslog", "console"])
	is_array(cl)
	_logs_at({"contents": cl}, fac, floor)
}

_users_on_defined_classes if {
	_has_statement(_at(["system", "login"]))
	every u in _users {
		_user_class_ok(u)
	}
}

_user_class_ok(u) if _str_in(u, ["class"]) in _class_names

_user_class_ok(u) if {
	_name(u) == "remote"
	_str_in(u, ["class"]) == "unauthorized"
}

# every class that could reach the shell (permissions all or shell) denies "start shell"
_shell_denied if {
	count(_classes) > 0
	every c in _classes {
		_class_no_shell(c)
	}
}

_class_no_shell(c) if {
	perms := object.get(c, "permissions", []) # a deactivated list still counts: the finding stays
	not "all" in perms
	not "shell" in perms
}

_class_no_shell(c) if regex.match(_str_in(c, ["deny-commands"]), "start shell")

_every_file_sized if {
	count(_syslog_files) > 0
	every f in _syslog_files {
		_file_sized(f)
	}
}

_file_sized(f) if _n_in(f, ["archive", "size"]) > 0

_file_sized(_) if _n(["system", "syslog", "archive", "size"]) > 0

_lo0_units := [u | some i in _ifaces; _name(i) == "lo0"; some u in _units(i)]

_lo0_dual_filtered if {
	count(_lo0_units) > 0
	every u in _lo0_units {
		some a in _in_filters(u, "inet")
		a in _fw_filters("inet")
		some b in _in_filters(u, "inet6")
		b in _fw_filters("inet6")
	}
}

# lo0 is absent as the configuration shows it (decision 9): a readable, non-empty interface list without lo0. A tree
# without an interface list (dropped, null or empty) does not show the loopback absent: it is Open.
_lo0_absent if {
	_na_evidence
	is_array(_at(["interfaces", "interface"]))
	count(_ifaces) > 0
	count([i | some i in _ifaces; _name(i) == "lo0"]) == 0
}

# host-inbound-traffic system-services anywhere in the zones (zone level and per interface) is ssh only
_zone_objs := array.concat(
	_entries(["security", "zones", "security-zone"]),
	[z | z := _at(["security", "zones", "functional-zone", "management"]); is_object(z)],
)

_zone_service_names := [_name(s) |
	some z in _zone_objs
	some holder in array.concat([z], _entries_in(z, ["interfaces"]))
	some s in _entries_in(holder, ["host-inbound-traffic", "system-services"])
]

_zone_services_ssh_only if {
	_zone_holders_typed(_zone_objs)
	every n in _zone_service_names {
		n == "ssh"
	}
}

_snmp_v3_sha256 if {
	_snmp_no_v1v2
	users := _entries(["snmp", "v3", "usm", "local-engine", "user"])
	count(users) > 0
	every u in users {
		some k in {"authentication-sha256", "authentication-sha384", "authentication-sha512"}
		_get(u, [k])
	}
}

_snmp_v3_aes if {
	_snmp_no_v1v2
	users := _entries(["snmp", "v3", "usm", "local-engine", "user"])
	count(users) > 0
	every u in users {
		_get(u, ["privacy-aes128"])
	}
}

_chassis_traps if {
	some f in _entries(["snmp", "v3", "notify-filter"])
	some o in _entries_in(f, ["oid"])
	_name(o) in {"jnxChassisTraps", ".1.3.6.1.4.1.2636.4.1", ".1"}
	_on_in(o, ["include"])
}

_chassis_traps if {
	some g in _entries(["snmp", "trap-group"])
	_on_in(g, ["categories", "chassis"])
}

# Junos release at least 12.1X46 (read from the configuration "version" leaf)
_ver_parts := p if {
	m := regex.find_all_string_submatch_n(`^([0-9]+)\.([0-9]+)(X([0-9]+))?`, _str(["version"]), 1)
	count(m) == 1
	p := m[0]
}

_ver_ok if to_number(_ver_parts[1]) > 12

_ver_ok if {
	to_number(_ver_parts[1]) == 12
	to_number(_ver_parts[2]) > 1
}

_ver_ok if {
	to_number(_ver_parts[1]) == 12
	to_number(_ver_parts[2]) == 1
	_ver_parts[4] != ""
	to_number(_ver_parts[4]) >= 46
}

# no-tcp-reset is the word drop-all-tcp or drop-tcp-with-syn-only in display json, an object in the simplified form
_no_tcp_reset_all if _str(["system", "internet-options", "no-tcp-reset"]) == "drop-all-tcp"

_no_tcp_reset_all if _on(["system", "internet-options", "no-tcp-reset", "drop-all-tcp"])

_dos_options if {
	every p in [["system", "no-redirects"], ["system", "no-ping-record-route"], ["system", "no-ping-time-stamp"],
		["system", "internet-options", "no-ipip-path-mtu-discovery"], ["system", "internet-options", "no-source-quench"],
		["system", "internet-options", "tcp-drop-synfin-set"], ["system", "internet-options", "no-ipv6-path-mtu-discovery"]] {
		_on(p)
	}
	_no_tcp_reset_all
	_n(["system", "internet-options", "icmpv4-rate-limit", "packet-rate"]) > 0
	_n(["system", "internet-options", "icmpv6-rate-limit", "packet-rate"]) > 0
}
'''


def _declare(**kv):
    return lambda g: {**g, "declared": {**g.get("declared", {}), **kv}}


def _hosts(c, contents):
    for h in c["system"]["syslog"]["host"]:
        h["contents"] = copy.deepcopy(contents)


def _console(c, contents):
    c["system"]["syslog"]["user"] = [{"name": "*", "contents": copy.deepcopy(contents)}]


def srx_rules():
    pw = lambda leaf, n, what: num_range(f"{PW}.{leaf}", n, None, f"system login password {leaf} must be at least {n} ({what})")
    host_chg = lambda: M([['_host_logs("change-log", "info")']],
                         "an external syslog host must log facility change-log (or any) at severity info or any",
                         [Fx(lambda c: _hosts(c, [{"name": "change-log", "notice": [None]}])),
                          Fx(lambda c: _hosts(c, [{"name": "firewall", "any": [None]}])), D("system.syslog.host")],
                         reads="system.syslog.host[].contents")
    console_chg = lambda what: M([['_console_logs("change-log", "info")', '_host_logs("change-log", "info")',
                                   '_file_logs("change-log", "info")']],
                                 f"{what}: change-log (or any) at info must go to the management console (syslog user * or console), "
                                 "an external syslog host and a local file",
                                 [D("system.syslog.user"), Fx(lambda c: _console(c, [{"name": "change-log", "warning": [None]}])),
                                  D("system.syslog.file")],
                                 reads="system.syslog.user[*]/console, host[], file[] contents")
    any_any = lambda: M([["some h in _syslog_hosts", "_logs_any_any(h)", "some f in _syslog_files", "_logs_any_any(f)"]],
                        'a syslog host and a syslog file must each capture facility "any" severity "any"',
                        [Fx(lambda c: _hosts(c, AUDIT_CONTENTS)),
                         Fx(lambda c: [f.__setitem__("contents", AUDIT_CONTENTS) for f in c["system"]["syslog"]["file"]])],
                        reads="system.syslog.host[]/file[].contents")
    daemon_console = lambda floor, what: M([[f'_console_logs("daemon", "{floor}")']],
                                           f"the management console (syslog user * or console) must show facility daemon at {what}",
                                           [D("system.syslog.user"), Fx(lambda c: _console(c, [{"name": "daemon", "emergency": [None]}]))
                                            ] if floor != "emergency" else [D("system.syslog.user")],
                                           reads="system.syslog.user[*] / console contents")
    aaa_any = lambda: M([['count(array.concat(_entries(["system", "radius-server"]), _entries(["system", "tacplus-server"]))) >= 1']],
                        "at least one RADIUS or TACACS+ server must be configured",
                        [seq(D("system.radius-server"), D("system.tacplus-server"))],
                        reads="system.radius-server[], system.tacplus-server[]")
    r = {
        "JUSX-DM-000001": num_range(f"{SSH}.connection-limit", 1, 10, "system services ssh connection-limit must be 10 or less"),
        "JUSX-DM-000007": spec_declared_gate(
            "triggered_logout_required", "triggered_automated_logout_configured",
            "the organization-defined triggered automated logout requirements are configured"),
        "JUSX-DM-000015": host_chg(), "JUSX-DM-000016": host_chg(), "JUSX-DM-000017": host_chg(),
        "JUSX-DM-000018": host_chg(),
        "JUSX-DM-000019": console_chg("account creation"), "JUSX-DM-000020": console_chg("account modification"),
        "JUSX-DM-000021": console_chg("account disabling"), "JUSX-DM-000022": console_chg("account deletion"),
        "JUSX-DM-000023": logging("change-log", "a syslog destination must record facility change-log (or any) at info"),
        "JUSX-DM-000024": M([['_console_logs("change-log", "info")']],
                            "the management console (syslog user * or console) must show change-log (or any) at info",
                            [D("system.syslog.user"), Fx(lambda c: _console(c, [{"name": "change-log", "warning": [None]}]))],
                            reads="system.syslog.user[*] / console contents"),
        "JUSX-DM-000025": MA(M([["_users_on_defined_classes"]],
                               "every account must use a user-defined login class (user remote may use unauthorized)",
                               [S("system.login.user.remote-auditor.class", "super-user"),
                                Fx(lambda c: c["system"]["login"]["user"][1].pop("class"))],
                               reads="system.login.user[].class, system.login.class[]",
                               pass_cases=[S("system.login.user", [{"name": "lastresort", "uid": 2000, "class": "sec-admin",
                                                                    "authentication": {"encrypted-password": "$6$x"}},
                                                                   {"name": "remote", "uid": 2001, "class": "unauthorized"}])]),
                             "login_classes_appropriate_and_local_accounts_documented",
                             "login class permissions are appropriate and any local account beyond the last-resort account is documented"),
        "JUSX-DM-000029": any_any(),
        "JUSX-DM-000030": M([[f"_n({P(RETRY + '.tries-before-disconnect')}) == 3"]],
                            "system login retry-options tries-before-disconnect must be 3",
                            [S(RETRY + ".tries-before-disconnect", 4), S(RETRY + ".tries-before-disconnect", 2),
                             D(RETRY + ".tries-before-disconnect")], reads=RETRY),
        "JUSX-DM-000032": banner(),
        "JUSX-DM-000039": A("audit_selection_limited_to_issm_roles",
                            "only the ISSM or ISSM-appointed roles can select the audited events"),
        "JUSX-DM-000040": any_any(),
        "JUSX-DM-000041": host_chg(), "JUSX-DM-000042": host_chg(),
        "JUSX-DM-000043": M([['_host_logs("any", "info")']],
                            "an external syslog host must log facility any at severity info or any",
                            [Fx(lambda c: _hosts(c, [{"name": "any", "notice": [None]}])), D("system.syslog.host")],
                            reads="system.syslog.host[].contents"),
        "JUSX-DM-000044": M([["some h in _syslog_hosts", "_logs_any_any(h)"]],
                            "an external syslog host must log facility any severity any",
                            [Fx(lambda c: _hosts(c, AUDIT_CONTENTS)), D("system.syslog.host")], reads="system.syslog.host[].contents"),
        "JUSX-DM-000046": M([["some h in _syslog_hosts", "_logs_any_any(h)"]],
                            "an external syslog host must log facility any severity any",
                            [Fx(lambda c: _hosts(c, AUDIT_CONTENTS)), D("system.syslog.host")], reads="system.syslog.host[].contents"),
        "JUSX-DM-000055": any_any(),
        "JUSX-DM-000056": MA(M([["_every_file_sized"]], "every local syslog file must have an archive size (per file or global archive)",
                               [D("system.syslog.file.messages.archive"),
                                S("system.syslog.file", [{"name": "messages", "contents": [{"name": "any", "any": [None]}],
                                                          "archive": {"size": 1000000}},
                                                         {"name": "other", "contents": [{"name": "any", "any": [None]}]}])],
                               reads="system.syslog.file[].archive.size, system.syslog.archive.size"),
                             "local_log_size_meets_org_requirement", "the archive size is the organization-defined value"),
        "JUSX-DM-000059": daemon_console("critical", "emergency and critical (severity critical or more verbose)"),
        "JUSX-DM-000060": daemon_console("alert", "emergency and alert (severity alert or more verbose)"),
        "JUSX-DM-000061": M([['_file_logs("any", "info")']], "a local syslog file must capture events (facility any at info or more)",
                            [D("system.syslog.file")], reads="system.syslog.file[].contents"),
        "JUSX-DM-000065": eq_str("system.time-zone", ["UTC"], "system time-zone must be set to UTC", "GMT"),
        "JUSX-DM-000077": A("software_install_classes_authorized",
                            "only login classes for roles authorized to install software hold maintenance / request system software add"),
        "JUSX-DM-000084": dict(M([["_lo0_dual_filtered"]], "every lo0 unit must carry existing inet and inet6 input firewall filters",
                                 [Fx(lambda c: [i["unit"][0]["family"].pop("inet6") for i in c["interfaces"]["interface"] if i["name"] == "lo0"])],
                                 reads="interfaces.interface[lo0].unit[].family.inet/inet6.filter.input, firewall filters"),
                               na=[["count(missing_r_jusx_dm_000084) == 0", "_lo0_absent"]],
                               na_expect="the loopback interface is not configured (whole configuration collected)",
                               na_cases=[Fx(lambda c: c["interfaces"].__setitem__("interface", [i for i in c["interfaces"]["interface"] if i["name"] != "lo0"]))]),
        "JUSX-DM-000087": num_range("system.max-configuration-rollbacks", 5, None,
                                    "system max-configuration-rollbacks must be 5 or more"),
        "JUSX-DM-000094": M([["count(_ntp_servers) >= 1"]], "an NTP server must be configured",
                            [D("system.ntp.server"), D("system.ntp")], reads="system.ntp.server[]"),
        "JUSX-DM-000095": aaa_any(), "JUSX-DM-000096": aaa_any(), "JUSX-DM-000097": aaa_any(),
        "JUSX-DM-000098": M([["_aaa_first", 'not "password" in _strs(["system", "authentication-order"])']],
                            "authentication-order must list radius/tacplus (configured) and must not include password",
                            [S("system.authentication-order", ["radius", "password"]), D("system.authentication-order")],
                            reads="system.authentication-order"),
        "JUSX-DM-000099": OR(M([["_chassis_traps"]], "x", [D("snmp.v3.notify-filter")], reads="snmp.v3.notify-filter / trap-group"),
                             A("component_addition_alert_by_other_method", "x"),
                             expect="SNMP notify-filter/trap-group must include chassis traps, or another immediate alert method must be attested",
                             kind="machine"),
        "JUSX-DM-000105": A("device_certificates_dod_pki_issued", "show security pki local-certificate shows only DoD-approved issuers"),
        "JUSX-DM-000106": daemon_console("critical", "emergency and critical (severity critical or more verbose)"),
        "JUSX-DM-000108": A("services_disabled_per_ppsm_cal", "services identified on the PPSM CAL and vulnerability assessments are disabled"),
        "JUSX-DM-000109": M([['not _set(["system", "services", "telnet"])', 'not _set(["system", "services", "ftp"])',
                              '_snmp_no_v1v2', "_ssh_v2_only_or_default"]],
                            "telnet, ftp, SNMPv1/v2c communities and SSHv1 must not be enabled",
                            [S("system.services.telnet", [None]), S("system.services.ftp", [None]),
                             S("snmp.community", [{"name": "public"}]), S(f"{SSH}.protocol-version", ["v1", "v2"])],
                            full=True, reads="system.services.telnet/ftp, snmp.community[], system.services.ssh.protocol-version"),
        "JUSX-DM-000111": M([["_full", 'not _set(["snmp"])'], ["_snmp_v3_sha"]],
                            "with an snmp stanza: SNMPv3 only (no community) with SHA-authenticated USM users",
                            [S("snmp.community", [{"name": "public"}]), D("snmp.v3")], extra_ev=[FULL],
                            green={"collection_status": {"config": "ok"}}, reads="snmp", pass_cases=[D("snmp")]),
        "JUSX-DM-000112": eq_str(f"{SSH}.root-login", ["deny"], "system services ssh root-login must be deny", "allow"),
        "JUSX-DM-000113": M([["_shell_denied"]],
                            'every login class with all/shell permission must deny-commands matching "start shell"',
                            [D("system.login.class.sec-admin.deny-commands"),
                             S("system.login.class.sec-admin.deny-commands", "^rollback")],
                            reads="system.login.class[].permissions, deny-commands"),
        "JUSX-DM-000114": M([[f'_on({P(SSH + ".no-tcp-forwarding")})']], "system services ssh no-tcp-forwarding must be set",
                            [D(f"{SSH}.no-tcp-forwarding")], reads="system.services.ssh.no-tcp-forwarding"),
        "JUSX-DM-000115": OR(M([["count(_local_users) == 1"]], "x",
                               [S("system.login.user.remote-auditor.authentication", {"encrypted-password": "$6$x"})],
                               reads="system.login.user[].authentication"),
                             # the attestation documents accounts beyond the account of last resort: with no local
                             # account there is none to document (2026-12-25; it passed with every user removed)
                             MA(M([["count(_local_users) > 0"]], "x", []), "additional_local_accounts_documented", "x"),
                             expect="exactly one account with an authentication stanza, or at least one and the additional local accounts documented (attested)",
                             kind="machine"),
        "JUSX-DM-000124": M([[f"count(_strs({P(SSH + '.macs')})) > 0"]], "system services ssh macs must be configured",
                            [D(f"{SSH}.macs"), S(f"{SSH}.macs", [])], reads="system.services.ssh.macs"),
        "JUSX-DM-000128": pw("minimum-length", 15, "15-character minimum"),
        "JUSX-DM-000129": eq_str(f"{PW}.change-type", ["character-sets"], "system login password change-type must be character-sets", "set-transitions"),
        "JUSX-DM-000130": pw("minimum-upper-cases", 1, "one uppercase"),
        "JUSX-DM-000131": pw("minimum-lower-cases", 1, "one lowercase"),
        "JUSX-DM-000132": pw("minimum-numerics", 1, "one numeric"),
        "JUSX-DM-000133": pw("minimum-punctuations", 1, "one special character"),
        "JUSX-DM-000136": eq_str(f"{PW}.format", ["sha256", "sha512"], "system login password format must be sha256 or sha512", "sha1"),
        "JUSX-DM-000146": NA_FEATURE(M([["_full", "_snmp_v3_sha256"]],
                            "SNMP must be SNMPv3 with every USM user on authentication-sha256/384/512",
                            [S("snmp.v3.usm.local-engine.user.nms", {"name": "nms", "authentication-sha": {"authentication-key": "x"}}),
                             S("snmp.community", [{"name": "public"}])], extra_ev=[FULL],
                            green={"collection_status": {"config": "ok"}}, reads="snmp.v3.usm.local-engine.user[]"),
                            "SNMP", ["_snmp_absent"], [D("snmp")]),
        "JUSX-DM-000147": AND(ssh_v2(), subset(f"{SSH}.macs", FIPS_MACS, f"ssh macs must be only {', '.join(FIPS_MACS)}", ["hmac-sha1"])),
        "JUSX-DM-000149": NA_FEATURE(M([["_full", "_snmp_v3_aes"]],
                            "SNMP must be SNMPv3 with every USM user on privacy-aes128",
                            [D("snmp.v3.usm.local-engine.user.nms.privacy-aes128"), S("snmp.community", [{"name": "public"}])],
                            extra_ev=[FULL], green={"collection_status": {"config": "ok"}},
                            reads="snmp.v3.usm.local-engine.user[].privacy-*"),
                            "SNMP", ["_snmp_absent"], [D("snmp")]),
        "JUSX-DM-000150": AND(ssh_v2(), subset(f"{SSH}.ciphers", R_SSH_CIPHERS, "ssh ciphers must be AES only", ["3des-cbc"]),
                              subset(f"{SSH}.key-exchange", FIPS_KEX, f"ssh key-exchange must be set to {', '.join(FIPS_KEX)} only",
                                     ["dh-group1-sha1"])),
        "JUSX-DM-000152": MA(M([["_zone_services_ssh_only"]],
                               "host-inbound-traffic system-services in every zone (and zone interface) must be ssh only",
                               [S("security.zones.security-zone.trust.host-inbound-traffic.system-services", [{"name": "ssh"}, {"name": "https"}]),
                                S("security.zones.security-zone.trust.host-inbound-traffic.system-services", [{"name": "all"}])],
                               full=True, reads="security.zones.security-zone[] / functional-zone management host-inbound-traffic system-services"),
                             "system_services_only_in_management_zones",
                             "only zones where management is authorized carry host-inbound-traffic system-services"),
        "JUSX-DM-000156": idle_timeout(10),
        "JUSX-DM-000157": MA(M([[f"_n({P(SSH + '.client-alive-count-max')}) >= 1", f"_n({P(SSH + '.client-alive-interval')}) >= 1"]],
                               "system services ssh client-alive-count-max and client-alive-interval must be set",
                               [D(f"{SSH}.client-alive-count-max"), D(f"{SSH}.client-alive-interval"),
                                S(f"{SSH}.client-alive-interval", 0)], reads="system.services.ssh.client-alive-*"),
                             "ssh_keepalive_values_org_defined", "the keep-alive count and interval are the organization-defined values"),
        "JUSX-DM-000162": M([["_dos_options"]],
                            "system no-redirects, no-ping-record-route, no-ping-time-stamp and internet-options icmpv4/icmpv6-rate-limit, "
                            "no-ipip-path-mtu-discovery, no-source-quench, tcp-drop-synfin-set, no-ipv6-path-mtu-discovery, no-tcp-reset drop-all-tcp",
                            [D("system.no-redirects"), D("system.internet-options.no-tcp-reset"),
                             D("system.internet-options.icmpv6-rate-limit")], reads="system.*, system.internet-options"),
        "JUSX-DM-000163": M([[f"_ssh_limit_ok(_n({P(SSH + '.connection-limit')}))"]],
                            "system services ssh connection-limit must be 4 or declared.ssh_connection_limit (organization-defined)",
                            [S(f"{SSH}.connection-limit", 5), D(f"{SSH}.connection-limit")],
                            reads="system.services.ssh.connection-limit",
                            pass_cases=[seq(S(f"{SSH}.connection-limit", 6), _declare(ssh_connection_limit=6))]),
        "JUSX-DM-000164": M([["input.declared.service_redundancy_required == false"],
                             ["input.declared.service_redundancy_required == true", '_set(["chassis", "cluster"])']],
                            "chassis cluster must be configured when declared.service_redundancy_required is true",
                            [seq(_declare(service_redundancy_required=True), D("chassis.cluster"))],
                            extra_ev=[("declared", "service_redundancy_required")],
                            green={"declared": {"service_redundancy_required": True}},
                            reads="chassis.cluster, declared.service_redundancy_required",
                            pass_cases=[seq(_declare(service_redundancy_required=False), D("chassis.cluster"))]),
        "JUSX-DM-000165": A("log_access_limited_to_isso_issm_sa", "only ISSO, ISSM and SA classes/users can view logs and console alerts"),
        "JUSX-DM-000166": M([["_ver_ok"]], "the Junos release (configuration version) must be 12.1X46 or later",
                            [S("version", "12.1X45-D10"), S("version", "11.4R7"), D("version")], reads="version",
                            pass_cases=[S("version", "12.1X46-D10.2"), S("version", "15.1X49-D200")]),
        "JUSX-DM-000167": M([['not _set(["system", "services", "web-management"])']], "no system services web-management stanza may exist",
                            [S("system.services.web-management", {"https": {"system-generated-certificate": [None]}})],
                            full=True, reads="system.services.web-management"),
    }
    noatt = lambda key: (lambda g: {**g, "attest": {**g.get("attest", {}), key: False}})
    r["JUSX-DM-000099"]["bads"] = [seq(D("snmp.v3.notify-filter"), noatt("component_addition_alert_by_other_method"))]
    r["JUSX-DM-000115"]["bads"] = [seq(S("system.login.user.remote-auditor.authentication", {"encrypted-password": "$6$x"}),
                                       noatt("additional_local_accounts_documented")),
                                   D("system.login.user")]
    return r


def spec_declared_gate(decl, key, what):
    """'If the organization does not have a requirement for X, this is not a finding': declared false passes;
    declared true needs the attestation; no declaration is evidence missing"""
    from gen_juniper_lib import spec
    return spec([[f"input.declared.{decl} == false"], [f"input.declared.{decl} == true", f"input.attest.{key} == true"]],
                [("declared", decl)], f"declared.{decl} false, or input.attest.{key} true ({what})",
                [{"attest": {key: False}}], kind="attestation",
                green={"declared": {decl: True}, "attest": {key: True}},
                pass_cases=[_declare(**{decl: False})])


SRX_EXTRA = r'''
_ssh_v2_only_or_default if not _at(["system", "services", "ssh", "protocol-version"])

_ssh_v2_only_or_default if _ssh_v2_only

_ssh_limit_ok(n) if n == 4

_ssh_limit_ok(n) if {
	is_number(n)
	n >= 1
	n == input.declared.ssh_connection_limit
}
'''


def srx_base():
    b = base_config("fxp0")
    c = b["config"]
    drop_unread(c)
    c["system"]["ntp"] = {"server": [{"name": "192.0.2.31", "prefer": [None]}, {"name": "192.0.2.32"}]}
    c["version"] = "21.2R3-S4"
    c["system"]["authentication-order"] = ["radius"]
    c["system"]["login"]["password"]["change-type"] = "character-sets"
    c["system"]["login"]["class"][0]["deny-commands"] = "(start shell)|^rollback"
    c["system"]["login"]["class"][1]["idle-timeout"] = 5
    c["system"]["max-configuration-rollbacks"] = 49
    c["system"]["services"]["ssh"].update({"no-tcp-forwarding": [None], "client-alive-count-max": 3,
                                           "client-alive-interval": 10, "connection-limit": 4})
    c["system"]["syslog"]["host"] = [{"name": "192.0.2.10", "contents": [{"name": "any", "any": [None]}]},
                                     {"name": "192.0.2.11", "contents": [{"name": "any", "any": [None]}]}]
    c["system"]["syslog"]["file"] = [{"name": "messages", "contents": [{"name": "any", "any": [None]}],
                                      "archive": {"size": 1000000, "files": 10}}]
    c["system"]["syslog"]["user"] = [{"name": "*", "contents": [{"name": "any", "info": [None]},
                                                                {"name": "daemon", "critical": [None]}]}]
    c["system"].update({"no-redirects": [None], "no-ping-record-route": [None], "no-ping-time-stamp": [None],
                        "internet-options": {"icmpv4-rate-limit": {"packet-rate": 50}, "icmpv6-rate-limit": {"packet-rate": 50},
                                             "no-ipip-path-mtu-discovery": [None], "no-source-quench": [None],
                                             "tcp-drop-synfin-set": [None], "no-ipv6-path-mtu-discovery": [None],
                                             "no-tcp-reset": "drop-all-tcp"}})
    c["snmp"]["v3"]["notify-filter"] = [{"name": "device-traps", "oid": [{"name": "jnxChassisTraps", "include": [None]}]}]
    c["chassis"] = {"cluster": {"reth-count": 2}}
    c["interfaces"]["interface"].append({"name": "lo0", "unit": [{"name": 0, "family": {
        "inet": {"filter": {"input": {"filter-name": "protect-mgmt"}}},
        "inet6": {"filter": {"input": {"filter-name": "protect-mgmt-v6"}}}}}]})
    c["firewall"]["family"]["inet6"] = {"filter": [{"name": "protect-mgmt-v6", "term": [
        {"name": "default", "then": {"discard": [None]}}]}]}
    c["security"] = {"zones": {"security-zone": [{"name": "trust", "host-inbound-traffic": {"system-services": [{"name": "ssh"}]},
                                                  "interfaces": [{"name": "ge-0/0/1.0"}]}]}}
    return b


def srx_probes():
    return [
        ("JUSX-DM-000162", S("system.internet-options.no-tcp-reset", {"drop-all-tcp": [None]}), "Not_a_Finding"),    # simplified form
        ("JUSX-DM-000162", S("system.internet-options.no-tcp-reset", "drop-tcp-with-syn-only"), "Open"),
        ("JUSX-DM-000146", S("snmp", {"community": ["public"]}), "Open"),        # wrongly typed: not "SNMP absent"
        ("JUSX-DM-000149", S("snmp", {"v3": {"usm": {"local-engine": {"user": {"name": "nms"}}}}}), "Open"),
        ("JUSX-DM-000001", S(f"{SSH}.connection-limit", 11), "Open"),
        ("JUSX-DM-000059", Fx(lambda c: _console(c, [{"name": "daemon", "error": [None]}])), "Not_a_Finding"),
        ("JUSX-DM-000060", Fx(lambda c: _console(c, [{"name": "daemon", "emergency": [None]}])), "Open"),
        ("JUSX-DM-000019", seq(D("system.syslog.user"), S("system.syslog.console", {"contents": [{"name": "change-log", "info": [None]}]})), "Not_a_Finding"),
        ("JUSX-DM-000084", lambda g: {**g, "collection_status": {"config": "partial"}, "config": {**g["config"], "interfaces": {"interface": []}}}, "Open"),
        ("JUSX-DM-000111", D("snmp"), "Not_a_Finding"),
        ("JUSX-DM-000111", seq(D("snmp"), lambda g: {**g, "collection_status": {}}), "Open"),
        ("JUSX-DM-000113", S("system.login.class.auditor.permissions", ["shell"]), "Open"),
        # a wrongly typed zone list or service list must not read as "no services"
        ("JUSX-DM-000152", S("security.zones.security-zone", {"name": "trust", "host-inbound-traffic": {"system-services": [{"name": "all"}]}}), "Open"),
        ("JUSX-DM-000152", S("security.zones.security-zone.trust.host-inbound-traffic.system-services", {"name": "https"}), "Open"),
        ("JUSX-DM-000152", S("security.zones.security-zone.trust.interfaces", [{"name": "ge-0/0/1.0", "host-inbound-traffic": {"system-services": [{"name": "http"}]}}]), "Open"),
        ("JUSX-DM-000164", lambda g: {**g, "declared": {"service_redundancy_required": "no"}}, "Open"),
        ("JUSX-DM-000166", S("version", "12.1R1"), "Open"),
        ("JUSX-DM-000007", lambda g: {**g, "declared": {}}, "Open"),
    ]


PLATFORMS["juniper_srx_sg_ndm"] = {"pkg": "juniper_srx_sg_ndm", "platform": "Juniper SRX Services Gateway (NDM)",
                                   "domains": "[network]", "helpers": EXTRA_HELPERS + SRX_HELPERS + SRX_EXTRA,
                                   "rules": srx_rules(), "base": srx_base(), "probes": srx_probes(),
                                   # these pass through a named attestation alternative DISA allows, so an empty config may pass
                                   "partial_exempt": ["JUSX-DM-000099", "JUSX-DM-000115"],
                                   "header": ["SRX NDM declared facts: triggered_logout_required (bool), ssh_connection_limit (number),",
                                              "service_redundancy_required (bool), management_interfaces"]}
