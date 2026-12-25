"""Microsoft IIS 10.0 Server (V3R8) and Site (V2R17) STIG logic tables for gen_windows_services.py.

Every entry was written against the rule's own check text in catalogs/ms_iis_10_0_{server,site}.json.
"""
import copy
import json

from gen_windows_services import R, attest, or_attest, with_attest, setv, mutate, U
from evidence_guard import P

COMMON_CONTRACT = """
  input.iis.features             : installed Windows features (ansible.windows.win_feature_info / Get-WindowsFeature
                                   | ? Installed).Name, e.g. "Web-Server", "Web-Asp-Net45", "Web-DAV-Publishing",
                                   "Web-Dir-Browsing", "Print-Services", "Print-Internet"
  input.iis.roles                : explicit facts the Not Applicable clauses read (bool each): wsus, exchange_only,
                                   sharepoint, oos, scep_ndes, ado, splunk, public_facing, public_requires_auth,
                                   ssl_offloaded (TLS terminated at a load balancer/proxy), behind_proxy,
                                   hsts_at_proxy, hosts_application, approved_proxy, smtp_relay, ocsp_crl_only,
                                   system_to_system_only, external_auth_cert_handling, web_farm_state_server,
                                   sso_client_certs_not_processed_locally (SSO: client certificates not processed on IIS),
                                   uses_cgi
  input.registry[<key>][<value>] : ansible.windows.win_reg_stat values as in the Windows STIG modules; an absent key is
                                   collected as {} (an absent key is never assumed)
  input.collection_status.<query>: "ok" when a list query ran to completion
  input.attest.<key>             : organizational attestations (see each rule)
"""

SERVER_CONTRACT = """
IIS 10.0 Server input contract (one evaluation per server; WebAdministration / IISAdministration PowerShell via
ansible.windows.win_powershell, community.windows.win_iis_* where they apply):""" + COMMON_CONTRACT + """
  input.iis.server.log           : system.applicationHost/sites siteDefaults/logFile: {log_target_w3c ("File, ETW"),
                                   log_format ("W3C"), log_ext_file_flags ("Date, Time, ..., UserAgent, UserName, Referer"),
                                   custom_fields [{source_type ("RequestHeader"|"ResponseHeader"|...), source_name}],
                                   period ("Daily"|"Hourly"|"Weekly"|"Monthly"|"MaxSize")}
  input.iis.server.mime_map      : system.webServer/staticContent mimeMap -> [{file_extension, mime_type}]
  input.iis.server.proxy         : Application Request Routing {installed (bool), enabled (bool, system.webServer/proxy enabled)}
  input.iis.server.session_state : system.web/sessionState {cookieless, timeout ("00:20:00")}
  input.iis.server.machine_key   : system.web/machineKey {validation, decryption}
  input.iis.server.directory_browse_enabled : system.webServer/directoryBrowse enabled
  input.iis.server.http_errors_mode : system.webServer/httpErrors errorMode ("DetailedLocalOnly"|"Custom"|"Detailed")
  input.iis.server.asp_keep_session_id_secure : system.webServer/asp session keepSessionIdSecure
  input.iis.server.isapi_cgi     : system.webServer/security/isapiCgiRestriction {not_listed_isapis_allowed, not_listed_cgis_allowed}
  input.iis.server.authorization_rules : system.web/authorization rules -> [{access_type ("Allow"|"Deny"), users, roles, verbs}]
  input.iis.server.site_defaults : system.applicationHost/sites siteDefaults {max_connections, hsts {enabled,
                                   include_sub_domains, max_age, redirect_http_to_https}}
  input.iis.server.hsts_supported: bool, the Windows Server version supports native HSTS
  input.iis.server.custom_headers: system.webServer/httpProtocol customHeaders names
  input.iis.wmsvc                : Web Management Service {installed, remote_enabled, ip_restrictions [{address, allowed}],
                                   deny_unlisted (bool, access for unspecified clients is Deny)}
  input.iis.files.sample_content : files found under inetpub\\iissamples, inetpub\\scripts, inetpub\\AdminScripts and the
                                   Program Files (x86)\\Common Files\\System\\msadc folders (paths)
  input.iis.files.java_files     : .java / .jpp files found on the system (paths)
  input.iis.files.printers_dir_exists : %windir%\\web\\printers exists
  input.iis.files.inetpub_acl / input.iis.files.inetmgr_acl : Get-Acl .Access -> [{identity, access_type, rights}]
  input.iis.installed_programs   : Programs and Features display names
  input.iis.designations         : web_manager_groups, inetmgr_readers (documented users), approved_programs
                                   (ISSO-signed additional software)
"""

SITE_CONTRACT = """
IIS 10.0 Site input contract (one evaluation per server, covering every site it hosts; WebAdministration via
ansible.windows.win_powershell, community.windows.win_iis_website / win_iis_webapppool):""" + COMMON_CONTRACT + """
  input.iis.sites                : every site -> [{name, physical_path, app_pool, bindings [{protocol, ip, port, host}],
                                   ssl_flags ("Ssl, SslNegotiateCert, SslRequireCert, Ssl128"), session_state {cookieless,
                                   mode, timeout, compression_enabled}, log {as the server}, mime_map, handlers [{name, path}],
                                   request_filtering {max_url, max_query_string, max_allowed_content_length,
                                   max_allowed_content_length_explicit (bool, set at the site), allow_high_bit_characters,
                                   allow_double_escaping, allow_unlisted, file_extensions [{extension, allowed}]},
                                   directory_browse_enabled, http_errors_mode, compilation_debug,
                                   asp_keep_session_id_secure, http_cookies_require_ssl, anonymous_auth {enabled, user_name},
                                   log_dir_acl [{identity, access_type, rights}]}
                                   An empty or absent site list is Open (DISA checks every hosted site).
  input.iis.app_pools            : every application pool -> [{name, idle_timeout ("00:20:00"), request_limit,
                                   recycling_conditions [..], recycling_log_events [..], rapid_fail_enabled,
                                   rapid_fail_interval ("00:05:00")}]
  input.iis.system_drive         : the OS drive ("C:")
  input.local_groups[<group>]    : Get-LocalGroupMember names for the privileged groups IIST-SI-000221 lists, every one of
                                   them, "Certificate Service DCOM Access" (any name that starts with "Certificate
                                   Service") included; [] for a group without members, or one the server does not have
  input.iis.designations         : script_blacklist (ISSO-approved denied extensions, ".exe"), web_admin_groups
"""

TLS = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\"
HTTPP = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters"

LOG = {"log_target_w3c": "File, ETW", "log_format": "W3C",
       "log_ext_file_flags": "Date, Time, ClientIP, UserName, SiteName, ServerIP, Method, UriStem, UriQuery, HttpStatus, "
                             "Win32Status, ServerPort, UserAgent, HttpSubStatus, Referer",
       "custom_fields": [{"source_type": "RequestHeader", "source_name": "Connection"},
                         {"source_type": "RequestHeader", "source_name": "Warning"},
                         {"source_type": "RequestHeader", "source_name": "Authorization"},
                         {"source_type": "ResponseHeader", "source_name": "Content-Type"}],
       "period": "Daily"}
ROLES = {k: False for k in ("wsus", "exchange_only", "sharepoint", "oos", "scep_ndes", "ado", "splunk", "public_facing",
                            "public_requires_auth", "ssl_offloaded", "behind_proxy", "hsts_at_proxy", "approved_proxy",
                            "smtp_relay", "ocsp_crl_only", "system_to_system_only", "external_auth_cert_handling",
                            "web_farm_state_server")}
ROLES.update(hosts_application=True, uses_cgi=True)
FEATURES = ["Web-Server", "Web-WebServer", "Web-Asp-Net45", "Web-Net-Ext45", "Web-Dir-Browsing", "Web-Http-Logging",
            "Web-Mgmt-Service"]

COMMON_HELPERS = r'''
# ── IIS helpers ────────────────────────────────────────────────────────────────────────────────
_feature(n) if n in {f | some f in input.iis.features}

_features_collected if {
	is_array(input.iis.features)
	count(input.iis.features) > 0
	every f in input.iis.features { is_string(f) }
}

_aspnet_absent if {
	_features_collected
	not _feature("Web-Asp-Net45")
	not _feature("Web-Asp-Net")
}

_role(r) if input.iis.roles[r] == true

# W3C logging with both a log file and ETW events
_log_both(l) if {
	t := _csv(l.log_target_w3c)
	"File" in t
	"ETW" in t
}

_has_custom(l, st, sn) if {
	some c in l.custom_fields
	lower(c.source_type) == lower(st)
	lower(c.source_name) == lower(sn)
}

_log_outcome_ok(l) if {
	l.log_format == "W3C"
	_has_custom(l, "RequestHeader", "Connection")
	_has_custom(l, "RequestHeader", "Warning")
}

_log_identity_ok(l) if {
	l.log_format == "W3C"
	every f in {"UserAgent", "UserName", "Referer"} {
		f in _csv(l.log_ext_file_flags)
	}
	_has_custom(l, "RequestHeader", "Authorization")
	_has_custom(l, "ResponseHeader", "Content-Type")
}

_shell_ext := {".exe", ".dll", ".com", ".bat", ".csh"}

_mime_ok(m) if {
	is_array(m)
	count([e | some e in m; lower(e.file_extension) in _shell_ext]) == 0
}

_error_mode_ok(m) if m in {"DetailedLocalOnly", "Custom"}

# a rollover schedule: Hourly, Daily, Weekly or Monthly ("Do not create new log files" is not a schedule)
_rollover(l) if l.period in {"Hourly", "Daily", "Weekly", "Monthly"}

_session_minutes_ok(t) if {
	m := _timespan_min(t)
	m > 0
	m <= 15
}

_read_rights := {"Read", "ReadAndExecute", "ReadData", "ListDirectory", "ReadAttributes", "ReadExtendedAttributes",
	"ReadPermissions", "Synchronize", "ExecuteFile", "Traverse", "-1610612736", "-2147483648"}

_rights_read(a) if {
	every r in _rights(a.rights) {
		r in _read_rights
	}
}
'''


# ════════════════════════════════════ SERVER ════════════════════════════════════════════════════
def _ace(i, r, t="Allow"):
    return {"identity": i, "access_type": t, "rights": r}


SERVER_GREEN = {
    # no system_info: the report names the host from it, but no rule reads it, so it is not evidence
    "iis": {
        "features": FEATURES, "roles": ROLES,
        "server": {
            "log": LOG, "mime_map": [{"file_extension": ".html", "mime_type": "text/html"}],
            # ARR not installed: no proxy enabled flag to read (IIST-SV-000119 reads it only when installed)
            "proxy": {"installed": False},
            "session_state": {"cookieless": "UseCookies", "timeout": "00:15:00"},
            "machine_key": {"validation": "HMACSHA256", "decryption": "Auto"},
            "directory_browse_enabled": False, "http_errors_mode": "DetailedLocalOnly",
            "asp_keep_session_id_secure": True,
            "isapi_cgi": {"not_listed_isapis_allowed": False, "not_listed_cgis_allowed": False},
            "authorization_rules": [{"access_type": "Allow", "users": "*", "roles": "", "verbs": ""},
                                    {"access_type": "Deny", "users": "?", "roles": "", "verbs": ""}],
            "site_defaults": {"max_connections": 4294967295,
                              "hsts": {"enabled": True, "include_sub_domains": True, "max_age": 31536000, "redirect_http_to_https": True}},
            "hsts_supported": True, "custom_headers": [],
        },
        "wmsvc": {"installed": True, "remote_enabled": True, "deny_unlisted": True,
                  "ip_restrictions": [{"address": "192.0.2.0/24", "allowed": True}]},
        "files": {
            "sample_content": [], "java_files": [], "printers_dir_exists": False,
            "inetpub_acl": [_ace("NT AUTHORITY\\SYSTEM", "FullControl"), _ace("BUILTIN\\Administrators", "FullControl"),
                            _ace("NT SERVICE\\TrustedInstaller", "FullControl"),
                            _ace("APPLICATION PACKAGE AUTHORITY\\ALL APPLICATION PACKAGES", "ReadAndExecute, Synchronize"),
                            _ace("APPLICATION PACKAGE AUTHORITY\\ALL RESTRICTED APPLICATION PACKAGES", "ReadAndExecute, Synchronize"),
                            _ace("BUILTIN\\Users", "ReadAndExecute, Synchronize"), _ace("CREATOR OWNER", "268435456")],
            "inetmgr_acl": [_ace("NT SERVICE\\TrustedInstaller", "FullControl"), _ace("BUILTIN\\Administrators", "ReadAndExecute, Synchronize"),
                            _ace("NT AUTHORITY\\SYSTEM", "ReadAndExecute, Synchronize"), _ace("BUILTIN\\Users", "ReadAndExecute, Synchronize"),
                            _ace("APPLICATION PACKAGE AUTHORITY\\ALL APPLICATION PACKAGES", "ReadAndExecute, Synchronize"),
                            _ace("APPLICATION PACKAGE AUTHORITY\\ALL RESTRICTED APPLICATION PACKAGES", "ReadAndExecute, Synchronize"),
                            _ace("EXAMPLE\\Web Managers", "FullControl")],
        },
        "installed_programs": ["Microsoft .NET Framework 4.8", "Administration Pack for IIS"],
        "designations": {"web_manager_groups": ["Web Managers"], "inetmgr_readers": [], "approved_programs": []},
    },
    "registry": {
        HTTPP: {"URIEnableCache": 1, "UriMaxUriBytes": 262144, "UriScavengerPeriod": 120, "DisableRequestSmuggling": 1},
        TLS + "TLS 1.2\\Server": {"DisabledByDefault": 0, "Enabled": 1},
        TLS + "TLS 1.0\\Server": {"DisabledByDefault": 1, "Enabled": 0},
        TLS + "TLS 1.1\\Server": {"DisabledByDefault": 1, "Enabled": 0},
        TLS + "SSL 3.0\\Server": {"DisabledByDefault": 1, "Enabled": 0},
    },
    "collection_status": {"sample_content": "ok", "java_files": "ok", "installed_programs": "ok"},
}

SERVER_HELPERS = COMMON_HELPERS + r'''
_reg(k, n) := input.registry[k][n]

_tls_on(p) if {
	_num(_reg(concat("", [`''' + TLS + r'''`, p, `\Server`]), "DisabledByDefault")) == 0
	_num(_reg(concat("", [`''' + TLS + r'''`, p, `\Server`]), "Enabled")) == 1
}

_tls_off(p) if {
	_num(_reg(concat("", [`''' + TLS + r'''`, p, `\Server`]), "DisabledByDefault")) == 1
	_num(_reg(concat("", [`''' + TLS + r'''`, p, `\Server`]), "Enabled")) == 0
}

# SSL 3.0: an absent key (collected as {}) is not a finding; a present key must hold the disabling values
_ssl3_ok if {
	k := input.registry[`''' + TLS + r'''SSL 3.0\Server`]
	is_object(k)
	count(k) == 0
}

_ssl3_ok if _tls_off("SSL 3.0")

_full_inetpub := {"system", "administrators", "trustedinstaller", "creator owner"}

_read_inetpub := {"all application packages", "all restricted application packages", "users"}

_inetpub_ok(a) if a.access_type == "Deny"

_inetpub_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) in _full_inetpub
}

_inetpub_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) in _read_inetpub
	_rights_read(a)
}

_inetmgr_full := {"trustedinstaller", "creator owner"} | {lower(g) | some g in input.iis.designations.web_manager_groups}

_inetmgr_read := {"administrators", "all application packages", "all restricted application packages", "system", "users"} | {_short(u) | some u in input.iis.designations.inetmgr_readers}

_inetmgr_ok(a) if a.access_type == "Deny"

_inetmgr_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) in _inetmgr_full
}

_inetmgr_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) in _inetmgr_read
	_rights_read(a)
}

_allowed_program_prefixes := ["Administration Pack for IIS", "IIS Search Engine Optimization Toolkit", "Microsoft .NET Framework",
	"Microsoft Web Platform Installer", "Virtual Machine Additions"]

_program_ok(p) if {
	some pre in _allowed_program_prefixes
	startswith(p, pre)
}

_program_ok(p) if p in {a | some a in input.iis.designations.approved_programs}

_auth_rules_ok(rs) if {
	is_array(rs)
	count(rs) == 2
	some a in rs
	a.access_type == "Allow"
	a.users == "*"
	some d in rs
	d.access_type == "Deny"
	d.users == "?"
}
'''

S = "iis.server"
NA_WSUS = dict(na=[["_role(\"wsus\")"]], na_patch={"iis": {"roles": {"wsus": True}}}, na_expect="the server hosts WSUS")
NA_ASP = dict(na=[["_aspnet_absent"], ['_role("system_to_system_only")']],
              na_patch={"iis": {"features": ["Web-Server", "Web-WebServer"]}},
              na_expect="ASP.NET is not installed, or the server is used only for restricted system-to-system maintenance")


def sv(path, value):
    return lambda g: setv(g, path, value)


SERVER = {
    "IIST-SV-000103": R([["_log_both(input.iis.server.log)"]], ["iis.server.log"], sv("iis.server.log.log_target_w3c", "File"),
                        '"Both log file and ETW event" must be selected', **NA_WSUS),
    "IIST-SV-000110": R([["_log_outcome_ok(input.iis.server.log)"]], ["iis.server.log"],
                        sv("iis.server.log.custom_fields", LOG["custom_fields"][2:]),
                        'W3C format with custom fields Request Header Connection and Warning', **NA_WSUS),
    "IIST-SV-000111": R([["_log_identity_ok(input.iis.server.log)"]], ["iis.server.log"],
                        sv("iis.server.log.log_ext_file_flags", "Date, Time, UserName"),
                        'W3C format with User Agent, User Name, Referrer and custom fields Request Header Authorization, Response Header Content-Type',
                        **NA_WSUS),
    "IIST-SV-000116": attest("iis_logs_backed_up_separately", "every web server and site log path is in the system backup, on another system or separate media"),
    "IIST-SV-000117": attest("app_user_management_outside_iis", "hosted application user management is done outside IIS, with supporting documentation",
                             na=[['input.iis.roles.hosts_application == false']], na_patch={"iis": {"roles": {"hosts_application": False}}},
                             na_expect="the server hosts no application"),
    "IIST-SV-000118": attest("only_required_programs_installed", "no program other than those required for IIS web services (or ISSO-documented) is installed"),
    "IIST-SV-000119": R([["input.iis.server.proxy.installed == false"], ["input.iis.server.proxy.installed == true", "input.iis.server.proxy.enabled == false"]],
                        ["iis.server.proxy.installed"], {"iis": {"server": {"proxy": {"installed": True, "enabled": True}}}},
                        'Application Request Routing "Enable proxy" must not be selected',
                        na=[['_role("approved_proxy")']], na_patch={"iis": {"roles": {"approved_proxy": True}}},
                        na_expect="the server is approved to be a proxy server"),
    "IIST-SV-000120": with_attest(R([["is_array(input.iis.files.sample_content)", 'input.collection_status.sample_content == "ok"',
                                      "count(input.iis.files.sample_content) == 0"]],
                                    ["iis.files.sample_content", "collection_status.sample_content"],
                                    {"iis": {"files": {"sample_content": ["C:\\inetpub\\iissamples\\default.asp"]}}},
                                    "no sample code under the known IIS sample folders"),
                                  "no_sample_code_in_inetpub_msadc", "inetpub and the msadc folders hold no executable sample code, example application or tutorial not used by a production site"),
    "IIST-SV-000121": attest("no_accounts_from_uninstalled_features", "no local account created by an uninstalled or unused feature remains"),
    "IIST-SV-000123": attest("unneeded_features_removed_reviewed", "IIS and OS features, utilities, plug-ins and modules are reviewed and only those necessary remain"),
    "IIST-SV-000124": R([["_mime_ok(input.iis.server.mime_map)"]], ["iis.server.mime_map"],
                        sv("iis.server.mime_map", [{"file_extension": ".exe", "mime_type": "application/octet-stream"}]),
                        "no MIME map for .exe, .dll, .com, .bat or .csh", **NA_WSUS),
    "IIST-SV-000125": R([["_features_collected", 'not _feature("Web-DAV-Publishing")']], ["iis.features"],
                        sv("iis.features", FEATURES + ["Web-DAV-Publishing"]), "WebDAV Publishing must not be installed"),
    "IIST-SV-000130": R([["is_array(input.iis.files.java_files)", 'input.collection_status.java_files == "ok"', "count(input.iis.files.java_files) == 0"]],
                        ["iis.files.java_files", "collection_status.java_files"], {"iis": {"files": {"java_files": ["D:\\app\\Main.java"]}}},
                        "no .java or .jpp file on the system"),
    "IIST-SV-000131": attest("privileged_and_shell_access_documented", "every privileged account and every non-administrator shell / OS function access is mission essential and documented",
                             na=[['_role("exchange_only")']], na_patch={"iis": {"roles": {"exchange_only": True}}},
                             na_expect="IIS supports only Microsoft Exchange"),
    "IIST-SV-000132": attest("app_management_separated", "application management is separated from web server management functions and authentication",
                             na=[['input.iis.roles.hosts_application == false'], ['_role("exchange_only")']],
                             na_patch={"iis": {"roles": {"hosts_application": False}}}, na_expect="no hosted application, or Exchange"),
    "IIST-SV-000134": R([['input.iis.server.session_state.cookieless == "UseCookies"']], ["iis.server.session_state.cookieless"],
                        sv("iis.server.session_state.cookieless", "UseUri"), 'sessionState cookieless must be "UseCookies"', **NA_ASP),
    "IIST-SV-000135": R([['input.iis.server.session_state.cookieless == "UseCookies"', "_session_minutes_ok(input.iis.server.session_state.timeout)"]],
                        ["iis.server.session_state.cookieless", "iis.server.session_state.timeout"],
                        sv("iis.server.session_state.timeout", "00:20:00"),
                        'sessionState cookieless "UseCookies" and Time-out 15 minutes or less', **NA_ASP),
    "IIST-SV-000136": attest("iis_disaster_recovery_documented", "documented, tested disaster recovery / rollback methods exist for the web server"),
    "IIST-SV-000137": R([['input.iis.server.machine_key.validation in {"HMACSHA256", "HMACSHA384", "HMACSHA512"}',
                          'input.iis.server.machine_key.decryption == "Auto"']], ["iis.server.machine_key.validation", "iis.server.machine_key.decryption"],
                        sv("iis.server.machine_key.validation", "SHA1"), 'Machine Key validation HMACSHA256 or stronger and encryption "Auto"',
                        na=[["_aspnet_absent"], ['_role("exchange_only")']], na_patch={"iis": {"features": ["Web-Server"]}},
                        na_expect="ASP.NET/.NET is not installed, or the server hosts Exchange"),
    "IIST-SV-000138": R([["input.iis.server.directory_browse_enabled == false"]], ["iis.server.directory_browse_enabled"],
                        sv("iis.server.directory_browse_enabled", True), "Directory Browsing must be disabled"),
    "IIST-SV-000140": R([["_error_mode_ok(input.iis.server.http_errors_mode)"]], ["iis.server.http_errors_mode"],
                        sv("iis.server.http_errors_mode", "Detailed"),
                        'Error Pages must be "Detailed errors for local requests and custom error pages for remote requests" or "Custom error pages"', **NA_WSUS),
    "IIST-SV-000142": with_attest(R([["input.iis.wmsvc.deny_unlisted == true", "count(input.iis.wmsvc.ip_restrictions) > 0"]],
                                    ["iis.wmsvc.ip_restrictions", "iis.wmsvc.deny_unlisted"],
                                    sv("iis.wmsvc.ip_restrictions", []),
                                    "Management Service IP Address Restrictions must be configured and deny unlisted clients",
                                    na=[["input.iis.wmsvc.installed == false"], ["input.iis.wmsvc.remote_enabled == false"]],
                                    na_patch={"iis": {"wmsvc": {"remote_enabled": False}}},
                                    na_expect="the Web Management Service is not installed or remote connections are not enabled"),
                                  "wmsvc_allowed_ranges_secure", "every Allow range is a known, secure range"),
    "IIST-SV-000143": attest("site_shutdown_procedure_documented", "documented procedures stop a site, all sites, or the server in the event of an attack"),
    "IIST-SV-000144": R([["count(input.iis.files.inetpub_acl) > 0", "every a in input.iis.files.inetpub_acl {\n\t\t_inetpub_ok(a)\n\t}"]],
                        ["iis.files.inetpub_acl"], lambda g: mutate(g, "iis.files.inetpub_acl", lambda l: l + [_ace("BUILTIN\\Users", "Modify, Synchronize")]),
                        "inetpub permissions must be no less restrictive than SYSTEM/Administrators/TrustedInstaller Full, application packages and Users read and execute, CREATOR OWNER Full"),
    "IIST-SV-000145": or_attest(R([["_rollover(input.iis.server.log)"]], ["iis.server.log.period"],
                                  {"iis": {"server": {"log": {"period": "MaxSize"}}}, "attest": {"iis_log_path_capacity_sufficient": False}},
                                  "log files roll over on a schedule (Hourly, Daily, Weekly or Monthly)"),
                                "iis_log_path_capacity_sufficient", "the log path device has sufficient space to maintain all log files"),
    "IIST-SV-000147": R([["count(input.iis.files.inetmgr_acl) > 0", "every a in input.iis.files.inetmgr_acl {\n\t\t_inetmgr_ok(a)\n\t}"]],
                        ["iis.files.inetmgr_acl", "iis.designations.web_manager_groups", "iis.designations.inetmgr_readers"],
                        lambda g: mutate(g, "iis.files.inetmgr_acl", lambda l: l + [_ace("BUILTIN\\Administrators", "FullControl")]),
                        "InetMgr.exe: Full control only TrustedInstaller, Web Managers and CREATOR OWNER; read/execute only non-web-manager "
                        "Administrators, application packages, SYSTEM, Users and documented users"),
    "IIST-SV-000148": R([["is_array(input.iis.installed_programs)", 'input.collection_status.installed_programs == "ok"',
                          "every p in input.iis.installed_programs {\n\t\t_program_ok(p)\n\t}"]],
                        ["iis.installed_programs", "iis.designations.approved_programs", "collection_status.installed_programs"],
                        lambda g: mutate(g, "iis.installed_programs", lambda l: l + ["Example Media Server"]),
                        "only the programs the check lists, or ISSO-signed additional software, may be installed"),
    "IIST-SV-000149": R([["input.iis.files.printers_dir_exists == false", '_features_collected', 'not _feature("Print-Internet")']],
                        ["iis.files.printers_dir_exists", "iis.features"], {"iis": {"files": {"printers_dir_exists": True}}},
                        "%windir%\\web\\printers must not exist and Internet Printing must not be enabled",
                        na=[["_features_collected", 'not _feature("Print-Services")', 'not _feature("Print-Internet")']],
                        na_patch={"iis": {"features": FEATURES}},
                        na_expect="the Print Services and Internet Printing roles are not installed",
                        base={"iis": {"features": FEATURES + ["Print-Services"]}}),
    "IIST-SV-000151": R([[f'_num(_reg(`{HTTPP}`, "{v}")) >= 0' for v in ("URIEnableCache", "UriMaxUriBytes", "UriScavengerPeriod")]],
                        [("registry", HTTPP)], {"registry": {HTTPP: {"UriMaxUriBytes": None}}},
                        "URIEnableCache, UriMaxUriBytes and UriScavengerPeriod must be explicitly configured (REG_DWORD) under HTTP\\Parameters",
                        na=[["input.iis.roles.hosts_application == false"]], na_patch={"iis": {"roles": {"hosts_application": False}}},
                        na_expect="the server hosts no application"),
    "IIST-SV-000152": R([["input.iis.server.asp_keep_session_id_secure == true"]], ["iis.server.asp_keep_session_id_secure"],
                        sv("iis.server.asp_keep_session_id_secure", False), "system.webServer/asp session keepSessionIdSecure must be True"),
    "IIST-SV-000153": R([['_tls_on("TLS 1.2")', '_tls_off("TLS 1.0")', '_tls_off("TLS 1.1")', "_ssl3_ok"]],
                        [("registry", TLS + "TLS 1.2\\Server"), ("registry", TLS + "TLS 1.0\\Server"), ("registry", TLS + "TLS 1.1\\Server"),
                         ("registry", TLS + "SSL 3.0\\Server")],
                        {"registry": {TLS + "TLS 1.0\\Server": {"DisabledByDefault": 0, "Enabled": 1}}},
                        "SCHANNEL TLS 1.2 Server DisabledByDefault 0 / Enabled 1; TLS 1.0 and 1.1 Server DisabledByDefault 1 / Enabled 0; "
                        "SSL 3.0 Server absent or DisabledByDefault 1 / Enabled 0"),
    "IIST-SV-000154": with_attest(R([['_tls_on("TLS 1.2")', '_tls_off("TLS 1.0")', '_tls_off("TLS 1.1")']],
                                    [("registry", TLS + "TLS 1.2\\Server"), ("registry", TLS + "TLS 1.0\\Server"), ("registry", TLS + "TLS 1.1\\Server")],
                                    {"registry": {TLS + "TLS 1.1\\Server": {"DisabledByDefault": 0, "Enabled": 1}}},
                                    "only TLS 1.2 or higher is enabled"),
                                  "no_non_fips_algorithms", "the documentation and deployed configuration enable no non-FIPS-approved algorithm"),
    "IIST-SV-000156": attest("iis_account_default_passwords_changed", "every local account used by IIS has its default password changed"),
    "IIST-SV-000158": R([["input.iis.server.isapi_cgi.not_listed_isapis_allowed == false", "input.iis.server.isapi_cgi.not_listed_cgis_allowed == false"]],
                        ["iis.server.isapi_cgi.not_listed_isapis_allowed", "iis.server.isapi_cgi.not_listed_cgis_allowed"],
                        sv("iis.server.isapi_cgi.not_listed_cgis_allowed", True),
                        '"Allow unspecified CGI modules" and "Allow unspecified ISAPI modules" must not be checked'),
    "IIST-SV-000159": R([["_auth_rules_ok(input.iis.server.authorization_rules)"]], ["iis.server.authorization_rules"],
                        lambda g: mutate(g, "iis.server.authorization_rules", lambda l: l + [{"access_type": "Allow", "users": "?", "roles": "", "verbs": ""}]),
                        '.NET Authorization Rules must be exactly "All Users" Allow and "Anonymous Users" Deny',
                        na=[["_aspnet_absent"], ['_role("sharepoint")'], ['_role("wsus")'], ['_role("exchange_only")'],
                            ['_role("public_facing")'], ['_role("behind_proxy")']],
                        na_patch={"iis": {"roles": {"public_facing": True}}},
                        na_expect="ASP.NET not installed, or SharePoint, WSUS, Exchange, public facing, or behind a load balancer / proxy"),
    "IIST-SV-000200": R([["_num(input.iis.server.site_defaults.max_connections) > 0"]], ["iis.server.site_defaults.max_connections"],
                        sv("iis.server.site_defaults.max_connections", 0), "siteDefaults limits maxConnections must be greater than zero"),
    "IIST-SV-000205": R([["h := input.iis.server.site_defaults.hsts", "h.enabled == true", "h.include_sub_domains == true",
                          "_num(h.max_age) > 0", "h.redirect_http_to_https == true"],
                         ["input.iis.server.hsts_supported == false"]],
                        ["iis.server.hsts_supported"], sv("iis.server.site_defaults.hsts.include_sub_domains", False),
                        "siteDefaults HSTS enabled, includeSubDomains, max-age > 0 and redirectHttpToHttps all True (or the OS does not support HSTS)",
                        na=[['_role("wsus")'], ['_role("ocsp_crl_only")'], ['_role("hsts_at_proxy")']],
                        na_patch={"iis": {"roles": {"hsts_at_proxy": True}}},
                        na_expect="WSUS, OCSP/CRL only, or HSTS handled at the load balancer / proxy"),
    "IIST-SV-000160": attest("smtp_relay_tls_and_ip_restricted", "the SMTP relay uses TLS and allows only a specific IP address from the relay's network",
                             na=[["input.iis.roles.smtp_relay == false"]], na_patch={"iis": {"roles": {"smtp_relay": False}}},
                             na_expect="the server runs no SMTP relay service",
                             base={"iis": {"roles": {"smtp_relay": True}}}),
    "IIST-SV-000215": R([["is_array(input.iis.server.custom_headers)",
                          'count([h | some h in input.iis.server.custom_headers; lower(h) == "x-powered-by"]) == 0']],
                        ["iis.server.custom_headers"], sv("iis.server.custom_headers", ["X-Powered-By"]),
                        "the X-Powered-By HTTP response header must be removed", na=[["_aspnet_absent"]],
                        na_patch={"iis": {"features": ["Web-Server"]}}, na_expect="ASP.NET is not installed"),
    "IIST-SV-000220": R([[f'_num(_reg(`{HTTPP}`, "DisableRequestSmuggling")) == 1']], [("registry", HTTPP, "DisableRequestSmuggling")],
                        {"registry": {HTTPP: {"DisableRequestSmuggling": 0}}}, "HTTP\\Parameters DisableRequestSmuggling must be 1"),
}

SERVER_PROBES = [
    ("IIST-SV-000153", lambda g: "json.remove(green_fixture, [%s, %s])" % (json.dumps("registry/" + TLS + "SSL 3.0\\Server/Enabled"), json.dumps("registry/" + TLS + "SSL 3.0\\Server/DisabledByDefault")), "Not_a_Finding"),
    ("IIST-SV-000153", U({"registry": {TLS + "SSL 3.0\\Server": {"Enabled": 1}}}), "Open"),
    ("IIST-SV-000153", lambda g: "json.remove(green_fixture, [%s])" % json.dumps("registry/" + TLS + "TLS 1.0\\Server/Enabled"), "Open"),
    ("IIST-SV-000153", U({"registry": {TLS + "TLS 1.2\\Server": {"DisabledByDefault": "0", "Enabled": "1"}}}), "Not_a_Finding"),
    ("IIST-SV-000135", lambda g: U(setv(g, "iis.server.session_state.timeout", "00:00:00")), "Open"),
    ("IIST-SV-000135", lambda g: U(setv(g, "iis.server.session_state.timeout", "15")), "Open"),
    ("IIST-SV-000135", lambda g: U(setv(g, "iis.server.session_state.timeout", "00:10:00")), "Not_a_Finding"),
    ("IIST-SV-000134", lambda g: U(setv(g, "iis.features", ["Web-Server", "Web-Asp-Net"])), "Not_a_Finding"),
    ("IIST-SV-000134", "json.remove(object.union(green_fixture, {\"iis\": {\"server\": {\"session_state\": {\"cookieless\": \"UseUri\"}}}}), [\"iis/features\"])", "Open"),
    ("IIST-SV-000145", lambda g: U({"iis": {"server": {"log": dict(LOG, period="MaxSize")}}, "attest": {"iis_log_path_capacity_sufficient": True}}), "Not_a_Finding"),
    ("IIST-SV-000159", lambda g: U(setv(g, "iis.server.authorization_rules", [{"access_type": "Allow", "users": "*"}])), "Open"),
    ("IIST-SV-000200", lambda g: U(setv(g, "iis.server.site_defaults.max_connections", "4294967295")), "Not_a_Finding"),
    ("IIST-SV-000205", lambda g: U(setv(g, "iis.server.hsts_supported", False)), "Not_a_Finding"),
    ("IIST-SV-000144", lambda g: U(mutate(g, "iis.files.inetpub_acl", lambda l: l + [_ace("Everyone", "FullControl")])), "Open"),
    ("IIST-SV-000147", lambda g: U(setv(g, "iis.designations.inetmgr_readers", ["EXAMPLE\\auditor1"])), "Not_a_Finding"),
    ("IIST-SV-000220", U({"registry": {HTTPP: {"DisableRequestSmuggling": "1"}}}), "Not_a_Finding"),
]


# ════════════════════════════════════ SITE ══════════════════════════════════════════════════════
def _site(name, pool, ip):
    return {
        "name": name, "physical_path": f"D:\\sites\\{name}", "app_pool": pool,
        "bindings": [{"protocol": "https", "ip": ip, "port": 443, "host": f"{name}.example.com"},
                     {"protocol": "http", "ip": ip, "port": 80, "host": f"{name}.example.com"}],
        "ssl_flags": "Ssl, SslNegotiateCert, SslRequireCert, Ssl128",
        "session_state": {"cookieless": "UseCookies", "mode": "InProc", "timeout": "00:15:00", "compression_enabled": False},
        "log": dict(copy.deepcopy(LOG), custom_fields=LOG["custom_fields"] + [{"source_type": "RequestHeader", "source_name": "X-Forwarded-For"}]),
        "mime_map": [{"file_extension": ".html", "mime_type": "text/html"}],
        "handlers": [{"name": "StaticFile", "path": "*"}],
        "request_filtering": {"max_url": 4096, "max_query_string": 2048, "max_allowed_content_length": 30000000,
                              "max_allowed_content_length_explicit": True, "allow_high_bit_characters": False,
                              "allow_double_escaping": False, "allow_unlisted": False,
                              "file_extensions": [{"extension": ".exe", "allowed": False}, {"extension": ".bat", "allowed": False}]},
        "directory_browse_enabled": False, "http_errors_mode": "Custom", "compilation_debug": False,
        "asp_keep_session_id_secure": True, "http_cookies_require_ssl": True,
        "anonymous_auth": {"enabled": True, "user_name": "IUSR"},
        "log_dir_acl": [_ace("NT AUTHORITY\\SYSTEM", "FullControl"), _ace("BUILTIN\\Administrators", "FullControl")],
    }


def _pool(name):
    return {"name": name, "idle_timeout": "00:20:00", "request_limit": 100000, "recycling_conditions": ["Time"],
            "recycling_log_events": ["Time"], "rapid_fail_enabled": True, "rapid_fail_interval": "00:05:00"}


_PRIV_GROUPS = ["Administrators", "Backup Operators", "Certificate Service DCOM Access", "Distributed COM Users",
                "Event Log Readers", "Network Configuration Operators", "Performance Log Users", "Performance Monitor Users",
                "Power Users", "Print Operators", "Remote Desktop Users", "Replicator"]

SITE_GREEN = {
    # no system_info: the report names the host from it, but no rule reads it, so it is not evidence
    "iis": {
        "features": FEATURES, "roles": ROLES, "system_drive": "C:",
        "sites": [_site("site-a", "pool-a", "192.0.2.20"), _site("site-b", "pool-b", "192.0.2.21")],
        "app_pools": [_pool("pool-a"), _pool("pool-b")],
        "designations": {"script_blacklist": [".exe", ".bat"], "web_admin_groups": ["Web Administrators"]},
    },
    "local_groups": {g: [] for g in _PRIV_GROUPS},
    "registry": {HTTPP: {"DisableServerHeader": 1}},
}
SITE_GREEN["local_groups"]["Administrators"] = ["WEB01\\Administrator", "EXAMPLE\\Domain Admins"]

SITE_HELPERS = COMMON_HELPERS + r'''
_has_flag(s, f) if f in _csv(s)

# anonymous access: disabled, or no specific user, or that user is in none of the privileged local groups
_anon_ok(x) if x.anonymous_auth.enabled == false

_anon_ok(x) if {
	x.anonymous_auth.enabled == true
	x.anonymous_auth.user_name == ""
}

_anon_ok(x) if {
	x.anonymous_auth.enabled == true
	_nonempty(x.anonymous_auth.user_name)
	is_object(input.local_groups)
	every g, members in input.local_groups {
		not _priv_member(g, members, x.anonymous_auth.user_name)
	}
}

_priv_group(g) if g in {"Administrators", "Backup Operators", "Distributed COM Users", "Event Log Readers",
	"Network Configuration Operators", "Performance Log Users", "Performance Monitor Users", "Power Users",
	"Print Operators", "Remote Desktop Users", "Replicator"}

# "Certificate Services (of any designation)" in the check; Windows Server has "Certificate Service DCOM Access"
_certificate_group(g) if startswith(lower(g), "certificate service")

_priv_group(g) if _certificate_group(g)

_certificate_group_collected if {
	some g, members in input.local_groups
	_certificate_group(g)
	members != null
}

_priv_member(g, members, user) if {
	_priv_group(g)
	some m in members
	_short(m) == _short(user)
}

# bindings: every http/https binding names a host and a specific IP address
_bindings_ok(x) if {
	count(x.bindings) > 0
	every b in x.bindings {
		_binding_ok(b)
	}
}

_binding_ok(b) if not lower(b.protocol) in {"http", "https"}

_binding_ok(b) if {
	lower(b.protocol) in {"http", "https"}
	_nonempty(b.host)
	_nonempty(b.ip)
	not b.ip in {"*", "0.0.0.0", "[::]"}
}

_blacklist := {lower(e) | some e in input.iis.designations.script_blacklist}

_handler_ext(h) := lower(trim_prefix(h.path, "*")) if startswith(h.path, "*.")

_handlers_ok(x) if {
	is_array(input.iis.designations.script_blacklist)
	every h in x.handlers {
		not _handler_blocked(h)
	}
}

_handler_blocked(h) if {
	e := _handler_ext(h)
	e in _blacklist
}

_denied(x, e) if {
	some f in x.request_filtering.file_extensions
	lower(f.extension) == e
	f.allowed == false
}

_filter_ok(x) if {
	is_array(input.iis.designations.script_blacklist)
	every e in _blacklist {
		_denied(x, e)
	}
}

_drive(p) := upper(substring(p, 0, 2)) if {
	is_string(p)
	count(p) >= 2
	substring(p, 1, 1) == ":"
}

_pool_counts := {p: n | some s in input.iis.sites; p := s.app_pool; n := count([t | some t in input.iis.sites; t.app_pool == p])}

_log_dir_ok(x) if {
	count(x.log_dir_acl) > 0
	every a in x.log_dir_acl {
		_log_dir_ace_ok(a)
	}
}

_log_dir_ace_ok(a) if a.access_type == "Deny"

_log_dir_ace_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) in ({"system", "administrators"} | {lower(g) | some g in input.iis.designations.web_admin_groups})
}
'''

SITES, POOLS = "iis.sites", "iis.app_pools"


def site(ok, path, value, expect, idx=1, **kw):
    """every site must satisfy ok; the mutation breaks the second site so the detail must name it."""
    return R([], [SITES], lambda g: setv(g, f"iis.sites.{idx}.{path}", value), expect, per={"list": SITES, "ok": ok}, **kw)


def pool(ok, path, value, expect, **kw):
    return R([], [POOLS], lambda g: setv(g, f"iis.app_pools.1.{path}", value), expect, per={"list": POOLS, "ok": ok}, **kw)


def na(roles, expect, extra=None):
    alts = [[f'_role("{r}")'] for r in roles] + (extra or [])
    return dict(na=alts, na_patch={"iis": {"roles": {roles[0]: True}}}, na_expect=expect)


NA_ASP_S = dict(na=[["_aspnet_absent"], ['_role("system_to_system_only")']], na_patch={"iis": {"features": ["Web-Server"]}},
                na_expect="ASP.NET is not installed, or the site is used only for restricted system-to-system maintenance")

SITE = {
    "IIST-SI-000202": site([['x.session_state.cookieless == "UseCookies"']], "session_state.cookieless", "UseUri",
                           'sessionState cookieless must be "UseCookies" on every site', **NA_ASP_S),
    "IIST-SI-000203": site([['_has_flag(x.ssl_flags, "Ssl")']], "ssl_flags", "None", '"Require SSL" must be selected on every site',
                           **na(["public_facing", "sharepoint", "wsus", "oos", "ssl_offloaded"],
                                "public server, SharePoint, WSUS, OOS, or TLS terminated at a load balancer / proxy")),
    "IIST-SI-000204": site([['_has_flag(x.ssl_flags, "Ssl")']], "ssl_flags", "None", '"Require SSL" must be selected on every site',
                           na=[["input.iis.roles.public_facing == false"], ["input.iis.roles.public_requires_auth == false"],
                               ['_role("sharepoint")'], ['_role("wsus")'], ['_role("scep_ndes")'], ['_role("oos")']],
                           na_patch={"iis": {"roles": {"public_facing": False}}},
                           na_expect="private server, public server not requiring authentication, SharePoint, WSUS, SCEP/NDES or OOS",
                           base={"iis": {"roles": {"public_facing": True, "public_requires_auth": True}}}),
    "IIST-SI-000206": site([["_log_both(x.log)"]], "log.log_target_w3c", "File", '"Both log file and ETW event" must be selected on every site',
                           **na(["wsus"], "the server hosts WSUS")),
    "IIST-SI-000208": or_attest(site([['_has_custom(x.log, "RequestHeader", "X-Forwarded-For")']], "log.custom_fields", [],
                                     "every site behind a proxy must log the client IP via X-Forwarded-For",
                                     na=[["input.iis.roles.behind_proxy == false"]], na_patch={"iis": {"roles": {"behind_proxy": False}}},
                                     na_expect="the site is not behind a load balancer or proxy",
                                     base={"iis": {"roles": {"behind_proxy": True}}}),
                                "proxy_logs_show_client_ip", "log entries show the client IP, not the proxy's"),
    "IIST-SI-000209": site([["_log_outcome_ok(x.log)"]], "log.custom_fields", LOG["custom_fields"][2:],
                           "W3C format with custom fields Request Header Connection and Warning on every site", **na(["wsus"], "the server hosts WSUS")),
    "IIST-SI-000210": site([["_log_identity_ok(x.log)"]], "log.log_ext_file_flags", "Date, Time",
                           "W3C format with User Agent, User Name, Referrer and custom fields Authorization, Content-Type on every site",
                           **na(["wsus"], "the server hosts WSUS")),
    "IIST-SI-000214": site([["_mime_ok(x.mime_map)"]], "mime_map", [{"file_extension": ".bat", "mime_type": "application/x-bat"}],
                           "no MIME map for .exe, .dll, .com, .bat or .csh on any site", **na(["wsus"], "the server hosts WSUS")),
    "IIST-SI-000215": R([], [SITES, "iis.designations.script_blacklist"], lambda g: setv(g, "iis.sites.1.handlers", [{"name": "x", "path": "*.exe"}]),
                        "no handler mapping may enable a script extension on the ISSO-approved blacklist",
                        per={"list": SITES, "ok": [["_handlers_ok(x)"]]}, **na(["sharepoint", "oos"], "SharePoint or OOS")),
    "IIST-SI-000216": R([], [SITES, "iis.designations.script_blacklist"],
                        lambda g: setv(g, "iis.sites.1.request_filtering.file_extensions", [{"extension": ".exe", "allowed": False}]),
                        "Request Filtering must deny every extension on the ISSO-approved blacklist on every site",
                        per={"list": SITES, "ok": [["_filter_ok(x)"]]}, **na(["sharepoint", "oos"], "SharePoint or OOS")),
    "IIST-SI-000219": R([], [SITES], lambda g: setv(g, "iis.sites.1.bindings.0.host", ""),
                        "every http/https binding of every site must have a host name and a specific IP address",
                        per={"list": SITES, "ok": [["_bindings_ok(x)"], ['_role("ssl_offloaded")']]},
                        **na(["sharepoint", "wsus", "exchange_only", "oos"], "SharePoint, WSUS, Exchange only or OOS")),
    "IIST-SI-000220": site([['_has_flag(x.ssl_flags, "SslRequireCert")']], "ssl_flags", "Ssl", '"Client Certificates Required" must be selected on every site',
                           **na(["external_auth_cert_handling", "public_facing", "sharepoint", "wsus", "ssl_offloaded", "scep_ndes", "ocsp_crl_only", "oos"],
                                "certificate handling offloaded, public server, SharePoint, WSUS, SCEP/NDES, OCSP only or OOS")),
    "IIST-SI-000221": R([], [SITES, "local_groups"] + [("local_groups", g) for g in _PRIV_GROUPS if not g.startswith("Certificate")], lambda g: mutate(g, "local_groups.Administrators", lambda l: l + ["WEB01\\IUSR"]),
                        "the anonymous access account of every site must not be a member of a privileged local group",
                        per={"list": SITES, "ok": [["_anon_ok(x)"]]}),
    "IIST-SI-000223": site([['x.session_state.mode == "InProc"'], ['_role("web_farm_state_server")']], "session_state.mode", "Off",
                           'sessionState mode must be "InProc" (or Web Farm session state tracking)',
                           na=[["_aspnet_absent"]], na_patch={"iis": {"features": ["Web-Server"]}}, na_expect="ASP.NET is not installed"),
    "IIST-SI-000224": R([], [SITES, "iis.system_drive"], lambda g: setv(g, "iis.sites.1.physical_path", "C:\\inetpub\\wwwroot"),
                        "no site's physical path may be on the OS partition",
                        per={"list": SITES, "ok": [["_drive(x.physical_path) != upper(input.iis.system_drive)"]]},
                        **na(["wsus", "exchange_only", "sharepoint", "oos"], "WSUS, Exchange only, SharePoint Web Services or OOS")),
    "IIST-SI-000225": site([["_num(x.request_filtering.max_url) <= 4096"]], "request_filtering.max_url", 8192, "maxUrl must be 4096 or less on every site"),
    "IIST-SI-000226": or_attest(site([["x.request_filtering.max_allowed_content_length_explicit == true",
                                       "_num(x.request_filtering.max_allowed_content_length) >= 0",
                                       "_num(x.request_filtering.max_allowed_content_length) <= 2147483647"]],
                                     "request_filtering.max_allowed_content_length_explicit", False,
                                     "maxAllowedContentLength must be explicitly set to 2147483647 or less on every site"),
                                "max_content_length_documented", "the configured length is documented and approved by the ISSO"),
    "IIST-SI-000227": site([["_num(x.request_filtering.max_query_string) <= 2048"]], "request_filtering.max_query_string", 4096,
                           "Maximum Query String must be 2048 or less on every site"),
    "IIST-SI-000228": site([["x.request_filtering.allow_high_bit_characters == false"]], "request_filtering.allow_high_bit_characters", True,
                           '"Allow high-bit characters" must not be checked', **na(["sharepoint", "exchange_only"], "SharePoint or Exchange only")),
    "IIST-SI-000229": site([["x.request_filtering.allow_double_escaping == false"]], "request_filtering.allow_double_escaping", True,
                           '"Allow double escaping" must not be checked', **na(["sharepoint", "oos"], "SharePoint or OOS")),
    "IIST-SI-000230": site([["x.request_filtering.allow_unlisted == false"]], "request_filtering.allow_unlisted", True,
                           '"Allow unlisted file name extensions" must not be checked',
                           **na(["sharepoint", "scep_ndes", "ado", "oos", "exchange_only", "splunk", "wsus"],
                                "SharePoint, NDES, Azure DevOps, OOS, Exchange only, Splunk or WSUS")),
    "IIST-SI-000231": site([["x.directory_browse_enabled == false"]], "directory_browse_enabled", True, '"Directory Browsing" must be disabled on every site',
                           na=[["_features_collected", 'not _feature("Web-Dir-Browsing")']], na_patch={"iis": {"features": ["Web-Server", "Web-Asp-Net45"]}},
                           na_expect="Directory Browsing is not installed"),
    "IIST-SI-000233": site([["_error_mode_ok(x.http_errors_mode)"]], "http_errors_mode", "Detailed",
                           'every site\'s error pages must be "Detailed errors for local requests and custom error pages for remote requests" or "Custom error pages"',
                           **na(["wsus"], "the server hosts WSUS")),
    "IIST-SI-000234": site([["x.compilation_debug == false"]], "compilation_debug", True, '.NET Compilation "Debug" must be False on every site',
                           na=[['_role("sharepoint")'], ["_aspnet_absent"], ['_role("oos")']], na_patch={"iis": {"roles": {"sharepoint": True}}},
                           na_expect="SharePoint, .NET not installed, or OOS"),
    "IIST-SI-000235": pool([["m := _timespan_min(x.idle_timeout)", "m > 0"]], "idle_timeout", "00:00:00",
                           'every application pool "Idle Time-out" must not be 0', **na(["exchange_only", "wsus", "sharepoint", "oos"],
                                                                                         "Exchange, WSUS or SharePoint only, or OOS")),
    "IIST-SI-000236": site([["_session_minutes_ok(x.session_state.timeout)"]], "session_state.timeout", "00:20:00",
                           'sessionState "timeout" must be 00:15:00 or less on every site'),
    "IIST-SI-000237": attest("site_shutdown_procedure_documented", "documented procedures with at least the listed steps stop a website, all sites or the server"),
    "IIST-SI-000238": R([], [SITES], lambda g: setv(g, "iis.sites.1.log.period", "MaxSize"),
                        "every site's log files roll over on a schedule (or input.attest.site_log_path_capacity_sufficient)",
                        per={"list": SITES, "ok": [["_rollover(x.log)"], ["input.attest.site_log_path_capacity_sufficient == true"]]}),
    "IIST-SI-000239": attest("site_ports_ppsm_registered", "every site binding uses only ports and protocols registered and approved in the DoW PPSM",
                             **na(["ocsp_crl_only"], "the server provides OCSP only")),
    "IIST-SI-000241": with_attest(site([['some b in x.bindings\n\tlower(b.protocol) == "https"'], ['_role("ssl_offloaded")']],
                                       "bindings", [{"protocol": "http", "ip": "192.0.2.21", "port": 80, "host": "site-b.example.com"}],
                                       "every site must have an HTTPS binding (unless it talks only to a restricted load balancer / proxy)",
                                       **na(["wsus", "ocsp_crl_only"], "WSUS or OCSP only")),
                                  "site_certificates_dow_pki", "every site certificate chains to the DoW PKI Root CA, a DoW-approved ECA or external partner"),
    # DISA: "Client Certificates Required" can be considered Not Applicable in a Single Sign On (SSO) scenario where
    # client certificates are no longer processed locally; Require SSL and ssl128 still apply
    "IIST-SI-000242": site([['_has_flag(x.ssl_flags, "Ssl")', '_has_flag(x.ssl_flags, "SslRequireCert")', '_has_flag(x.ssl_flags, "Ssl128")'],
                            ['_has_flag(x.ssl_flags, "Ssl")', '_has_flag(x.ssl_flags, "Ssl128")', '_role("sso_client_certs_not_processed_locally")']],
                           "ssl_flags", "Ssl, SslRequireCert",
                           'sslFlags must include Ssl, SslRequireCert ("Client Certificates Required") and Ssl128 on every site',
                           **na(["ssl_offloaded", "public_facing", "wsus", "sharepoint", "scep_ndes", "ocsp_crl_only", "oos"],
                                "TLS at a load balancer / proxy, public facing, WSUS, SharePoint, SCEP/NDES, OCSP/CRL only or OOS")),
    "IIST-SI-000244": site([["x.asp_keep_session_id_secure == true"]], "asp_keep_session_id_secure", False,
                           "system.webServer/asp session keepSessionIdSecure must be True on every site"),
    "IIST-SI-000246": site([["x.http_cookies_require_ssl == true", "x.session_state.compression_enabled == false"]],
                           "session_state.compression_enabled", True,
                           "httpCookies requireSSL True and sessionState compressionEnabled False on every site",
                           **na(["public_facing", "sharepoint", "wsus", "ocsp_crl_only", "oos"], "public server, SharePoint, WSUS, OCSP only or OOS")),
    "IIST-SI-000251": R([], [SITES], lambda g: setv(g, "iis.sites.1.app_pool", "pool-a"),
                        "no application pool may be used by more than one site",
                        per={"list": SITES, "ok": [["_nonempty(x.app_pool)", "_pool_counts[x.app_pool] == 1"]]},
                        **na(["sharepoint", "exchange_only", "oos"], "SharePoint, Exchange only or OOS")),
    "IIST-SI-000252": or_attest(pool([["_num(x.request_limit) != 0"]], "request_limit", 0,
                                     'every application pool "Request Limit" must be other than 0',
                                     **na(["sharepoint", "wsus", "exchange_only", "oos"], "SharePoint, WSUS, Exchange only or OOS")),
                                "request_limit_zero_approved", "a Request Limit of 0 is required, documented and approved by the ISSO"),
    "IIST-SI-000255": pool([["count(x.recycling_conditions) > 0", "count(x.recycling_log_events) > 0"]], "recycling_log_events", [],
                           "every application pool must have at least one recycling condition and recycling events logged",
                           **na(["sharepoint", "exchange_only", "wsus", "oos"], "SharePoint, Exchange only, WSUS or OOS")),
    "IIST-SI-000258": pool([["x.rapid_fail_enabled == true"]], "rapid_fail_enabled", False,
                           'every application pool "Rapid Fail Protection: Enabled" must be True',
                           **na(["sharepoint", "exchange_only", "oos"], "SharePoint, Exchange only or OOS")),
    "IIST-SI-000259": pool([["m := _timespan_min(x.rapid_fail_interval)", "m > 0", "m <= 5"]], "rapid_fail_interval", "00:10:00",
                           'every application pool "Failure Interval" must be 5 minutes or less',
                           **na(["sharepoint", "oos", "exchange_only"], "SharePoint, OOS or Exchange only")),
    "IIST-SI-000261": attest("cgi_scripts_in_designated_folders", "interactive scripts are segregated from web content in unique designated folders",
                             na=[["input.iis.roles.uses_cgi == false"]], na_patch={"iis": {"roles": {"uses_cgi": False}}},
                             na_expect="the website does not use CGI"),
    "IIST-SI-000262": attest("cgi_scripts_restrictive_acl", "CGI script permissions are no less restrictive than the list in the check",
                             na=[["input.iis.roles.uses_cgi == false"]], na_patch={"iis": {"roles": {"uses_cgi": False}}},
                             na_expect="the website does not use CGI"),
    "IIST-SI-000263": attest("no_backup_scripts", "no *.bak, *.old, *.temp, *.tmp, *.backup or copy-of files are in the site content",
                             na=[["input.iis.roles.uses_cgi == false"]], na_patch={"iis": {"roles": {"uses_cgi": False}}},
                             na_expect="the website does not use CGI"),
    "IIST-SI-000264": attest("dow_banner_displayed", "the access-controlled private website displays the DoW banner (or the short form) before entry",
                             **na(["public_facing", "wsus"], "not a private DoW website, or WSUS")),
    "IIST-SI-000270": or_attest(R([[f'_num(input.registry[`{HTTPP}`].DisableServerHeader) in {{1, 2}}']], [("registry", HTTPP, "DisableServerHeader")],
                                  {"registry": {HTTPP: {"DisableServerHeader": 0}}},
                                  "HTTP\\Parameters DisableServerHeader must be 1 or 2", **na(["wsus"], "the server hosts WSUS")),
                                "server_header_removed_other_means", "the SA shows the Server version is removed by other means (e.g. an outbound rewrite rule)"),
    "IIST-SI-000275": R([], [SITES, "iis.designations.web_admin_groups"],
                        lambda g: mutate(g, "iis.sites.1.log_dir_acl", lambda l: l + [_ace("BUILTIN\\Users", "Modify")]),
                        "every site's log directory may grant access only to SYSTEM, Administrators and approved web administrator groups",
                        per={"list": SITES, "ok": [["_log_dir_ok(x)"]]}),
}

SITE_PROBES = [
    # maxAllowedContentLength is a uint: a negative value is invalid evidence, not "2147483647 or less"
    ("IIST-SI-000226", lambda g: U(setv(g, "iis.sites.0.request_filtering.max_allowed_content_length", -1)), "Open", "site-a"),
    ("IIST-SI-000202", U({"iis": {"sites": []}}), "Open"),
    ("IIST-SI-000202", "json.remove(green_fixture, [\"iis/sites\"])", "Open"),
    ("IIST-SI-000202", lambda g: U(setv(g, "iis.sites.0.session_state.cookieless", "AutoDetect")), "Open", "site-a"),
    ("IIST-SI-000221", lambda g: U(setv(g, "iis.sites.1.anonymous_auth", {"enabled": True, "user_name": ""})), "Not_a_Finding"),
    ("IIST-SI-000221", lambda g: U(setv(g, "iis.sites.1.anonymous_auth", {"enabled": True, "user_name": "EXAMPLE\\webanon"})), "Not_a_Finding"),
    ("IIST-SI-000221", lambda g: U(mutate(g, "local_groups", lambda d: dict(d, **{"Certificate Service DCOM Access": ["IUSR"]}))), "Open", "site-a"),
    ("IIST-SI-000221", lambda g: U({"iis": {"sites": [g["iis"]["sites"][0], dict(g["iis"]["sites"][1], anonymous_auth={"enabled": False, "user_name": "IUSR"})]},
                                    "local_groups": dict(g["local_groups"], Administrators=["IUSR"])}), "Open", "site-a"),
    ("IIST-SI-000225", lambda g: U(setv(g, "iis.sites.0.request_filtering.max_url", "4096")), "Not_a_Finding"),
    ("IIST-SI-000225", lambda g: U(setv(g, "iis.sites.0.request_filtering.max_url", None)), "Open"),
    ("IIST-SI-000236", lambda g: U(setv(g, "iis.sites.0.session_state.timeout", "00:00:00")), "Open"),
    ("IIST-SI-000236", lambda g: U(setv(g, "iis.sites.0.session_state.timeout", "1.00:00:00")), "Open"),
    ("IIST-SI-000219", lambda g: U(setv(g, "iis.sites.0.bindings.0.ip", "*")), "Open", "site-a"),
    ("IIST-SI-000219", lambda g: U(setv(g, "iis.sites.0.bindings", [{"protocol": "net.tcp", "ip": "*", "port": 808, "host": ""}])), "Not_a_Finding"),
    ("IIST-SI-000224", lambda g: U(setv(g, "iis.sites.0.physical_path", "c:\\inetpub\\wwwroot")), "Open"),
    ("IIST-SI-000224", lambda g: U(setv(g, "iis.sites.0.physical_path", "%SystemDrive%\\inetpub\\wwwroot")), "Open"),
    ("IIST-SI-000238", lambda g: U(setv(g, "iis.sites.0.log.period", "MaxSize")), "Open", "site-a"),
    ("IIST-SI-000238", lambda g: U({"iis": {"sites": [dict(s, log=dict(s["log"], period="MaxSize")) for s in g["iis"]["sites"]]},
                                    "attest": {"site_log_path_capacity_sufficient": True}}), "Not_a_Finding"),
    ("IIST-SI-000242", lambda g: U(setv(g, "iis.sites.0.ssl_flags", "Ssl,SslRequireCert,Ssl128")), "Not_a_Finding"),
    ("IIST-SI-000242", lambda g: U(setv(setv(g, "iis.sites.0.ssl_flags", "Ssl, Ssl128"), "iis.roles.sso_client_certs_not_processed_locally", True)), "Not_a_Finding"),
    ("IIST-SI-000242", lambda g: U(setv(g, "iis.sites.0.ssl_flags", "Ssl, Ssl128")), "Open"),
    ("IIST-SI-000242", lambda g: U(setv(setv(g, "iis.sites.0.ssl_flags", "Ssl"), "iis.roles.sso_client_certs_not_processed_locally", True)), "Open"),
    ("IIST-SI-000251", lambda g: U(mutate(g, "iis.sites", lambda l: l + [dict(l[0], name="site-c")])), "Open", "site-c"),
    ("IIST-SI-000259", lambda g: U(setv(g, "iis.app_pools.0.rapid_fail_interval", "00:05:01")), "Open", "pool-a"),
    ("IIST-SI-000235", U({"iis": {"app_pools": []}}), "Open"),
    ("IIST-SI-000270", U({"registry": {HTTPP: {"DisableServerHeader": "2"}}}), "Not_a_Finding"),
]

SERVER_PROBES += [
    # evidence that cannot be read
    ("IIST-SV-000124", P(("iis", "server", "mime_map", 0), "unreadable"), "Open"),
    ("IIST-SV-000124", P(("iis", "server", "mime_map", 0, "file_extension"), None), "Open"),
    ("IIST-SV-000142", P(("iis", "wmsvc", "ip_restrictions"), "unreadable"), "Open"),
    ("IIST-SV-000142", P(("iis", "wmsvc", "ip_restrictions", 0), "unreadable"), "Open"),
]

SITE_PROBES += [
    # evidence that cannot be read
    ("IIST-SI-000214", P(("iis", "sites", 0, "mime_map", 0), "unreadable"), "Open"),
    ("IIST-SI-000214", P(("iis", "sites", 0, "mime_map", 0, "file_extension"), None), "Open"),
    ("IIST-SI-000215", P(("iis", "sites", 0, "handlers", 0), "unreadable"), "Open"),
    ("IIST-SI-000215", P(("iis", "sites", 0, "handlers", 0, "path"), None), "Open"),
    ("IIST-SI-000215", P(("iis", "sites", 0), "unreadable"), "Open"),
    ("IIST-SI-000255", P(("iis", "app_pools", 0, "recycling_conditions"), "unreadable"), "Open"),
    ("IIST-SI-000255", P(("iis", "app_pools", 0, "recycling_log_events"), {"0": "Time"}), "Open"),
    ("IIST-SI-000221", P(("local_groups", "Administrators"), "unreadable"), "Open"),
    ("IIST-SI-000221", P(("local_groups", "Administrators", 0), ""), "Open"),
]

SITE["IIST-SI-000221"]["ev_unless"] = [("local_groups (a group whose name starts with Certificate Service)", "_certificate_group_collected")]

SITE_PROBES += [
    ("IIST-SI-000221", 'json.remove(green_fixture, ["local_groups/Certificate Service DCOM Access"])', "Open",
     "evidence missing — local_groups (a group whose name starts with Certificate Service) not collected"),
    ("IIST-SI-000221", P(("local_groups", "Certificate Service DCOM Access"), None), "Open"),
    ("IIST-SI-000221", 'json.patch(green_fixture, [{"op": "move", "from": "/local_groups/Certificate Service DCOM Access", '
     '"path": "/local_groups/Certificate Services"}])', "Not_a_Finding"),
    ("IIST-SI-000221", P(("local_groups", "Certificate Service DCOM Access"), ["WEB01\\IUSR"]), "Open", "site-a"),
]

PLATFORMS = {
    "ms_iis_10_0_server": {"pkg": "iis_10_server", "dir": "iis_10_server", "platform": "Microsoft IIS 10.0 Server",
                           "domains": "[windows, web-server]", "rules": SERVER, "green": SERVER_GREEN, "contract": SERVER_CONTRACT,
                           "helpers": SERVER_HELPERS, "probes": SERVER_PROBES,
                           "green_na": ["IIST-SV-000149", "IIST-SV-000160"]},
    "ms_iis_10_0_site": {"pkg": "iis_10_site", "dir": "iis_10_site", "platform": "Microsoft IIS 10.0 Site",
                         "domains": "[windows, web-server]", "rules": SITE, "green": SITE_GREEN, "contract": SITE_CONTRACT,
                         "helpers": SITE_HELPERS, "probes": SITE_PROBES,
                         "green_na": ["IIST-SI-000204", "IIST-SI-000208"]},
}
