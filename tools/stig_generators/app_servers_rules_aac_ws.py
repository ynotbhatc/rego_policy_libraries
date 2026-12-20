"""Logic table: Red Hat Ansible Automation Controller Web Server STIG (APWS) V2R4.

Read by gen_app_servers.py. Every entry was written against the rule's own check text in
catalogs/rh_ansible_automation_controller_ws.json. Controller settings and host facts share the shapes of the
Application Server STIG (app_servers_rules_aac.py); the NGINX facts are a parsed `nginx -T` / `nginx -V`.
"""
from gen_app_servers import R, allof, anyof, attest, fact, ran, U, RM, P
from app_servers_rules_aac import AS_HELPERS

WS_CONTRACT = """
TWO RULES OF THIS STIG DISAGREE ON ssl_protocols. APWS-AT-000030 accepts TLSv1.2 and/or TLSv1.3. APWS-AT-000900
greps for exactly `ssl_protocols TLSv1.2;`. Each rule is implemented as DISA wrote it, so the only value that
passes both is `ssl_protocols TLSv1.2;`. A host on `TLSv1.2 TLSv1.3` or `TLSv1.3` alone passes APWS-AT-000030 and
is Open on APWS-AT-000900.

One evaluation per Automation Controller NGINX host (for containerized AAP, run the nginx commands inside the
controller web container). Controller settings: as the Application Server STIG (keyed by setting name, from
/api/v2/settings/<category>/ or the AAP 2.5+ /api/controller/v2/settings/ and /api/gateway/v1/settings/).
  input.controller.settings.authentication.{SESSION_COOKIE_AGE, SESSIONS_PER_USER, DISABLE_LOCAL_AUTH,
       AUTH_BASIC_ENABLED, OAUTH2_PROVIDER{ACCESS_TOKEN_EXPIRE_SECONDS, AUTHORIZATION_CODE_EXPIRE_SECONDS,
       REFRESH_TOKEN_EXPIRE_SECONDS}, ALLOW_OAUTH2_FOR_EXTERNAL_USERS, LOGIN_REDIRECT_OVERRIDE,
       SOCIAL_AUTH_ORGANIZATION_MAP, SOCIAL_AUTH_TEAM_MAP, SOCIAL_AUTH_USER_FIELDS} : setting values; the three
       SOCIAL_AUTH keys must be PRESENT with a null value (an absent key proves nothing)
  input.controller.settings.system.{ACTIVITY_STREAM_ENABLED, ACTIVITY_STREAM_ENABLED_FOR_INVENTORY_SYNC,
       MANAGE_ORGANIZATION_AUTH, ORG_ADMINS_CAN_SEE_ALL_USERS}                     : bools
  input.controller.authenticators            : [{name, type, enabled}] (as the Application Server STIG)
  input.controller.http_redirect_ping        : ansible.builtin.uri GET http://<fqdn>/api/v2/ping/,
                                               follow_redirects: none -> {status, location}
  input.controller.databases                 : DATABASES from /etc/tower/conf.d/postgres.py
                                               {<alias>: {HOST, PORT, OPTIONS: {sslmode}}}
  input.controller.db_server_ssl             : psql "postgresql://<default HOST:PORT>/postgres?sslmode=require"
                                               \\conninfo reports an SSL connection (bool; false if HOST/PORT empty)
  input.nginx.directives                     : every directive of `nginx -T`, in file order, parsed (for example
                                               with crossplane): [{directive, args: [..], file}]
  input.nginx.servers                        : every server block: [{listen: [[args]], return: [args] | null,
                                               rewrite: [[args]]}]
  input.nginx.upstreams                      : {<upstream name>: [[server args]]}
  input.nginx.build_module_args              : nginx -V configure tokens containing "module" (not modules-path),
                                               "--with-" removed: ["http_ssl_module", "http_perl_module=dynamic", ..]
  input.nginx.modules_path_entries           : `ls -1 <--modules-path>` (list; [] when the directory is empty)
  input.nginx.conf_path / conf_path_exists   : nginx -V --conf-path value and whether that file exists
  input.nginx.mime_types                     : the included mime.types parsed: [{type, extensions: [..]}]
  input.nginx.service_user                   : owner of the running NGINX process (ps)
  input.nginx.ssl_certificate_key_file       : stat of the first ssl_certificate_key path {path, mode, owner, group}
  input.host.files[<path>]                   : ansible.builtin.stat {mode ("0644"), owner, group}
  input.host.nginx_conf_files                : every regular file under /etc/nginx (ansible.builtin.find + stat)
  input.host.supervisord_ini_files           : stat of every /etc/supervisord.d/*.ini
  input.host.supervisord_programs            : parsed /etc/supervisord.d/*.ini {"program:<name>": {autostart, autorestart}}
  input.host.services[<unit>]                : ansible.builtin.service_facts {state, status}
  input.host.getent_passwd                   : ansible.builtin.getent database=passwd
                                               {<name>: [password, uid, gid, gecos, home, shell]}
  input.host.selinux.mode                    : ansible_facts.selinux.mode
  input.host.aide.check_rc                   : exit code of `aide --check` (0 = no changes, 1-7 = changes, >= 14 error)
  input.host.sudo_privileged_users           : users for whom `sudo -l -U <user>` lists allowed commands
  input.host.tower_cookie_overrides          : lines matching (CSRF|SESSION)_COOKIE_(HTTPONLY|SECURE|SAMESITE) in
                                               /etc/tower/settings.py and /etc/tower/conf.d/
  input.host.fstab                           : /etc/fstab entries [{src, mountpoint, fstype}]
  input.org_policy.max_sessions_per_user     : the organization-defined session maximum
  input.collection_status.<query>            : "ok" when a list query ran (nginx_conf_files, sudo_privileged_users,
                                               tower_cookie_overrides, fstab, modules_path_entries)
  input.attest.<key>                         : organizational attestations (see each rule)
"""

WS_HELPERS = AS_HELPERS + r'''
# ── NGINX helpers ──────────────────────────────────────────────────────────────────────────────
_dirs(name) := [d | some d in input.nginx.directives; d.directive == name]

_proxying := [d | some d in input.nginx.directives; d.directive in {"proxy_pass", "uwsgi_pass"}]

# a listen directive DISA accepts: an explicit, non-wildcard IPv4 address or host name with a numeric port
_specific_listen(args) if {
	is_array(args)
	count(args) > 0
	a := args[0]
	is_string(a)
	regex.match(`^[A-Za-z0-9.\-]+:[0-9]+$`, a)
	not startswith(a, "0.0.0.0:")
}

# a server block whose plain (non-TLS) listeners are upgraded or dropped
_server_secured(s) if {
	count(s.listen) > 0
	every l in s.listen {
		"ssl" in l
	}
}

_server_secured(s) if {
	is_array(s["return"])
	_int(s["return"][0]) in {301, 302, 307, 308}
	startswith(s["return"][count(s["return"]) - 1], "https://")
}

_server_secured(s) if {
	is_array(s["return"])
	_int(s["return"][0]) == 444 # dropped silently
}

_server_secured(s) if {
	some rw in s.rewrite
	count(rw) >= 3
	startswith(rw[1], "https://")
	rw[2] in {"permanent", "redirect"}
}

# DISA's c.get("HOST") not in ("127.0.0.1", "localhost", ""): an absent HOST (None) is NOT local
_nonlocal_db(c) if not object.get(c, "HOST", null) in {"127.0.0.1", "localhost", ""}

_db_tls_ok(c) if not _nonlocal_db(c)

_db_tls_ok(c) if {
	_nonlocal_db(c)
	c.OPTIONS.sslmode == "verify-full"
}

# error_log targets that are not persistent files (container stdout/stderr, discarded, or syslog)
_non_file_log(a) if a in {"/dev/stdout", "/dev/stderr", "/dev/null", "stderr"}

_non_file_log(a) if startswith(a, "syslog:")

_supervisor_true(v) if lower(trim_space(sprintf("%v", [v]))) == "true"

_enabled_unit(svc) if svc.status in {"enabled", "enabled-runtime", "static", "alias", "indirect", "generated"}
'''

A = "input.controller.settings.authentication"
SYS = "input.controller.settings.system"
NULL_KEYS = ("SOCIAL_AUTH_ORGANIZATION_MAP", "SOCIAL_AUTH_TEAM_MAP", "SOCIAL_AUTH_USER_FIELDS")
OAUTH = {"ACCESS_TOKEN_EXPIRE_SECONDS": 31536000000, "AUTHORIZATION_CODE_EXPIRE_SECONDS": 600,
         "REFRESH_TOKEN_EXPIRE_SECONDS": 2628000}
AUTH_GREEN = {"SESSION_COOKIE_AGE": 900, "SESSIONS_PER_USER": 5, "DISABLE_LOCAL_AUTH": True, "AUTH_BASIC_ENABLED": False,
              "OAUTH2_PROVIDER": OAUTH, "ALLOW_OAUTH2_FOR_EXTERNAL_USERS": False, "LOGIN_REDIRECT_OVERRIDE": "",
              **{k: None for k in NULL_KEYS}}


def hf(path, mode, owner, group):
    return fact([f'_file_is(input.host.files["{path}"], "{mode}", "{owner}", "{group}")'], [("host", "files", path)],
                {"host": {"files": {path: {"mode": "0" + mode, "owner": owner, "group": group}}}},
                {"host": {"files": {path: {"mode": "0777", "owner": owner, "group": group}}}},
                f"{path} must be mode {mode} owned by {owner}:{group}")


def svc_enabled(unit):
    return fact([f'_enabled_unit(input.host.services["{unit}"])'], [("host", "services", unit)],
                {"host": {"services": {unit: {"state": "running", "status": "enabled"}}}},
                {"host": {"services": {unit: {"state": "running", "status": "disabled"}}}},
                f"{unit} must be enabled")


D = {"directive": None, "args": None, "file": "/etc/nginx/nginx.conf"}


def d(name, *args, file="/etc/nginx/nginx.conf"):
    return {"directive": name, "args": list(args), "file": file}


# the green NGINX configuration (every NGINX rule reads it; one list, so rules cannot write conflicting copies)
NGINX_DIRECTIVES = [
    d("user", "nginx"), d("error_log", "/dev/stderr", "warn"), d("include", "/etc/nginx/mime.types"),
    d("charset", "utf-8"), d("autoindex", "off"), d("listen", "192.0.2.10:443", "ssl"), d("listen", "192.0.2.10:80"),
    d("ssl_certificate", "/etc/tower/tower.cert"), d("ssl_certificate_key", "/etc/tower/tower.key"),
    d("ssl_protocols", "TLSv1.2"), d("ssl_ciphers", "PROFILE=SYSTEM"),
    d("proxy_pass", "http://daphne"), d("uwsgi_pass", "uwsgi"),
]
NGINX_GREEN = {
    "directives": NGINX_DIRECTIVES,
    "servers": [{"listen": [["192.0.2.10:80"]], "return": ["301", "https://$host$request_uri"], "rewrite": []},
                {"listen": [["192.0.2.10:443", "ssl"]], "return": None, "rewrite": []}],
    "upstreams": {"daphne": [["unix:/var/run/tower/daphne.sock"]], "uwsgi": [["unix:/var/run/tower/uwsgi.sock"]]},
    "build_module_args": ["http_ssl_module", "http_v2_module", "http_realip_module", "http_gzip_static_module",
                          "http_stub_status_module", "http_perl_module=dynamic", "stream_ssl_module"],
    "modules_path_entries": [], "conf_path": "/etc/nginx/nginx.conf", "conf_path_exists": True,
    "mime_types": [{"type": "text/html", "extensions": ["html", "htm"]}, {"type": "application/json", "extensions": ["json"]}],
    "service_user": "root",
    "ssl_certificate_key_file": {"path": "/etc/tower/tower.key", "mode": "0600", "owner": "root", "group": "root"},
}


def ngx(lines, ev, bad, expect, green=None):
    return fact(lines, [("nginx", e) for e in ev], {"nginx": green or {}}, {"nginx": bad}, expect)


def with_dirs(*extra):
    return {"directives": NGINX_DIRECTIVES + list(extra)}


SUP_PROGRAMS = {f"program:awx-{p}": {"autostart": "true", "autorestart": "true"} for p in ("dispatcher", "uwsgi", "daphne", "rsyslogd")}
ALLOWED_MODULES = ["ssl_module", "http_v2_module", "http_realip_module", "http_addition_module", "http_xslt_module=dynamic",
                   "http_image_filter_module=dynamic", "http_sub_module", "http_dav_module", "http_mp4_module",
                   "http_gunzip_module", "http_gzip_static_module", "http_random_index_module", "http_secure_link_module",
                   "http_degradation_module", "http_slice_module", "http_stub_status_module", "http_perl_module=dynamic",
                   "http_auth_request_module", "mail_ssl_module", "stream_ssl_module", "stream_ssl_preread_module",
                   "http_flv_module", "stream_realip_module"]
AM = "[" + ", ".join(f'"{m}"' for m in ALLOWED_MODULES) + "]"
GETENT = {"root": ["x", "0", "0", "root", "/root", "/bin/bash"],
          "nginx": ["x", "990", "988", "Nginx web server", "/var/lib/nginx", "/sbin/nologin"],
          "awx": ["x", "991", "989", "", "/var/lib/awx", "/bin/bash"]}

WS_RULES = {
    "APWS-AT-000020": fact([f"age := _int({A}.SESSION_COOKIE_AGE)", "age > 0", "age <= 1800",
                            f"v := _int({A}.SESSIONS_PER_USER)", "org := _int(input.org_policy.max_sessions_per_user)",
                            "org >= 1", "v == org",
                            f"{A}.DISABLE_LOCAL_AUTH == true", f"{A}.AUTH_BASIC_ENABLED == false",
                            f"_int({A}.OAUTH2_PROVIDER.ACCESS_TOKEN_EXPIRE_SECONDS) == 31536000000",
                            f"_int({A}.OAUTH2_PROVIDER.AUTHORIZATION_CODE_EXPIRE_SECONDS) == 600",
                            f"_int({A}.OAUTH2_PROVIDER.REFRESH_TOKEN_EXPIRE_SECONDS) == 2628000",
                            f"{A}.ALLOW_OAUTH2_FOR_EXTERNAL_USERS == false",
                            f'object.get({A}, "LOGIN_REDIRECT_OVERRIDE", "absent") in {{"", null}}'] +
                           [f'_is_null_key({A}, "{k}")' for k in NULL_KEYS],
                           [("controller", "settings", "authentication", k) for k in AUTH_GREEN
                            if k not in NULL_KEYS and k != "LOGIN_REDIRECT_OVERRIDE"] +   # that one may be null ("Not Configured")
                           [("controller", "settings", "authentication"), ("org_policy", "max_sessions_per_user")],
                           {"controller": {"settings": {"authentication": AUTH_GREEN}}, "org_policy": {"max_sessions_per_user": 5}},
                           {"controller": {"settings": {"authentication": {**AUTH_GREEN, "AUTH_BASIC_ENABLED": True}}}},
                           "session timeout (SESSION_COOKIE_AGE) 1..1800 seconds; SESSIONS_PER_USER equal to the organization-"
                           "defined maximum (not -1 or 0); DISABLE_LOCAL_AUTH on; AUTH_BASIC_ENABLED off; OAuth2 access/authorization-"
                           "code/refresh expirations 31536000000/600/2628000; ALLOW_OAUTH2_FOR_EXTERNAL_USERS off; "
                           "LOGIN_REDIRECT_OVERRIDE blank; SOCIAL_AUTH_ORGANIZATION_MAP, _TEAM_MAP and _USER_FIELDS null"),
    "APWS-AT-000030": allof(
        ngx(['count(_dirs("ssl_protocols")) > 0',
             'every p in _dirs("ssl_protocols") {\n\t\tcount(p.args) > 0\n\t\tevery a in p.args {\n\t\t\ta in {"TLSv1.2", "TLSv1.3"}\n\t\t}\n\t}',
             'count(_dirs("ssl_ciphers")) > 0',
             'every c in _dirs("ssl_ciphers") {\n\t\tc.args == ["PROFILE=SYSTEM"]\n\t}'],
            ["directives"], with_dirs(d("ssl_protocols", "TLSv1", "TLSv1.2")),
            "ssl_protocols TLSv1.2 and/or TLSv1.3 only; ssl_ciphers PROFILE=SYSTEM", NGINX_GREEN),
        fact(["is_object(input.controller.databases)", "count(input.controller.databases) > 0",
              "every c in input.controller.databases {\n\t\t_db_tls_ok(c)\n\t}", "input.controller.db_server_ssl == true"],
             [("controller", "databases"), ("controller", "db_server_ssl")],
             {"controller": {"databases": {"default": {"HOST": "db.example.com", "PORT": "5432", "OPTIONS": {"sslmode": "verify-full"}}},
                             "db_server_ssl": True}}, {}, "every non-local database uses sslmode verify-full and the database server negotiates TLS"),
        expect="ssl_protocols TLSv1.2/TLSv1.3 only; ssl_ciphers PROFILE=SYSTEM; every external database sslmode verify-full; "
               "the database server negotiates TLS"),
    "APWS-AT-000040": fact(["input.controller.http_redirect_ping.status in {301, 302, 303, 307, 308}",
                            'startswith(lower(input.controller.http_redirect_ping.location), "https")'],
                           [("controller", "http_redirect_ping")],
                           {"controller": {"http_redirect_ping": {"status": 301, "location": "https://controller.example.com/api/v2/ping/"}}},
                           {"controller": {"http_redirect_ping": {"status": 200, "location": ""}}},
                           "http://<fqdn>/api/v2/ping/ must redirect to https"),
    "APWS-AT-000090": fact([f"{SYS}.{k} == true" for k in ("ACTIVITY_STREAM_ENABLED", "ACTIVITY_STREAM_ENABLED_FOR_INVENTORY_SYNC",
                                                          "MANAGE_ORGANIZATION_AUTH", "ORG_ADMINS_CAN_SEE_ALL_USERS")],
                           [("controller", "settings", "system", k) for k in ("ACTIVITY_STREAM_ENABLED", "ACTIVITY_STREAM_ENABLED_FOR_INVENTORY_SYNC",
                                                                              "MANAGE_ORGANIZATION_AUTH", "ORG_ADMINS_CAN_SEE_ALL_USERS")],
                           {"controller": {"settings": {"system": {"ACTIVITY_STREAM_ENABLED": True, "ACTIVITY_STREAM_ENABLED_FOR_INVENTORY_SYNC": True,
                                                                   "MANAGE_ORGANIZATION_AUTH": True, "ORG_ADMINS_CAN_SEE_ALL_USERS": True}}}},
                           {"controller": {"settings": {"system": {"ACTIVITY_STREAM_ENABLED_FOR_INVENTORY_SYNC": False}}}},
                           "Enable Activity Stream, Activity Stream for Inventory Sync, Organization Admins Can Manage Users "
                           "and Teams, All Users Visible to Organization Admins: all On"),
    "APWS-AT-000230": anyof(fact(["_int(input.host.aide.check_rc) == 0"], [("host", "aide", "check_rc")],
                                 {"host": {"aide": {"check_rc": 0}}}, {}, ""),
                            R([["rc := _int(input.host.aide.check_rc)", "rc >= 1", "rc <= 7",
                                "input.attest.aide_reported_changes_authorized == true"]], [], {}, {}, ""),
                            bad={"host": {"aide": {"check_rc": 4}}},
                            expect="aide --check reports no changes (exit 0), or every reported change was reviewed and is "
                                   "authorized (input.attest.aide_reported_changes_authorized); an AIDE error is a finding"),
    "APWS-AT-000240": ran(ngx(['count(_dirs("load_module")) == 0', "is_array(input.nginx.modules_path_entries)",
                               "count(input.nginx.modules_path_entries) == 0"],
                              ["directives", "modules_path_entries"], {"modules_path_entries": ["ngx_http_perl_module.so"]},
                              "no load_module directive and an empty NGINX modules directory", NGINX_GREEN),
                          "modules_path_entries"),   # an empty listing proves nothing unless the ls ran
    "APWS-AT-000250": fact(["some a in input.controller.authenticators", "a.enabled == true", "is_string(a.type)", 'not endswith(lower(a.type), "local")'],
                           [("controller", "authenticators")],
                           {"controller": {"authenticators": [{"name": "Enterprise LDAP", "type": "ansible_base.authentication.authenticator_plugins.ldap", "enabled": True}]}},
                           {"controller": {"authenticators": [{"name": "Local", "type": "ansible_base.authentication.authenticator_plugins.local", "enabled": True}]}},
                           "an external authentication service must be configured"),
    "APWS-AT-000270": ngx(["count(_proxying) == 2", '_proxying[0].directive == "proxy_pass"', '_proxying[0].args == ["http://daphne"]',
                           '_proxying[1].directive == "uwsgi_pass"', '_proxying[1].args == ["uwsgi"]',
                           'every s in object.get(input.nginx.upstreams, "daphne", []) {\n\t\ts == ["unix:/var/run/tower/daphne.sock"]\n\t}',
                           'every s in object.get(input.nginx.upstreams, "uwsgi", []) {\n\t\ts == ["unix:/var/run/tower/uwsgi.sock"]\n\t}',
                           "is_object(input.nginx.upstreams)"],
                          ["directives", "upstreams"], with_dirs(d("proxy_pass", "http://198.51.100.20:8080")),
                          "the only upstreams are proxy_pass http://daphne and uwsgi_pass uwsgi, served from "
                          "unix:/var/run/tower/daphne.sock and unix:/var/run/tower/uwsgi.sock", NGINX_GREEN),
    "APWS-AT-000290": fact(["is_object(input.host.getent_passwd)",
                            'count([n | some n in object.keys(input.host.getent_passwd); contains(concat(":", array.concat([n], input.host.getent_passwd[n])), "nginx")]) == 1'],
                           [("host", "getent_passwd")], {"host": {"getent_passwd": GETENT}},
                           {"host": {"getent_passwd": {**GETENT, "nginx2": ["x", "992", "992", "", "/var/lib/nginx2", "/sbin/nologin"]}}},
                           "exactly one /etc/passwd entry mentions nginx"),
    "APWS-AT-000310": ngx(["is_array(input.nginx.mime_types)", "count(input.nginx.mime_types) > 0",
                           'every m in input.nginx.mime_types {\n\t\tis_string(m.type)\n\t\tis_array(m.extensions)\n\t\tevery e in m.extensions {\n\t\t\tis_string(e)\n\t\t}\n\t\tnot _shell_mime(m)\n\t}'],
                          ["mime_types"], {"mime_types": [{"type": "application/octet-stream", "extensions": ["bin", "exe", "dll"]}]},
                          "no application/* MIME type may map the bin, exe, rpm, msi, msp or msm extensions", NGINX_GREEN),
}

WS_HELPERS += r'''
# DISA's patterns 'application.*\sbin' (exe, rpm, msi, msp, msm): an application/* type with an extension
# beginning with one of those names
_shell_mime(m) if {
	startswith(m.type, "application")
	some e in m.extensions
	some bad in ["bin", "exe", "rpm", "msi", "msp", "msm"]
	startswith(e, bad)
}

_webdav_verbs := {"COPY", "MOVE", "MKCOL", "PROPFIND", "PROPPATCH", "LOCK", "UNLOCK"}

_allowed_module(tok, allowed) if {
	some a in allowed
	contains(tok, a)
}
'''

WS_RULES.update({
    "APWS-AT-000340": ngx(["is_array(input.nginx.build_module_args)",
                           'every t in input.nginx.build_module_args {\n\t\tis_string(t)\n\t\tnot contains(t, "nginx-dav-ext-module")\n\t\tnot contains(t, "headers-more-nginx-module")\n\t}',
                           'every x in [x | some x in input.nginx.directives; x.directive in {"dav_methods", "dav_ext_methods"}] {\n\t\tevery a in x.args {\n\t\t\tis_string(a)\n\t\t\tnot upper(a) in _webdav_verbs\n\t\t}\n\t}'],
                          ["build_module_args", "directives"], with_dirs(d("dav_ext_methods", "PROPFIND", "OPTIONS")),
                          "nginx-dav-ext-module and headers-more-nginx-module are not built in, and no dav_methods/dav_ext_methods "
                          "directive allows COPY, MOVE, MKCOL, PROPFIND, PROPPATCH, LOCK or UNLOCK", NGINX_GREEN),
    "APWS-AT-000350": fact(['input.host.selinux.mode == "enforcing"'], [("host", "selinux", "mode")],
                           {"host": {"selinux": {"status": "enabled", "mode": "enforcing"}}},
                           {"host": {"selinux": {"mode": "permissive"}}}, "SELinux must be in enforcing mode"),
    "APWS-AT-000370": ngx(['count(_dirs("listen")) > 0', 'every l in _dirs("listen") {\n\t\t_specific_listen(l.args)\n\t}'],
                          ["directives"], with_dirs(d("listen", "0.0.0.0:443", "ssl")),
                          "every listen directive must name a specific (non-wildcard, non-IPv6-bracket) address and numeric port",
                          NGINX_GREEN),
    "APWS-AT-000400": ngx(["k := input.nginx.ssl_certificate_key_file", "is_object(k)",
                           '_nonempty(k.path)', 'k.path == _dirs("ssl_certificate_key")[0].args[0]',
                           'some m in ["400", "600"]', "_mode_is(k.mode, m)", "k.owner == input.nginx.service_user"],
                          ["ssl_certificate_key_file", "service_user", "directives"],
                          {"ssl_certificate_key_file": {"path": "/etc/tower/tower.key", "mode": "0640", "owner": "root", "group": "awx"}},
                          "the private key named by the first ssl_certificate_key must be mode 400 or 600 and owned by the "
                          "account running the NGINX process", NGINX_GREEN),
    "APWS-AT-000440": ran(fact(["is_array(input.host.sudo_privileged_users)",
                                'every u in input.host.sudo_privileged_users {\n\t\tu == "root"\n\t}'],
                               [("host", "sudo_privileged_users")], {"host": {"sudo_privileged_users": ["root"]}},
                               {"host": {"sudo_privileged_users": ["root", "awx"]}},
                               "no account other than root may hold sudo privileges"), "sudo_privileged_users"),
    "APWS-AT-000480": ran(fact(["is_array(input.host.tower_cookie_overrides)", "count(input.host.tower_cookie_overrides) == 0"],
                               [("host", "tower_cookie_overrides")], {"host": {"tower_cookie_overrides": []}},
                               {"host": {"tower_cookie_overrides": ["/etc/tower/conf.d/custom.py:SESSION_COOKIE_SECURE = False"]}},
                               "no (CSRF|SESSION)_COOKIE_(HTTPONLY|SECURE|SAMESITE) override in /etc/tower/settings.py or /etc/tower/conf.d/"),
                          "tower_cookie_overrides"),
    "APWS-AT-000590": ran(fact(["is_array(input.host.fstab)",
                                'ms := [e.mountpoint | some e in input.host.fstab; contains(concat(" ", [e.src, e.mountpoint]), "/var/lib/awx/public")]',
                                'ms == ["/var/lib/awx/public"]'],
                               [("host", "fstab")],
                               {"host": {"fstab": [{"src": "/dev/mapper/rhel-root", "mountpoint": "/", "fstype": "xfs"},
                                                   {"src": "/dev/mapper/vg-awxpublic", "mountpoint": "/var/lib/awx/public", "fstype": "xfs"}]}},
                               {"host": {"fstab": [{"src": "/dev/mapper/rhel-root", "mountpoint": "/", "fstype": "xfs"}]}},
                               "/var/lib/awx/public must be its own file system in /etc/fstab"), "fstab"),
    "APWS-AT-000610": ngx(['count(_dirs("charset")) > 0'], ["directives"],
                          {"directives": [x for x in NGINX_DIRECTIVES if x["directive"] != "charset"]},
                          "a charset directive must be configured", NGINX_GREEN),
    "APWS-AT-000620": ngx(['every a in _dirs("autoindex") {\n\t\tlower(a.args[0]) != "on"\n\t}', "is_array(input.nginx.directives)"],
                          ["directives"], with_dirs(d("autoindex", "on")), "autoindex must not be on", NGINX_GREEN),
    "APWS-AT-000640": ngx(['count(_dirs("error_log")) > 0', 'every e in _dirs("error_log") {\n\t\t_non_file_log(e.args[0])\n\t}'],
                          ["directives"], with_dirs(d("error_log", "/var/log/nginx/error.log", "debug")),
                          "every error_log must go to stdout/stderr, /dev/null or syslog (not a persistent file); with no "
                          "error_log directive NGINX writes its compiled-in error log file", NGINX_GREEN),
    "APWS-AT-000700": allof(hf("/etc/nginx", "755", "root", "root"), hf("/etc/nginx/conf.d", "755", "root", "root"),
                            hf("/etc/nginx/nginx.conf", "644", "root", "root"), hf("/usr/lib/systemd/system/nginx.service", "644", "root", "root"),
                            hf("/var/lib/awx/public/static", "755", "root", "awx"), hf("/var/log/nginx", "770", "nginx", "root")),
    "APWS-AT-000780": ran(fact(["is_array(input.host.nginx_conf_files)", "count(input.host.nginx_conf_files) > 0",
                                'every f in input.host.nginx_conf_files {\n\t\t_mode_is(f.mode, "644")\n\t}'],
                               [("host", "nginx_conf_files")],
                               {"host": {"nginx_conf_files": [{"path": "/etc/nginx/nginx.conf", "mode": "0644", "owner": "root", "group": "root"}]}},
                               {"host": {"nginx_conf_files": [{"path": "/etc/nginx/nginx.conf", "mode": "0600", "owner": "root", "group": "root"}]}},
                               "every regular file under /etc/nginx must be mode 644 exactly"), "nginx_conf_files"),
    "APWS-AT-000830": allof(hf("/usr/lib/systemd/system/automation-controller.service", "644", "root", "root"),
                            hf("/usr/lib/systemd/system/supervisord.service", "644", "root", "root"),
                            hf("/usr/lib/systemd/system/nginx.service", "644", "root", "root"),
                            svc_enabled("automation-controller.service"), svc_enabled("supervisord.service"), svc_enabled("nginx.service"),
                            fact(["is_array(input.host.supervisord_ini_files)", "count(input.host.supervisord_ini_files) > 0",
                                  'every f in input.host.supervisord_ini_files {\n\t\t_file_is(f, "644", "root", "root")\n\t}'],
                                 [("host", "supervisord_ini_files")],
                                 {"host": {"supervisord_ini_files": [{"path": "/etc/supervisord.d/tower.ini", "mode": "0644", "owner": "root", "group": "root"}]}},
                                 {}, ""),
                            fact(["every p in " + str(sorted(SUP_PROGRAMS)).replace("'", '"') + " {\n\t\tc := input.host.supervisord_programs[p]"
                                  "\n\t\t_supervisor_true(c.autostart)\n\t\t_supervisor_true(c.autorestart)\n\t}"],
                                 [("host", "supervisord_programs")], {"host": {"supervisord_programs": SUP_PROGRAMS}}, {}, ""),
                            expect="automation-controller, supervisord and nginx unit files 644 root:root and enabled; every "
                                   "/etc/supervisord.d/*.ini 644 root:root; awx-dispatcher, awx-uwsgi, awx-daphne and awx-rsyslogd "
                                   "autostart and autorestart true"),
    "APWS-AT-000850": anyof(ngx(["is_array(input.nginx.servers)", "count(input.nginx.servers) > 0",
                                 "every s in input.nginx.servers {\n\t\t_server_secured(s)\n\t}"],
                                ["servers"], {}, "", NGINX_GREEN),
                            R([["is_array(input.nginx.servers)", "input.attest.nginx_plain_listeners_org_approved_handling == true"]],
                              [], {}, {}, ""),
                            bad={"nginx": {"servers": [{"listen": [["192.0.2.10:80"]], "return": None, "rewrite": []}]}},
                            expect="every server block either listens only with ssl, or upgrades plain connections (return "
                                   "301/302/307/308 https://..., rewrite to https:// permanent/redirect), or drops them (return 444); "
                                   "other handling needs input.attest.nginx_plain_listeners_org_approved_handling"),
    "APWS-AT-000900": ngx(['count(_dirs("ssl_protocols")) > 0', 'every p in _dirs("ssl_protocols") {\n\t\tp.args == ["TLSv1.2"]\n\t}'],
                          ["directives"], with_dirs(d("ssl_protocols", "TLSv1.2", "TLSv1.3")),
                          "every ssl_protocols directive must be exactly \"ssl_protocols TLSv1.2;\" (DISA's check text)", NGINX_GREEN),
    "APWS-AT-000920": ngx(['input.nginx.conf_path == "/etc/nginx/nginx.conf"', "input.nginx.conf_path_exists == true",
                           "is_array(input.nginx.build_module_args)",
                           f"every t in input.nginx.build_module_args {{\n\t\t_allowed_module(t, {AM})\n\t}}",
                           f'every l in _dirs("load_module") {{\n\t\t_allowed_module(l.args[0], {AM})\n\t}}'],
                          ["conf_path", "conf_path_exists", "build_module_args", "directives"],
                          {"build_module_args": NGINX_GREEN["build_module_args"] + ["http_geoip_module=dynamic"]},
                          "configuration file /etc/nginx/nginx.conf exists and is the one in use; every built-in and loaded "
                          "module is on DISA's allowed list", NGINX_GREEN),
    "APWS-AT-000940": attest("nginx_host_update_source_and_30_day_cadence",
                             "every repository URL is valid and organization-defined, enabled per requirements, and updates are "
                             "received and applied at least every 30 days"),
    "APWS-AT-000950": fact(['sh := input.host.getent_passwd.nginx[5]',
                            'some ok in ["/sbin/nologin", "/bin/false"]', "endswith(sh, ok)"],
                           [("host", "getent_passwd", "nginx")], {"host": {"getent_passwd": GETENT}},
                           {"host": {"getent_passwd": {**GETENT, "nginx": ["x", "990", "988", "Nginx web server", "/var/lib/nginx", "/bin/bash"]}}},
                           "the nginx account shell must be /sbin/nologin or /bin/false"),
})

# machine checks with an attestation alternative ("unless authorized" / "other organizationally approved handling")
for _k in ("APWS-AT-000230", "APWS-AT-000850"):
    WS_RULES[_k]["kind"] = "machine+attestation"

WS_PROBES = [
    ("APWS-AT-000020", U({"controller": {"settings": {"authentication": {**AUTH_GREEN, "SESSION_COOKIE_AGE": 3600}}}}), "Open"),
    ("APWS-AT-000020", U({"controller": {"settings": {"authentication": {**AUTH_GREEN, "SESSION_COOKIE_AGE": 0}}}}), "Open"),
    ("APWS-AT-000020", U({"controller": {"settings": {"authentication": {**AUTH_GREEN, "SESSIONS_PER_USER": -1}}},
                          "org_policy": {"max_sessions_per_user": -1}}), "Open"),
    ("APWS-AT-000020", U({"controller": {"settings": {"authentication": {**AUTH_GREEN, "SESSIONS_PER_USER": 0}}},
                          "org_policy": {"max_sessions_per_user": 0}}), "Open"),
    ("APWS-AT-000020", RM([("controller", "settings", "authentication", "SOCIAL_AUTH_TEAM_MAP")]), "Open"),
    ("APWS-AT-000020", U({"controller": {"settings": {"authentication": {**AUTH_GREEN, "SOCIAL_AUTH_TEAM_MAP": {}}}}}), "Open"),
    ("APWS-AT-000020", U({"controller": {"settings": {"authentication": {**AUTH_GREEN, "LOGIN_REDIRECT_OVERRIDE": None}}}}), "Not_a_Finding"),
    ("APWS-AT-000030", U({"nginx": with_dirs(d("ssl_ciphers", "HIGH:!aNULL"))}), "Open"),
    ("APWS-AT-000310", U({"nginx": {"mime_types": [{"type": None, "extensions": ["exe"]}]}}), "Open"),
    ("APWS-AT-000340", U({"nginx": {"build_module_args": [["nginx-dav-ext-module"]]}}), "Open"),
    ("APWS-AT-000250", U({"controller": {"authenticators": [{"name": "x", "type": 7, "enabled": True}]}}), "Open"),
    ("APWS-AT-000030", U({"controller": {"databases": {"default": {"HOST": "db.example.com", "PORT": "5432", "OPTIONS": {"sslmode": "require"}}}}}), "Open"),
    ("APWS-AT-000030", U({"controller": {"databases": {"default": {"HOST": "localhost", "PORT": "5432", "OPTIONS": {}}}}}), "Not_a_Finding"),
    ("APWS-AT-000030", U({"controller": {"db_server_ssl": False}}), "Open"),
    ("APWS-AT-000030", U({"controller": {"databases": {"default": {"PORT": "5432", "OPTIONS": {"sslmode": "require"}}}}}), "Open"),
    ("APWS-AT-000230", U({"host": {"aide": {"check_rc": 4}}, "attest": {"aide_reported_changes_authorized": True}}), "Not_a_Finding"),
    ("APWS-AT-000230", U({"host": {"aide": {"check_rc": 17}}, "attest": {"aide_reported_changes_authorized": True}}), "Open"),
    ("APWS-AT-000230", U({"host": {"aide": {"check_rc": False}}}), "Open"),
    ("APWS-AT-000240", U({"nginx": with_dirs(d("load_module", "modules/ngx_http_perl_module.so"))}), "Open"),
    ("APWS-AT-000240", RM([("collection_status", "modules_path_entries")]), "Open"),
    ("APWS-AT-000270", U({"nginx": {"upstreams": {"daphne": [["unix:/var/run/tower/daphne.sock"], ["198.51.100.5:8051"]],
                                                  "uwsgi": [["unix:/var/run/tower/uwsgi.sock"]]}}}), "Open"),
    ("APWS-AT-000340", U({"nginx": {"build_module_args": ["add-dynamic-module=/build/nginx-dav-ext-module"]}}), "Open"),
    ("APWS-AT-000370", U({"nginx": with_dirs(d("listen", "443", "ssl"))}), "Open"),
    ("APWS-AT-000370", U({"nginx": with_dirs(d("listen", "[::]:443", "ssl"))}), "Open"),
    ("APWS-AT-000370", U({"nginx": with_dirs(d("listen", "*:80"))}), "Open"),
    ("APWS-AT-000400", U({"nginx": {"ssl_certificate_key_file": {"path": "/etc/tower/tower.key", "mode": "0400", "owner": "root", "group": "root"}}}), "Not_a_Finding"),
    ("APWS-AT-000400", U({"nginx": {"ssl_certificate_key_file": {"path": "/etc/tower/tower.key", "mode": "0600", "owner": "awx", "group": "awx"}}}), "Open"),
    ("APWS-AT-000440", RM([("collection_status", "sudo_privileged_users")]), "Open"),
    ("APWS-AT-000640", U({"nginx": with_dirs(d("error_log", "/dev/stdout", "error"))}), "Not_a_Finding"),
    ("APWS-AT-000640", U({"nginx": {"directives": [x for x in NGINX_DIRECTIVES if x["directive"] != "error_log"]}}), "Open"),
    ("APWS-AT-000700", U({"host": {"files": {"/var/lib/awx/public/static": {"mode": "0755", "owner": "root", "group": "root"}}}}), "Open"),
    ("APWS-AT-000780", U({"host": {"nginx_conf_files": []}}), "Open"),
    ("APWS-AT-000830", U({"host": {"supervisord_programs": {**SUP_PROGRAMS, "program:awx-daphne": {"autostart": "true", "autorestart": "false"}}}}), "Open"),
    ("APWS-AT-000830", RM([("host", "supervisord_programs", "program:awx-rsyslogd")]), "Open"),
    ("APWS-AT-000830", U({"host": {"services": {"nginx.service": {"state": "running", "status": "disabled"}}}}), "Open"),
    ("APWS-AT-000850", U({"nginx": {"servers": [{"listen": [["192.0.2.10:80"]], "return": ["301", "http://$host$request_uri"], "rewrite": []}]}}), "Open"),
    ("APWS-AT-000850", U({"nginx": {"servers": [{"listen": [["192.0.2.10:80"]], "return": None,
                                                 "rewrite": [["^", "https://$host$request_uri?", "permanent"]]}]}}), "Not_a_Finding"),
    ("APWS-AT-000850", U({"nginx": {"servers": [{"listen": [["192.0.2.10:80"]], "return": ["444"], "rewrite": []}]}}), "Not_a_Finding"),
    ("APWS-AT-000850", U({"nginx": {"servers": [{"listen": [["192.0.2.10:80"]], "return": None, "rewrite": []}]},
                          "attest": {"nginx_plain_listeners_org_approved_handling": True}}), "Not_a_Finding"),
    ("APWS-AT-000900", U({"nginx": with_dirs(d("ssl_protocols", "TLSv1.3"))}), "Open"),
    ("APWS-AT-000920", U({"nginx": {"conf_path": "/opt/nginx/nginx.conf"}}), "Open"),
    ("APWS-AT-000920", U({"nginx": with_dirs(d("load_module", "modules/ngx_http_perl_module.so"))}), "Open"),
    ("APWS-AT-000950", U({"host": {"getent_passwd": {**GETENT, "nginx": ["x", "990", "988", "", "/var/lib/nginx", "/usr/sbin/nologin"]}}}), "Not_a_Finding"),
]

WS_UNREADABLE = r'''
_unreadable contains path if {
	some path in [["nginx", "directives"], ["nginx", "servers"], ["nginx", "mime_types"], ["host", "fstab"]]
	_not_a_list(path)
}

_unreadable contains ["nginx", "directives", i] if {
	some i, d in input.nginx.directives
	not _directive_ok(d)
}

_directive_ok(d) if {
	is_object(d)
	_nonempty(d.directive)
	is_array(d.args)
}

# a server block: its listen directives are lists of arguments ([["192.0.2.10:443", "ssl"]])
_unreadable contains ["nginx", "servers", i] if {
	some i, s in input.nginx.servers
	not _server_ok(s)
}

_server_ok(s) if {
	is_object(s)
	is_array(s.listen)
	every l in s.listen {
		is_array(l)
		every a in l {
			is_string(a)
		}
	}
}

_unreadable contains ["nginx", "mime_types", i] if {
	some i, m in input.nginx.mime_types
	not _mime_ok(m)
}

_mime_ok(m) if {
	_nonempty(m.type)
	is_array(m.extensions)
	every e in m.extensions {
		_nonempty(e)
	}
}

_unreadable contains ["host", "fstab", i] if {
	some i, e in input.host.fstab
	not _fstab_ok(e)
}

_fstab_ok(e) if {
	_nonempty(e.src)
	_nonempty(e.mountpoint)
}

_unreadable contains ["controller", "databases", alias] if {
	some alias, c in input.controller.databases
	not is_object(c)
}
'''

WS_PROBES += [
    # evidence that cannot be read
    ("APWS-AT-000850", P(("nginx", "servers", 0, "listen"), "unreadable"), "Open"),
    ("APWS-AT-000850", P(("nginx", "servers", 1, "listen", 0), "192.0.2.10:443 ssl"), "Open"),
    ("APWS-AT-000310", P(("nginx", "mime_types", 1, "extensions", 0), ""), "Open"),
    ("APWS-AT-000590", P(("host", "fstab", 0, "mountpoint"), None), "Open"),
    ("APWS-AT-000590", P(("host", "fstab", 0), "unreadable"), "Open"),
    ("APWS-AT-000030", P(("nginx", "directives", 0, "directive"), None), "Open"),
    ("APWS-AT-000030", P(("nginx", "directives", 0), "unreadable"), "Open"),
    ("APWS-AT-000030", P(("controller", "databases", "default"), "unreadable"), "Open"),
    ("APWS-AT-000030", P(("controller", "databases", "default"), [{"HOST": "db.example.com"}]), "Open"),
]

PLATFORMS = {
    "rh_ansible_automation_controller_ws": {
        "dir": "ansible_automation_controller_ws", "platform": "Red Hat Ansible Automation Controller (NGINX Web Server)",
        "domains": "[aap, ansible, web-server]", "rules": WS_RULES, "contract": WS_CONTRACT, "helpers": WS_HELPERS,
        "probes": WS_PROBES, "unreadable": WS_UNREADABLE},
}
