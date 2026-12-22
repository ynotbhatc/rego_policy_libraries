"""Logic table: Apache Tomcat Application Server 9 STIG (TCAT-AS) V3R5.

Read by gen_app_servers.py. Every entry was written against the rule's own check text in
catalogs/apache_tomcat_application_server_9.json. XML files are taken as parsed element trees (comments
dropped, so a commented-out element is absent), never as raw text.
"""
from gen_app_servers import R, allof, anyof, attest, fact, na, exempt, ran, U, RM, P

TC_CONTRACT = """
One evaluation per Tomcat instance (CATALINA_HOME / CATALINA_BASE). XML trees are the files parsed by the
collector (ansible.builtin.slurp + an XML parser, comments removed, entities decoded) in this shape:
  {"tag": "Server", "attrs": {"port": "-1", ...}, "text": "", "children": [ <same shape> ... ]}
Attribute names are matched case-insensitively (Tomcat's IntrospectionUtils does); a name present under two
spellings is ambiguous and fails.
  input.tomcat.server_xml                  : $CATALINA_BASE/conf/server.xml tree
  input.tomcat.web_xml                     : $CATALINA_BASE/conf/web.xml tree
  input.tomcat.context_xml                 : $CATALINA_BASE/conf/context.xml tree
  input.tomcat.app_context_xmls            : {<webapp>: META-INF/context.xml tree} for every webapp that has one
  input.tomcat.app_web_xmls                : {<webapp>: WEB-INF/web.xml tree} for every webapp that has one
  input.tomcat.manager_context_xml         : webapps/manager/META-INF/context.xml tree (when manager exists)
  input.tomcat.manager_web_xml             : webapps/manager/WEB-INF/web.xml tree (when manager exists)
  input.tomcat.webapps                     : directory names under $CATALINA_BASE/webapps (list)
  input.tomcat.catalina_home / catalina_base : the paths
  input.tomcat.catalina_properties         : $CATALINA_BASE/conf/catalina.properties as {key: value}
  input.tomcat.unit_jvm_options            : every option in the tomcat systemd unit's Environment=
                                             JAVA_OPTS / CATALINA_OPTS (and ExecStart), one string per option
  input.tomcat.process_args                : argv of the running catalina java process (ps -ef), one per element
  input.tomcat.unit.UMask                  : UMask= of the tomcat systemd unit (string, "0027")
  input.tomcat.service_user                : account running the catalina process
  input.tomcat.security_manager_enabled    : catalina started with -security / -Djava.security.manager (bool)
  input.tomcat.dirs.<role>                 : stat (follow: true) {mode ("0750"), owner, group} for roles
                                             catalina_home, home_bin, base_conf, base_logs, base_temp, base_work
  input.tomcat.file_lists.<role>           : [{path, mode, owner, group}] for base_logs_files ($CATALINA_BASE/logs/*
                                             regular files), base_conf_files ($CATALINA_BASE/conf/* regular files),
                                             home_bin_jars ($CATALINA_HOME/bin/*jar)
  input.tomcat.keystore_default_password_accepted : keytool -list -v with storepass "changeit" opened the
                                             keystore (bool)
  input.tomcat.keystore_file               : stat of the certificateKeystoreFile/keystoreFile {path, mode, owner, group}
  input.tomcat.truststore_issuers          : issuer DNs from keytool -list -v of the truststore in use
                                             (-Djavax.net.ssl.trustStore, else the JVM cacerts)
  input.tomcat.catalina_out_fips_error     : catalina.out contains "failed to set property[FIPSMODE] to [on]" (bool)
  input.tomcat.root_webapp_default_content : webapps/ROOT holds Tomcat's default application (ASF index.jsp /
                                             RELEASE-NOTES.txt) (bool; false when ROOT is absent)
  input.tomcat.manager_error_pages_sample_content : manager WEB-INF/jsp/401.jsp, 402.jsp or 403.jsp still hold the
                                             stock sample users/passwords (bool)
  input.tomcat.version                     : version.sh "Server number" ("9.0.98.0")
  input.reference.tomcat9_latest_patch     : latest secure Tomcat 9 patch from tomcat.apache.org/security-9.html
                                             (number, e.g. 98) — reference data the collector supplies
  input.host.getent_passwd                 : ansible.builtin.getent database=passwd {<name>: [pw, uid, gid, gecos, home, shell]}
  input.host.audit_rules                   : `auditctl -l` output lines
  input.org_policy.*                       : SSP / organization-defined values: manager_max_active_sessions,
                                             tomcat_behind_proxy (bool), proxied_addresses (list),
                                             rmf_availability_high (bool)
  input.collection_status.<query>          : "ok" when a listing ran (webapps, file_lists, audit_rules)
  input.attest.<key>                       : organizational attestations and ISSM/ISSO risk acceptances
"""

TC_HELPERS = r'''
# ── Tomcat helpers ──────────────────────────────────────────────────────────────────────────────
# every element with <tag> anywhere in a parsed XML tree
_els(tree, tag) := [e | walk(tree, [_, e]); is_object(e); e.tag == tag]

_kids(e, tag) := [c | some c in object.get(e, "children", []); is_object(c); c.tag == tag]

# attribute by case-insensitive name; undefined when absent or spelled twice
_attr(e, name) := e.attrs[k] if {
	ks := [k | some k in object.keys(object.get(e, "attrs", {})); lower(k) == lower(name)]
	count(ks) == 1
	k := ks[0]
}

_has_attr(e, name) if count([k | some k in object.keys(object.get(e, "attrs", {})); lower(k) == lower(name)]) > 0

_attr_is(e, name, v) if lower(trim_space(_attr(e, name))) == lower(v)

_attr_count(e, name) := count([k | some k in object.keys(object.get(e, "attrs", {})); lower(k) == lower(name)])

# the attribute is not set to true: absent, or present exactly once with another value (two spellings of one
# attribute are ambiguous and do not count as "not true")
_not_true(e, name) if _attr_count(e, name) == 0

_not_true(e, name) if {
	_attr_count(e, name) == 1
	is_string(_attr(e, name))
	lower(trim_space(_attr(e, name))) != "true"
}

_text(e) := trim_space(e.text)

_class_ends(e, suffix) if endswith(_attr(e, "className"), suffix)

_access_valves(tree) := [v | some v in _els(tree, "Valve"); _class_ends(v, ".AccessLogValve")]

_has_access_valve(e) if {
	some v in _kids(e, "Valve")
	_class_ends(v, ".AccessLogValve")
}

# AccessLogValve pattern aliases expanded the way Tomcat does
_pattern(v) := `%h %l %u %t "%r" %s %b` if _attr(v, "pattern") == "common"

_pattern(v) := `%h %l %u %t "%r" %s %b "%{Referer}i" "%{User-Agent}i"` if _attr(v, "pattern") == "combined"

_pattern(v) := p if {
	p := _attr(v, "pattern")
	not p in {"common", "combined"}
}

# every Valve that carries a pattern (and every AccessLogValve) includes <token>; at least one AccessLogValve
_patterns_include(token) if {
	count(_access_valves(input.tomcat.server_xml)) > 0
	every v in _els(input.tomcat.server_xml, "Valve") {
		_pattern_ok(v, token)
	}
}

_pattern_ok(v, _) if {
	not _has_attr(v, "pattern")
	not _class_ends(v, ".AccessLogValve")
}

_pattern_ok(v, token) if contains(_pattern(v), token)

_connectors := _els(input.tomcat.server_xml, "Connector")

_protocol(c) := _attr(c, "protocol")

_protocol(c) := "HTTP/1.1" if not _has_attr(c, "protocol")

_http_connectors := [c | some c in _connectors; not startswith(upper(_protocol(c)), "AJP")]

# web.xml DefaultServlet init-param values
_default_servlets := [s |
	some s in _els(input.tomcat.web_xml, "servlet")
	some c in _kids(s, "servlet-class")
	_text(c) == "org.apache.catalina.servlets.DefaultServlet"
]

_init_param(s, name) := [_text(v) |
	some p in _kids(s, "init-param")
	some n in _kids(p, "param-name")
	_text(n) == name
	some v in _kids(p, "param-value")
]

_default_servlet_param(name, val) if {
	count(_default_servlets) > 0
	every s in _default_servlets {
		_init_param(s, name) == [val]
	}
}

_cookie_flag(tag) if {
	cs := _els(input.tomcat.web_xml, "cookie-config")
	count(cs) > 0
	every c in cs {
		some f in _kids(c, tag)
		lower(_text(f)) == "true"
	}
}

# JVM system properties from the systemd unit and the running process; a property given two different
# values is ambiguous and undefined
_jvm_args := array.concat(input.tomcat.unit_jvm_options, input.tomcat.process_args)

_prop_vals(name) := {trim_space(substring(a, count(p), -1)) |
	p := concat("", ["-D", name, "="])
	some a in _jvm_args
	is_string(a)
	startswith(a, p)
}

_prop(name) := v if {
	vals := _prop_vals(name)
	count(vals) == 1
	some v in vals
}

_prop_true(name) if lower(_prop(name)) == "true"

_jmx_used if {
	some a in _jvm_args
	startswith(a, "-Dcom.sun.management.jmxremote")
}

_jmx_unused if {
	_collected(["tomcat", "unit_jvm_options"])
	_collected(["tomcat", "process_args"])
	is_array(input.tomcat.unit_jvm_options)
	is_array(input.tomcat.process_args)
	not _jmx_used
}

# a web application by its name: the directory, or the archive Tomcat deploys it from (examples.war)
_webapp(name) if {
	some w in input.tomcat.webapps
	is_string(w)
	trim_suffix(w, ".war") == name
}

_webapps_listed if {
	is_array(input.tomcat.webapps)
	input.collection_status.webapps == "ok"
}

_manager_absent if {
	_webapps_listed
	not "manager" in input.tomcat.webapps
}

_dod_issuer(dn) if {
	is_string(dn)
	regex.match(`(?i)OU\s*=\s*(DoD|DoW)\b`, dn)
	regex.match(`(?i)O\s*=\s*U\.S\. Government`, dn)
}

_dod_truststore if {
	some dn in input.tomcat.truststore_issuers
	_dod_issuer(dn)
}

_audit_watch(path) if {
	want := sprintf("-w %s -p wa -k tomcat", [trim_suffix(path, "/")])
	some l in input.host.audit_rules
	trim_space(regex.replace(l, `\s+`, " ")) == want
}

_files_mode(fs, mode) if {
	is_array(fs)
	every f in fs {
		_mode_is(f.mode, mode)
	}
}

_tomcat_accounts := [n |
	some n in object.keys(input.host.getent_passwd)
	contains(lower(concat(":", array.concat([n], input.host.getent_passwd[n]))), "tomcat")
]
'''

T = "input.tomcat"


def el(tag, attrs=None, children=None, text=""):
    return {"tag": tag, "attrs": attrs or {}, "text": text, "children": children or []}


ALV = "org.apache.catalina.valves.AccessLogValve"
PATTERN = '%h %l %t %u "%r" %s %b'


def valve(cls, **a):
    return el("Valve", {"className": cls, **a})


def ip(name, val):
    return el("init-param", children=[el("param-name", text=name), el("param-value", text=val)])

# ── green fixture pieces ──────────────────────────────────────────────────────────────────────────
ACCESS = valve(ALV, directory="logs", prefix="localhost_access_log", suffix=".txt", pattern=PATTERN, requestAttributesEnabled="true")
SERVER_XML = el("Server", {"port": "-1", "shutdown": "SHUTDOWN"}, [
    el("Listener", {"className": "org.apache.catalina.core.AprLifecycleListener", "SSLEngine": "on", "FIPSMode": "on"}),
    el("Service", {"name": "Catalina"}, [
        el("Connector", {"port": "8443", "protocol": "org.apache.coyote.http11.Http11NioProtocol", "address": "192.0.2.20",
                         "SSLEnabled": "true", "secure": "true", "scheme": "https", "clientAuth": "true", "xpoweredBy": "false",
                         "allowTrace": "false"},
           [el("SSLHostConfig", {"certificateVerification": "required"},
               [el("Certificate", {"certificateKeystoreFile": "/opt/tomcat/conf/tomcat.jks"})])]),
        el("Engine", {"name": "Catalina", "defaultHost": "localhost"}, [
            ACCESS,
            el("Realm", {"className": "org.apache.catalina.realm.LockOutRealm", "failureCount": "5", "lockOutTime": "600"},
               [el("Realm", {"className": "org.apache.catalina.realm.JNDIRealm", "connectionURL": "ldaps://ldap.example.com:636"})]),
            el("Host", {"name": "localhost", "appBase": "webapps", "unpackWARs": "true", "autoDeploy": "false", "deployXML": "false"}, [
                ACCESS,
                valve("org.apache.catalina.valves.RemoteIpValve", requestAttributesEnabled="true"),
                valve("org.apache.catalina.valves.ErrorReportValve", showServerInfo="false", showReport="false"),
                el("Context", {"path": "/app", "docBase": "app"}, [ACCESS]),
            ]),
        ]),
    ]),
])
WEB_XML = el("web-app", {}, [
    el("servlet", {}, [el("servlet-name", text="default"), el("servlet-class", text="org.apache.catalina.servlets.DefaultServlet"),
                       ip("debug", "0"), ip("listings", "false"), ip("readonly", "true")]),
    el("filter", {}, [el("filter-name", text="httpHeaderSecurity"),
                      el("filter-class", text="org.apache.catalina.filters.HttpHeaderSecurityFilter"), ip("hstsEnabled", "true")]),
    el("session-config", {}, [el("session-timeout", text="10"),
                              el("cookie-config", {}, [el("http-only", text="true"), el("secure", text="true")])]),
])
MANAGER_CONTEXT = el("Context", {"antiResourceLocking": "false", "privileged": "true"}, [
    valve("org.apache.catalina.valves.RemoteAddrValve", allow=r"127\.\d+\.\d+\.\d+|::1|0:0:0:0:0:0:0:1"),
    el("Manager", {"maxActiveSessions": "10"}),
])
MANAGER_WEB = el("web-app", {}, [el("session-config", {}, [el("session-timeout", text="10")]),
                                 el("login-config", {}, [el("auth-method", text="CLIENT-CERT")])])
JVM = ["-Dorg.apache.catalina.connector.RECYCLE_FACADES=true", "-Dorg.apache.catalina.STRICT_SERVLET_COMPLIANCE=true",
       "-Dorg.apache.catalina.connector.Response.ENFORCE_ENCODING_IN_GET_WRITER=true",
       "-Dcom.sun.management.jmxremote", "-Dcom.sun.management.jmxremote.authenticate=true",
       "-Dcom.sun.management.jmxremote.ssl=true", "-Dcom.sun.management.jmxremote.host=192.0.2.30",
       "-Djavax.net.ssl.trustStore=/opt/tomcat/conf/truststore.jks"]
GETENT = {"root": ["x", "0", "0", "root", "/root", "/bin/bash"],
          "tomcat": ["x", "1001", "1001", "Apache Tomcat", "/opt/tomcat", "/usr/sbin/nologin"]}


def tfact(lines, ev, green, bad, expect):
    return fact(lines, [("tomcat", *e) if isinstance(e, tuple) else ("tomcat", e) for e in ev], {"tomcat": green},
                {"tomcat": bad}, expect)


def risk(spec, key, what):
    """ISSM/ISSO risk acceptance turns the finding into not-a-finding"""
    s = anyof(spec, R([[f"input.attest.{key} == true"]], [], {}, {}, ""), bad=spec["bad"],
              expect=spec["expect"] + f" (or {what}: input.attest.{key})")
    s["kind"] = "machine+attestation"
    return s


def dir_mode(role, mode, risk_key=None):
    s = tfact([f'_mode_is({T}.dirs.{role}.mode, "{mode}")'], [("dirs", role)],
              {"dirs": {role: {"mode": "0" + mode}}}, {"dirs": {role: {"mode": "0755"}}},
              f"{role} directory must be mode {mode}")
    return risk(s, risk_key, "ISSM risk acceptance") if risk_key else s


def dir_own(role, owner, group, risk_key=None):
    s = tfact([f'_owned({T}.dirs.{role}, "{owner}", "{group}")'], [("dirs", role)],
              {"dirs": {role: {"owner": owner, "group": group}}}, {"dirs": {role: {"owner": "nobody", "group": group}}},
              f"{role} directory must be owned by {owner}:{group}")
    return risk(s, risk_key, "ISSM risk acceptance") if risk_key else s


def list_mode(role, mode, sample, risk_key=None):
    s = ran(tfact([f'_files_mode({T}.file_lists.{role}, "{mode}")'], [("file_lists", role)],
                  {"file_lists": {role: [{"path": sample, "mode": "0" + mode, "owner": "tomcat", "group": "tomcat"}]}},
                  {"file_lists": {role: [{"path": sample, "mode": "0644", "owner": "tomcat", "group": "tomcat"}]}},
                  f"every {role} file must be mode {mode} (no files is not a finding)"), "file_lists")
    return risk(s, risk_key, "ISSM risk acceptance") if risk_key else s


def prop_true(name):
    return tfact([f'_prop_true("{name}")'], ["unit_jvm_options", "process_args"], {},
                 {"unit_jvm_options": [x for x in JVM if name not in x] + [f"-D{name}=false"]},
                 f"-D{name} must be set to true")


def audit(path_expr, what):
    return ran(fact([f"_audit_watch({path_expr})"], [("host", "audit_rules"), ("tomcat", what)],
                    {"host": {"audit_rules": ["-w /opt/tomcat/bin -p wa -k tomcat", "-w /opt/tomcat/conf -p wa -k tomcat",
                                              "-w /opt/tomcat/lib -p wa -k tomcat"]}},
                    {"host": {"audit_rules": ["-w /etc/passwd -p wa -k identity"]}},
                    "auditctl -l must include the tomcat watch rule"), "audit_rules")


MANAGER_EXEMPT = (["_manager_absent"], "manager application deleted")


def mgr(spec):
    return exempt(spec, [MANAGER_EXEMPT[0]], U({"tomcat": {"webapps": ["app"]}}), MANAGER_EXEMPT[1])


SX = f"{T}.server_xml"
GREEN_BASE = {"tomcat": {"server_xml": SERVER_XML, "web_xml": WEB_XML, "context_xml": el("Context", {}, []),
                         "app_context_xmls": {}, "app_web_xmls": {"app": el("web-app", {}, [])},
                         "manager_context_xml": MANAGER_CONTEXT, "manager_web_xml": MANAGER_WEB,
                         "webapps": ["manager", "app"], "catalina_home": "/opt/tomcat", "catalina_base": "/opt/tomcat",
                         "catalina_properties": {"package.access": "sun.,org.apache.catalina."},
                         "unit_jvm_options": JVM, "process_args": ["/usr/bin/java", "-classpath", "/opt/tomcat/bin/bootstrap.jar",
                                                                   "org.apache.catalina.startup.Bootstrap", "start"],
                         "service_user": "tomcat"},
              "collection_status": {"webapps": "ok"}}

TC_RULES = {
    "TCAT-AS-000010": mgr(tfact(["ms := [m | some m in _els(input.tomcat.manager_context_xml, \"Manager\")]", "count(ms) > 0",
                                 "org := _int(input.org_policy.manager_max_active_sessions)", "org >= 1",
                                 'every m in ms {\n\t\t_int(_attr(m, "maxActiveSessions")) == org\n\t}'],
                                ["manager_context_xml"], {},
                                {"manager_context_xml": el("Context", {}, [el("Manager", {"maxActiveSessions": "-1"})])},
                                "manager META-INF/context.xml Manager maxActiveSessions must equal the SSP-defined number")),
    "TCAT-AS-000030": tfact(["fs := [f | some f in _els(input.tomcat.web_xml, \"filter\"); some c in _kids(f, \"filter-class\"); "
                             "_text(c) == \"org.apache.catalina.filters.HttpHeaderSecurityFilter\"]", "count(fs) > 0",
                             'every f in fs {\n\t\tevery v in _init_param(f, "hstsEnabled") {\n\t\t\tlower(v) == "true"\n\t\t}\n\t\tcount(_init_param(f, "hstsEnabled")) == 1\n\t}'],
                            ["web_xml"], {}, {"web_xml": el("web-app", {}, [WEB_XML["children"][0], WEB_XML["children"][2]])},
                            "conf/web.xml must define the HttpHeaderSecurityFilter (not commented out) with hstsEnabled true"),
    "TCAT-AS-000050": tfact([f'every c in _els({SX}, "Context") {{\n\t\t_has_access_valve(c)\n\t}}', f"is_object({SX})"],
                            ["server_xml"], {}, {"server_xml": el("Server", {}, [el("Context", {"path": "/x"}, [])])},
                            "every <Context> in server.xml must nest an AccessLogValve"),
    "TCAT-AS-000060": tfact([f"{T}.keystore_default_password_accepted == false"], ["keystore_default_password_accepted"],
                            {"keystore_default_password_accepted": False}, {"keystore_default_password_accepted": True},
                            "the keystore must not open with the default password changeit"),
    "TCAT-AS-000070": tfact(['_cookie_flag("secure")'], ["web_xml"], {},
                            {"web_xml": el("web-app", {}, [el("session-config", {}, [el("cookie-config", {}, [el("http-only", text="true")])])])},
                            "conf/web.xml session-config cookie-config must set <secure>true</secure>"),
    "TCAT-AS-000080": tfact(['_cookie_flag("http-only")'], ["web_xml"], {},
                            {"web_xml": el("web-app", {}, [el("session-config", {}, [el("cookie-config", {}, [el("secure", text="true")])])])},
                            "conf/web.xml session-config cookie-config must set <http-only>true</http-only>"),
    "TCAT-AS-000090": tfact(['_default_servlet_param("readonly", "true")'], ["web_xml"], {},
                            {"web_xml": el("web-app", {}, [el("servlet", {}, [el("servlet-class", text="org.apache.catalina.servlets.DefaultServlet"), ip("readonly", "false")])])},
                            "DefaultServlet init-param readonly must exist and be true"),
    "TCAT-AS-000100": tfact(["count(_http_connectors) > 0",
                             'every c in _http_connectors {\n\t\t_attr_is(c, "secure", "true")\n\t\t_attr_is(c, "scheme", "https")\n\t}'],
                            ["server_xml"], {}, {"server_xml": el("Server", {}, [el("Connector", {"port": "8080", "protocol": "HTTP/1.1"})])},
                            "every HTTP <Connector> must set secure=\"true\" and scheme=\"https\""),
    "TCAT-AS-000170": na(tfact(['some r in _els(input.tomcat.server_xml, "Valve")', '_class_ends(r, ".RemoteIpValve")',
                                '_attr_is(r, "requestAttributesEnabled", "true")',
                                'count(_access_valves(input.tomcat.server_xml)) > 0',
                                'every v in _access_valves(input.tomcat.server_xml) {\n\t\t_attr_is(v, "requestAttributesEnabled", "true")\n\t}',
                                "input.org_policy.tomcat_behind_proxy == true"],
                               ["server_xml"], {}, {"server_xml": el("Server", {}, [el("Host", {}, [ACCESS])])},
                               "behind a proxy/load balancer: a RemoteIpValve and every AccessLogValve with requestAttributesEnabled true"),
                         [["input.org_policy.tomcat_behind_proxy == false"]], [("org_policy", "tomcat_behind_proxy")],
                         U({"org_policy": {"tomcat_behind_proxy": False}}), "the SSP shows the server is not behind a proxy or load balancer"),
    "TCAT-AS-000180": tfact([f'hs := _els({SX}, "Host")', "count(hs) > 0", "every h in hs {\n\t\t_has_access_valve(h)\n\t}"],
                            ["server_xml"], {}, {"server_xml": el("Server", {}, [el("Host", {"name": "localhost"}, [])])},
                            "every <Host> in server.xml must nest an AccessLogValve"),
    "TCAT-AS-000240": tfact(['_patterns_include("%t")'], ["server_xml"], {},
                            {"server_xml": el("Server", {}, [el("Host", {}, [valve(ALV, pattern="%h %l %u %r %s %b")])])},
                            "every access log Valve pattern must include %t"),
    "TCAT-AS-000250": tfact(['_patterns_include("%h")'], ["server_xml"], {},
                            {"server_xml": el("Server", {}, [el("Host", {}, [valve(ALV, pattern="%l %t %u %r %s %b")])])},
                            "every access log Valve pattern must include %h"),
    "TCAT-AS-000260": tfact(['_patterns_include("%s")'], ["server_xml"], {},
                            {"server_xml": el("Server", {}, [el("Host", {}, [valve(ALV, pattern="%h %l %t %u %r %b")])])},
                            "every access log Valve pattern must include %s"),
    "TCAT-AS-000270": tfact(['_patterns_include(`"%r"`)'], ["server_xml"], {},
                            {"server_xml": el("Server", {}, [el("Host", {}, [valve(ALV, pattern="%h %l %t %u %r %s %b")])])},
                            'every access log Valve pattern must include "%r" (quoted)'),
    "TCAT-AS-000360": dir_mode("base_logs", "750", "tomcat_logs_dir_perm_risk_accepted"),
    "TCAT-AS-000361": list_mode("base_logs_files", "640", "/opt/tomcat/logs/catalina.out", "tomcat_logs_files_perm_risk_accepted"),
    "TCAT-AS-000370": list_mode("base_conf_files", "640", "/opt/tomcat/conf/server.xml", "tomcat_conf_files_perm_risk_accepted"),
    "TCAT-AS-000371": dir_mode("base_conf", "750", "tomcat_conf_dir_perm_risk_accepted"),
    "TCAT-AS-000380": list_mode("home_bin_jars", "640", "/opt/tomcat/bin/bootstrap.jar"),
    "TCAT-AS-000390": dir_mode("home_bin", "750"),
    "TCAT-AS-000450": tfact([f'regex.match(`^0*27$`, trim_space({T}.unit.UMask))'], [("unit", "UMask")],
                            {"unit": {"UMask": "0027"}}, {"unit": {"UMask": "0022"}}, "the tomcat systemd unit UMask must be 0027"),
    "TCAT-AS-000470": tfact([f'every c in _els({SX}, "Connector") {{\n\t\t_not_true(c, "allowTrace")\n\t}}',
                             f"is_object({T}.app_web_xmls)",
                             f'every a in object.keys({T}.app_web_xmls) {{\n\t\tevery e in _els({T}.app_web_xmls[a], "Connector") {{\n\t\t\t_not_true(e, "allowTrace")\n\t\t}}\n\t}}'],
                            ["server_xml", "app_web_xmls"], {},
                            {"server_xml": el("Server", {}, [el("Connector", {"port": "8443", "allowTrace": "true"})])},
                            "no Connector in server.xml or any application web.xml may set allowTrace=\"true\""),
    "TCAT-AS-000490": tfact([f'_attr({SX}, "port") == "-1"', f'{SX}.tag == "Server"'], ["server_xml"], {},
                            {"server_xml": el("Server", {"port": "8005", "shutdown": "SHUTDOWN"})},
                            "the <Server> shutdown port must be -1"),
    "TCAT-AS-000500": attest("tomcat_connectors_and_ports_ssp_approved",
                             "every configured Connector and its port is approved in the SSP"),
    "TCAT-AS-000510": tfact(['_default_servlet_param("debug", "0")'], ["web_xml"], {},
                            {"web_xml": el("web-app", {}, [el("servlet", {}, [el("servlet-class", text="org.apache.catalina.servlets.DefaultServlet"), ip("debug", "1")])])},
                            "DefaultServlet init-param debug must be 0"),
    "TCAT-AS-000520": tfact(['_default_servlet_param("listings", "false")'], ["web_xml"], {},
                            {"web_xml": el("web-app", {}, [el("servlet", {}, [el("servlet-class", text="org.apache.catalina.servlets.DefaultServlet"), ip("listings", "true")])])},
                            "DefaultServlet init-param listings must be false"),
}


def issm(spec, key, what):
    """'If the SSP contains ISSM-documented approval ..., this is not a finding'"""
    return risk(spec, key, what)


def priv_ctx_lines():
    return ["ctxs := array.concat(_els(input.tomcat.context_xml, \"Context\"), "
            "[c | some a in object.keys(input.tomcat.app_context_xmls); some c in _els(input.tomcat.app_context_xmls[a], \"Context\")])",
            "is_object(input.tomcat.app_context_xmls)",
            "privileged := [c | some c in ctxs; not _not_true(c, \"privileged\")]"]


TC_RULES.update({
    "TCAT-AS-000530": issm(tfact([f'hs := _els({SX}, "Host")', "count(hs) > 0",
                                  "every h in hs {\n\t\t_deploy_xml_false(h)\n\t}"],
                                 ["server_xml", "security_manager_enabled"], {"security_manager_enabled": False},
                                 {"server_xml": el("Server", {}, [el("Host", {"name": "localhost", "deployXML": "true"})])},
                                 "every <Host> deployXML must be false (unset is false only when the security manager is enabled)"),
                           "tomcat_deployxml_issm_approved", "ISSM-documented approval for deployXML"),
    "TCAT-AS-000540": issm(tfact([f'hs := _els({SX}, "Host")', "count(hs) > 0",
                                  'every h in hs {\n\t\t_attr_is(h, "autoDeploy", "false")\n\t}'],
                                 ["server_xml"], {}, {"server_xml": el("Server", {}, [el("Host", {"name": "localhost"})])},
                                 "every <Host> must set autoDeploy=\"false\" (unset defaults to true and is a finding)"),
                           "tomcat_autodeploy_issm_approved", "ISSM-documented approval for autoDeploy"),
    "TCAT-AS-000550": tfact([f"is_object({SX})", 'every c in _connectors {\n\t\t_not_true(c, "xpoweredBy")\n\t}'],
                            ["server_xml"], {}, {"server_xml": el("Server", {}, [el("Connector", {"xpoweredBy": "true"})])},
                            "no Connector may set xpoweredBy=\"true\""),
    "TCAT-AS-000560": tfact(["_webapps_listed", 'not _webapp("examples")'], ["webapps"], {},
                            {"webapps": ["manager", "examples"]}, "$CATALINA_BASE/webapps/examples must not exist"),
    "TCAT-AS-000570": tfact([f"{T}.root_webapp_default_content == false"], ["root_webapp_default_content"],
                            {"root_webapp_default_content": False}, {"root_webapp_default_content": True},
                            "the ROOT web application must not hold Tomcat's default application content"),
    "TCAT-AS-000580": tfact(["_webapps_listed", 'not _webapp("docs")'], ["webapps"], {},
                            {"webapps": ["manager", "docs"]}, "$CATALINA_BASE/webapps/docs must not exist"),
    "TCAT-AS-000590": anyof(tfact(priv_ctx_lines() + ["count(privileged) == 0"], ["context_xml", "app_context_xmls"], {}, {}, ""),
                            R([["is_object(input.tomcat.context_xml)", "is_object(input.tomcat.app_context_xmls)",
                                "input.attest.tomcat_privileged_apps_isso_approved == true"]], [], {}, {}, ""),
                            bad={"tomcat": {"app_context_xmls": {"app": el("Context", {"privileged": "true"})}}},
                            expect="no context.xml (conf or application META-INF) sets privileged=\"true\", or every privileged "
                                   "application is ISSO-approved (input.attest.tomcat_privileged_apps_isso_approved)"),
    "TCAT-AS-000600": exempt(tfact([f'some r in _els({SX}, "Realm")', '_class_ends(r, ".JNDIRealm")'], ["server_xml"], {},
                                   {"server_xml": el("Server", {}, [el("Realm", {"className": "org.apache.catalina.realm.UserDatabaseRealm"})])},
                                   "a JNDIRealm must be configured (not commented out) in server.xml"),
                             ["_webapps_listed", f'not "manager" in {T}.webapps', f'not "host-manager" in {T}.webapps'],
                             U({"tomcat": {"webapps": ["app"]}}), "manager and host-manager deleted"),
    "TCAT-AS-000610": tfact(['not "false" in {lower(trim(v, `"\'`)) | some v in _prop_vals("com.sun.management.jmxremote.authenticate")}',
                             "is_array(input.tomcat.unit_jvm_options)", "is_array(input.tomcat.process_args)"],
                            ["unit_jvm_options", "process_args"], {},
                            {"process_args": ["/usr/bin/java", "-Dcom.sun.management.jmxremote.authenticate=false"]},
                            "-Dcom.sun.management.jmxremote.authenticate=false must not be set"),
    "TCAT-AS-000630": na(tfact(["_jmx_used", 'not "false" in {lower(trim(v, `"\'`)) | some v in _prop_vals("com.sun.management.jmxremote.ssl")}'],
                               ["unit_jvm_options", "process_args"], {},
                               {"unit_jvm_options": [x for x in JVM if "jmxremote.ssl" not in x] + ["-Dcom.sun.management.jmxremote.ssl=false"]},
                               "JMX remote in use: -Dcom.sun.management.jmxremote.ssl must not be false"),
                         [["_jmx_unused"]], [("tomcat", "unit_jvm_options"), ("tomcat", "process_args")],
                         U({"tomcat": {"unit_jvm_options": [x for x in JVM if "jmxremote" not in x]}}),
                         "jmxremote management extensions are not used"),
    "TCAT-AS-000690": tfact([f'rs := [r | some r in _els({SX}, "Realm"); _class_ends(r, ".JNDIRealm")]', "count(rs) > 0",
                             'every r in rs {\n\t\tstartswith(lower(_attr(r, "connectionURL")), "ldaps://")\n\t}'],
                            ["server_xml"], {},
                            {"server_xml": el("Server", {}, [el("Realm", {"className": "org.apache.catalina.realm.JNDIRealm", "connectionURL": "ldap://ldap.example.com:389"})])},
                            "a JNDIRealm must exist and its connectionURL must use ldaps://"),
    "TCAT-AS-000700": na(tfact(["_dod_truststore"], ["truststore_issuers"],
                               {"truststore_issuers": ["CN=DoD Root CA 3, OU=PKI, OU=DoD, O=U.S. Government, C=US"]},
                               {"truststore_issuers": ["CN=Example Root CA, O=Example, C=US"]},
                               "the truststore must hold a CA certificate issued by a DoW PKI/PKE CA"),
                         [["input.attest.tomcat_no_mutual_tls_connections_documented == true"]], [],
                         U({"attest": {"tomcat_no_mutual_tls_connections_documented": True}, "tomcat": {"truststore_issuers": []}}),
                         "the system documentation shows no connections requiring mutual authentication"),
    "TCAT-AS-000710": tfact([f"k := {T}.keystore_file", '_file_is(k, "640", "root", "tomcat")',
                             f'startswith(k.path, concat("", [trim_suffix({T}.catalina_home, "/"), "/"]))'],
                            ["keystore_file", "catalina_home"],
                            {"keystore_file": {"path": "/opt/tomcat/conf/tomcat.jks", "mode": "0640", "owner": "root", "group": "tomcat"}},
                            {"keystore_file": {"path": "/etc/pki/tomcat.jks", "mode": "0640", "owner": "root", "group": "tomcat"}},
                            "the keystore file must be mode 640, owned by root:tomcat, and inside the Tomcat folder"),
    "TCAT-AS-000750": tfact([f'some e in _els({SX}, "Listener")', '_attr(e, "FIPSMode") == "on"',
                             f"{T}.catalina_out_fips_error == false"],
                            ["server_xml", "catalina_out_fips_error"], {"catalina_out_fips_error": False},
                            {"catalina_out_fips_error": True},
                            "server.xml must set FIPSMode=\"on\" and catalina.out must not report failing to set FIPSMODE"),
    "TCAT-AS-000780": exempt(allof(tfact(['_nonempty(_prop("com.sun.management.jmxremote.host"))'], ["unit_jvm_options", "process_args"], {},
                                         {"unit_jvm_options": [x for x in JVM if "jmxremote.host" not in x]},
                                         "JMX in use: -Dcom.sun.management.jmxremote.host must name an address"),
                                   attest("tomcat_jmx_host_on_management_network",
                                          "the JMX host address is in the SSP's dedicated management address space")),
                             ["_jmx_unused"], U({"tomcat": {"unit_jvm_options": [x for x in JVM if "jmxremote" not in x]}}),
                             "JMX not used"),
    "TCAT-AS-000790": mgr(allof(tfact(['vs := [v | some v in _els(input.tomcat.manager_context_xml, "Valve"); '
                                       'regex.match(`\\.Remote(Addr|CIDR)Valve$`, _attr(v, "className"))]', "count(vs) > 0",
                                       'every v in vs {\n\t\t_nonempty(_attr(v, "allow"))\n\t}'],
                                      ["manager_context_xml"], {}, {"manager_context_xml": el("Context", {}, [el("Manager", {"maxActiveSessions": "10"})])},
                                      "manager context.xml must hold a RemoteAddrValve or RemoteCIDRValve with an allow list"),
                                attest("tomcat_manager_allow_list_management_only",
                                       "the manager allow list restricts access to localhost or the documented management network"))),
    "TCAT-AS-000800": exempt(issm(tfact(["is_array(input.org_policy.proxied_addresses)",
                                         'every c in _connectors {\n\t\t_mutual_if_proxied(c)\n\t}', "input.org_policy.tomcat_behind_proxy == true"],
                                        ["server_xml"], {"server_xml": SERVER_XML},
                                        {"server_xml": el("Server", {}, [el("Connector", {"address": "192.0.2.20", "clientAuth": "false"})])},
                                        "every Connector on a proxied/load-balanced address must require client certificates "
                                        "(clientAuth=\"true\" or SSLHostConfig certificateVerification=\"required\")"),
                                   "tomcat_proxy_mutual_auth_risk_accepted", "a documented risk acceptance"),
                             ["input.org_policy.tomcat_behind_proxy == false"], U({"org_policy": {"tomcat_behind_proxy": False},
                                                                                   "tomcat": {"server_xml": el("Server", {}, [el("Connector", {"address": "192.0.2.20"})])}}),
                             "no proxy or load balancer in use"),
    "TCAT-AS-000820": prop_true("org.apache.catalina.connector.RECYCLE_FACADES"),
    "TCAT-AS-000860": na(allof(tfact([f'cl := _els({SX}, "Cluster")', "count(cl) > 0",
                                      'every c in cl {\n\t\tsome i in _els(c, "Interceptor")\n\t\t_class_ends(i, ".EncryptInterceptor")\n\t}'],
                                     ["server_xml"], {}, {"server_xml": el("Server", {}, [el("Cluster", {"className": "org.apache.catalina.ha.tcp.SimpleTcpCluster"})])},
                                     "every <Cluster> must use the EncryptInterceptor"),
                               attest("tomcat_cluster_traffic_private_network", "cluster traffic is on a private network or VLAN")),
                         [[f'count(_els({SX}, "Cluster")) == 0']], [("tomcat", "server_xml")], "green_fixture",
                         "no <Cluster> element (not clustered)"),
    "TCAT-AS-000920": tfact([f'vs := [v | some v in _els({SX}, "Valve"); _class_ends(v, ".ErrorReportValve")]', "count(vs) > 0",
                             'every v in vs {\n\t\t_attr_is(v, "showServerInfo", "false")\n\t}'],
                            ["server_xml"], {}, {"server_xml": el("Server", {}, [el("Host", {}, [valve("org.apache.catalina.valves.ErrorReportValve")])])},
                            "an ErrorReportValve must be defined with showServerInfo=\"false\""),
    "TCAT-AS-000930": mgr(tfact([f"{T}.manager_error_pages_sample_content == false"], ["manager_error_pages_sample_content"],
                                {"manager_error_pages_sample_content": False}, {"manager_error_pages_sample_content": True},
                                "manager 401/402/403.jsp must be customized with the sample users and passwords removed")),
    "TCAT-AS-000940": tfact([f'vs := [v | some v in _els({SX}, "Valve"); _class_ends(v, ".ErrorReportValve")]', "count(vs) > 0",
                             'every v in vs {\n\t\t_attr_is(v, "showReport", "false")\n\t}'],
                            ["server_xml"], {}, {"server_xml": el("Server", {}, [el("Host", {}, [valve("org.apache.catalina.valves.ErrorReportValve", showServerInfo="false")])])},
                            "an ErrorReportValve must be defined with showReport=\"false\""),
})

TC_HELPERS += r'''
_deploy_xml_false(h) if _attr_is(h, "deployXML", "false")

# unset: Tomcat's default is false only when the security manager is enabled
_deploy_xml_false(h) if {
	not _has_attr(h, "deployXML")
	input.tomcat.security_manager_enabled == true
}

_mutual(c) if _attr_is(c, "clientAuth", "true")

_mutual(c) if {
	some s in _kids(c, "SSLHostConfig")
	_attr_is(s, "certificateVerification", "required")
}

_mutual_if_proxied(c) if _attr_count(c, "address") == 0

_mutual_if_proxied(c) if {
	a := _attr(c, "address")
	not a in input.org_policy.proxied_addresses
}

_mutual_if_proxied(c) if {
	_attr(c, "address") in input.org_policy.proxied_addresses
	_mutual(c)
}

_lockout_realms := [r | some r in _els(input.tomcat.server_xml, "Realm"); _class_ends(r, ".LockOutRealm")]

# a LockOutRealm at Engine or Host level covers the manager context; one in the manager's context.xml also counts
_lockout_covers_manager if {
	some p in array.concat(_els(input.tomcat.server_xml, "Engine"), _els(input.tomcat.server_xml, "Host"))
	some r in _kids(p, "Realm")
	_class_ends(r, ".LockOutRealm")
}

_lockout_covers_manager if {
	some r in _els(input.tomcat.manager_context_xml, "Realm")
	_class_ends(r, ".LockOutRealm")
}

_session_timeout_10(tree) if {
	some t in _els(tree, "session-timeout")
	_int(_text(t)) == 10
}

# "configured to be 10 minutes in at least one of these files"
_manager_timeout_10 if _session_timeout_10(input.tomcat.manager_web_xml)

_manager_timeout_10 if _session_timeout_10(input.tomcat.web_xml)

_tomcat_patch := to_number(split(input.tomcat.version, ".")[2]) if {
	regex.match(`^9\.0\.[0-9]+(\.[0-9]+)?$`, input.tomcat.version)
}
'''

TC_RULES.update({
    "TCAT-AS-000970": mgr(tfact(["is_object(input.tomcat.web_xml)", "_manager_timeout_10"],
                                ["manager_web_xml", "web_xml"], {},
                                {"manager_web_xml": el("web-app", {}, [el("session-config", {}, [el("session-timeout", text="30")])]),
                                 "web_xml": el("web-app", {}, [el("session-config", {}, [el("session-timeout", text="15")])])},
                                "session-timeout must be 10 minutes in the manager web.xml or conf/web.xml")),
    "TCAT-AS-001020": tfact(["count(_lockout_realms) > 0", "_lockout_covers_manager"], ["server_xml"], {},
                            {"server_xml": el("Server", {}, [el("Engine", {}, [el("Realm", {"className": "org.apache.catalina.realm.JNDIRealm"})])])},
                            "a LockOutRealm must be configured and cover the management application context"),
    "TCAT-AS-001030": tfact(["count(_lockout_realms) > 0", 'every r in _lockout_realms {\n\t\t_int(_attr(r, "failureCount")) == 5\n\t}'],
                            ["server_xml"], {},
                            {"server_xml": el("Server", {}, [el("Engine", {}, [el("Realm", {"className": "org.apache.catalina.realm.LockOutRealm", "failureCount": "10", "lockOutTime": "600"})])])},
                            "every LockOutRealm must set failureCount=\"5\""),
    "TCAT-AS-001040": tfact(["count(_lockout_realms) > 0", 'every r in _lockout_realms {\n\t\t_int(_attr(r, "lockOutTime")) == 600\n\t}'],
                            ["server_xml"], {},
                            {"server_xml": el("Server", {}, [el("Engine", {}, [el("Realm", {"className": "org.apache.catalina.realm.LockOutRealm", "failureCount": "5", "lockOutTime": "300"})])])},
                            "every LockOutRealm must set lockOutTime=\"600\""),
    "TCAT-AS-001050": fact(["is_object(input.host.getent_passwd)", "count(_tomcat_accounts) > 0",
                            'every n in _tomcat_accounts {\n\t\tinput.host.getent_passwd[n][5] in {"/usr/sbin/nologin", "/sbin/nologin"}\n\t}'],
                           [("host", "getent_passwd")], {"host": {"getent_passwd": GETENT}},
                           {"host": {"getent_passwd": {**GETENT, "tomcat": ["x", "1001", "1001", "Apache Tomcat", "/opt/tomcat", "/bin/bash"]}}},
                           "every /etc/passwd entry for tomcat must have the shell /usr/sbin/nologin (/sbin/nologin is the same file on RHEL)"),
    "TCAT-AS-001060": anyof(fact(["e := input.host.getent_passwd[input.tomcat.service_user]", "_int(e[1]) >= 1000"],
                                 [("tomcat", "service_user"), ("host", "getent_passwd")], {}, {}, ""),
                            R([["e := input.host.getent_passwd[input.tomcat.service_user]", "uid := _int(e[1])", "uid > 0",
                                "input.attest.tomcat_privileged_uid_documented_approved == true"]], [], {}, {}, ""),
                            bad={"tomcat": {"service_user": "root"}},
                            expect="the catalina process must not run as UID 0, and a UID below 1000 (privileged) needs documented "
                                   "approval (input.attest.tomcat_privileged_uid_documented_approved)"),
    "TCAT-AS-001080": tfact(['_patterns_include("%u")'], ["server_xml"], {},
                            {"server_xml": el("Server", {}, [el("Host", {}, [valve(ALV, pattern="%h %l %t %r %s %b")])])},
                            "every access log Valve pattern must include %u"),
    "TCAT-AS-001200": dir_own("catalina_home", "root", "tomcat"),
    # the ISSM risk acceptance covers the GROUP only: "Ownership must not be changed", so the owner stays root
    "TCAT-AS-001220": (lambda s: (s.update(kind="machine+attestation") or s))(anyof(
        dir_own("base_conf", "root", "tomcat"),
        R([[f'{T}.dirs.base_conf.owner == "root"', "input.attest.tomcat_conf_dir_group_risk_accepted == true"]], [], {}, {}, ""),
        bad={"tomcat": {"dirs": {"base_conf": {"owner": "nobody", "group": "tomcat"}}}},
        expect="base_conf directory must be owned by root:tomcat (or, under ISSM risk acceptance of the group: "
               "input.attest.tomcat_conf_dir_group_risk_accepted, owner still root)")),
    "TCAT-AS-001250": dir_own("base_logs", "tomcat", "tomcat", "tomcat_logs_dir_owner_risk_accepted"),
    "TCAT-AS-001260": dir_own("base_temp", "tomcat", "tomcat", "tomcat_temp_dir_owner_risk_accepted"),
    "TCAT-AS-001270": dir_mode("base_temp", "750", "tomcat_temp_dir_perm_risk_accepted"),
    "TCAT-AS-001280": dir_own("base_work", "tomcat", "tomcat", "tomcat_work_dir_owner_risk_accepted"),
    "TCAT-AS-001320": mgr(tfact(['ams := _els(input.tomcat.manager_web_xml, "auth-method")', "count(ams) > 0",
                                 'every a in ams {\n\t\tupper(_text(a)) == "CLIENT-CERT"\n\t}'],
                                ["manager_web_xml"], {}, {"manager_web_xml": el("web-app", {}, [el("login-config", {}, [el("auth-method", text="BASIC")])])},
                                "the manager application auth-method must be CLIENT-CERT")),
    "TCAT-AS-001430": tfact(["_dod_truststore"], ["truststore_issuers"], {}, {"truststore_issuers": ["CN=Example Root CA, O=Example, C=US"]},
                            "the truststore must hold a CA certificate issued by a DoW PKI/PKE CA"),
    "TCAT-AS-001460": na(tfact([f'count(_els({SX}, "Cluster")) > 0', "input.org_policy.rmf_availability_high == true"],
                               ["server_xml"], {}, {"server_xml": SERVER_XML},
                               "a system categorized high for availability must be clustered (a <Cluster> element in server.xml)"),
                         [["input.org_policy.rmf_availability_high == false"]], [("org_policy", "rmf_availability_high")],
                         "green_fixture", "the system is not categorized high within the RMF"),
    "TCAT-AS-001470": tfact(["latest := _int(input.reference.tomcat9_latest_patch)", "_tomcat_patch >= latest - 1"],
                            ["version"], {"version": "9.0.98.0"}, {"version": "9.0.80.0"},
                            "Tomcat 9 must be no more than one patch release behind the latest secure version"),
    "TCAT-AS-001560": tfact([f'es := _els({SX}, "Engine")', "count(es) > 0", "every e in es {\n\t\t_has_access_valve(e)\n\t}"],
                            ["server_xml"], {}, {"server_xml": el("Server", {}, [el("Engine", {"name": "Catalina"}, [])])},
                            "an AccessLogValve must be nested in the <Engine>"),
    "TCAT-AS-001590": audit(f'concat("", [trim_suffix({T}.catalina_home, "/"), "/bin"])', "catalina_home"),
    "TCAT-AS-001591": audit(f'concat("", [trim_suffix({T}.catalina_base, "/"), "/conf"])', "catalina_base"),
    "TCAT-AS-001592": audit(f'concat("", [trim_suffix({T}.catalina_home, "/"), "/lib"])', "catalina_home"),
    "TCAT-AS-001640": tfact(["_dod_truststore"], ["truststore_issuers"], {}, {"truststore_issuers": ["CN=Example Root CA, O=Example, C=US"]},
                            "the truststore must hold a CA certificate issued by a DoW PKI/PKE CA"),
    "TCAT-AS-001660": risk(prop_true("org.apache.catalina.STRICT_SERVLET_COMPLIANCE"),
                           "tomcat_strict_servlet_compliance_risk_accepted", "ISSM risk acceptance"),
    "TCAT-AS-001670": prop_true("org.apache.catalina.connector.RECYCLE_FACADES"),
    "TCAT-AS-001680": na(tfact(["is_object(input.tomcat.catalina_properties)",
                                "is_array(input.tomcat.unit_jvm_options)", "is_array(input.tomcat.process_args)",
                                'ab := object.get(input.tomcat.catalina_properties, "org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH", "")',
                                "is_string(ab)", 'lower(trim_space(ab)) != "true"',
                                'not "true" in {lower(v) | some v in _prop_vals("org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH")}'],
                               ["catalina_properties", "unit_jvm_options", "process_args"], {},
                               {"catalina_properties": {"org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH": "true"}},
                               "org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH must not be true"),
                         [["input.attest.tomcat_allow_backslash_isso_risk_accepted == true"]], [],
                         U({"tomcat": {"catalina_properties": {"org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH": "true"}},
                            "attest": {"tomcat_allow_backslash_isso_risk_accepted": True}}),
                         "the ISSO has accepted the risk of enabling ALLOW_BACKSLASH"),
    "TCAT-AS-001690": prop_true("org.apache.catalina.connector.Response.ENFORCE_ENCODING_IN_GET_WRITER"),
    "TCAT-AS-001700": attest("tomcat_management_roles_isso_approved",
                             "users and roles with Tomcat management rights (e.g. manager-script) are documented and ISSO-approved"),
    "TCAT-AS-001710": attest("tomcat_hosted_apps_documented_in_ssp", "every application in $CATALINA_BASE/webapps is documented in the SSP"),
    "TCAT-AS-001720": attest("tomcat_connectors_isso_approved_in_ssp", "every configured Connector and its port is ISSO-approved and in the SSP"),
    "TCAT-AS-001730": allof(tfact(["count(_connectors) > 0", 'every c in _connectors {\n\t\t_nonempty(_attr(c, "address"))\n\t}'],
                                  ["server_xml"], {}, {"server_xml": el("Server", {}, [el("Connector", {"port": "8443"})])},
                                  "every Connector must set an address attribute"),
                            attest("tomcat_connector_addresses_match_ssp", "each Connector address is the interface the SSP specifies")),
    "TCAT-AS-001731": attest("os_alerts_sa_isso_on_audit_processing_failure",
                             "the operating system alerts the SA and ISSO on an audit processing failure"),
})

TC_RULES["TCAT-AS-000860"]["pass_case"] = U({"tomcat": {"server_xml": el("Server", {}, [el("Cluster", {"className": "org.apache.catalina.ha.tcp.SimpleTcpCluster"}, [
    el("Channel", {}, [el("Interceptor", {"className": "org.apache.catalina.tribes.group.interceptors.EncryptInterceptor"})])])])}})
TC_RULES["TCAT-AS-001460"]["pass_case"] = U({"org_policy": {"rmf_availability_high": True},
                                             "tomcat": {"server_xml": el("Server", {}, [el("Cluster", {})])}})
TC_RULES["TCAT-AS-001460"]["bad"] = {"tomcat": {"server_xml": SERVER_XML}}
TC_RULES["TCAT-AS-000860"]["bad"] = {"tomcat": {"server_xml": el("Server", {}, [el("Cluster", {"className": "org.apache.catalina.ha.tcp.SimpleTcpCluster"})])}}
TC_RULES["TCAT-AS-001470"]["ev"].append(("reference", "tomcat9_latest_patch"))
for _k in ("TCAT-AS-000590", "TCAT-AS-001060"):
    TC_RULES[_k]["kind"] = "machine+attestation"

GREEN_BASE["org_policy"] = {"manager_max_active_sessions": 10, "tomcat_behind_proxy": True,
                            "proxied_addresses": ["192.0.2.20"], "rmf_availability_high": False}
GREEN_BASE["reference"] = {"tomcat9_latest_patch": 98}
GREEN_BASE["collection_status"].update({"file_lists": "ok", "audit_rules": "ok"})


def sx(*children, **attrs):
    return U({"tomcat": {"server_xml": el("Server", attrs, list(children))}})


TC_PROBES = [
    ("TCAT-AS-000610", U({"tomcat": {"unit_jvm_options": ['-Dcom.sun.management.jmxremote.authenticate="false"']}}), "Open"),
    ("TCAT-AS-001220", U({"tomcat": {"dirs": {"base_conf": {"owner": "tomcat", "group": "tomcat"}}},
                          "attest": {"tomcat_conf_dir_group_risk_accepted": True}}), "Open"),   # ownership must not change
    ("TCAT-AS-001220", U({"tomcat": {"dirs": {"base_conf": {"owner": "root", "group": "wheel"}}},
                          "attest": {"tomcat_conf_dir_group_risk_accepted": True}}), "Not_a_Finding"),
    ("TCAT-AS-000630", U({"tomcat": {"unit_jvm_options": ['-Dcom.sun.management.jmxremote', '-Dcom.sun.management.jmxremote.ssl="false"']}}), "Open"),
    ("TCAT-AS-000010", U({"tomcat": {"manager_context_xml": el("Context", {}, [el("Manager", {"maxactivesessions": "10", "maxActiveSessions": "-1"})])}}), "Open"),
    ("TCAT-AS-000010", U({"tomcat": {"manager_context_xml": el("Context", {}, [])}}), "Open"),
    ("TCAT-AS-000010", RM([("tomcat", "manager_context_xml")]), "Open"),   # manager listed, its context.xml not collected
    ("TCAT-AS-000050", sx(el("Host", {}, [el("Context", {}, [valve("org.apache.catalina.valves.ErrorReportValve")])])), "Open"),
    ("TCAT-AS-000100", sx(el("Connector", {"protocol": "AJP/1.3", "port": "8009"}), el("Connector", {"port": "8443", "secure": "true", "scheme": "https"})), "Not_a_Finding"),
    ("TCAT-AS-000100", sx(el("Connector", {"port": "8443", "secure": "true", "scheme": "http"})), "Open"),
    ("TCAT-AS-000170", U({"org_policy": {"tomcat_behind_proxy": "false"}}), "Open"),
    ("TCAT-AS-000240", sx(el("Engine", {}, [valve(ALV, pattern="common")])), "Not_a_Finding"),
    ("TCAT-AS-000240", sx(el("Engine", {}, [valve(ALV)])), "Open"),
    ("TCAT-AS-000270", sx(el("Engine", {}, [valve(ALV, pattern="%h %l %t %u %r %s %b")])), "Open"),
    ("TCAT-AS-000360", U({"tomcat": {"dirs": {"base_logs": {"mode": "0700"}}}}), "Open"),
    ("TCAT-AS-000360", U({"tomcat": {"dirs": {"base_logs": {"mode": "02750"}}}}), "Open"),
    ("TCAT-AS-000360", U({"tomcat": {"dirs": {"base_logs": {"mode": "0700"}}}, "attest": {"tomcat_logs_dir_perm_risk_accepted": True}}), "Not_a_Finding"),
    ("TCAT-AS-000361", U({"tomcat": {"file_lists": {"base_logs_files": []}}}), "Not_a_Finding"),
    ("TCAT-AS-000361", RM([("collection_status", "file_lists")]), "Open"),
    ("TCAT-AS-000370", U({"tomcat": {"file_lists": {"base_conf_files": [{"path": "/opt/tomcat/conf/server.xml", "mode": "0600", "owner": "root", "group": "tomcat"}]}}}), "Open"),
    ("TCAT-AS-000450", U({"tomcat": {"unit": {"UMask": "027"}}}), "Not_a_Finding"),
    ("TCAT-AS-000450", U({"tomcat": {"unit": {"UMask": "0077"}}}), "Open"),
    ("TCAT-AS-000470", U({"tomcat": {"app_web_xmls": {"app": el("web-app", {}, [el("Connector", {"allowTrace": "TRUE"})])}}}), "Open"),
    ("TCAT-AS-000490", sx(port="8005"), "Open"),
    ("TCAT-AS-000510", U({"tomcat": {"web_xml": el("web-app", {}, [el("servlet", {}, [el("servlet-class", text="org.apache.catalina.servlets.DefaultServlet")])])}}), "Open"),
    ("TCAT-AS-000530", sx(el("Host", {"name": "localhost"})), "Open"),
    ("TCAT-AS-000530", U({"tomcat": {"server_xml": el("Server", {}, [el("Host", {"name": "localhost"})]), "security_manager_enabled": True}}), "Not_a_Finding"),
    ("TCAT-AS-000540", U({"tomcat": {"server_xml": el("Server", {}, [el("Host", {"name": "localhost", "autoDeploy": "true"})])},
                          "attest": {"tomcat_autodeploy_issm_approved": True}}), "Not_a_Finding"),
    ("TCAT-AS-000560", RM([("collection_status", "webapps")]), "Open"),
    ("TCAT-AS-000590", U({"tomcat": {"context_xml": el("Context", {"Privileged": "true"})}}), "Open"),
    ("TCAT-AS-000590", U({"tomcat": {"context_xml": el("Context", {"privileged": "true"})},
                          "attest": {"tomcat_privileged_apps_isso_approved": True}}), "Not_a_Finding"),
    ("TCAT-AS-000600", U({"tomcat": {"webapps": ["app", "host-manager"], "server_xml": el("Server", {}, [])}}), "Open"),
    ("TCAT-AS-000610", U({"tomcat": {"unit_jvm_options": ["-Dcom.sun.management.jmxremote.authenticate=FALSE"]}}), "Open"),
    ("TCAT-AS-000630", U({"tomcat": {"process_args": ["/usr/bin/java", "-Dcom.sun.management.jmxremote.ssl=false"]}}), "Open"),
    ("TCAT-AS-000630", RM([("tomcat", "process_args")], {"tomcat": {"unit_jvm_options": []}}), "Open"),   # NA needs both listings
    ("TCAT-AS-000690", sx(el("Engine", {}, [el("Realm", {"className": "org.apache.catalina.realm.JNDIRealm"})])), "Open"),
    ("TCAT-AS-000700", U({"tomcat": {"truststore_issuers": ["CN=DoD Root CA 3, OU=PKI, OU=DoD, O=Example Corp, C=US"]}}), "Open"),
    ("TCAT-AS-000710", U({"tomcat": {"keystore_file": {"path": "/opt/tomcat-evil/k.jks", "mode": "0640", "owner": "root", "group": "tomcat"}}}), "Open"),
    ("TCAT-AS-000750", sx(el("Listener", {"className": "org.apache.catalina.core.AprLifecycleListener", "FIPSMode": "yes"})), "Open"),
    ("TCAT-AS-000780", U({"tomcat": {"unit_jvm_options": [x for x in JVM if "jmxremote" not in x], "process_args": ["/usr/bin/java", "-Dcom.sun.management.jmxremote.port=9010"]}}), "Open"),
    ("TCAT-AS-000790", U({"tomcat": {"manager_context_xml": el("Context", {}, [valve("org.apache.catalina.valves.RemoteAddrValve")])}}), "Open"),
    ("TCAT-AS-000800", U({"tomcat": {"server_xml": el("Server", {}, [el("Connector", {"address": "192.0.2.99", "clientAuth": "false"})])}}), "Not_a_Finding"),
    ("TCAT-AS-001030", sx(el("Engine", {}, [el("Realm", {"className": "org.apache.catalina.realm.LockOutRealm", "lockOutTime": "600"})])), "Open"),
    ("TCAT-AS-001050", U({"host": {"getent_passwd": {**GETENT, "tomcat": ["x", "1001", "1001", "", "/opt/tomcat", "/bin/false"]}}}), "Open"),
    ("TCAT-AS-001060", U({"tomcat": {"service_user": "tomcat"}, "host": {"getent_passwd": {**GETENT, "tomcat": ["x", "53", "53", "", "/opt/tomcat", "/sbin/nologin"]}}}), "Open"),
    ("TCAT-AS-001060", U({"tomcat": {"service_user": "root"}, "attest": {"tomcat_privileged_uid_documented_approved": True}}), "Open"),
    ("TCAT-AS-001060", U({"host": {"getent_passwd": {**GETENT, "tomcat": ["x", True, "53", "", "/opt/tomcat", "/sbin/nologin"]}}}), "Open"),
    ("TCAT-AS-001470", U({"tomcat": {"version": "9.0.97.0"}}), "Not_a_Finding"),
    ("TCAT-AS-001470", U({"tomcat": {"version": "9.0.96.0"}}), "Open"),
    ("TCAT-AS-001470", U({"tomcat": {"version": "10.1.30"}}), "Open"),
    ("TCAT-AS-001590", U({"host": {"audit_rules": ["-w /opt/tomcat/bin -p w -k tomcat"]}}), "Open"),
    ("TCAT-AS-001670", U({"tomcat": {"process_args": ["/usr/bin/java", "-Dorg.apache.catalina.connector.RECYCLE_FACADES=false"]}}), "Open"),
    ("TCAT-AS-001680", U({"tomcat": {"unit_jvm_options": "-Dorg.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH=true"}}), "Open"),
    ("TCAT-AS-001680", U({"tomcat": {"catalina_properties": {"org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH": True}}}), "Open"),
    ("TCAT-AS-000470", sx(el("Connector", {"port": "8443", "allowTrace": "false", "AllowTrace": "true"})), "Open"),
    ("TCAT-AS-000550", sx(el("Connector", {"port": "8443", "xpoweredBy": "false", "XPoweredBy": "true"})), "Open"),
    ("TCAT-AS-000590", U({"tomcat": {"context_xml": el("Context", {"privileged": "false", "Privileged": "true"})}}), "Open"),
    ("TCAT-AS-000800", U({"tomcat": {"server_xml": el("Server", {}, [el("Connector", {"address": "192.0.2.99", "Address": "192.0.2.20", "clientAuth": "false"})])}}), "Open"),
    ("TCAT-AS-001680", U({"tomcat": {"unit_jvm_options": JVM + ["-Dorg.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH=true"]}}), "Open"),
]


_X = ("tomcat", "server_xml", "children")
_M = ("tomcat", "manager_web_xml", "children")
TC_PROBES += [
    # evidence that cannot be read: each place, as a text, without its tag and without its children
    ("TCAT-AS-000240", P(_X + (0,), "unreadable"), "Open"),
    ("TCAT-AS-000240", P(_X + (1, "children", 0, "children"), None), "Open"),
    ("TCAT-AS-000240", P(_X + (1, "children", 0, "children"), "unreadable"), "Open"),
    ("TCAT-AS-000240", P(_X + (1, "children", 0, "children", 0), "unreadable"), "Open"),
    ("TCAT-AS-000240", P(_X + (1, "children", 0, "children", 0, "tag"), None), "Open"),
    ("TCAT-AS-001320", P(_M + (0, "children"), None), "Open"),
    ("TCAT-AS-001320", P(_M + (0, "children", 0, "tag"), None), "Open"),
    ("TCAT-AS-001320", P(_M + (0,), "unreadable"), "Open"),
    ("TCAT-AS-000560", U({"tomcat": {"webapps": ["app", "examples.war"]}}), "Open"),
    ("TCAT-AS-000580", U({"tomcat": {"webapps": ["app", "docs.war"]}}), "Open"),
    # a web application list that cannot be read does not show that the manager application is deleted
    ("TCAT-AS-001320", U({"tomcat": {"webapps": [{"name": "manager"}], "manager_web_xml": el("web-app", children=[el("auth-method", text="BASIC")])}}), "Open"),
    ("TCAT-AS-000600", U({"tomcat": {"webapps": [{"name": "manager"}], "server_xml": el("Server")}}), "Open"),
    # attribute values and element text that are not text, beside compliant siblings
    ("TCAT-AS-000240", P(_X + (1, "children", 1, "children", 0, "attrs", "className"), None), "Open"),
    ("TCAT-AS-000520", U({"tomcat": {"web_xml": el("web-app", children=WEB_XML["children"] + [el("servlet", children=[el("servlet-class", text=None)])])}}), "Open"),
    # a malformed account beside a good one
    ("TCAT-AS-001050", U({"host": {"getent_passwd": {**GETENT, "tomcat2": "tomcat"}}}), "Open"),
    ("TCAT-AS-001050", U({"host": {"getent_passwd": {**GETENT, "tomcat2": ["x", "1003", "1003"]}}}), "Open"),
]

PLATFORMS = {
    "apache_tomcat_application_server_9": {
        "dir": "apache_tomcat_9", "platform": "Apache Tomcat Application Server 9", "domains": "[web-server, linux]",
        "rules": TC_RULES, "contract": TC_CONTRACT, "helpers": TC_HELPERS, "probes": TC_PROBES, "green_base": GREEN_BASE},
}
