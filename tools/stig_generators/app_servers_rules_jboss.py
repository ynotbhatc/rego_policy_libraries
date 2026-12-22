"""Logic table: JBoss Enterprise Application Platform 6.3 STIG (JBOS-AS) V2R6.

Read by gen_app_servers.py. Every entry was written against the rule's own check text in
catalogs/jboss_eap_6_3.json. Most checks run jboss-cli `ls` / `:read-resource` queries; the facts are those
query results, normalised by the collector across standalone (/core-service=management, /subsystem=...) and
managed-domain (/host=master/core-service=management, /profile=<p>/subsystem=...) addressing.
"""
from gen_app_servers import R, allof, anyof, attest, fact, na, exempt, ran, U, RM, P

JB_CONTRACT = """
One evaluation per JBoss EAP 6.3 server (standalone) or host controller (managed domain). Query results come
from `jboss-cli.sh --connect --output-json` run with ansible.builtin.command (attribute names as the CLI
prints them, values typed: booleans, numbers, strings, null for undefined).
  input.jboss.launch_type                  : "STANDALONE" or "DOMAIN" (`ls` launch-type)
  input.jboss.is_domain_controller         : this host is the domain controller (bool; false for standalone)
  input.jboss.management.interfaces        : {<name>: attributes of management-interface=<name>}
                                             (http-interface: secure-socket-binding, secure-port, security-realm,
                                             console-enabled; native-interface: security-realm, ...)
  input.jboss.management.security_realms   : {<realm>: {"authentication": {<mechanism>: {attributes}}}}
                                             mechanisms as the CLI lists them: local, properties, ldap, truststore
  input.jboss.management.ldap_connections  : {<name>: {url}} (core-service=management/ldap-connection=*)
  input.jboss.management.authorization     : access=authorization {provider, ...}
  input.jboss.audit_loggers                : [{scope, enabled}] access=audit/logger=audit-log, one entry per
                                             server (standalone: one)
  input.jboss.profiles                     : {<profile>: {web_connectors: {<name>: {scheme, ssl: {protocol,
                                             cipher_suite}}}, jmx_remoting_connector: bool, root_logger_level,
                                             syslog_handlers: [names], periodic_rotating_file_handlers: [names]}}
                                             (standalone: the one server profile; domain: every profile)
  input.jboss.deployment_scanners          : {<name>: {"scan-enabled": bool}} ({} in a managed domain)
  input.jboss.ldap_outbound_bindings       : [{name, host, port}] remote-destination-outbound-socket-binding
                                             entries used for LDAP
  input.jboss.vault                        : the <vault> element of standalone.xml/domain.xml
                                             {"vault_options": {<name>: <value>}} (null when absent)
  input.jboss.conf_java_opts               : JAVA_OPTS options of the active standalone.conf / domain.conf
  input.jboss.java_major_version           : major version of the JVM running JBoss (number)
  input.jboss.process_args                 : argv of the running JBoss process (ps -ef)
  input.jboss.process_user                 : account that runs the JBoss process
  input.jboss.home_entries                 : names in <JBOSS_HOME> (list)
  input.jboss.welcome_page_served          : GET http://<server>:8080/ returns the JBoss welcome page (bool)
  input.jboss.files.<role>                 : stat {mode, owner, group}: home, vault_dir, mgmt_users_properties
  input.jboss.log_dirs_default_location    : the log folders are JBoss's default locations (bool)
  input.jboss.log_dirs                     : stat of every JBoss log directory [{path, mode, owner, group}]
  input.jboss.cacerts                      : keytool -list -v of the JVM cacerts [{subject, issuer}]
  input.host.getent_passwd                 : ansible.builtin.getent database=passwd {<name>: [pw, uid, gid, gecos, home, shell]}
  input.host.sudo_privileged_users         : users for whom `sudo -l -U <user>` lists allowed commands
  input.host.group_members.wheel           : members of the wheel group
  input.collection_status.<query>          : "ok" when a listing ran (home_entries, log_dirs, cacerts,
                                             sudo_privileged_users)
  input.attest.<key>                       : organizational attestations (see each rule)
"""

JB_HELPERS = r'''
# ── JBoss helpers ───────────────────────────────────────────────────────────────────────────────
_jb := input.jboss

_mgmt := input.jboss.management

_audit_enabled if {
	is_array(_jb.audit_loggers)
	count(_jb.audit_loggers) > 0
	every l in _jb.audit_loggers {
		l.enabled == true
	}
}

_realm_has(realm, mech) if {
	is_object(_mgmt.security_realms[realm].authentication)
	_mgmt.security_realms[realm].authentication[mech] != null
}

_realm_lacks_local(realm) if {
	is_object(_mgmt.security_realms[realm].authentication)
	not "local" in object.keys(_mgmt.security_realms[realm].authentication)
}

_iface_realms := [r | some i in object.keys(_mgmt.interfaces); r := object.get(_mgmt.interfaces[i], "security-realm", null)]

_every_iface_realm_has(mech) if {
	count(_mgmt.interfaces) > 0
	every r in _iface_realms {
		is_string(r)
		_realm_has(r, mech)
	}
}

# octal mode: the "other" digit grants no read and no write (execute only or nothing)
_other_no_rw(mode) if {
	is_string(mode)
	regex.match(`^[0-7]{3,5}$`, mode)
	substring(mode, count(mode) - 1, 1) in {"0", "1"}
}

_other_no_r(mode) if {
	is_string(mode)
	regex.match(`^[0-7]{3,5}$`, mode)
	substring(mode, count(mode) - 1, 1) in {"0", "1", "2", "3"}
}

_other_no_w(mode) if {
	is_string(mode)
	regex.match(`^[0-7]{3,5}$`, mode)
	substring(mode, count(mode) - 1, 1) in {"0", "1", "4", "5"}
}

_log_dirs_ok(test) if {
	is_array(_jb.log_dirs)
	count(_jb.log_dirs) > 0
	input.collection_status.log_dirs == "ok"
	every d in _jb.log_dirs {
		_mode_test(test, d.mode)
	}
}

_mode_test("no_r", m) if _other_no_r(m)

_mode_test("no_w", m) if _other_no_w(m)

_mode_test("no_rw", m) if _other_no_rw(m)

_jdk24_or_later if _int(_jb.java_major_version) >= 24

# -Djava.security.manager loads the Security Manager when bare, "=default" or "=<class>"; "=allow" only permits
# a later install and "=disallow" turns it off (JDK 17+), so neither counts
_secmgr_enabled if {
	some o in _jb.conf_java_opts
	o == "-Djava.security.manager"
}

_secmgr_enabled if {
	some o in _jb.conf_java_opts
	is_string(o)
	startswith(o, "-Djava.security.manager=")
	v := trim_space(substring(o, count("-Djava.security.manager="), -1))
	v != ""
	not lower(v) in {"allow", "disallow"}
}

# -Djava.security.policy=<file> or ==<file> (replace the default policy) with a non-empty file
_policy_defined if {
	some o in _jb.conf_java_opts
	is_string(o)
	startswith(o, "-Djava.security.policy=")
	trim_space(trim_left(substring(o, count("-Djava.security.policy="), -1), "=")) != ""
}

# value following a startup flag: "-b x", "-b=x", or the system property it sets
_arg_value(flags, prop) := v if {
	vals := {x |
		some i, a in _jb.process_args
		a in flags
		x := _jb.process_args[i + 1]
	} | {x |
		some a in _jb.process_args
		some f in flags
		startswith(a, concat("", [f, "="]))
		x := substring(a, count(f) + 1, -1)
	} | {x |
		some a in _jb.process_args
		p := concat("", ["-D", prop, "="])
		startswith(a, p)
		x := substring(a, count(p), -1)
	}
	count(vals) == 1
	some v in vals
}

_public_addr := _arg_value({"-b"}, "jboss.bind.address")

_mgmt_addr := _arg_value({"-bmanagement"}, "jboss.bind.address.management")

_local_mgmt if _mgmt_addr in {"127.0.0.1", "localhost", "::1"}

_uid(user) := _int(input.host.getent_passwd[user][1])

_admin_user(u) if _uid(u) == 0

_admin_user(u) if u in input.host.sudo_privileged_users

_admin_user(u) if u in input.host.group_members.wheel

# a primary group of root (0) or wheel (10, fixed by the RHEL setup package's /etc/group) is membership as well, though
# `getent group` does not list it
_admin_user(u) if _int(input.host.getent_passwd[u][2]) in {0, 10}

_dod_dn(dn) if {
	is_string(dn)
	regex.match(`(?i)OU\s*=\s*(DoD|DoW)\b`, dn)
	regex.match(`(?i)O\s*=\s*U\.S\. Government`, dn)
}

_approved_cipher(c) if {
	some a in ["AES_128_CBC", "AES_256_CBC", "AES_128_GCM", "AES_256_GCM", "AES_128_CCM", "AES_256_CCM"]
	contains(upper(c), a)
}

_https_connectors(p) := [c | some n in object.keys(p.web_connectors); n == "https"; c := p.web_connectors[n]]
'''

JB = "input.jboss"
REALMS = {"ManagementRealm": {"authentication": {"ldap": {"connection": "ldap_connection", "base-dn": "ou=people,dc=example,dc=com",
                                                          "allow-empty-passwords": False, "username-attribute": "uid"},
                                                 "truststore": {"keystore-path": "mgmt.truststore"}}},
          "ApplicationRealm": {"authentication": {"properties": {"path": "application-users.properties"}}}}
IFACES = {"http-interface": {"security-realm": "ManagementRealm", "secure-socket-binding": "management-https",
                             "secure-port": None, "console-enabled": False},
          "native-interface": {"security-realm": "ManagementRealm"}}
PROFILE = {"web_connectors": {"https": {"scheme": "https", "ssl": {"protocol": "TLSv1.2",
                                                                   "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_RSA_WITH_AES_256_CBC_SHA256"}}},
           "jmx_remoting_connector": False, "root_logger_level": "INFO", "syslog_handlers": ["SYSLOG"],
           "periodic_rotating_file_handlers": ["FILE"]}
GETENT = {"root": ["x", "0", "0", "root", "/root", "/bin/bash"],
          "jboss": ["x", "1002", "1002", "JBoss EAP", "/opt/jboss", "/sbin/nologin"]}
DOD = "CN=DoD Root CA 3, OU=PKI, OU=DoD, O=U.S. Government, C=US"

GREEN_BASE = {"jboss": {"launch_type": "STANDALONE", "is_domain_controller": False,
                        "management": {"interfaces": IFACES, "security_realms": REALMS,
                                       "ldap_connections": {"ldap_connection": {"url": "ldaps://ldap.example.com:636"}},
                                       "authorization": {"provider": "rbac"}},
                        "audit_loggers": [{"scope": "standalone", "enabled": True}],
                        "profiles": {"standalone": PROFILE}, "deployment_scanners": {"default": {"scan-enabled": False}},
                        "ldap_outbound_bindings": [{"name": "ldap_connection", "host": "ldap.example.com", "port": 636}],
                        "vault": {"vault_options": {"KEYSTORE_URL": "/opt/jboss/vault/vault.keystore", "KEYSTORE_ALIAS": "vault"}},
                        "conf_java_opts": ["-Xms1303m", "-Djava.security.manager", "-Djava.security.policy==/opt/jboss/server.policy",
                                           "-Djboss.modules.policy-permissions=true"],
                        "java_major_version": 8,
                        "process_args": ["/usr/bin/java", "-D[Standalone]", "-Djboss.home.dir=/opt/jboss",
                                         "org.jboss.as.standalone", "-b", "192.0.2.40", "-bmanagement", "192.0.2.41"],
                        "process_user": "jboss", "home_entries": ["bin", "modules", "standalone", "domain", "vault"],
                        "welcome_page_served": False,
                        "files": {"home": {"mode": "0750", "owner": "jboss", "group": "jboss"},
                                  "vault_dir": {"mode": "0750", "owner": "jboss", "group": "jboss"},
                                  "mgmt_users_properties": {"mode": "0660", "owner": "jboss", "group": "jboss"}},
                        "log_dirs": [{"path": "/opt/jboss/standalone/log", "mode": "0770", "owner": "jboss", "group": "jboss"}],
                        "cacerts": [{"subject": DOD, "issuer": DOD}]},
              "host": {"getent_passwd": GETENT, "sudo_privileged_users": ["root"], "group_members": {"wheel": []}},
              "collection_status": {"home_entries": "ok", "log_dirs": "ok", "cacerts": "ok", "sudo_privileged_users": "ok"}}


def jf(lines, ev, bad, expect):
    return fact(lines, [("jboss", *e) if isinstance(e, tuple) else ("jboss", e) for e in ev], {}, {"jboss": bad}, expect)


def audit_rule():
    return jf(["_audit_enabled"], ["audit_loggers"], {"audit_loggers": [{"scope": "standalone", "enabled": False}]},
              "the management audit logger (access=audit/logger=audit-log) must be enabled on every server")


def every_profile(test, bad_profile, expect):
    return jf(["is_object(input.jboss.profiles)", "count(input.jboss.profiles) > 0",
               f"every pn in object.keys(input.jboss.profiles) {{\n\t\tp := input.jboss.profiles[pn]\n\t\t{test}\n\t}}"],
              ["profiles"], {"profiles": {"standalone": {**PROFILE, **bad_profile}}}, expect)


def realm_no_local(realm):
    return jf([f'_realm_lacks_local("{realm}")'], [("management", "security_realms", realm)],
              {"management": {"security_realms": {realm: {"authentication": {"local": {"default-user": "$local"}}}}}},
              f"the {realm} authentication must not include local (silent) authentication")


def dirperm(role, test, expect, bad="0777"):
    return jf([f'_mode_test("{test}", {JB}.files.{role}.mode)'], [("files", role)], {"files": {role: {"mode": bad}}}, expect)


def mixed(spec):
    spec["kind"] = "machine+attestation"
    return spec


AUDIT_IDS = ["JBOS-AS-000080", "JBOS-AS-000095", "JBOS-AS-000105", "JBOS-AS-000110", "JBOS-AS-000115", "JBOS-AS-000125",
             "JBOS-AS-000130", "JBOS-AS-000480", "JBOS-AS-000550", "JBOS-AS-000555", "JBOS-AS-000690", "JBOS-AS-000695",
             "JBOS-AS-000700", "JBOS-AS-000705", "JBOS-AS-000710", "JBOS-AS-000715", "JBOS-AS-000720"]
JDK24 = (["_jdk24_or_later"], "JDK 24 or later (the Security Manager cannot be enabled)")

JB_RULES = {k: audit_rule() for k in AUDIT_IDS}
JB_RULES.update({
    "JBOS-AS-000010": jf(['h := input.jboss.management.interfaces["http-interface"]',
                          "_http_iface_secure(h)"],
                         [("management", "interfaces", "http-interface"), "launch_type"],
                         {"management": {"interfaces": {"http-interface": {"secure-socket-binding": None, "secure-port": None}}}},
                         "the HTTP management interface must define secure-socket-binding (standalone) or secure-port (domain)"),
    "JBOS-AS-000015": every_profile('count(_https_connectors(p)) > 0', {"web_connectors": {"http": {"scheme": "http"}}},
                                    "the web subsystem of every profile must have an https connector"),
    "JBOS-AS-000025": exempt(allof(jf(["_policy_defined"], ["conf_java_opts"],
                                      {"conf_java_opts": ["-Xms1303m", "-Djava.security.manager"]},
                                      "JAVA_OPTS must name the Java security policy (-Djava.security.policy=)"),
                                   attest("jboss_security_policy_restricts_apps_per_documentation",
                                          "the Java security policy restricts each hosted application's access to host "
                                          "resources per its documented requirements")),
                             JDK24[0], U({"jboss": {"java_major_version": 24}, "attest": {"jboss_security_policy_restricts_apps_per_documentation": False}}),
                             JDK24[1]),
    "JBOS-AS-000030": exempt(jf(["_secmgr_enabled", "_policy_defined"],
                                ["conf_java_opts"], {"conf_java_opts": ["-Xms1303m"]},
                                "JAVA_OPTS in the active standalone.conf/domain.conf must load the Java Security Manager "
                                "(-Djava.security.manager) and a security policy (-Djava.security.policy=)"),
                             JDK24[0], U({"jboss": {"java_major_version": 25, "conf_java_opts": ["-Xms1303m"]}}), JDK24[1]),
    "JBOS-AS-000035": jf(['input.jboss.management.authorization.provider == "rbac"'], [("management", "authorization", "provider")],
                         {"management": {"authorization": {"provider": "simple"}}}, "access=authorization provider must be rbac"),
    "JBOS-AS-000040": attest("jboss_mgmt_users_in_appropriate_roles",
                             "every user in mgmt-users.properties and the <management> section is approved and in the appropriate role"),
    "JBOS-AS-000045": realm_no_local("ApplicationRealm"),
    "JBOS-AS-000050": realm_no_local("ManagementRealm"),
    "JBOS-AS-000075": jf(["is_object(input.jboss.management.interfaces)", "count(input.jboss.management.interfaces) > 0",
                          "every r in _iface_realms {\n\t\tis_string(r)\n\t\tr in object.keys(input.jboss.management.security_realms)\n\t}"],
                         [("management", "interfaces"), ("management", "security_realms")],
                         {"management": {"interfaces": {"native-interface": {"security-realm": None}}}},
                         "every management interface must have a security-realm that is a defined management realm"),
    "JBOS-AS-000085": attest("jboss_auditor_role_members_issm_approved", "the users mapped to the Auditor role are approved by the ISSM"),
    "JBOS-AS-000120": attest("jboss_app_logs_identify_hosted_application",
                             "application log records identify which hosted application generated each event, and events are recorded"),
    "JBOS-AS-000135": every_profile('upper(p.root_logger_level) in {"INFO", "DEBUG", "TRACE"}', {"root_logger_level": "WARN"},
                                    "the ROOT logger level of every profile must be INFO, DEBUG or TRACE"),
    "JBOS-AS-000165": mixed(allof(jf(['_log_dirs_ok("no_r")'], ["log_dirs"],
                                     {"log_dirs": [{"path": "/opt/jboss/standalone/log", "mode": "0774", "owner": "jboss", "group": "jboss"}]},
                                     "no JBoss log directory may be readable by others"),
                                  attest("jboss_log_readers_documented", "documentation identifies the users authorized to read the log files and only they can"))),
    "JBOS-AS-000170": mixed(allof(jf(['_log_dirs_ok("no_w")'], ["log_dirs"],
                                     {"log_dirs": [{"path": "/opt/jboss/standalone/log", "mode": "0772", "owner": "jboss", "group": "jboss"}]},
                                     "no JBoss log directory may be writable by others"),
                                  attest("jboss_log_modifiers_documented", "documentation identifies the users authorized to modify the log files and only they can"))),
    "JBOS-AS-000175": mixed(allof(jf(['_log_dirs_ok("no_w")'], ["log_dirs"],
                                     {"log_dirs": [{"path": "/opt/jboss/standalone/log", "mode": "0773", "owner": "jboss", "group": "jboss"}]},
                                     "no JBoss log directory may be writable (deletable) by others"),
                                  attest("jboss_log_deleters_documented", "documentation identifies the users authorized to delete the log files and only they can"))),
    "JBOS-AS-000195": attest("jboss_logs_offloaded_weekly", "JBoss log records are off-loaded to a different system or media at least every 7 days"),
    "JBOS-AS-000210": mixed(allof(dirperm("mgmt_users_properties", "no_rw", "mgmt-users.properties: others may have execute permission only", "0664"),
                                  attest("jboss_mgmt_users_file_access_documented", "documentation identifies the users authorized to access mgmt-users.properties"))),
    "JBOS-AS-000220": fact(["sh := input.host.getent_passwd[input.jboss.process_user][5]", "_nologin_shell(sh)"],
                           [("jboss", "process_user"), ("host", "getent_passwd")], {},
                           {"host": {"getent_passwd": {**GETENT, "jboss": ["x", "1002", "1002", "JBoss EAP", "/opt/jboss", "/bin/bash"]}}},
                           "the account that runs JBoss must not have an interactive shell"),
    "JBOS-AS-000225": attest("jboss_console_data_usage_collection_disabled",
                             "the EAP console Settings show \"Enable Data Usage Collection\" unchecked"),
    "JBOS-AS-000230": ran(fact(["u := input.jboss.process_user", "is_string(u)", "_uid(u) > 0", "_int(input.host.getent_passwd[u][2]) >= 0", "is_array(input.host.sudo_privileged_users)",
                                "is_array(input.host.group_members.wheel)", "not _admin_user(u)"],
                               [("jboss", "process_user"), ("host", "getent_passwd"), ("host", "sudo_privileged_users"),
                                ("host", "group_members", "wheel")], {},
                               {"host": {"sudo_privileged_users": ["root", "jboss"]}},
                               "the account that runs JBoss must not have admin rights (UID 0, sudo, or wheel)"),
                          "sudo_privileged_users"),
})

JB_HELPERS += r'''
_http_iface_secure(h) if {
	_jb.launch_type == "STANDALONE"
	_nonempty(h["secure-socket-binding"])
}

_http_iface_secure(h) if {
	_jb.launch_type == "DOMAIN"
	p := _int(h["secure-port"])
	p > 0
}

_ldap_realms := [r | some r in object.keys(_mgmt.security_realms); _realm_has(r, "ldap")]

_ldap_secure(url) if startswith(lower(url), "ldaps://")

_ldap_secure(url) if regex.match(`^[a-zA-Z]+://[^/]+:636(/.*)?$`, url)

_protocols(p) := {trim_space(x) | some c in _https_connectors(p); some x in split(c.ssl.protocol, ","); trim_space(x) != ""}

_ciphers(p) := [trim_space(x) | some c in _https_connectors(p); some x in split(c.ssl.cipher_suite, ","); trim_space(x) != ""]
'''

JB_RULES.update({
    "JBOS-AS-000235": ran(jf(["is_array(input.jboss.home_entries)", 'not "jboss-eap-6.3.0-GA-quickstarts" in input.jboss.home_entries'],
                             ["home_entries"], {"home_entries": ["bin", "jboss-eap-6.3.0-GA-quickstarts"]},
                             "the jboss-eap-6.3.0-GA-quickstarts folder must not exist in JBOSS_HOME"), "home_entries"),
    "JBOS-AS-000240": every_profile("p.jmx_remoting_connector == false", {"jmx_remoting_connector": True},
                                    "no profile may define the jmx subsystem remoting-connector"),
    "JBOS-AS-000245": jf(["input.jboss.welcome_page_served == false"], ["welcome_page_served"], {"welcome_page_served": True},
                         "http://<server>:8080 must not serve the JBoss Welcome page"),
    "JBOS-AS-000250": attest("jboss_deployments_documented_authorized",
                             "every application in `ls /deployment` is identified and its authorization documented"),
    "JBOS-AS-000255": attest("jboss_ports_ppsm_cal_approved", "every inbound socket binding port is approved by the PPSM CAL"),
    "JBOS-AS-000260": jf(["count(_ldap_realms) > 0"], [("management", "security_realms")],
                         {"management": {"security_realms": {"ManagementRealm": {"authentication": {"properties": {"path": "mgmt-users.properties"}}}}}},
                         "a security realm must use LDAP for authentication"),
    "JBOS-AS-000265": jf(['_every_iface_realm_has("truststore")'], [("management", "interfaces"), ("management", "security_realms")],
                         {"management": {"security_realms": {"ManagementRealm": {"authentication": {"ldap": REALMS["ManagementRealm"]["authentication"]["ldap"], "truststore": None}}}}},
                         "the security realm of every management interface must authenticate with certificates (truststore)"),
    "JBOS-AS-000275": na(attest("jboss_mgmt_accounts_individual",
                                "every management user account is assigned to an individual user (no generic or shared accounts)"),
                         [['_every_iface_realm_has("ldap")']], [("jboss", "management", "interfaces"), ("jboss", "management", "security_realms")],
                         U({"attest": {"jboss_mgmt_accounts_individual": False}}), "the management interfaces use LDAP authentication"),
    "JBOS-AS-000285": exempt(allof(jf(["is_string(_public_addr)", "is_string(_mgmt_addr)", "_public_addr != _mgmt_addr"],
                                      ["process_args"], {"process_args": ["/usr/bin/java", "-b", "192.0.2.40", "-bmanagement", "192.0.2.40"]},
                                      "jboss.bind.address and jboss.bind.address.management must be different addresses"),
                                   attest("jboss_mgmt_address_access_restricted", "access to the management IP address is restricted per the network documentation")),
                             ["_local_mgmt"], U({"jboss": {"process_args": ["/usr/bin/java", "-b", "192.0.2.40", "-bmanagement", "127.0.0.1"]},
                                                 "attest": {"jboss_mgmt_address_access_restricted": False}}),
                             "management bound to localhost"),
    "JBOS-AS-000290": jf(['_every_iface_realm_has("ldap")'], [("management", "interfaces"), ("management", "security_realms")],
                         {"management": {"interfaces": {"native-interface": {"security-realm": "ApplicationRealm"}}}},
                         "the security realm of every management interface must use LDAP for authentication"),
    "JBOS-AS-000295": jf(["is_object(input.jboss.vault.vault_options)", "count(input.jboss.vault.vault_options) > 0"],
                         ["vault"], {"vault": {"vault_options": {}}},
                         "the <vault> section must exist with its vault-option settings configured"),
    "JBOS-AS-000300": attest("jboss_keystore_password_encryption_procedure",
                             "the administrator demonstrates or documents how the keystore password is encrypted (vault masking)"),
    "JBOS-AS-000305": jf(["is_object(input.jboss.management.security_realms)",
                          'every r in _ldap_realms {\n\t\tobject.get(input.jboss.management.security_realms[r].authentication.ldap, "allow-empty-passwords", false) == false\n\t}'],
                         [("management", "security_realms")],
                         {"management": {"security_realms": {"ManagementRealm": {"authentication": {**REALMS["ManagementRealm"]["authentication"],
                                                                                                     "ldap": {"allow-empty-passwords": True}}}}}},
                         "no LDAP-enabled security realm may set allow-empty-passwords=true"),
    "JBOS-AS-000310": jf(["count(input.jboss.management.ldap_connections) > 0",
                          "every n in object.keys(input.jboss.management.ldap_connections) {\n\t\t_ldap_secure(input.jboss.management.ldap_connections[n].url)\n\t}",
                          "is_array(input.jboss.ldap_outbound_bindings)",
                          "every b in input.jboss.ldap_outbound_bindings {\n\t\t_int(b.port) == 636\n\t}"],
                         [("management", "ldap_connections"), "ldap_outbound_bindings"],
                         {"management": {"ldap_connections": {"ldap_connection": {"url": "ldap://ldap.example.com:389"}}}},
                         "LDAP must use port 636 or the ldaps protocol (every LDAP connection URL and outbound socket binding)"),
    "JBOS-AS-000320": mixed(allof(dirperm("vault_dir", "no_rw", "the vault folder: others may have execute permission or none", "0755"),
                                  attest("jboss_vault_dir_access_sysadmins_only", "only system administrators and JBoss users can access <JBOSS_HOME>/vault"))),
    "JBOS-AS-000355": jf(["is_string(_public_addr)", "is_string(_mgmt_addr)", "_public_addr != _mgmt_addr"], ["process_args"],
                         {"process_args": ["/usr/bin/java", "org.jboss.as.standalone", "-b", "192.0.2.40"]},
                         "JBoss must be started with separate public (-b) and management (-bmanagement) addresses"),
    "JBOS-AS-000400": dirperm("home", "no_rw", "the JBoss home folder must not be world readable or writable", "0755"),
    "JBOS-AS-000425": exempt(jf(['_log_dirs_ok("no_rw")'], ["log_dirs"],
                                {"log_dirs": [{"path": "/opt/jboss/standalone/log", "mode": "0755", "owner": "jboss", "group": "jboss"}]},
                                "no JBoss log folder may be world readable or writable"),
                             # "If the JBoss log folder is installed in the default location and JBOS-AS-000170 is not a finding"
                             ["input.jboss.log_dirs_default_location == true", '_log_dirs_ok("no_w")',
                              "input.attest.jboss_log_modifiers_documented == true"],
                             U({"jboss": {"log_dirs_default_location": True,
                                          "log_dirs": [{"path": "/opt/jboss/standalone/log", "mode": "0755", "owner": "jboss", "group": "jboss"}]}}),
                             "log folders in the default location and JBOS-AS-000170 not a finding"),
    "JBOS-AS-000470": na(jf(['h := input.jboss.management.interfaces["http-interface"]', 'object.get(h, "console-enabled", true) == false',
                             'input.jboss.launch_type == "DOMAIN"', "input.jboss.is_domain_controller == false"],
                            [("management", "interfaces", "http-interface")],
                            {"management": {"interfaces": {"http-interface": {"console-enabled": True}}}},
                            "on a domain member that is not the domain controller, the HTTP management console must be disabled"),
                         [['input.jboss.launch_type == "STANDALONE"'], ["input.jboss.is_domain_controller == true"]],
                         [("jboss", "launch_type"), ("jboss", "is_domain_controller")], "green_fixture",
                         "not a domain member (standalone, or the domain controller)"),
    "JBOS-AS-000475": jf(['input.jboss.management.authorization.provider == "rbac"'], [("management", "authorization", "provider")],
                         {"management": {"authorization": {"provider": "simple"}}}, "access=authorization provider must be rbac"),
    "JBOS-AS-000505": every_profile("count(p.syslog_handlers) > 0", {"syslog_handlers": []},
                                    "every profile must define a syslog-handler"),
    "JBOS-AS-000545": jf(["is_object(input.jboss.deployment_scanners)",
                          'every n in object.keys(input.jboss.deployment_scanners) {\n\t\tinput.jboss.deployment_scanners[n]["scan-enabled"] == false\n\t}'],
                         ["deployment_scanners"], {"deployment_scanners": {"default": {"scan-enabled": True}}},
                         "the deployment scanner must have scan-enabled=false"),
    "JBOS-AS-000625": ran(jf(["count(input.jboss.cacerts) > 0", "every c in input.jboss.cacerts {\n\t\t_dod_dn(c.issuer)\n\t}"],
                             ["cacerts"], {"cacerts": [{"subject": DOD, "issuer": DOD},
                                                       {"subject": "CN=Example Root, O=Example, C=US", "issuer": "CN=Example Root, O=Example, C=US"}]},
                             "every certificate in the JVM cacerts must have a DoD-approved CA"), "cacerts"),
    "JBOS-AS-000640": na(attest("jboss_ha_lb_configured_per_requirements",
                                "the JBoss server is configured for the HA/LB the hosted application requirements specify"),
                         [["input.attest.jboss_ha_lb_not_required_or_provided_elsewhere == true"]], [],
                         U({"attest": {"jboss_ha_lb_not_required_or_provided_elsewhere": True, "jboss_ha_lb_configured_per_requirements": False}}),
                         "the applications do not require LB/HA, or another system provides it"),
    "JBOS-AS-000650": every_profile('count(_protocols(p)) > 0\n\t\tevery x in _protocols(p) {\n\t\t\tx in {"TLSv1.2", "TLSv1.3"}\n\t\t}',
                                    {"web_connectors": {"https": {"scheme": "https", "ssl": {"protocol": "TLSv1,TLSv1.1,TLSv1.2", "cipher_suite": "TLS_RSA_WITH_AES_128_GCM_SHA256"}}}},
                                    "the https connector SSL protocol must be TLSv1.2 or higher only"),
    "JBOS-AS-000655": every_profile("count(_ciphers(p)) > 0\n\t\tevery c in _ciphers(p) {\n\t\t\t_approved_cipher(c)\n\t\t}",
                                    {"web_connectors": {"https": {"scheme": "https", "ssl": {"protocol": "TLSv1.2", "cipher_suite": "TLS_RSA_WITH_3DES_EDE_CBC_SHA,TLS_RSA_WITH_AES_128_GCM_SHA256"}}}},
                                    "every https cipher suite must use an NIST SP 800-52 approved AES mode (AES_128/256 CBC, GCM or CCM)"),
    "JBOS-AS-000680": attest("jboss_vendor_support_active", "current, active Red Hat support covers the JBoss product"),
    "JBOS-AS-000685": attest("jboss_jre_patch_process_documented", "an active, documented patch management process covers the OS, JRE and application server"),
    "JBOS-AS-000730": na(ran(jf(["count(input.jboss.cacerts) > 0",
                                 'every c in input.jboss.cacerts {\n\t\tregex.match(`(?i)OU\\s*=\\s*(DoD|DoW|CNSS)\\b`, c.subject)\n\t}'],
                                ["cacerts"], {"cacerts": [{"subject": "CN=Example Root, O=Example, C=US", "issuer": "CN=Example Root, O=Example, C=US"}]},
                                "every certificate in the certificate store must carry OU=DoD or OU=CNSS"), "cacerts"),
                         [["input.attest.jboss_performs_no_pki_functions == true"]], [],
                         U({"attest": {"jboss_performs_no_pki_functions": True}, "jboss": {"cacerts": []}}),
                         "JBoss performs no PKI functions"),
    "JBOS-AS-000735": exempt(allof(every_profile('"FILE" in p.periodic_rotating_file_handlers', {"periodic_rotating_file_handlers": []},
                                                 "a periodic-rotating-file-handler named FILE"),
                                   attest("jboss_rotated_logs_transferred_weekly", "rotated logs are packaged and transferred to another system at least weekly"),
                                   expect="a periodic-rotating-file-handler FILE in every profile and rotated logs transferred weekly"),
                             ['_collected(["jboss", "profiles"])', 'is_object(input.jboss.profiles)', 'count(input.jboss.profiles) > 0',
                              'every pn in object.keys(input.jboss.profiles) {\n\t\tcount(input.jboss.profiles[pn].syslog_handlers) > 0\n\t}'],
                             U({"jboss": {"profiles": {"standalone": {**PROFILE, "periodic_rotating_file_handlers": []}}},
                                "attest": {"jboss_rotated_logs_transferred_weekly": False}}),
                             "a Syslog Handler is configured"),
})

for _k in ("JBOS-AS-000025", "JBOS-AS-000285", "JBOS-AS-000425", "JBOS-AS-000735"):
    JB_RULES[_k]["kind"] = "machine+attestation"
# rules whose green state is Not_Applicable: their pass case
JB_RULES["JBOS-AS-000275"]["pass_case"] = RM([("jboss", "management", "security_realms", "ManagementRealm", "authentication", "ldap")])
JB_RULES["JBOS-AS-000275"]["bad"] = {"attest": {"jboss_mgmt_accounts_individual": False}}
JB_RULES["JBOS-AS-000470"]["pass_case"] = U({"jboss": {"launch_type": "DOMAIN", "is_domain_controller": False,
                                                       "management": {"interfaces": {"http-interface": {"secure-port": 9443}}}}})


def prof(**kw):
    return U({"jboss": {"profiles": {"standalone": {**PROFILE, **kw}}}})


JB_PROBES = [
    ("JBOS-AS-000010", U({"jboss": {"launch_type": "DOMAIN"}}), "Open"),        # domain needs secure-port
    ("JBOS-AS-000010", U({"jboss": {"management": {"interfaces": {"http-interface": {"secure-socket-binding": ""}}}}}), "Open"),
    ("JBOS-AS-000015", U({"jboss": {"profiles": {"standalone": PROFILE, "full-ha": {**PROFILE, "web_connectors": {}}}}}), "Open"),
    ("JBOS-AS-000030", U({"jboss": {"java_major_version": 17, "conf_java_opts": ["-Djava.security.policy==/opt/jboss/server.policy"]}}), "Open"),
    ("JBOS-AS-000030", U({"jboss": {"java_major_version": "24", "conf_java_opts": []}}), "Not_a_Finding"),
    ("JBOS-AS-000030", U({"jboss": {"java_major_version": True, "conf_java_opts": []}}), "Open"),
    ("JBOS-AS-000030", U({"jboss": {"java_major_version": 17, "conf_java_opts": ["-Djava.security.manager=disallow", "-Djava.security.policy==/opt/jboss/server.policy"]}}), "Open"),
    ("JBOS-AS-000030", U({"jboss": {"java_major_version": 17, "conf_java_opts": ["-Djava.security.manager=allow", "-Djava.security.policy==/opt/jboss/server.policy"]}}), "Open"),
    ("JBOS-AS-000030", U({"jboss": {"java_major_version": 8, "conf_java_opts": ["-Djava.security.manager", "-Djava.security.policy=="]}}), "Open"),
    ("JBOS-AS-000030", U({"jboss": {"java_major_version": 8, "conf_java_opts": ["-Djava.security.manager=default", "-Djava.security.policy=/opt/jboss/server.policy"]}}), "Not_a_Finding"),
    ("JBOS-AS-000305", U({"jboss": {"management": {"security_realms": {"ManagementRealm": {"authentication": {"ldap": {"allow-empty-passwords": "true"}}}}}}}), "Open"),
    ("JBOS-AS-000470", U({"jboss": {"launch_type": "DOMAIN", "management": {"interfaces": {"http-interface": {"console-enabled": "true"}}}}}), "Open"),
    ("JBOS-AS-000045", RM([("jboss", "management", "security_realms", "ApplicationRealm", "authentication")]), "Open"),
    ("JBOS-AS-000075", U({"jboss": {"management": {"interfaces": {"native-interface": {"security-realm": "NoSuchRealm"}}}}}), "Open"),
    ("JBOS-AS-000080", U({"jboss": {"audit_loggers": [{"scope": "server-one", "enabled": True}, {"scope": "server-two", "enabled": False}]}}), "Open"),
    ("JBOS-AS-000080", U({"jboss": {"audit_loggers": []}}), "Open"),
    ("JBOS-AS-000080", U({"jboss": {"audit_loggers": [{"scope": "standalone", "enabled": "true"}]}}), "Open"),
    ("JBOS-AS-000135", prof(root_logger_level="ERROR"), "Open"),
    ("JBOS-AS-000135", prof(root_logger_level="debug"), "Not_a_Finding"),
    ("JBOS-AS-000165", U({"jboss": {"log_dirs": [{"path": "/opt/jboss/standalone/log", "mode": 770, "owner": "jboss", "group": "jboss"}]}}), "Open"),
    ("JBOS-AS-000165", RM([("collection_status", "log_dirs")]), "Open"),
    ("JBOS-AS-000210", U({"jboss": {"files": {"mgmt_users_properties": {"mode": "0661", "owner": "jboss", "group": "jboss"}}}}), "Not_a_Finding"),
    ("JBOS-AS-000210", U({"jboss": {"files": {"mgmt_users_properties": {"mode": "0662", "owner": "jboss", "group": "jboss"}}}}), "Open"),
    ("JBOS-AS-000230", U({"jboss": {"process_user": "root"}}), "Open"),
    ("JBOS-AS-000230", U({"host": {"group_members": {"wheel": ["jboss"]}}}), "Open"),
    ("JBOS-AS-000230", U({"host": {"getent_passwd": {**GETENT, "jboss": ["x", "1002", "10", "JBoss EAP", "/opt/jboss", "/sbin/nologin"]}}}), "Open"),
    ("JBOS-AS-000230", U({"host": {"getent_passwd": {**GETENT, "jboss": ["x", "1002", "0", "JBoss EAP", "/opt/jboss", "/sbin/nologin"]}}}), "Open"),
    ("JBOS-AS-000230", U({"host": {"getent_passwd": {**GETENT, "jboss": ["x", "1002", "staff", "JBoss EAP", "/opt/jboss", "/sbin/nologin"]}}}), "Open"),
    ("JBOS-AS-000230", RM([("collection_status", "sudo_privileged_users")]), "Open"),
    ("JBOS-AS-000240", U({"jboss": {"profiles": {"standalone": PROFILE, "full": {**PROFILE, "jmx_remoting_connector": True}}}}), "Open"),
    ("JBOS-AS-000240", prof(jmx_remoting_connector="false"), "Open"),
    ("JBOS-AS-000285", U({"jboss": {"process_args": ["/usr/bin/java", "-b", "192.0.2.40", "-Djboss.bind.address.management=192.0.2.41"]}}), "Not_a_Finding"),
    ("JBOS-AS-000285", U({"attest": {"jboss_mgmt_address_access_restricted": False}}), "Open"),
    ("JBOS-AS-000355", U({"jboss": {"process_args": ["/usr/bin/java", "-b=192.0.2.40", "-bmanagement", "192.0.2.41", "-Djboss.bind.address=192.0.2.42"]}}), "Open"),
    ("JBOS-AS-000355", U({"jboss": {"process_args": ["/usr/bin/java", "-b=192.0.2.40", "-bmanagement=192.0.2.41"]}}), "Not_a_Finding"),
    ("JBOS-AS-000305", U({"jboss": {"management": {"security_realms": {"LdapRealm2": {"authentication": {"ldap": {"allow-empty-passwords": True}}}}}}}), "Open"),
    ("JBOS-AS-000310", U({"jboss": {"management": {"ldap_connections": {"ldap_connection": {"url": "ldap://ldap.example.com:636"}}}}}), "Not_a_Finding"),
    ("JBOS-AS-000310", U({"jboss": {"ldap_outbound_bindings": [{"name": "ldap_connection", "host": "ldap.example.com", "port": 389}]}}), "Open"),
    ("JBOS-AS-000310", RM([("jboss", "management", "ldap_connections", "ldap_connection")]), "Open"),
    ("JBOS-AS-000400", U({"jboss": {"files": {"home": {"mode": "0751", "owner": "jboss", "group": "jboss"}}}}), "Not_a_Finding"),
    ("JBOS-AS-000400", U({"jboss": {"files": {"home": {"mode": "0754", "owner": "jboss", "group": "jboss"}}}}), "Open"),
    ("JBOS-AS-000470", U({"jboss": {"launch_type": "DOMAIN", "is_domain_controller": False,
                                    "management": {"interfaces": {"http-interface": {"console-enabled": True}}}}}), "Open"),
    ("JBOS-AS-000545", U({"jboss": {"deployment_scanners": {"default": {"scan-enabled": "false"}}}}), "Open"),
    ("JBOS-AS-000545", U({"jboss": {"deployment_scanners": {}}}), "Not_a_Finding"),
    ("JBOS-AS-000625", U({"jboss": {"cacerts": [{"subject": DOD, "issuer": "CN=DoD Root CA 3, OU=PKI, OU=DoD, O=Example Corp, C=US"}]}}), "Open"),
    ("JBOS-AS-000650", prof(web_connectors={"https": {"scheme": "https", "ssl": {"protocol": "TLSv1.2,TLSv1.3", "cipher_suite": "TLS_RSA_WITH_AES_128_GCM_SHA256"}}}), "Not_a_Finding"),
    ("JBOS-AS-000650", prof(web_connectors={"https": {"scheme": "https", "ssl": {"protocol": "SSLv3", "cipher_suite": "TLS_RSA_WITH_AES_128_GCM_SHA256"}}}), "Open"),
    ("JBOS-AS-000655", prof(web_connectors={"https": {"scheme": "https", "ssl": {"protocol": "TLSv1.2", "cipher_suite": ""}}}), "Open"),
    ("JBOS-AS-000735", U({"jboss": {"profiles": {"standalone": {**PROFILE, "syslog_handlers": []}}}, "attest": {"jboss_rotated_logs_transferred_weekly": False}}), "Open"),
]


JB_PROBES += [
    # evidence that cannot be read
    ("JBOS-AS-000505", P(("jboss", "profiles", "standalone", "syslog_handlers"), "unreadable"), "Open"),
    ("JBOS-AS-000505", P(("jboss", "profiles", "standalone", "syslog_handlers"), {"0": "SYSLOG"}), "Open"),
    ("JBOS-AS-000235", P(("jboss", "home_entries", 0), ""), "Open"),
    ("JBOS-AS-000285", P(("jboss", "process_args", 0), ""), "Open"),
    ("JBOS-AS-000230", P(("host", "sudo_privileged_users", 0), ""), "Open"),
    ("JBOS-AS-000230", P(("host", "group_members", "wheel"), [{"name": "jboss"}]), "Open"),
    ("JBOS-AS-000230", P(("host", "group_members", "wheel"), [""]), "Open"),
    ("JBOS-AS-000075", U({"jboss": {"management": {"interfaces": {"other-interface": "unreadable"}}}}), "Open"),
    ("JBOS-AS-000305", U({"jboss": {"management": {"security_realms": {"OtherRealm": "unreadable"}}}}), "Open"),
    ("JBOS-AS-000305", U({"jboss": {"management": {"security_realms": {"OtherRealm": {"authentication": "unreadable"}}}}}), "Open"),
    # unreadable arguments beside a localhost management address: the exemption is judged on the same evidence
    ("JBOS-AS-000285", U({"jboss": {"process_args": ["-bmanagement", "127.0.0.1"]}}), "Not_a_Finding"),
    ("JBOS-AS-000285", U({"jboss": {"process_args": ["-bmanagement", "127.0.0.1", {"arg": "-b=0.0.0.0"}]}}), "Open"),
]

PLATFORMS = {
    "jboss_eap_6_3": {
        "dir": "jboss_eap_6_3", "platform": "JBoss Enterprise Application Platform 6.3", "domains": "[web-server, linux]",
        "rules": JB_RULES, "contract": JB_CONTRACT, "helpers": JB_HELPERS, "probes": JB_PROBES, "green_base": GREEN_BASE},
}

JB_RULES["JBOS-AS-000015"]["bad_expr"] = RM([("jboss", "profiles", "standalone", "web_connectors", "https")])
JB_RULES["JBOS-AS-000260"]["bad_expr"] = RM([("jboss", "management", "security_realms", "ManagementRealm", "authentication", "ldap")])
JB_RULES["JBOS-AS-000295"]["bad_expr"] = RM([("jboss", "vault", "vault_options")])
JB_RULES["JBOS-AS-000735"]["bad"] = {"jboss": {"profiles": {"standalone": {**PROFILE, "periodic_rotating_file_handlers": [], "syslog_handlers": []}}}}
