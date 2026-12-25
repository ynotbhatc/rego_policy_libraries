package stig.jboss_eap_6_3_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"attest": {"jboss_app_logs_identify_hosted_application": true, "jboss_auditor_role_members_issm_approved": true, "jboss_console_data_usage_collection_disabled": true, "jboss_deployments_documented_authorized": true, "jboss_ha_lb_configured_per_requirements": true, "jboss_jre_patch_process_documented": true, "jboss_keystore_password_encryption_procedure": true, "jboss_log_deleters_documented": true, "jboss_log_modifiers_documented": true, "jboss_log_readers_documented": true, "jboss_logs_offloaded_weekly": true, "jboss_mgmt_accounts_individual": true, "jboss_mgmt_address_access_restricted": true, "jboss_mgmt_users_file_access_documented": true, "jboss_mgmt_users_in_appropriate_roles": true, "jboss_ports_ppsm_cal_approved": true, "jboss_rotated_logs_transferred_weekly": true, "jboss_security_policy_restricts_apps_per_documentation": true, "jboss_vault_dir_access_sysadmins_only": true, "jboss_vendor_support_active": true}, "collection_status": {"cacerts": "ok", "home_entries": "ok", "log_dirs": "ok", "sudo_privileged_users": "ok"}, "host": {"getent_passwd": {"jboss": ["x", "1002", "1002", "JBoss EAP", "/opt/jboss", "/sbin/nologin"], "root": ["x", "0", "0", "root", "/root", "/bin/bash"]}, "group_members": {"wheel": []}, "sudo_privileged_users": ["root"]}, "jboss": {"audit_loggers": [{"enabled": true, "scope": "standalone"}], "cacerts": [{"issuer": "CN=DoD Root CA 3, OU=PKI, OU=DoD, O=U.S. Government, C=US", "subject": "CN=DoD Root CA 3, OU=PKI, OU=DoD, O=U.S. Government, C=US"}], "conf_java_opts": ["-Xms1303m", "-Djava.security.manager", "-Djava.security.policy==/opt/jboss/server.policy", "-Djboss.modules.policy-permissions=true"], "deployment_scanners": {"default": {"scan-enabled": false}}, "files": {"home": {"group": "jboss", "mode": "0750", "owner": "jboss"}, "mgmt_users_properties": {"group": "jboss", "mode": "0660", "owner": "jboss"}, "vault_dir": {"group": "jboss", "mode": "0750", "owner": "jboss"}}, "home_entries": ["bin", "modules", "standalone", "domain", "vault"], "is_domain_controller": false, "java_major_version": 8, "launch_type": "STANDALONE", "ldap_outbound_bindings": [{"host": "ldap.example.com", "name": "ldap_connection", "port": 636}], "log_dirs": [{"group": "jboss", "mode": "0770", "owner": "jboss", "path": "/opt/jboss/standalone/log"}], "management": {"authorization": {"provider": "rbac"}, "interfaces": {"http-interface": {"console-enabled": false, "secure-port": null, "secure-socket-binding": "management-https", "security-realm": "ManagementRealm"}, "native-interface": {"security-realm": "ManagementRealm"}}, "ldap_connections": {"ldap_connection": {"url": "ldaps://ldap.example.com:636"}}, "security_realms": {"ApplicationRealm": {"authentication": {"properties": {"path": "application-users.properties"}}}, "ManagementRealm": {"authentication": {"ldap": {"allow-empty-passwords": false, "base-dn": "ou=people,dc=example,dc=com", "connection": "ldap_connection", "username-attribute": "uid"}, "truststore": {"keystore-path": "mgmt.truststore"}}}}}, "process_args": ["/usr/bin/java", "-D[Standalone]", "-Djboss.home.dir=/opt/jboss", "org.jboss.as.standalone", "-b", "192.0.2.40", "-bmanagement", "192.0.2.41"], "process_user": "jboss", "profiles": {"standalone": {"jmx_remoting_connector": false, "periodic_rotating_file_handlers": ["FILE"], "root_logger_level": "INFO", "syslog_handlers": ["SYSLOG"], "web_connectors": {"https": {"scheme": "https", "ssl": {"cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_RSA_WITH_AES_256_CBC_SHA256", "protocol": "TLSv1.2"}}}}}, "vault": {"vault_options": {"KEYSTORE_ALIAS": "vault", "KEYSTORE_URL": "/opt/jboss/vault/vault.keystore"}}, "welcome_page_served": false}}

_core_cases := [
	{"at": "host.getent_passwd[]", "damage": "blank", "rule": "JBOS-AS-000220", "finding": "finding_r_jbos_as_000220", "patch": [{"op": "add", "path": "/host/getent_passwd/zz_unreadable", "value": ""}]},
	{"at": "host.getent_passwd[]", "damage": "empty object", "rule": "JBOS-AS-000220", "finding": "finding_r_jbos_as_000220", "patch": [{"op": "add", "path": "/host/getent_passwd/zz_unreadable", "value": {}}]},
	{"at": "host.getent_passwd[]", "damage": "null", "rule": "JBOS-AS-000220", "finding": "finding_r_jbos_as_000220", "patch": [{"op": "add", "path": "/host/getent_passwd/zz_unreadable", "value": null}]},
	{"at": "host.getent_passwd[]", "damage": "number", "rule": "JBOS-AS-000220", "finding": "finding_r_jbos_as_000220", "patch": [{"op": "add", "path": "/host/getent_passwd/zz_unreadable", "value": 7}]},
	{"at": "host.getent_passwd[]", "damage": "object", "rule": "JBOS-AS-000220", "finding": "finding_r_jbos_as_000220", "patch": [{"op": "add", "path": "/host/getent_passwd/zz_unreadable", "value": {"name": "zz_unreadable"}}]},
	{"at": "host.getent_passwd[]", "damage": "text", "rule": "JBOS-AS-000220", "finding": "finding_r_jbos_as_000220", "patch": [{"op": "add", "path": "/host/getent_passwd/zz_unreadable", "value": "unreadable"}]},
	{"at": "host.getent_passwd[][]", "damage": "in a list", "rule": "JBOS-AS-000220", "finding": "finding_r_jbos_as_000220", "patch": [{"op": "replace", "path": "/host/getent_passwd/jboss/0", "value": ["x"]}]},
	{"at": "host.getent_passwd[][]", "damage": "in an object", "rule": "JBOS-AS-000220", "finding": "finding_r_jbos_as_000220", "patch": [{"op": "replace", "path": "/host/getent_passwd/jboss/0", "value": {"name": "x"}}]},
	{"at": "host.getent_passwd[][]", "damage": "number", "rule": "JBOS-AS-000220", "finding": "finding_r_jbos_as_000220", "patch": [{"op": "add", "path": "/host/getent_passwd/jboss/-", "value": 7}]},
	{"at": "host.getent_passwd[][]", "damage": "object", "rule": "JBOS-AS-000220", "finding": "finding_r_jbos_as_000220", "patch": [{"op": "add", "path": "/host/getent_passwd/jboss/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "host.group_members.wheel[]", "damage": "blank", "rule": "JBOS-AS-000230", "finding": "finding_r_jbos_as_000230", "patch": [{"op": "add", "path": "/host/group_members/wheel/-", "value": ""}]},
	{"at": "host.group_members.wheel[]", "damage": "in a list", "rule": "JBOS-AS-000230", "finding": "finding_r_jbos_as_000230", "patch": [{"op": "add", "path": "/host/group_members/wheel/-", "value": ["jboss"]}]},
	{"at": "host.group_members.wheel[]", "damage": "in an object", "rule": "JBOS-AS-000230", "finding": "finding_r_jbos_as_000230", "patch": [{"op": "add", "path": "/host/group_members/wheel/-", "value": {"name": "jboss"}}]},
	{"at": "host.group_members.wheel[]", "damage": "number", "rule": "JBOS-AS-000230", "finding": "finding_r_jbos_as_000230", "patch": [{"op": "add", "path": "/host/group_members/wheel/-", "value": 7}]},
	{"at": "host.group_members.wheel[]", "damage": "object", "rule": "JBOS-AS-000230", "finding": "finding_r_jbos_as_000230", "patch": [{"op": "add", "path": "/host/group_members/wheel/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "host.sudo_privileged_users[]", "damage": "blank", "rule": "JBOS-AS-000230", "finding": "finding_r_jbos_as_000230", "patch": [{"op": "add", "path": "/host/sudo_privileged_users/-", "value": ""}]},
	{"at": "host.sudo_privileged_users[]", "damage": "in a list", "rule": "JBOS-AS-000230", "finding": "finding_r_jbos_as_000230", "patch": [{"op": "replace", "path": "/host/sudo_privileged_users/0", "value": ["root"]}]},
	{"at": "host.sudo_privileged_users[]", "damage": "in an object", "rule": "JBOS-AS-000230", "finding": "finding_r_jbos_as_000230", "patch": [{"op": "replace", "path": "/host/sudo_privileged_users/0", "value": {"name": "root"}}]},
	{"at": "host.sudo_privileged_users[]", "damage": "number", "rule": "JBOS-AS-000230", "finding": "finding_r_jbos_as_000230", "patch": [{"op": "add", "path": "/host/sudo_privileged_users/-", "value": 7}]},
	{"at": "host.sudo_privileged_users[]", "damage": "object", "rule": "JBOS-AS-000230", "finding": "finding_r_jbos_as_000230", "patch": [{"op": "add", "path": "/host/sudo_privileged_users/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "jboss", "damage": "in a list", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss", "value": [{"audit_loggers": [{"enabled": true, "scope": "standalone"}], "cacerts": [{"issuer": "CN=DoD Root CA 3, OU=PKI, OU=DoD, O=U.S. Government, C=US", "subject": "CN=DoD Root CA 3, OU=PKI, OU=DoD, O=U.S. Government, C=US"}], "conf_java_opts": ["-Xms1303m", "-Djava.security.manager", "-Djava.security.policy==/opt/jboss/server.policy", "-Djboss.modules.policy-permissions=true"], "deployment_scanners": {"default": {"scan-enabled": false}}, "files": {"home": {"group": "jboss", "mode": "0750", "owner": "jboss"}, "mgmt_users_properties": {"group": "jboss", "mode": "0660", "owner": "jboss"}, "vault_dir": {"group": "jboss", "mode": "0750", "owner": "jboss"}}, "home_entries": ["bin", "modules", "standalone", "domain", "vault"], "is_domain_controller": false, "java_major_version": 8, "launch_type": "STANDALONE", "ldap_outbound_bindings": [{"host": "ldap.example.com", "name": "ldap_connection", "port": 636}], "log_dirs": [{"group": "jboss", "mode": "0770", "owner": "jboss", "path": "/opt/jboss/standalone/log"}], "management": {"authorization": {"provider": "rbac"}, "interfaces": {"http-interface": {"console-enabled": false, "secure-port": null, "secure-socket-binding": "management-https", "security-realm": "ManagementRealm"}, "native-interface": {"security-realm": "ManagementRealm"}}, "ldap_connections": {"ldap_connection": {"url": "ldaps://ldap.example.com:636"}}, "security_realms": {"ApplicationRealm": {"authentication": {"properties": {"path": "application-users.properties"}}}, "ManagementRealm": {"authentication": {"ldap": {"allow-empty-passwords": false, "base-dn": "ou=people,dc=example,dc=com", "connection": "ldap_connection", "username-attribute": "uid"}, "truststore": {"keystore-path": "mgmt.truststore"}}}}}, "process_args": ["/usr/bin/java", "-D[Standalone]", "-Djboss.home.dir=/opt/jboss", "org.jboss.as.standalone", "-b", "192.0.2.40", "-bmanagement", "192.0.2.41"], "process_user": "jboss", "profiles": {"standalone": {"jmx_remoting_connector": false, "periodic_rotating_file_handlers": ["FILE"], "root_logger_level": "INFO", "syslog_handlers": ["SYSLOG"], "web_connectors": {"https": {"scheme": "https", "ssl": {"cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_RSA_WITH_AES_256_CBC_SHA256", "protocol": "TLSv1.2"}}}}}, "vault": {"vault_options": {"KEYSTORE_ALIAS": "vault", "KEYSTORE_URL": "/opt/jboss/vault/vault.keystore"}}, "welcome_page_served": false}]}]},
	{"at": "jboss", "damage": "null", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss", "value": null}]},
	{"at": "jboss", "damage": "number", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss", "value": 7}]},
	{"at": "jboss", "damage": "text", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss", "value": "unreadable"}]},
	{"at": "jboss.cacerts", "damage": "as an object", "rule": "JBOS-AS-000625", "finding": "finding_r_jbos_as_000625", "patch": [{"op": "replace", "path": "/jboss/cacerts", "value": {"0": {"issuer": "CN=DoD Root CA 3, OU=PKI, OU=DoD, O=U.S. Government, C=US", "subject": "CN=DoD Root CA 3, OU=PKI, OU=DoD, O=U.S. Government, C=US"}}}]},
	{"at": "jboss.cacerts[]", "damage": "object", "rule": "JBOS-AS-000730", "finding": "finding_r_jbos_as_000730", "patch": [{"op": "add", "path": "/attest/jboss_performs_no_pki_functions", "value": true}, {"op": "remove", "path": "/jboss/cacerts/0/issuer"}, {"op": "add", "path": "/jboss/cacerts/0/name", "value": "zz_unreadable"}, {"op": "remove", "path": "/jboss/cacerts/0/subject"}]},
	{"at": "jboss.conf_java_opts[]", "damage": "blank", "rule": "JBOS-AS-000025", "finding": "finding_r_jbos_as_000025", "patch": [{"op": "add", "path": "/jboss/conf_java_opts/-", "value": ""}]},
	{"at": "jboss.conf_java_opts[]", "damage": "in a list", "rule": "JBOS-AS-000025", "finding": "finding_r_jbos_as_000025", "patch": [{"op": "replace", "path": "/jboss/conf_java_opts/0", "value": ["-Xms1303m"]}]},
	{"at": "jboss.conf_java_opts[]", "damage": "in an object", "rule": "JBOS-AS-000025", "finding": "finding_r_jbos_as_000025", "patch": [{"op": "replace", "path": "/jboss/conf_java_opts/0", "value": {"name": "-Xms1303m"}}]},
	{"at": "jboss.conf_java_opts[]", "damage": "number", "rule": "JBOS-AS-000025", "finding": "finding_r_jbos_as_000025", "patch": [{"op": "add", "path": "/jboss/conf_java_opts/-", "value": 7}]},
	{"at": "jboss.conf_java_opts[]", "damage": "object", "rule": "JBOS-AS-000025", "finding": "finding_r_jbos_as_000025", "patch": [{"op": "add", "path": "/jboss/conf_java_opts/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "jboss.home_entries[]", "damage": "blank", "rule": "JBOS-AS-000235", "finding": "finding_r_jbos_as_000235", "patch": [{"op": "add", "path": "/jboss/home_entries/-", "value": ""}]},
	{"at": "jboss.home_entries[]", "damage": "in a list", "rule": "JBOS-AS-000235", "finding": "finding_r_jbos_as_000235", "patch": [{"op": "replace", "path": "/jboss/home_entries", "value": [["bin", "modules", "standalone", "domain", "vault"]]}]},
	{"at": "jboss.home_entries[]", "damage": "number", "rule": "JBOS-AS-000235", "finding": "finding_r_jbos_as_000235", "patch": [{"op": "add", "path": "/jboss/home_entries/-", "value": 7}]},
	{"at": "jboss.home_entries[]", "damage": "object", "rule": "JBOS-AS-000235", "finding": "finding_r_jbos_as_000235", "patch": [{"op": "add", "path": "/jboss/home_entries/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "jboss.is_domain_controller", "damage": "in a list", "rule": "JBOS-AS-000470", "finding": "finding_r_jbos_as_000470", "patch": [{"op": "replace", "path": "/jboss/is_domain_controller", "value": [false]}]},
	{"at": "jboss.is_domain_controller", "damage": "text", "rule": "JBOS-AS-000470", "finding": "finding_r_jbos_as_000470", "patch": [{"op": "replace", "path": "/jboss/is_domain_controller", "value": "unreadable"}]},
	{"at": "jboss.java_major_version", "damage": "in a list", "rule": "JBOS-AS-000025", "finding": "finding_r_jbos_as_000025", "patch": [{"op": "replace", "path": "/jboss/java_major_version", "value": [8]}]},
	{"at": "jboss.java_major_version", "damage": "null", "rule": "JBOS-AS-000025", "finding": "finding_r_jbos_as_000025", "patch": [{"op": "replace", "path": "/jboss/java_major_version", "value": null}]},
	{"at": "jboss.management", "damage": "in a list", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management", "value": [{"authorization": {"provider": "rbac"}, "interfaces": {"http-interface": {"console-enabled": false, "secure-port": null, "secure-socket-binding": "management-https", "security-realm": "ManagementRealm"}, "native-interface": {"security-realm": "ManagementRealm"}}, "ldap_connections": {"ldap_connection": {"url": "ldaps://ldap.example.com:636"}}, "security_realms": {"ApplicationRealm": {"authentication": {"properties": {"path": "application-users.properties"}}}, "ManagementRealm": {"authentication": {"ldap": {"allow-empty-passwords": false, "base-dn": "ou=people,dc=example,dc=com", "connection": "ldap_connection", "username-attribute": "uid"}, "truststore": {"keystore-path": "mgmt.truststore"}}}}}]}]},
	{"at": "jboss.management", "damage": "null", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management", "value": null}]},
	{"at": "jboss.management", "damage": "number", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management", "value": 7}]},
	{"at": "jboss.management", "damage": "text", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management", "value": "unreadable"}]},
	{"at": "jboss.management.interfaces", "damage": "in a list", "rule": "JBOS-AS-000265", "finding": "finding_r_jbos_as_000265", "patch": [{"op": "replace", "path": "/jboss/management/interfaces", "value": [{"http-interface": {"console-enabled": false, "secure-port": null, "secure-socket-binding": "management-https", "security-realm": "ManagementRealm"}, "native-interface": {"security-realm": "ManagementRealm"}}]}]},
	{"at": "jboss.management.interfaces", "damage": "null", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management/interfaces", "value": null}]},
	{"at": "jboss.management.interfaces", "damage": "number", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management/interfaces", "value": 7}]},
	{"at": "jboss.management.interfaces", "damage": "text", "rule": "JBOS-AS-000265", "finding": "finding_r_jbos_as_000265", "patch": [{"op": "replace", "path": "/jboss/management/interfaces", "value": "unreadable"}]},
	{"at": "jboss.management.interfaces.http-interface", "damage": "in a list", "rule": "JBOS-AS-000470", "finding": "finding_r_jbos_as_000470", "patch": [{"op": "replace", "path": "/jboss/management/interfaces/http-interface", "value": [{"console-enabled": false, "secure-port": null, "secure-socket-binding": "management-https", "security-realm": "ManagementRealm"}]}]},
	{"at": "jboss.management.interfaces.http-interface", "damage": "null", "rule": "JBOS-AS-000470", "finding": "finding_r_jbos_as_000470", "patch": [{"op": "replace", "path": "/jboss/management/interfaces/http-interface", "value": null}]},
	{"at": "jboss.management.interfaces.http-interface", "damage": "number", "rule": "JBOS-AS-000470", "finding": "finding_r_jbos_as_000470", "patch": [{"op": "replace", "path": "/jboss/management/interfaces/http-interface", "value": 7}]},
	{"at": "jboss.management.interfaces.http-interface", "damage": "text", "rule": "JBOS-AS-000470", "finding": "finding_r_jbos_as_000470", "patch": [{"op": "replace", "path": "/jboss/management/interfaces/http-interface", "value": "unreadable"}]},
	{"at": "jboss.management.interfaces.http-interface.console-enabled", "damage": "in a list", "rule": "JBOS-AS-000470", "finding": "finding_r_jbos_as_000470", "patch": [{"op": "replace", "path": "/jboss/management/interfaces/http-interface/console-enabled", "value": [false]}]},
	{"at": "jboss.management.interfaces.http-interface.console-enabled", "damage": "text", "rule": "JBOS-AS-000470", "finding": "finding_r_jbos_as_000470", "patch": [{"op": "replace", "path": "/jboss/management/interfaces/http-interface/console-enabled", "value": "unreadable"}]},
	{"at": "jboss.management.interfaces[]", "damage": "blank", "rule": "JBOS-AS-000075", "finding": "finding_r_jbos_as_000075", "patch": [{"op": "add", "path": "/jboss/management/interfaces/zz_unreadable", "value": ""}]},
	{"at": "jboss.management.interfaces[]", "damage": "empty object", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "add", "path": "/jboss/management/interfaces/zz_unreadable", "value": {}}]},
	{"at": "jboss.management.interfaces[]", "damage": "in a list", "rule": "JBOS-AS-000075", "finding": "finding_r_jbos_as_000075", "patch": [{"op": "replace", "path": "/jboss/management/interfaces/http-interface", "value": [{"console-enabled": false, "secure-port": null, "secure-socket-binding": "management-https", "security-realm": "ManagementRealm"}]}]},
	{"at": "jboss.management.interfaces[]", "damage": "null", "rule": "JBOS-AS-000075", "finding": "finding_r_jbos_as_000075", "patch": [{"op": "add", "path": "/jboss/management/interfaces/zz_unreadable", "value": null}]},
	{"at": "jboss.management.interfaces[]", "damage": "number", "rule": "JBOS-AS-000075", "finding": "finding_r_jbos_as_000075", "patch": [{"op": "add", "path": "/jboss/management/interfaces/zz_unreadable", "value": 7}]},
	{"at": "jboss.management.interfaces[]", "damage": "text", "rule": "JBOS-AS-000075", "finding": "finding_r_jbos_as_000075", "patch": [{"op": "add", "path": "/jboss/management/interfaces/zz_unreadable", "value": "unreadable"}]},
	{"at": "jboss.management.interfaces[].security-realm", "damage": "in a list", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management/interfaces/http-interface/security-realm", "value": ["ManagementRealm"]}]},
	{"at": "jboss.management.interfaces[].security-realm", "damage": "in an object", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management/interfaces/http-interface/security-realm", "value": {"name": "ManagementRealm"}}]},
	{"at": "jboss.management.interfaces[].security-realm", "damage": "null", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management/interfaces/http-interface/security-realm", "value": null}]},
	{"at": "jboss.management.interfaces[].security-realm", "damage": "number", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management/interfaces/http-interface/security-realm", "value": 7}]},
	{"at": "jboss.management.interfaces[].security-realm", "damage": "removed", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "remove", "path": "/jboss/management/interfaces/http-interface/security-realm"}]},
	{"at": "jboss.management.security_realms", "damage": "in a list", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management/security_realms", "value": [{"ApplicationRealm": {"authentication": {"properties": {"path": "application-users.properties"}}}, "ManagementRealm": {"authentication": {"ldap": {"allow-empty-passwords": false, "base-dn": "ou=people,dc=example,dc=com", "connection": "ldap_connection", "username-attribute": "uid"}, "truststore": {"keystore-path": "mgmt.truststore"}}}}]}]},
	{"at": "jboss.management.security_realms", "damage": "null", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management/security_realms", "value": null}]},
	{"at": "jboss.management.security_realms", "damage": "number", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management/security_realms", "value": 7}]},
	{"at": "jboss.management.security_realms", "damage": "text", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management/security_realms", "value": "unreadable"}]},
	{"at": "jboss.management.security_realms[]", "damage": "blank", "rule": "JBOS-AS-000260", "finding": "finding_r_jbos_as_000260", "patch": [{"op": "add", "path": "/jboss/management/security_realms/zz_unreadable", "value": ""}]},
	{"at": "jboss.management.security_realms[]", "damage": "empty object", "rule": "JBOS-AS-000260", "finding": "finding_r_jbos_as_000260", "patch": [{"op": "add", "path": "/jboss/management/security_realms/zz_unreadable", "value": {}}]},
	{"at": "jboss.management.security_realms[]", "damage": "in a list", "rule": "JBOS-AS-000260", "finding": "finding_r_jbos_as_000260", "patch": [{"op": "replace", "path": "/jboss/management/security_realms/ApplicationRealm", "value": [{"authentication": {"properties": {"path": "application-users.properties"}}}]}]},
	{"at": "jboss.management.security_realms[]", "damage": "null", "rule": "JBOS-AS-000260", "finding": "finding_r_jbos_as_000260", "patch": [{"op": "add", "path": "/jboss/management/security_realms/zz_unreadable", "value": null}]},
	{"at": "jboss.management.security_realms[]", "damage": "number", "rule": "JBOS-AS-000260", "finding": "finding_r_jbos_as_000260", "patch": [{"op": "add", "path": "/jboss/management/security_realms/zz_unreadable", "value": 7}]},
	{"at": "jboss.management.security_realms[]", "damage": "text", "rule": "JBOS-AS-000260", "finding": "finding_r_jbos_as_000260", "patch": [{"op": "add", "path": "/jboss/management/security_realms/zz_unreadable", "value": "unreadable"}]},
	{"at": "jboss.management.security_realms[].authentication", "damage": "empty object", "rule": "JBOS-AS-000305", "finding": "finding_r_jbos_as_000305", "patch": [{"op": "remove", "path": "/jboss/management/security_realms/ManagementRealm/authentication/ldap"}, {"op": "remove", "path": "/jboss/management/security_realms/ManagementRealm/authentication/truststore"}]},
	{"at": "jboss.management.security_realms[].authentication", "damage": "in a list", "rule": "JBOS-AS-000260", "finding": "finding_r_jbos_as_000260", "patch": [{"op": "replace", "path": "/jboss/management/security_realms/ApplicationRealm/authentication", "value": [{"properties": {"path": "application-users.properties"}}]}]},
	{"at": "jboss.management.security_realms[].authentication", "damage": "null", "rule": "JBOS-AS-000260", "finding": "finding_r_jbos_as_000260", "patch": [{"op": "replace", "path": "/jboss/management/security_realms/ApplicationRealm/authentication", "value": null}]},
	{"at": "jboss.management.security_realms[].authentication", "damage": "number", "rule": "JBOS-AS-000260", "finding": "finding_r_jbos_as_000260", "patch": [{"op": "replace", "path": "/jboss/management/security_realms/ApplicationRealm/authentication", "value": 7}]},
	{"at": "jboss.management.security_realms[].authentication", "damage": "removed", "rule": "JBOS-AS-000305", "finding": "finding_r_jbos_as_000305", "patch": [{"op": "remove", "path": "/jboss/management/security_realms/ManagementRealm/authentication"}]},
	{"at": "jboss.management.security_realms[].authentication", "damage": "text", "rule": "JBOS-AS-000260", "finding": "finding_r_jbos_as_000260", "patch": [{"op": "replace", "path": "/jboss/management/security_realms/ApplicationRealm/authentication", "value": "unreadable"}]},
	{"at": "jboss.management.security_realms[].authentication.ldap", "damage": "empty object", "rule": "JBOS-AS-000305", "finding": "finding_r_jbos_as_000305", "patch": [{"op": "remove", "path": "/jboss/management/security_realms/ManagementRealm/authentication/ldap/allow-empty-passwords"}, {"op": "remove", "path": "/jboss/management/security_realms/ManagementRealm/authentication/ldap/base-dn"}, {"op": "remove", "path": "/jboss/management/security_realms/ManagementRealm/authentication/ldap/connection"}, {"op": "remove", "path": "/jboss/management/security_realms/ManagementRealm/authentication/ldap/username-attribute"}]},
	{"at": "jboss.management.security_realms[].authentication.ldap", "damage": "in a list", "rule": "JBOS-AS-000260", "finding": "finding_r_jbos_as_000260", "patch": [{"op": "replace", "path": "/jboss/management/security_realms/ManagementRealm/authentication/ldap", "value": [{"allow-empty-passwords": false, "base-dn": "ou=people,dc=example,dc=com", "connection": "ldap_connection", "username-attribute": "uid"}]}]},
	{"at": "jboss.management.security_realms[].authentication.ldap", "damage": "null", "rule": "JBOS-AS-000275", "finding": "finding_r_jbos_as_000275", "patch": [{"op": "replace", "path": "/jboss/management/security_realms/ManagementRealm/authentication/ldap", "value": null}]},
	{"at": "jboss.management.security_realms[].authentication.ldap", "damage": "number", "rule": "JBOS-AS-000260", "finding": "finding_r_jbos_as_000260", "patch": [{"op": "replace", "path": "/jboss/management/security_realms/ManagementRealm/authentication/ldap", "value": 7}]},
	{"at": "jboss.management.security_realms[].authentication.ldap", "damage": "text", "rule": "JBOS-AS-000260", "finding": "finding_r_jbos_as_000260", "patch": [{"op": "replace", "path": "/jboss/management/security_realms/ManagementRealm/authentication/ldap", "value": "unreadable"}]},
	{"at": "jboss.management.security_realms[].authentication.truststore", "damage": "in a list", "rule": "JBOS-AS-000265", "finding": "finding_r_jbos_as_000265", "patch": [{"op": "replace", "path": "/jboss/management/security_realms/ManagementRealm/authentication/truststore", "value": [{"keystore-path": "mgmt.truststore"}]}]},
	{"at": "jboss.management.security_realms[].authentication.truststore", "damage": "number", "rule": "JBOS-AS-000265", "finding": "finding_r_jbos_as_000265", "patch": [{"op": "replace", "path": "/jboss/management/security_realms/ManagementRealm/authentication/truststore", "value": 7}]},
	{"at": "jboss.management.security_realms[].authentication.truststore", "damage": "text", "rule": "JBOS-AS-000265", "finding": "finding_r_jbos_as_000265", "patch": [{"op": "replace", "path": "/jboss/management/security_realms/ManagementRealm/authentication/truststore", "value": "unreadable"}]},
	{"at": "jboss.process_args[]", "damage": "blank", "rule": "JBOS-AS-000285", "finding": "finding_r_jbos_as_000285", "patch": [{"op": "add", "path": "/jboss/process_args/-", "value": ""}]},
	{"at": "jboss.process_args[]", "damage": "in a list", "rule": "JBOS-AS-000285", "finding": "finding_r_jbos_as_000285", "patch": [{"op": "replace", "path": "/jboss/process_args/0", "value": ["/usr/bin/java"]}]},
	{"at": "jboss.process_args[]", "damage": "in an object", "rule": "JBOS-AS-000285", "finding": "finding_r_jbos_as_000285", "patch": [{"op": "replace", "path": "/jboss/process_args/0", "value": {"name": "/usr/bin/java"}}]},
	{"at": "jboss.process_args[]", "damage": "number", "rule": "JBOS-AS-000285", "finding": "finding_r_jbos_as_000285", "patch": [{"op": "add", "path": "/jboss/process_args/-", "value": 7}]},
	{"at": "jboss.process_args[]", "damage": "object", "rule": "JBOS-AS-000285", "finding": "finding_r_jbos_as_000285", "patch": [{"op": "add", "path": "/jboss/process_args/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "jboss.profiles[].periodic_rotating_file_handlers", "damage": "as an object", "rule": "JBOS-AS-000735", "finding": "finding_r_jbos_as_000735", "patch": [{"op": "replace", "path": "/jboss/profiles/standalone/periodic_rotating_file_handlers", "value": {"0": "FILE"}}]},
	{"at": "jboss.profiles[].periodic_rotating_file_handlers", "damage": "null", "rule": "JBOS-AS-000735", "finding": "finding_r_jbos_as_000735", "patch": [{"op": "replace", "path": "/jboss/profiles/standalone/periodic_rotating_file_handlers", "value": null}]},
	{"at": "jboss.profiles[].periodic_rotating_file_handlers", "damage": "number", "rule": "JBOS-AS-000735", "finding": "finding_r_jbos_as_000735", "patch": [{"op": "replace", "path": "/jboss/profiles/standalone/periodic_rotating_file_handlers", "value": 7}]},
	{"at": "jboss.profiles[].periodic_rotating_file_handlers", "damage": "text", "rule": "JBOS-AS-000735", "finding": "finding_r_jbos_as_000735", "patch": [{"op": "replace", "path": "/jboss/profiles/standalone/periodic_rotating_file_handlers", "value": "unreadable"}]},
	{"at": "jboss.profiles[].periodic_rotating_file_handlers[]", "damage": "blank", "rule": "JBOS-AS-000735", "finding": "finding_r_jbos_as_000735", "patch": [{"op": "add", "path": "/jboss/profiles/standalone/periodic_rotating_file_handlers/-", "value": ""}]},
	{"at": "jboss.profiles[].periodic_rotating_file_handlers[]", "damage": "in a list", "rule": "JBOS-AS-000735", "finding": "finding_r_jbos_as_000735", "patch": [{"op": "replace", "path": "/jboss/profiles/standalone/periodic_rotating_file_handlers/0", "value": ["FILE"]}]},
	{"at": "jboss.profiles[].periodic_rotating_file_handlers[]", "damage": "number", "rule": "JBOS-AS-000735", "finding": "finding_r_jbos_as_000735", "patch": [{"op": "add", "path": "/jboss/profiles/standalone/periodic_rotating_file_handlers/-", "value": 7}]},
	{"at": "jboss.profiles[].periodic_rotating_file_handlers[]", "damage": "object", "rule": "JBOS-AS-000735", "finding": "finding_r_jbos_as_000735", "patch": [{"op": "add", "path": "/jboss/profiles/standalone/periodic_rotating_file_handlers/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "jboss.profiles[].syslog_handlers", "damage": "as an object", "rule": "JBOS-AS-000505", "finding": "finding_r_jbos_as_000505", "patch": [{"op": "replace", "path": "/jboss/profiles/standalone/syslog_handlers", "value": {"0": "SYSLOG"}}]},
	{"at": "jboss.profiles[].syslog_handlers", "damage": "null", "rule": "JBOS-AS-000735", "finding": "finding_r_jbos_as_000735", "patch": [{"op": "replace", "path": "/jboss/profiles/standalone/syslog_handlers", "value": null}]},
	{"at": "jboss.profiles[].syslog_handlers", "damage": "number", "rule": "JBOS-AS-000735", "finding": "finding_r_jbos_as_000735", "patch": [{"op": "replace", "path": "/jboss/profiles/standalone/syslog_handlers", "value": 7}]},
	{"at": "jboss.profiles[].syslog_handlers", "damage": "text", "rule": "JBOS-AS-000505", "finding": "finding_r_jbos_as_000505", "patch": [{"op": "replace", "path": "/jboss/profiles/standalone/syslog_handlers", "value": "unreadable"}]},
	{"at": "jboss.profiles[].syslog_handlers[]", "damage": "blank", "rule": "JBOS-AS-000505", "finding": "finding_r_jbos_as_000505", "patch": [{"op": "add", "path": "/jboss/profiles/standalone/syslog_handlers/-", "value": ""}]},
	{"at": "jboss.profiles[].syslog_handlers[]", "damage": "blank rows", "rule": "JBOS-AS-000505", "finding": "finding_r_jbos_as_000505", "patch": [{"op": "replace", "path": "/jboss/profiles/standalone/syslog_handlers/0", "value": ""}]},
	{"at": "jboss.profiles[].syslog_handlers[]", "damage": "in a list", "rule": "JBOS-AS-000505", "finding": "finding_r_jbos_as_000505", "patch": [{"op": "replace", "path": "/jboss/profiles/standalone/syslog_handlers/0", "value": ["SYSLOG"]}]},
	{"at": "jboss.profiles[].syslog_handlers[]", "damage": "number", "rule": "JBOS-AS-000505", "finding": "finding_r_jbos_as_000505", "patch": [{"op": "add", "path": "/jboss/profiles/standalone/syslog_handlers/-", "value": 7}]},
	{"at": "jboss.profiles[].syslog_handlers[]", "damage": "object", "rule": "JBOS-AS-000505", "finding": "finding_r_jbos_as_000505", "patch": [{"op": "add", "path": "/jboss/profiles/standalone/syslog_handlers/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "jboss.profiles[].web_connectors[]", "damage": "blank", "rule": "JBOS-AS-000015", "finding": "finding_r_jbos_as_000015", "patch": [{"op": "add", "path": "/jboss/profiles/standalone/web_connectors/zz_unreadable", "value": ""}]},
	{"at": "jboss.profiles[].web_connectors[]", "damage": "empty object", "rule": "JBOS-AS-000015", "finding": "finding_r_jbos_as_000015", "patch": [{"op": "add", "path": "/jboss/profiles/standalone/web_connectors/zz_unreadable", "value": {}}]},
	{"at": "jboss.profiles[].web_connectors[]", "damage": "in a list", "rule": "JBOS-AS-000015", "finding": "finding_r_jbos_as_000015", "patch": [{"op": "replace", "path": "/jboss/profiles/standalone/web_connectors/https", "value": [{"scheme": "https", "ssl": {"cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_RSA_WITH_AES_256_CBC_SHA256", "protocol": "TLSv1.2"}}]}]},
	{"at": "jboss.profiles[].web_connectors[]", "damage": "null", "rule": "JBOS-AS-000015", "finding": "finding_r_jbos_as_000015", "patch": [{"op": "add", "path": "/jboss/profiles/standalone/web_connectors/zz_unreadable", "value": null}]},
	{"at": "jboss.profiles[].web_connectors[]", "damage": "number", "rule": "JBOS-AS-000015", "finding": "finding_r_jbos_as_000015", "patch": [{"op": "add", "path": "/jboss/profiles/standalone/web_connectors/zz_unreadable", "value": 7}]},
	{"at": "jboss.profiles[].web_connectors[]", "damage": "text", "rule": "JBOS-AS-000015", "finding": "finding_r_jbos_as_000015", "patch": [{"op": "add", "path": "/jboss/profiles/standalone/web_connectors/zz_unreadable", "value": "unreadable"}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		f := data.stig.jboss_eap_6_3.core._judged(data.stig.jboss_eap_6_3.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_2 if {
	every c in array.slice(_core_cases, 15, 30) {
		f := data.stig.jboss_eap_6_3.core._judged(data.stig.jboss_eap_6_3.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_3 if {
	every c in array.slice(_core_cases, 30, 45) {
		f := data.stig.jboss_eap_6_3.core._judged(data.stig.jboss_eap_6_3.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_4 if {
	every c in array.slice(_core_cases, 45, 60) {
		f := data.stig.jboss_eap_6_3.core._judged(data.stig.jboss_eap_6_3.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_5 if {
	every c in array.slice(_core_cases, 60, 75) {
		f := data.stig.jboss_eap_6_3.core._judged(data.stig.jboss_eap_6_3.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_6 if {
	every c in array.slice(_core_cases, 75, 90) {
		f := data.stig.jboss_eap_6_3.core._judged(data.stig.jboss_eap_6_3.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_7 if {
	every c in array.slice(_core_cases, 90, 105) {
		f := data.stig.jboss_eap_6_3.core._judged(data.stig.jboss_eap_6_3.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_8 if {
	every c in array.slice(_core_cases, 105, 120) {
		f := data.stig.jboss_eap_6_3.core._judged(data.stig.jboss_eap_6_3.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}
