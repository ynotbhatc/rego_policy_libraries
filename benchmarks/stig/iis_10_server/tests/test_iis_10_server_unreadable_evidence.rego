package stig.iis_10_server_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"attest": {"app_management_separated": true, "app_user_management_outside_iis": true, "iis_account_default_passwords_changed": true, "iis_disaster_recovery_documented": true, "iis_logs_backed_up_separately": true, "no_accounts_from_uninstalled_features": true, "no_non_fips_algorithms": true, "no_sample_code_in_inetpub_msadc": true, "only_required_programs_installed": true, "privileged_and_shell_access_documented": true, "site_shutdown_procedure_documented": true, "smtp_relay_tls_and_ip_restricted": true, "unneeded_features_removed_reviewed": true, "wmsvc_allowed_ranges_secure": true}, "collection_status": {"installed_programs": "ok", "java_files": "ok", "sample_content": "ok"}, "iis": {"designations": {"approved_programs": [], "inetmgr_readers": [], "web_manager_groups": ["Web Managers"]}, "features": ["Web-Server", "Web-WebServer", "Web-Asp-Net45", "Web-Net-Ext45", "Web-Dir-Browsing", "Web-Http-Logging", "Web-Mgmt-Service", "Print-Services"], "files": {"inetmgr_acl": [{"access_type": "Allow", "identity": "NT SERVICE\\TrustedInstaller", "rights": "FullControl"}, {"access_type": "Allow", "identity": "BUILTIN\\Administrators", "rights": "ReadAndExecute, Synchronize"}, {"access_type": "Allow", "identity": "NT AUTHORITY\\SYSTEM", "rights": "ReadAndExecute, Synchronize"}, {"access_type": "Allow", "identity": "BUILTIN\\Users", "rights": "ReadAndExecute, Synchronize"}, {"access_type": "Allow", "identity": "APPLICATION PACKAGE AUTHORITY\\ALL APPLICATION PACKAGES", "rights": "ReadAndExecute, Synchronize"}, {"access_type": "Allow", "identity": "APPLICATION PACKAGE AUTHORITY\\ALL RESTRICTED APPLICATION PACKAGES", "rights": "ReadAndExecute, Synchronize"}, {"access_type": "Allow", "identity": "EXAMPLE\\Web Managers", "rights": "FullControl"}], "inetpub_acl": [{"access_type": "Allow", "identity": "NT AUTHORITY\\SYSTEM", "rights": "FullControl"}, {"access_type": "Allow", "identity": "BUILTIN\\Administrators", "rights": "FullControl"}, {"access_type": "Allow", "identity": "NT SERVICE\\TrustedInstaller", "rights": "FullControl"}, {"access_type": "Allow", "identity": "APPLICATION PACKAGE AUTHORITY\\ALL APPLICATION PACKAGES", "rights": "ReadAndExecute, Synchronize"}, {"access_type": "Allow", "identity": "APPLICATION PACKAGE AUTHORITY\\ALL RESTRICTED APPLICATION PACKAGES", "rights": "ReadAndExecute, Synchronize"}, {"access_type": "Allow", "identity": "BUILTIN\\Users", "rights": "ReadAndExecute, Synchronize"}, {"access_type": "Allow", "identity": "CREATOR OWNER", "rights": "268435456"}], "java_files": [], "printers_dir_exists": false, "sample_content": []}, "installed_programs": ["Microsoft .NET Framework 4.8", "Administration Pack for IIS"], "roles": {"ado": false, "approved_proxy": false, "behind_proxy": false, "exchange_only": false, "external_auth_cert_handling": false, "hosts_application": true, "hsts_at_proxy": false, "ocsp_crl_only": false, "oos": false, "public_facing": false, "public_requires_auth": false, "scep_ndes": false, "sharepoint": false, "smtp_relay": false, "splunk": false, "ssl_offloaded": false, "system_to_system_only": false, "uses_cgi": true, "web_farm_state_server": false, "wsus": false}, "server": {"asp_keep_session_id_secure": true, "authorization_rules": [{"access_type": "Allow", "roles": "", "users": "*", "verbs": ""}, {"access_type": "Deny", "roles": "", "users": "?", "verbs": ""}], "custom_headers": [], "directory_browse_enabled": false, "hsts_supported": true, "http_errors_mode": "DetailedLocalOnly", "isapi_cgi": {"not_listed_cgis_allowed": false, "not_listed_isapis_allowed": false}, "log": {"custom_fields": [{"source_name": "Connection", "source_type": "RequestHeader"}, {"source_name": "Warning", "source_type": "RequestHeader"}, {"source_name": "Authorization", "source_type": "RequestHeader"}, {"source_name": "Content-Type", "source_type": "ResponseHeader"}], "log_ext_file_flags": "Date, Time, ClientIP, UserName, SiteName, ServerIP, Method, UriStem, UriQuery, HttpStatus, Win32Status, ServerPort, UserAgent, HttpSubStatus, Referer", "log_format": "W3C", "log_target_w3c": "File, ETW", "period": "Daily"}, "machine_key": {"decryption": "Auto", "validation": "HMACSHA256"}, "mime_map": [{"file_extension": ".html", "mime_type": "text/html"}], "proxy": {"installed": false}, "session_state": {"cookieless": "UseCookies", "timeout": "00:15:00"}, "site_defaults": {"hsts": {"enabled": true, "include_sub_domains": true, "max_age": 31536000, "redirect_http_to_https": true}, "max_connections": 4294967295}}, "wmsvc": {"deny_unlisted": true, "installed": true, "ip_restrictions": [{"address": "192.0.2.0/24", "allowed": true}], "remote_enabled": true}}, "registry": {"HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 3.0\\Server": {"DisabledByDefault": 1, "Enabled": 0}, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server": {"DisabledByDefault": 1, "Enabled": 0}, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.1\\Server": {"DisabledByDefault": 1, "Enabled": 0}, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Server": {"DisabledByDefault": 0, "Enabled": 1}, "HKLM\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters": {"DisableRequestSmuggling": 1, "URIEnableCache": 1, "UriMaxUriBytes": 262144, "UriScavengerPeriod": 120}}}

_core_cases := [
	{"at": "iis.designations.approved_programs", "damage": "number", "rule": "IIST-SV-000148", "finding": "finding_r_iist_sv_000148", "patch": [{"op": "replace", "path": "/iis/designations/approved_programs", "value": 7}]},
	{"at": "iis.designations.approved_programs", "damage": "text", "rule": "IIST-SV-000148", "finding": "finding_r_iist_sv_000148", "patch": [{"op": "replace", "path": "/iis/designations/approved_programs", "value": "unreadable"}]},
	{"at": "iis.designations.approved_programs[]", "damage": "blank", "rule": "IIST-SV-000148", "finding": "finding_r_iist_sv_000148", "patch": [{"op": "add", "path": "/iis/designations/approved_programs/-", "value": ""}]},
	{"at": "iis.designations.approved_programs[]", "damage": "number", "rule": "IIST-SV-000148", "finding": "finding_r_iist_sv_000148", "patch": [{"op": "add", "path": "/iis/designations/approved_programs/-", "value": 7}]},
	{"at": "iis.designations.approved_programs[]", "damage": "object", "rule": "IIST-SV-000148", "finding": "finding_r_iist_sv_000148", "patch": [{"op": "add", "path": "/iis/designations/approved_programs/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "iis.designations.inetmgr_readers", "damage": "as an object", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "replace", "path": "/iis/designations/inetmgr_readers", "value": {"0": "EXAMPLE\\auditor1"}}, {"op": "replace", "path": "/iis/features", "value": ["Web-Server", "Web-WebServer", "Web-Asp-Net45", "Web-Net-Ext45", "Web-Dir-Browsing", "Web-Http-Logging", "Web-Mgmt-Service"]}]},
	{"at": "iis.designations.inetmgr_readers", "damage": "number", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "replace", "path": "/iis/designations/inetmgr_readers", "value": 7}]},
	{"at": "iis.designations.inetmgr_readers", "damage": "text", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "replace", "path": "/iis/designations/inetmgr_readers", "value": "unreadable"}]},
	{"at": "iis.designations.inetmgr_readers[]", "damage": "blank", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "add", "path": "/iis/designations/inetmgr_readers/-", "value": ""}]},
	{"at": "iis.designations.inetmgr_readers[]", "damage": "in a list", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "add", "path": "/iis/designations/inetmgr_readers/-", "value": ["EXAMPLE\\auditor1"]}, {"op": "replace", "path": "/iis/features", "value": ["Web-Server", "Web-WebServer", "Web-Asp-Net45", "Web-Net-Ext45", "Web-Dir-Browsing", "Web-Http-Logging", "Web-Mgmt-Service"]}]},
	{"at": "iis.designations.inetmgr_readers[]", "damage": "in an object", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "add", "path": "/iis/designations/inetmgr_readers/-", "value": {"name": "EXAMPLE\\auditor1"}}, {"op": "replace", "path": "/iis/features", "value": ["Web-Server", "Web-WebServer", "Web-Asp-Net45", "Web-Net-Ext45", "Web-Dir-Browsing", "Web-Http-Logging", "Web-Mgmt-Service"]}]},
	{"at": "iis.designations.inetmgr_readers[]", "damage": "number", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "add", "path": "/iis/designations/inetmgr_readers/-", "value": 7}]},
	{"at": "iis.designations.inetmgr_readers[]", "damage": "object", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "add", "path": "/iis/designations/inetmgr_readers/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "iis.designations.web_manager_groups", "damage": "as an object", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "replace", "path": "/iis/designations/web_manager_groups", "value": {"0": "Web Managers"}}]},
	{"at": "iis.designations.web_manager_groups[]", "damage": "blank", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "add", "path": "/iis/designations/web_manager_groups/-", "value": ""}]},
	{"at": "iis.designations.web_manager_groups[]", "damage": "number", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "add", "path": "/iis/designations/web_manager_groups/-", "value": 7}]},
	{"at": "iis.designations.web_manager_groups[]", "damage": "object", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "add", "path": "/iis/designations/web_manager_groups/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "iis.features", "damage": "as an object", "rule": "IIST-SV-000134", "finding": "finding_r_iist_sv_000134", "patch": [{"op": "replace", "path": "/iis/features", "value": {"0": "Web-Server"}}]},
	{"at": "iis.features", "damage": "null", "rule": "IIST-SV-000134", "finding": "finding_r_iist_sv_000134", "patch": [{"op": "replace", "path": "/iis/features", "value": null}]},
	{"at": "iis.features", "damage": "number", "rule": "IIST-SV-000134", "finding": "finding_r_iist_sv_000134", "patch": [{"op": "replace", "path": "/iis/features", "value": 7}]},
	{"at": "iis.features", "damage": "text", "rule": "IIST-SV-000134", "finding": "finding_r_iist_sv_000134", "patch": [{"op": "replace", "path": "/iis/features", "value": "unreadable"}]},
	{"at": "iis.features[]", "damage": "blank", "rule": "IIST-SV-000125", "finding": "finding_r_iist_sv_000125", "patch": [{"op": "add", "path": "/iis/features/-", "value": ""}]},
	{"at": "iis.features[]", "damage": "blank rows", "rule": "IIST-SV-000125", "finding": "finding_r_iist_sv_000125", "patch": [{"op": "replace", "path": "/iis/features", "value": [""]}]},
	{"at": "iis.features[]", "damage": "empty object", "rule": "IIST-SV-000134", "finding": "finding_r_iist_sv_000134", "patch": [{"op": "add", "path": "/iis/features/-", "value": {}}]},
	{"at": "iis.features[]", "damage": "in a list", "rule": "IIST-SV-000134", "finding": "finding_r_iist_sv_000134", "patch": [{"op": "replace", "path": "/iis/features", "value": [["Web-Server", "Web-WebServer", "Web-Asp-Net45", "Web-Net-Ext45", "Web-Dir-Browsing", "Web-Http-Logging", "Web-Mgmt-Service", "Print-Services"]]}]},
	{"at": "iis.features[]", "damage": "in an object", "rule": "IIST-SV-000134", "finding": "finding_r_iist_sv_000134", "patch": [{"op": "replace", "path": "/iis/features/0", "value": {"name": "Web-Server"}}]},
	{"at": "iis.features[]", "damage": "null", "rule": "IIST-SV-000134", "finding": "finding_r_iist_sv_000134", "patch": [{"op": "add", "path": "/iis/features/-", "value": null}]},
	{"at": "iis.features[]", "damage": "number", "rule": "IIST-SV-000134", "finding": "finding_r_iist_sv_000134", "patch": [{"op": "add", "path": "/iis/features/-", "value": 7}]},
	{"at": "iis.features[]", "damage": "object", "rule": "IIST-SV-000134", "finding": "finding_r_iist_sv_000134", "patch": [{"op": "add", "path": "/iis/features/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "iis.files.inetmgr_acl", "damage": "as an object", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "replace", "path": "/iis/files/inetmgr_acl", "value": {"0": {"access_type": "Allow", "identity": "NT SERVICE\\TrustedInstaller", "rights": "FullControl"}}}]},
	{"at": "iis.files.inetmgr_acl[].rights", "damage": "in a list", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "replace", "path": "/iis/files/inetmgr_acl/0/rights", "value": ["FullControl"]}]},
	{"at": "iis.files.inetmgr_acl[].rights", "damage": "in an object", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "replace", "path": "/iis/files/inetmgr_acl/0/rights", "value": {"name": "FullControl"}}]},
	{"at": "iis.files.inetmgr_acl[].rights", "damage": "null", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "replace", "path": "/iis/files/inetmgr_acl/0/rights", "value": null}]},
	{"at": "iis.files.inetmgr_acl[].rights", "damage": "number", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "replace", "path": "/iis/files/inetmgr_acl/0/rights", "value": 7}]},
	{"at": "iis.files.inetmgr_acl[].rights", "damage": "removed", "rule": "IIST-SV-000147", "finding": "finding_r_iist_sv_000147", "patch": [{"op": "remove", "path": "/iis/files/inetmgr_acl/0/rights"}]},
	{"at": "iis.files.inetpub_acl", "damage": "as an object", "rule": "IIST-SV-000144", "finding": "finding_r_iist_sv_000144", "patch": [{"op": "replace", "path": "/iis/files/inetpub_acl", "value": {"0": {"access_type": "Allow", "identity": "NT AUTHORITY\\SYSTEM", "rights": "FullControl"}}}]},
	{"at": "iis.files.inetpub_acl[].rights", "damage": "blank", "rule": "IIST-SV-000144", "finding": "finding_r_iist_sv_000144", "patch": [{"op": "replace", "path": "/iis/features", "value": ["Web-Server", "Web-WebServer", "Web-Asp-Net45", "Web-Net-Ext45", "Web-Dir-Browsing", "Web-Http-Logging", "Web-Mgmt-Service"]}, {"op": "add", "path": "/iis/files/inetpub_acl/-", "value": {"access_type": "Allow", "identity": "BUILTIN\\Users", "rights": ""}}]},
	{"at": "iis.files.inetpub_acl[].rights", "damage": "in a list", "rule": "IIST-SV-000144", "finding": "finding_r_iist_sv_000144", "patch": [{"op": "replace", "path": "/iis/files/inetpub_acl/0/rights", "value": ["FullControl"]}]},
	{"at": "iis.files.inetpub_acl[].rights", "damage": "in an object", "rule": "IIST-SV-000144", "finding": "finding_r_iist_sv_000144", "patch": [{"op": "replace", "path": "/iis/files/inetpub_acl/0/rights", "value": {"name": "FullControl"}}]},
	{"at": "iis.files.inetpub_acl[].rights", "damage": "null", "rule": "IIST-SV-000144", "finding": "finding_r_iist_sv_000144", "patch": [{"op": "replace", "path": "/iis/files/inetpub_acl/0/rights", "value": null}]},
	{"at": "iis.files.inetpub_acl[].rights", "damage": "number", "rule": "IIST-SV-000144", "finding": "finding_r_iist_sv_000144", "patch": [{"op": "replace", "path": "/iis/files/inetpub_acl/0/rights", "value": 7}]},
	{"at": "iis.files.inetpub_acl[].rights", "damage": "removed", "rule": "IIST-SV-000144", "finding": "finding_r_iist_sv_000144", "patch": [{"op": "remove", "path": "/iis/files/inetpub_acl/0/rights"}]},
	{"at": "iis.server.custom_headers", "damage": "as an object", "rule": "IIST-SV-000215", "finding": "finding_r_iist_sv_000215", "patch": [{"op": "replace", "path": "/iis/features", "value": ["Web-Server"]}, {"op": "replace", "path": "/iis/server/custom_headers", "value": {"0": "X-Powered-By"}}]},
	{"at": "iis.server.custom_headers[]", "damage": "blank", "rule": "IIST-SV-000215", "finding": "finding_r_iist_sv_000215", "patch": [{"op": "add", "path": "/iis/server/custom_headers/-", "value": ""}]},
	{"at": "iis.server.custom_headers[]", "damage": "in a list", "rule": "IIST-SV-000215", "finding": "finding_r_iist_sv_000215", "patch": [{"op": "replace", "path": "/iis/features", "value": ["Web-Server", "Web-WebServer", "Web-Asp-Net45", "Web-Net-Ext45", "Web-Dir-Browsing", "Web-Http-Logging", "Web-Mgmt-Service"]}, {"op": "add", "path": "/iis/server/custom_headers/-", "value": ["X-Powered-By"]}]},
	{"at": "iis.server.custom_headers[]", "damage": "in an object", "rule": "IIST-SV-000215", "finding": "finding_r_iist_sv_000215", "patch": [{"op": "replace", "path": "/iis/features", "value": ["Web-Server", "Web-WebServer", "Web-Asp-Net45", "Web-Net-Ext45", "Web-Dir-Browsing", "Web-Http-Logging", "Web-Mgmt-Service"]}, {"op": "add", "path": "/iis/server/custom_headers/-", "value": {"name": "X-Powered-By"}}]},
	{"at": "iis.server.custom_headers[]", "damage": "null", "rule": "IIST-SV-000215", "finding": "finding_r_iist_sv_000215", "patch": [{"op": "replace", "path": "/iis/features", "value": ["Web-Server"]}, {"op": "add", "path": "/iis/server/custom_headers/-", "value": null}]},
	{"at": "iis.server.custom_headers[]", "damage": "number", "rule": "IIST-SV-000215", "finding": "finding_r_iist_sv_000215", "patch": [{"op": "add", "path": "/iis/server/custom_headers/-", "value": 7}]},
	{"at": "iis.server.custom_headers[]", "damage": "object", "rule": "IIST-SV-000215", "finding": "finding_r_iist_sv_000215", "patch": [{"op": "add", "path": "/iis/server/custom_headers/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "iis.server.hsts_supported", "damage": "in a list", "rule": "IIST-SV-000205", "finding": "finding_r_iist_sv_000205", "patch": [{"op": "replace", "path": "/iis/server/hsts_supported", "value": [true]}]},
	{"at": "iis.server.hsts_supported", "damage": "text", "rule": "IIST-SV-000205", "finding": "finding_r_iist_sv_000205", "patch": [{"op": "replace", "path": "/iis/server/hsts_supported", "value": "unreadable"}]},
	{"at": "iis.server.log.custom_fields[]", "damage": "blank", "rule": "IIST-SV-000110", "finding": "finding_r_iist_sv_000110", "patch": [{"op": "add", "path": "/iis/server/log/custom_fields/-", "value": ""}]},
	{"at": "iis.server.log.custom_fields[]", "damage": "in a list", "rule": "IIST-SV-000111", "finding": "finding_r_iist_sv_000111", "patch": [{"op": "replace", "path": "/iis/server/log/custom_fields/0", "value": [{"source_name": "Connection", "source_type": "RequestHeader"}]}]},
	{"at": "iis.server.log.custom_fields[]", "damage": "number", "rule": "IIST-SV-000110", "finding": "finding_r_iist_sv_000110", "patch": [{"op": "add", "path": "/iis/server/log/custom_fields/-", "value": 7}]},
	{"at": "iis.server.log.custom_fields[]", "damage": "text", "rule": "IIST-SV-000110", "finding": "finding_r_iist_sv_000110", "patch": [{"op": "add", "path": "/iis/server/log/custom_fields/-", "value": "unreadable"}]},
	{"at": "iis.server.log.custom_fields[].source_name", "damage": "in a list", "rule": "IIST-SV-000111", "finding": "finding_r_iist_sv_000111", "patch": [{"op": "replace", "path": "/iis/server/log/custom_fields/0/source_name", "value": ["Connection"]}]},
	{"at": "iis.server.log.custom_fields[].source_name", "damage": "in an object", "rule": "IIST-SV-000111", "finding": "finding_r_iist_sv_000111", "patch": [{"op": "replace", "path": "/iis/server/log/custom_fields/0/source_name", "value": {"name": "Connection"}}]},
	{"at": "iis.server.log.custom_fields[].source_name", "damage": "null", "rule": "IIST-SV-000111", "finding": "finding_r_iist_sv_000111", "patch": [{"op": "replace", "path": "/iis/server/log/custom_fields/0/source_name", "value": null}]},
	{"at": "iis.server.log.custom_fields[].source_name", "damage": "number", "rule": "IIST-SV-000111", "finding": "finding_r_iist_sv_000111", "patch": [{"op": "replace", "path": "/iis/server/log/custom_fields/0/source_name", "value": 7}]},
	{"at": "iis.server.log.custom_fields[].source_name", "damage": "removed", "rule": "IIST-SV-000111", "finding": "finding_r_iist_sv_000111", "patch": [{"op": "remove", "path": "/iis/server/log/custom_fields/0/source_name"}]},
	{"at": "iis.server.log.custom_fields[].source_type", "damage": "in a list", "rule": "IIST-SV-000111", "finding": "finding_r_iist_sv_000111", "patch": [{"op": "replace", "path": "/iis/server/log/custom_fields/0/source_type", "value": ["RequestHeader"]}]},
	{"at": "iis.server.log.custom_fields[].source_type", "damage": "in an object", "rule": "IIST-SV-000111", "finding": "finding_r_iist_sv_000111", "patch": [{"op": "replace", "path": "/iis/server/log/custom_fields/0/source_type", "value": {"name": "RequestHeader"}}]},
	{"at": "iis.server.log.custom_fields[].source_type", "damage": "null", "rule": "IIST-SV-000111", "finding": "finding_r_iist_sv_000111", "patch": [{"op": "replace", "path": "/iis/server/log/custom_fields/0/source_type", "value": null}]},
	{"at": "iis.server.log.custom_fields[].source_type", "damage": "number", "rule": "IIST-SV-000111", "finding": "finding_r_iist_sv_000111", "patch": [{"op": "replace", "path": "/iis/server/log/custom_fields/0/source_type", "value": 7}]},
	{"at": "iis.server.log.custom_fields[].source_type", "damage": "removed", "rule": "IIST-SV-000111", "finding": "finding_r_iist_sv_000111", "patch": [{"op": "remove", "path": "/iis/server/log/custom_fields/0/source_type"}]},
	{"at": "iis.server.mime_map[]", "damage": "blank", "rule": "IIST-SV-000124", "finding": "finding_r_iist_sv_000124", "patch": [{"op": "add", "path": "/iis/server/mime_map/-", "value": ""}]},
	{"at": "iis.server.mime_map[]", "damage": "in a list", "rule": "IIST-SV-000124", "finding": "finding_r_iist_sv_000124", "patch": [{"op": "replace", "path": "/iis/server/mime_map/0", "value": [{"file_extension": ".html", "mime_type": "text/html"}]}]},
	{"at": "iis.server.mime_map[]", "damage": "number", "rule": "IIST-SV-000124", "finding": "finding_r_iist_sv_000124", "patch": [{"op": "add", "path": "/iis/server/mime_map/-", "value": 7}]},
	{"at": "iis.server.mime_map[]", "damage": "text", "rule": "IIST-SV-000124", "finding": "finding_r_iist_sv_000124", "patch": [{"op": "add", "path": "/iis/server/mime_map/-", "value": "unreadable"}]},
	{"at": "iis.server.mime_map[].file_extension", "damage": "blank", "rule": "IIST-SV-000124", "finding": "finding_r_iist_sv_000124", "patch": [{"op": "replace", "path": "/iis/features", "value": ["Web-Server", "Web-WebServer", "Web-Asp-Net45", "Web-Net-Ext45", "Web-Dir-Browsing", "Web-Http-Logging", "Web-Mgmt-Service"]}, {"op": "replace", "path": "/iis/server/mime_map/0/file_extension", "value": ""}, {"op": "replace", "path": "/iis/server/mime_map/0/mime_type", "value": "application/octet-stream"}]},
	{"at": "iis.server.mime_map[].file_extension", "damage": "in a list", "rule": "IIST-SV-000124", "finding": "finding_r_iist_sv_000124", "patch": [{"op": "replace", "path": "/iis/server/mime_map/0/file_extension", "value": [".html"]}]},
	{"at": "iis.server.mime_map[].file_extension", "damage": "in an object", "rule": "IIST-SV-000124", "finding": "finding_r_iist_sv_000124", "patch": [{"op": "replace", "path": "/iis/server/mime_map/0/file_extension", "value": {"name": ".html"}}]},
	{"at": "iis.server.mime_map[].file_extension", "damage": "null", "rule": "IIST-SV-000124", "finding": "finding_r_iist_sv_000124", "patch": [{"op": "replace", "path": "/iis/server/mime_map/0/file_extension", "value": null}]},
	{"at": "iis.server.mime_map[].file_extension", "damage": "number", "rule": "IIST-SV-000124", "finding": "finding_r_iist_sv_000124", "patch": [{"op": "replace", "path": "/iis/server/mime_map/0/file_extension", "value": 7}]},
	{"at": "iis.server.mime_map[].file_extension", "damage": "removed", "rule": "IIST-SV-000124", "finding": "finding_r_iist_sv_000124", "patch": [{"op": "remove", "path": "/iis/server/mime_map/0/file_extension"}]},
	{"at": "iis.server.proxy.enabled", "damage": "in a list", "rule": "IIST-SV-000119", "finding": "finding_r_iist_sv_000119", "patch": [{"op": "replace", "path": "/iis/features", "value": ["Web-Server", "Web-WebServer", "Web-Asp-Net45", "Web-Net-Ext45", "Web-Dir-Browsing", "Web-Http-Logging", "Web-Mgmt-Service"]}, {"op": "replace", "path": "/iis/roles/approved_proxy", "value": true}, {"op": "add", "path": "/iis/server/proxy/enabled", "value": [true]}, {"op": "replace", "path": "/iis/server/proxy/installed", "value": true}]},
	{"at": "iis.server.proxy.enabled", "damage": "null", "rule": "IIST-SV-000119", "finding": "finding_r_iist_sv_000119", "patch": [{"op": "replace", "path": "/iis/features", "value": ["Web-Server", "Web-WebServer", "Web-Asp-Net45", "Web-Net-Ext45", "Web-Dir-Browsing", "Web-Http-Logging", "Web-Mgmt-Service"]}, {"op": "replace", "path": "/iis/roles/approved_proxy", "value": true}, {"op": "add", "path": "/iis/server/proxy/enabled", "value": null}, {"op": "replace", "path": "/iis/server/proxy/installed", "value": true}]},
	{"at": "iis.server.proxy.enabled", "damage": "text", "rule": "IIST-SV-000119", "finding": "finding_r_iist_sv_000119", "patch": [{"op": "replace", "path": "/iis/features", "value": ["Web-Server", "Web-WebServer", "Web-Asp-Net45", "Web-Net-Ext45", "Web-Dir-Browsing", "Web-Http-Logging", "Web-Mgmt-Service"]}, {"op": "replace", "path": "/iis/roles/approved_proxy", "value": true}, {"op": "add", "path": "/iis/server/proxy/enabled", "value": "unreadable"}, {"op": "replace", "path": "/iis/server/proxy/installed", "value": true}]},
	{"at": "iis.wmsvc.ip_restrictions", "damage": "as an object", "rule": "IIST-SV-000142", "finding": "finding_r_iist_sv_000142", "patch": [{"op": "replace", "path": "/iis/wmsvc/ip_restrictions", "value": {"0": {"address": "192.0.2.0/24", "allowed": true}}}]},
	{"at": "iis.wmsvc.ip_restrictions", "damage": "text", "rule": "IIST-SV-000142", "finding": "finding_r_iist_sv_000142", "patch": [{"op": "replace", "path": "/iis/wmsvc/ip_restrictions", "value": "unreadable"}]},
	{"at": "iis.wmsvc.ip_restrictions[]", "damage": "blank", "rule": "IIST-SV-000142", "finding": "finding_r_iist_sv_000142", "patch": [{"op": "add", "path": "/iis/wmsvc/ip_restrictions/-", "value": ""}]},
	{"at": "iis.wmsvc.ip_restrictions[]", "damage": "in a list", "rule": "IIST-SV-000142", "finding": "finding_r_iist_sv_000142", "patch": [{"op": "replace", "path": "/iis/wmsvc/ip_restrictions/0", "value": [{"address": "192.0.2.0/24", "allowed": true}]}]},
	{"at": "iis.wmsvc.ip_restrictions[]", "damage": "number", "rule": "IIST-SV-000142", "finding": "finding_r_iist_sv_000142", "patch": [{"op": "add", "path": "/iis/wmsvc/ip_restrictions/-", "value": 7}]},
	{"at": "iis.wmsvc.ip_restrictions[]", "damage": "text", "rule": "IIST-SV-000142", "finding": "finding_r_iist_sv_000142", "patch": [{"op": "add", "path": "/iis/wmsvc/ip_restrictions/-", "value": "unreadable"}]},
	{"at": "registry[]", "damage": "in a list", "rule": "IIST-SV-000154", "finding": "finding_r_iist_sv_000154", "patch": [{"op": "replace", "path": "/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 3.0\\Server", "value": [{"DisabledByDefault": 1, "Enabled": 0}]}]},
	{"at": "registry[]", "damage": "null", "rule": "IIST-SV-000153", "finding": "finding_r_iist_sv_000153", "patch": [{"op": "add", "path": "/registry/zz_unreadable", "value": null}]},
	{"at": "registry[]", "damage": "number", "rule": "IIST-SV-000153", "finding": "finding_r_iist_sv_000153", "patch": [{"op": "add", "path": "/registry/zz_unreadable", "value": 7}]},
	{"at": "registry[]", "damage": "text", "rule": "IIST-SV-000153", "finding": "finding_r_iist_sv_000153", "patch": [{"op": "add", "path": "/registry/zz_unreadable", "value": "unreadable"}]},
	{"at": "registry[].DisabledByDefault", "damage": "in a list", "rule": "IIST-SV-000154", "finding": "finding_r_iist_sv_000154", "patch": [{"op": "replace", "path": "/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 3.0\\Server/DisabledByDefault", "value": [1]}]},
	{"at": "registry[].DisabledByDefault", "damage": "null", "rule": "IIST-SV-000154", "finding": "finding_r_iist_sv_000154", "patch": [{"op": "replace", "path": "/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 3.0\\Server/DisabledByDefault", "value": null}]},
	{"at": "registry[].Enabled", "damage": "in a list", "rule": "IIST-SV-000154", "finding": "finding_r_iist_sv_000154", "patch": [{"op": "replace", "path": "/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 3.0\\Server/Enabled", "value": [0]}]},
	{"at": "registry[].Enabled", "damage": "null", "rule": "IIST-SV-000154", "finding": "finding_r_iist_sv_000154", "patch": [{"op": "replace", "path": "/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 3.0\\Server/Enabled", "value": null}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		f := data.stig.iis_10_server.core._judged(data.stig.iis_10_server.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_2 if {
	every c in array.slice(_core_cases, 15, 30) {
		f := data.stig.iis_10_server.core._judged(data.stig.iis_10_server.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_3 if {
	every c in array.slice(_core_cases, 30, 45) {
		f := data.stig.iis_10_server.core._judged(data.stig.iis_10_server.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_4 if {
	every c in array.slice(_core_cases, 45, 60) {
		f := data.stig.iis_10_server.core._judged(data.stig.iis_10_server.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_5 if {
	every c in array.slice(_core_cases, 60, 75) {
		f := data.stig.iis_10_server.core._judged(data.stig.iis_10_server.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_6 if {
	every c in array.slice(_core_cases, 75, 90) {
		f := data.stig.iis_10_server.core._judged(data.stig.iis_10_server.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_7 if {
	every c in array.slice(_core_cases, 90, 105) {
		f := data.stig.iis_10_server.core._judged(data.stig.iis_10_server.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}
