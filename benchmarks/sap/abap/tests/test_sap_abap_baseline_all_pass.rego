# All-pass fixture for sap_abap_baseline.main (profile extended, all 138 assessable checks), and the tests of the
# applicability conditions SAP states as joins (scripts/import_sap_baseline.py, JOINS).
#
# Dates are computed from the evaluation time (collected_at is today; the kernel and CommonCryptoLib builds are
# 30 days old), so the fixture never expires.
package sap_abap_baseline.all_pass_test

import data.sap_abap_baseline.main
import rego.v1

_day_ns := 86400000000000

_ago(days, layout) := time.format([time.now_ns() - (days * _day_ns), "UTC", layout])

all_pass_extended := {"sap": {"abap": {
	"profile": "extended",
	"collected_at": _ago(0, "2006-01-02"),
	"software_components": {"SAP_BASIS": "757"},
	"profile_parameters": {
		"abap/ext_debugging_possible": "2",
		"abap/path_norm_Windows": "0",
		"abap/path_normalization": "/usr/sap/ABC/SYS/global/x",
		"auth/check/calltransaction": "2",
		"auth/no_check_in_some_cases": "Y",
		"auth/object_disabling_active": "N",
		"auth/rfc_authority_check": "1",
		"dbs/dba/ccms_maintenance": "1",
		"dbs/dba/ccms_security_level": "1",
		"dynp/checkskip1screen": "ALL",
		"dynp/confirmskip1screen": "OFF",
		"gw/acl_mode": "1",
		"gw/acl_mode_proxy": "1",
		"gw/monitor": "1",
		"gw/prxy_info": "/usr/sap/ABC/SYS/global/prxyinfo",
		"gw/reg_info": "/usr/sap/ABC/SYS/global/x",
		"gw/reg_no_conn_info": "255",
		"gw/rem_start": "DISABLED",
		"gw/sec_info": "/usr/sap/ABC/SYS/global/x",
		"gw/sim_mode": "0",
		"icf/reject_expired_passwd": "1",
		"icf/set_HTTPonly_flag_on_cookies": "/usr/sap/ABC/SYS/global/x",
		"icm/HTTP/admin_0": "PREFIX=/sap/admin,CLIENTHOST=host.example.com,ALLOWPUB=FALSE,PORT=8443",
		"icm/HTTP/auth_0": "PREFIX=/,FILTER=SAP,PERMFILE=/usr/sap/ABC/SYS/global/permfile",
		"icm/HTTP/error_templ_path": "/usr/sap/ABC/D00/data/icmandir/error_templates",
		"icm/HTTP/logging_0": "PREFIX=/,LOGFILE=http_%y_%m.log,MAXFILES=2,MAXSIZEKB=50000,SWITCHTF=month,LOGFORMAT=%t %a %u1 \"%r\" %s %b %Lms %{Host}i %w1 %w2",
		"icm/HTTP/logging_client_0": "PREFIX=/,LOGFILE=http_client_%y_%m.log,MAXFILES=2,MAXSIZEKB=50000,SWITCHTF=month,LOGFORMAT=%t %a %u1 \"%r\" %s %b %Lms %{Host}i",
		"icm/SMTP/show_server_header": "0",
		"icm/accept_forwarded_cert_via_http": "0",
		"icm/security_log": "LOGFILE=%dev_icm_sec-%y-%m-%d%z,LEVEL=3,MAXFILES=7,MAXSIZEKB=50000,SWITCHTF=day,FORMAT=TABLE",
		"icm/trace_secured_data": "0",
		"is/HTTP/show_detailed_errors": "0",
		"is/HTTP/show_server_header": "0",
		"ixml/dtd_restriction": "expansion",
		"login/accept_sso2_ticket": "1",
		"login/create_virtual_user_sapstar": "1",
		"login/disable_cpic": "1",
		"login/disable_password_logon": "/usr/sap/ABC/SYS/global/x",
		"login/failed_user_auto_unlock": "0",
		"login/fails_to_user_lock": "1",
		"login/min_password_diff": "10",
		"login/min_password_digits": "1",
		"login/min_password_letters": "1",
		"login/min_password_lng": "100",
		"login/min_password_lowercase": "1",
		"login/min_password_specials": "1",
		"login/min_password_uppercase": "1",
		"login/no_automatic_user_sapstar": "1",
		"login/password_change_for_SSO": "1",
		"login/password_change_waittime": "/usr/sap/ABC/SYS/global/x",
		"login/password_compliance_to_current_policy": "1",
		"login/password_downwards_compatibility": "0",
		"login/password_expiration_time": "1",
		"login/password_hash_algorithm": "encoding=RFC2307, algorithm=iSSHA-512, iterations=15000, saltsize=256",
		"login/password_history_size": "10",
		"login/password_logon_usergroup": "/usr/sap/ABC/SYS/global/x",
		"login/password_max_idle_initial": "1",
		"login/password_max_idle_productive": "1",
		"login/show_detailed_errors": "0",
		"login/ticket_only_by_https": "1",
		"login/ticket_only_to_host": "1",
		"ms/HTTP/logging_0": "PREFIX=/,LOGFILE=$(DIR_LOGGING)/ms-http-%y-%m-%d.log%o,MAXFILES=7,MAXSIZEKB=10000,SWITCHTF=day,LOGFORMAT=%t %a %u %r %s %b %{Host}i",
		"ms/acl_info": "/usr/sap/ABC/SYS/global/ms_acl_info",
		"ms/admin_port": "0",
		"ms/http_logging": "1",
		"ms/monitor": "0",
		"rdisp/TRACE_HIDE_SEC_DATA": "ON",
		"rdisp/gui_auto_logout": "1",
		"rdisp/msserv_internal": "1",
		"rdisp/vbdelete": "400",
		"rec/client": "ALL",
		"rfc/allowoldticket4tt": "no",
		"rfc/authCheckInPlayback": "2",
		"rfc/callback_security_method": "3",
		"rfc/reject_expired_passwd": "1",
		"rfc/selftrust": "0",
		"rsau/enable": "1",
		"rsau/integrity": "1",
		"rsau/log_peer_address": "1",
		"rsau/selection_slots": "10",
		"rsau/user_selection": "1",
		"rsec/securestorage/keyfile": "/usr/sap/ABC/SYS/global/security/data/SecStoreDBKey.pse",
		"sapgui/nwbc_scripting": "FALSE",
		"sapgui/user_scripting": "FALSE",
		"sapgui/user_scripting_disable_recording": "TRUE",
		"sapgui/user_scripting_force_notification": "TRUE",
		"sapgui/user_scripting_per_user": "TRUE",
		"sapgui/user_scripting_set_readonly": "TRUE",
		"service/protectedwebmethods": "SDEFAULT",
		"snc/accept_insecure_gui": "0",
		"snc/accept_insecure_r3int_rfc": "0",
		"snc/accept_insecure_rfc": "0",
		"snc/data_protection/max": "3",
		"snc/data_protection/min": "3",
		"snc/data_protection/use": "3",
		"snc/enable": "1",
		"snc/log_unencrypted_rfc": "2",
		"snc/only_encrypted_gui": "1",
		"snc/only_encrypted_rfc": "1",
		"snc/permit_insecure_start": "0",
		"ssl/ciphersuites": "1159:PFS:HIGH::EC_X25519:EC_P256:EC_HIGH",
		"ssl/client_ciphersuites": "1174:PFS:HIGH::EC_X25519:EC_P256:EC_HIGH",
		"system/secure_communication": "ON",
		"wdisp/add_xforwardedfor_header": "1",
		"wdisp/permission_table": "",
	},
	"transport_parameters": {
		"RECCLIENT": "ALL",
		"TLOGOCHECK": "1",
		"TP_RELEASE": "380.44.90",
		"TP_VERSION": "380",
		"VERS_AT_EXP": "1",
		"VERS_AT_IMP": "ALWAYS",
	},
	"kernel": {
		"KERN_COMP_TIME": _ago(30, "Jan 2 2006"),
		"KERN_PATCHLEVEL": "500",
		"KERN_REL": "793_REL",
	},
	"cryptolib": {
		"CCL": "10",
		"CCL_DATE": _ago(30, "2006-01-02"),
	},
	"gateway": {
		"secinfo": {
			"present": true,
			"lines": [
				"P TP=* USER=* HOST=app1.example.com USER-HOST=internal",
			],
		},
		"reginfo": {
			"present": true,
			"lines": [
				"P TP=* HOST=app1.example.com ACCESS=internal CANCEL=internal",
			],
		},
		"prxyinfo": {
			"present": true,
			"lines": [
				"P SOURCE=app1.example.com DEST=app2.example.com",
			],
		},
	},
	"message_server": {
		"acl": {
			"present": true,
			"lines": [
				"HOST=*.example.com",
			],
		},
	},
}}}

_ids(vs) := {id |
	some msg in vs
	id := substring(msg, 0, indexof(msg, ": "))
}

test_all_pass_is_compliant if {
	r := main.compliance_report with input as all_pass_extended
	r.compliant == true
	r.violations == set()
	r.controls_evaluated == 138
}

_params(m) := json.patch(all_pass_extended, [op |
	some k, v in m
	op := {"op": "add", "path": sprintf("/sap/abap/profile_parameters/%s", [replace(k, "/", "~1")]), "value": v}
])

_dynp(a, b) := ids if {
	r := main.compliance_report with input as _params({"dynp/checkskip1screen": a, "dynp/confirmskip1screen": b})
	ids := {id | some id in _ids(r.violations); startswith(id, "USRCTR-A_a")}
}

# One of the two parameters is ALL and the other OFF or empty: SAP accepts either way round, and nothing else passes.
# Before 2026-12 the four checks were evaluated without their conditions, and no system could meet them all.
test_the_dynp_pair_passes_in_either_direction_only if {
	values := ["ALL", "OFF", "", "0", "1", "ON"]
	passing := {[a, b] | some a in values; some b in values; count(_dynp(a, b)) == 0}
	passing == {["ALL", "OFF"], ["ALL", ""], ["OFF", "ALL"], ["", "ALL"]}
}

test_absent_dynp_parameters_violate if {
	doc := json.patch(all_pass_extended, [
		{"op": "remove", "path": "/sap/abap/profile_parameters/dynp~1checkskip1screen"},
		{"op": "remove", "path": "/sap/abap/profile_parameters/dynp~1confirmskip1screen"},
	])
	r := main.compliance_report with input as doc
	count({id | some id in _ids(r.violations); startswith(id, "USRCTR-A_a")}) == 4
}

# The release-bound audit parameters (rsau/*, below 7.40) are set aside on 7.57 and reported as such, not as compliant.
test_audit_parameters_below_740_are_not_applicable_on_757 if {
	old := _params({"rsau/enable": "0"})
	r := main.compliance_report with input as object.union(old, {"sap": {"abap": {"software_components": {"SAP_BASIS": "757"}}}})
	r.compliant
	r.results["AUDIT-A_a.1p"] == "not_applicable"
	r.not_applicable_controls > 0
}

test_audit_parameters_stay_in_scope_below_740_or_without_a_readable_release if {
	every v in ["731", "", "latest", "7", null, true] {
		doc := object.union(_params({"rsau/enable": "0"}), {"sap": {"abap": {"software_components": {"SAP_BASIS": v}}}})
		r := main.compliance_report with input as doc
		"AUDIT-A_a.1p" in _ids(r.violations)
	}
	r2 := main.compliance_report with input as json.patch(_params({"rsau/enable": "0"}), [{"op": "remove", "path": "/sap/abap/software_components"}])
	"AUDIT-A_a.1p" in _ids(r2.violations)
}

test_gateway_option_follows_the_kernel_release if {
	new := object.union(_params({"gw/reg_no_conn_info": "1"}), {"sap": {"abap": {"kernel": {"KERN_REL": "793_REL"}}}})
	r := main.compliance_report with input as new
	r.results["RFCGW-A_c.1"] == "not_applicable"
	r.results["RFCGW-A_c.2"] == "compliant"
	unknown := json.patch(new, [{"op": "replace", "path": "/sap/abap/kernel/KERN_REL", "value": "unknown"}])
	r2 := main.compliance_report with input as unknown
	"RFCGW-A_c.1" in _ids(r2.violations)
}

# Empty input sets nothing aside.
test_empty_input_sets_nothing_aside if {
	r := main.compliance_report with input as {}
	r.not_applicable_controls == 0
	not r.compliant
	count(_ids(r.violations)) > 100
}
