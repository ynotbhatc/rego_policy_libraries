"""Cisco ASA IPS STIG V2R1, part A: FirePOWER (SFR) helpers, fact shape and fixture. Rules in cisco_asa_ips_b.py.

input.firepower is built by the collector from the FMC REST API (cisco.fmcansible fmc_configuration, or
ansible.builtin.uri) for the access control policy assigned to this ASA's FirePOWER module:
  access_policy        : {name, network_analysis_policy: str, rules: [{name, enabled: bool, action: FMC action
                          ("ALLOW", "BLOCK", "BLOCK_INTERACTIVE", "BLOCK_RESET_INTERACTIVE", ...), logBegin: bool,
                          logEnd: bool, enableSyslog: bool, ipsPolicy: <intrusion policy name> | null,
                          filePolicy: <file policy name> | null}]}
  intrusion_policies   : [{name, syslog_alerting: bool}]          (Advanced Settings > External Responses > Syslog)
  file_policies        : [{name, rules: [{action: "BLOCK_MALWARE" | ..., protocols: ["ANY"] | [...]}]}]
  syslog_alerts        : [{name, host, port: number, facility, severity}]         (Policies > Actions > Alerts)
  email_alerts         : [{name, relay_host, to: [addresses]}]
  amp_alert_responses  : [alert names selected on the Advanced Malware Protection Alerts tab]
  rule_updates         : {recurring: bool, frequency: "DAILY"|"WEEKLY"|"MONTHLY"|..., reapply_intrusion_policies: bool,
                          reapply_access_policies: bool}
  security_intelligence_feed : {frequency: str ("DISABLED" when off)}
The ASA side (SFR redirection, syslog TCP) is read from input.config (show running-config)."""
from gen_cisco import cfg
from cisco_asa_fw_b import FW_HELPERS_B

IPS_HELPERS = FW_HELPERS_B + r'''
# ── ASA FirePOWER (SFR) ──────────────────────────────────────────────────────────────────────────
_fp_rules := rs if {
	rs := input.firepower.access_policy.rules
	is_array(rs)
	count(rs) > 0
	every r in rs {
		is_object(r)
	}
}

_fp_enabled := [r | some r in _fp_rules; r.enabled == true]

_true_any(a, _) if a == true

_true_any(_, b) if b == true

_fp_logged(r) if {
	r.enableSyslog == true
	_true_any(object.get(r, "logBegin", null), object.get(r, "logEnd", null))
}

_fp_ips_names := {r.ipsPolicy | some r in _fp_enabled; is_string(r.ipsPolicy); r.ipsPolicy != ""}

# every intrusion policy the enabled rules use has syslog alerting on
_fp_ips_syslog if {
	ps := input.firepower.intrusion_policies
	is_array(ps)
	names := _fp_ips_names
	count(names) > 0
	every n in names {
		some p in ps
		p.name == n
		p.syslog_alerting == true
	}
}

# every enabled access control rule logs to syslog, and intrusion events go to syslog
_fp_logging if {
	es := _fp_enabled
	count(es) > 0
	every r in es {
		_fp_logged(r)
	}
	_fp_ips_syslog
}

_fp_iblock(r) if r.action in {"BLOCK_INTERACTIVE", "BLOCK_RESET_INTERACTIVE"}

# an enabled Interactive Block (with reset) rule that inspects with an intrusion policy
_fp_ips_rule if {
	some r in _fp_enabled
	_fp_iblock(r)
	is_string(r.ipsPolicy)
	r.ipsPolicy != ""
}

# an enabled Interactive Block rule with a file policy that has a Block Malware rule on selected protocols or any
_fp_amp if {
	fps := input.firepower.file_policies
	is_array(fps)
	some r in _fp_enabled
	_fp_iblock(r)
	is_string(r.filePolicy)
	some fp in fps
	fp.name == r.filePolicy
	some fr in fp.rules
	fr.action in {"BLOCK_MALWARE", "BLOCK_MALWARE_WITH_RESET"}
	is_array(fr.protocols)
	count(fr.protocols) > 0
}

# e-mail alert responses with a relay host whose every recipient is declared organization personnel
_fp_email_alert(a, rc) if {
	is_string(a.relay_host)
	a.relay_host != ""
	is_array(a.to)
	count(a.to) > 0
	every t in a.to {
		t in rc
	}
}

_fp_email_names := {a.name |
	als := input.firepower.email_alerts
	is_array(als)
	rc := _decl("alert_recipients")
	some a in als
	_fp_email_alert(a, rc)
}

_fp_syslog_alerts := s if {
	s := input.firepower.syslog_alerts
	is_array(s)
	count(s) > 0
}

_fp_syslog_target(a) if {
	is_string(a.host)
	a.host != ""
	is_number(a.port)
	a.port > 0
}

# ASA side: the global policy sends a class to the module inline (sfr fail-open / fail-close, not monitor-only), and
# the class matches all traffic (match any, or an ACL whose first everything-entry is a permit with no deny before it)
_asa_sfr_inline if {
	pm := _asa_global_pm
	some k in _sec_keys(sprintf(`^policy-map %s > class \S+$`, [pm]))
	_kid_has(k, `^sfr (fail-open|fail-close)$`)
	_asa_class_all(trim_prefix(k, concat("", ["policy-map ", pm, " > class "])))
}

_asa_class_all(c) if _kid_has(concat(" ", ["class-map", c]), `^match any$`)

_asa_class_all(c) if {
	ms := _kids_matching(concat(" ", ["class-map", c]), `^match access-list \S+$`)
	count(ms) == 1
	_asa_permits_all(_asa_aces(_asa_acl(_words(ms[0])[2])))
}

_asa_permits_all(aces) if {
	fs := [i | some i, a in aces; a.act == "permit"; _ace_full(a, "ip", -1)]
	count(fs) > 0
	f := min(fs)
	count([i | some i, a in aces; i < f; a.act != "permit"; not a.inactive]) == 0
}
'''

SFR = cfg("access-list FIREPOWER_REDIRECT extended permit ip any any", "service-policy global_policy global",
          ("class-map FIREPOWER_SFR", ["match access-list FIREPOWER_REDIRECT"]),
          ("policy-map global_policy", ["class inspection_default", "class FIREPOWER_SFR"]),
          ("policy-map global_policy > class inspection_default", ["inspect dns"]),
          ("policy-map global_policy > class FIREPOWER_SFR", ["sfr fail-open"]))
RULES = [{"name": "INSPECT_ALL", "enabled": True, "action": "BLOCK_RESET_INTERACTIVE", "logBegin": False, "logEnd": True,
          "enableSyslog": True, "ipsPolicy": "DOD_IPS", "filePolicy": "BLOCK_MALWARE"}]
FP = {"access_policy": {"name": "ASA_ACP", "network_analysis_policy": "Balanced Security and Connectivity", "rules": RULES},
      "intrusion_policies": [{"name": "DOD_IPS", "syslog_alerting": True}],
      "file_policies": [{"name": "BLOCK_MALWARE", "rules": [{"action": "BLOCK_MALWARE", "protocols": ["ANY"]}]}],
      "syslog_alerts": [{"name": "SIEM", "host": "192.0.2.50", "port": 1514, "facility": "LOCAL4", "severity": "ALERT"}],
      "email_alerts": [{"name": "SOC_MAIL", "relay_host": "192.0.2.25", "to": ["soc@example.com"]}],
      "amp_alert_responses": ["SOC_MAIL"],
      "rule_updates": {"recurring": True, "frequency": "DAILY", "reapply_intrusion_policies": True,
                       "reapply_access_policies": True},
      "security_intelligence_feed": {"frequency": "2 hours"}}


def fp(*keys):
    return {"firepower": {k: FP[k] for k in keys}}


def rule_patch(**kw):
    return ("obj", {"firepower": {"access_policy": {**FP["access_policy"], "rules": [{**RULES[0], **kw}]}}})
