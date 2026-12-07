"""Cisco ASA IPS STIG V2R1, part B: rules (each against its own check text), probes and the platform registration."""
from cisco_na_selectors import typed_selectors
from gen_cisco import R, plus_attest, cfg, CFG_LINES, CFG_SECS
from cisco_asa_rules import ASA_CONTRACT
from cisco_asa_ips_a import IPS_HELPERS, SFR, FP, fp, rule_patch, __doc__ as FP_DOC

F = lambda k: ("firepower", k)   # noqa: E731
AP = F("access_policy")
LOGGING = R([["_fp_logging"]], [AP, F("intrusion_policies")], {}, [rule_patch(enableSyslog=False)],
            "every enabled access control rule has a logging option (log at beginning / end) with Syslog selected, "
            "and every intrusion policy those rules use has Syslog Alerting enabled",
            obj=fp("access_policy", "intrusion_policies"))
IPS = R([["_fp_ips_rule", "_asa_sfr_inline"]], [CFG_LINES, CFG_SECS, AP], SFR, [rule_patch(action="ALLOW")],
        "an enabled access control rule with action Interactive Block (with reset) and an intrusion policy, and the ASA "
        "redirects all traffic to the module inline (sfr fail-open / fail-close on a class matching any, or an ACL "
        "whose first everything-entry is permit ip any any)", obj=fp("access_policy"))
AMP = R([["_fp_amp"]], [AP, F("file_policies")], {},
        [("obj", {"firepower": {"file_policies": [{"name": "BLOCK_MALWARE",
                                                   "rules": [{"action": "DETECT", "protocols": ["ANY"]}]}]}})],
        "an enabled Interactive Block (with reset) access control rule with a file policy whose rule action is Block "
        "Malware on selected application protocols or any", obj=fp("access_policy", "file_policies"))
EMAIL = R([["count(_fp_email_names) > 0"]], [F("email_alerts"), ("declared", "alert_recipients")], {},
          [("obj", {"firepower": {"email_alerts": [{"name": "SOC_MAIL", "relay_host": "192.0.2.25",
                                                    "to": ["someone@example.net"]}]}})],
          "an e-mail alert response with a relay host whose every recipient is declared organization personnel / firewall "
          "administrator (input.declared.alert_recipients)",
          obj={**fp("email_alerts"), "declared": {"alert_recipients": ["soc@example.com"]}})
UPDATES = plus_attest(
    R([["u := input.firepower.rule_updates", "u.recurring == true", 'u.frequency in {"DAILY", "WEEKLY", "MONTHLY"}',
        "u.reapply_intrusion_policies == true", "u.reapply_access_policies == true"]], [F("rule_updates")], {},
      [("obj", {"firepower": {"rule_updates": {**FP["rule_updates"], "recurring": False}}})],
      "recurring rule update imports enabled, frequency daily / weekly / monthly, and intrusion and access control "
      "policies reapplied after each import", obj=fp("rule_updates")),
    "vdb_updates_installed_regularly", "the ASA administrator confirms product (VDB) updates are installed regularly")

IP = {
    "CASA-IP-000040": LOGGING, "CASA-IP-000050": dict(LOGGING), "CASA-IP-000060": dict(LOGGING),
    "CASA-IP-000070": dict(LOGGING), "CASA-IP-000080": dict(LOGGING),
    "CASA-IP-000090": R([["_fp_logging", "n := input.firepower.access_policy.network_analysis_policy", "is_string(n)",
                          'n != ""']], [AP, F("intrusion_policies")], {},
                        [("obj", {"firepower": {"access_policy": {**FP["access_policy"], "network_analysis_policy": ""}}})],
                        "a network analysis policy is set on the access control policy, and connection and intrusion "
                        "events are logged to syslog (as CASA-IP-000040)", obj=fp("access_policy", "intrusion_policies")),
    "CASA-IP-000110": R([["s := _fp_syslog_alerts", "every a in s {", "\t_fp_syslog_target(a)", "}"]],
                        [F("syslog_alerts")], {}, [("obj", {"firepower": {"syslog_alerts": []}})],
                        "a syslog alert response with the server's address and port", obj=fp("syslog_alerts")),
    "CASA-IP-000120": R([["s := _fp_syslog_alerts", "every a in s {", "\tis_string(a.facility)", '\ta.facility != ""', "}"]],
                        [F("syslog_alerts")], {},
                        [("obj", {"firepower": {"syslog_alerts": [{**FP["syslog_alerts"][0], "facility": ""}]}})],
                        "every syslog alert response names a facility", obj=fp("syslog_alerts")),
    "CASA-IP-000130": R([["hs := _top_matching(`^logging host `)", "count(hs) > 0", "every h in hs {",
                          "\t" + r"regex.match(`^logging host \S+ \S+ (6|tcp)/[0-9]+(\s|$)`, h)", "}"]],
                        [CFG_LINES], cfg("logging host inside 192.0.2.50 6/1514"),
                        [("del", "logging host inside 192.0.2.50 6/1514"), ("set", "logging host inside 192.0.2.50", [])],
                        "every syslog server (logging host) uses TCP (6/<port> or tcp/<port>; no protocol = UDP)"),
    "CASA-IP-000180": IPS, "CASA-IP-000500": dict(IPS), "CASA-IP-000510": dict(IPS),
    "CASA-IP-000190": AMP, "CASA-IP-000200": dict(AMP), "CASA-IP-000260": dict(AMP),
    "CASA-IP-000240": UPDATES, "CASA-IP-000290": dict(UPDATES),
    "CASA-IP-000270": R([["f := input.firepower.security_intelligence_feed.frequency", "is_string(f)", 'f != ""',
                          'upper(f) != "DISABLED"']], [F("security_intelligence_feed")], {},
                        [("obj", {"firepower": {"security_intelligence_feed": {"frequency": "Disabled"}}})],
                        "the Security Intelligence Feed has an update frequency (not disabled)",
                        obj=fp("security_intelligence_feed")),
    "CASA-IP-000280": R([["names := _fp_email_names", "count(names) > 0", "r := input.firepower.amp_alert_responses",
                          "is_array(r)", "some n in r", "n in names"]],
                        [F("email_alerts"), F("amp_alert_responses"), ("declared", "alert_recipients")], {},
                        [("obj", {"firepower": {"amp_alert_responses": []}})],
                        "an e-mail alert response to declared personnel, selected on the Advanced Malware Protection "
                        "Alerts tab", obj={**fp("email_alerts", "amp_alert_responses"),
                                           "declared": {"alert_recipients": ["soc@example.com"]}}),
    "CASA-IP-000520": EMAIL, "CASA-IP-000530": dict(EMAIL), "CASA-IP-000560": dict(EMAIL), "CASA-IP-000570": dict(EMAIL),
}

EMPTY = [("emptycfg",)]
PROBES = [
    ("CASA-IP-000180", EMPTY, "Open"), ("CASA-IP-000130", EMPTY, "Open"),
    ("CASA-IP-000180", [("sub", "policy-map global_policy > class FIREPOWER_SFR", "sfr fail-open",
                         "sfr fail-open monitor-only")], "Open"),                                  # promiscuous
    ("CASA-IP-000180", [("del", "access-list FIREPOWER_REDIRECT extended permit ip any any"),
                        ("set", "access-list FIREPOWER_REDIRECT extended deny tcp any any eq 22", []),
                        ("set", "access-list FIREPOWER_REDIRECT extended permit ip any any", [])], "Open"),  # excludes ssh
    ("CASA-IP-000180", [("del", "access-list FIREPOWER_REDIRECT extended permit ip any any"),
                        ("set", "access-list FIREPOWER_REDIRECT extended permit tcp any any", [])], "Open"),
    ("CASA-IP-000180", [("set", "class-map FIREPOWER_SFR", ["match any"])], "Not_a_Finding"),
    ("CASA-IP-000180", [rule_patch(action="BLOCK_INTERACTIVE")], "Not_a_Finding"),
    ("CASA-IP-000180", [rule_patch(ipsPolicy=None)], "Open"),
    ("CASA-IP-000180", [rule_patch(enabled="true")], "Open"),
    ("CASA-IP-000040", [rule_patch(logBegin=True, logEnd=False)], "Not_a_Finding"),
    ("CASA-IP-000040", [rule_patch(logEnd=False)], "Open"),
    ("CASA-IP-000040", [("obj", {"firepower": {"intrusion_policies": [{"name": "DOD_IPS", "syslog_alerting": "yes"}]}})],
     "Open"),
    ("CASA-IP-000040", [("obj", {"firepower": {"access_policy": {**FP["access_policy"], "rules": []}}})], "Open"),
    ("CASA-IP-000190", [rule_patch(filePolicy="OTHER")], "Open"),
    ("CASA-IP-000190", [("obj", {"firepower": {"file_policies": [{"name": "BLOCK_MALWARE",
                                                                  "rules": [{"action": "BLOCK_MALWARE", "protocols": []}]}]}})],
     "Open"),
    ("CASA-IP-000110", [("obj", {"firepower": {"syslog_alerts": [{**FP["syslog_alerts"][0], "port": "1514"}]}})], "Open"),
    ("CASA-IP-000240", [("obj", {"firepower": {"rule_updates": {**FP["rule_updates"], "frequency": "NEVER"}}})], "Open"),
    ("CASA-IP-000240", [("obj", {"attest": {"vdb_updates_installed_regularly": False}})], "Open"),
    ("CASA-IP-000520", [("obj", {"declared": {"alert_recipients": "soc@example.com"}})], "Open"),
    ("CASA-IP-000280", [("obj", {"firepower": {"amp_alert_responses": ["OTHER"]}})], "Open"),
    ("CASA-IP-000130", [("set", "logging host inside 192.0.2.51 17/514", [])], "Open"),
]

PLATFORMS = {
    "cisco_asa_ips": {"pkg": "cisco_asa_ips", "platform": "Cisco ASA (IPS)", "domains": "[network, cisco]", "unit": " ",
                      "rules": typed_selectors(IP), "contract": ASA_CONTRACT + "\ninput.declared.alert_recipients : organization personnel "
                      "/ firewall administrator e-mail addresses\n" + FP_DOC.split("\n", 2)[2],
                      "helpers": IPS_HELPERS, "probes": PROBES},
}
