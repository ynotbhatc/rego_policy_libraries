package golden.rhel_9.ac_17_test

import data.golden.rhel_9.ac_17 as mod
import data.golden.rhel_9.fixtures_test as fixtures
import data.golden.rhel_9.support_test as support
import rego.v1

# the two passing hosts, without the facts this control is not judged by, under names of this package: make
# check-bad-input damages them one fact at a time
host_stig := json.remove(fixtures.host_stig_facts, ["initial_setup"])

host_cis := json.remove(fixtures.host_cis_facts, ["initial_setup"])

cases := [
	{"check": "AC-17.01", "host": "stig", "why": "not installed", "status": "fail", "set": {"/packages/firewalld": false}},
	{"check": "AC-17.01", "host": "cis", "why": "text for a boolean", "status": "evidence_missing", "set": {"/packages/firewalld": "true"}},
	{"check": "AC-17.02", "host": "stig", "why": "is-active says it stopped", "status": "fail", "remove": ["/services/firewalld.service"], "set": {"/services/firewalld": "inactive"}},
	{"check": "AC-17.02", "host": "stig", "why": "active, and nobody knows whether it starts at boot", "status": "evidence_missing", "remove": ["/services/firewalld.service"], "set": {"/services/firewalld": "active"}},
	{"check": "AC-17.02", "host": "cis", "why": "running and not enabled", "status": "fail", "set": {"/services/firewalld.service/status": "disabled"}},
	{"check": "AC-17.02", "host": "cis", "why": "the inventory does not list it", "status": "fail", "remove": ["/services/firewalld.service"]},
	{"check": "AC-17.02", "host": "cis", "why": "no unit state", "status": "evidence_missing", "remove": ["/services/firewalld.service/state"]},
	{"check": "AC-17.03", "host": "stig", "why": "INFO", "status": "fail", "set": {"/ssh_config/LogLevel": "INFO"}},
	{"check": "AC-17.03", "host": "cis", "why": "INFO satisfies CIS and not the golden default", "status": "fail", "edit": [["/ssh/sshd_config_raw", "loglevel VERBOSE", "loglevel INFO"]]},
	{"check": "AC-17.04", "host": "stig", "why": "a CBC cipher", "status": "fail", "set": {"/openssh_config/Ciphers": "aes256-gcm@openssh.com,aes256-cbc"}},
	{"check": "AC-17.04", "host": "stig", "why": "an empty list", "status": "fail", "set": {"/openssh_config/Ciphers": " "}},
	{"check": "AC-17.05", "host": "stig", "why": "a cipher outside the list", "status": "fail", "set": {"/opensshserver_config/Ciphers": "chacha20-poly1305@openssh.com"}},
	{"check": "AC-17.06", "host": "stig", "why": "SHA-1", "status": "fail", "set": {"/openssh_config/MACs": "hmac-sha1"}},
	{"check": "AC-17.07", "host": "stig", "why": "not collected", "status": "evidence_missing", "remove": ["/opensshserver_config/MACs"]},
	{"check": "AC-17.07", "host": "cis", "why": "a 64-bit code", "status": "fail", "set": {"/opensshserver_config/MACs": "umac-64@openssh.com"}},
	{"check": "AC-17.08", "host": "cis", "why": "CIS does not list this one as weak; the allow-list refuses it", "status": "fail", "edit": [["/ssh/sshd_config_raw", "ciphers aes256-gcm@openssh.com", "ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com"]]},
	{"check": "AC-17.09", "host": "stig", "why": "SHA-1", "status": "fail", "edit": [["/ssh/sshd_config_raw", "macs hmac-sha2-256-etm@openssh.com", "macs hmac-sha1"]]},
	{"check": "AC-17.10", "host": "cis", "why": "group 14 with SHA-1", "status": "fail", "edit": [["/ssh/sshd_config_raw", "ecdh-sha2-nistp384", "diffie-hellman-group14-sha1"]]},
	{"check": "AC-17.11", "host": "stig", "why": "only an amount", "status": "fail", "set": {"/ssh_config/RekeyLimit": "1G"}},
	{"check": "AC-17.11", "host": "stig", "why": "only a default", "status": "fail", "set": {"/ssh_config/RekeyLimit": "default none"}},
	{"check": "AC-17.11", "host": "cis", "why": "0 0 is what sshd prints when nothing is set", "status": "fail", "edit": [["/ssh/sshd_config_raw", "rekeylimit 1G 1h", "rekeylimit 0 0"]]},
	{"check": "AC-17.12", "host": "cis", "why": "no list", "status": "fail", "edit": [["/ssh/sshd_config_raw", "allowgroups ssh-users\n", ""]]},
	{"check": "AC-17.12", "host": "cis", "why": "an empty text is not evidence", "status": "evidence_missing", "set": {"/ssh/sshd_config_raw": " "}, "also": {"AC-17.03": "evidence_missing", "AC-17.08": "evidence_missing", "AC-17.09": "evidence_missing", "AC-17.10": "evidence_missing", "AC-17.11": "evidence_missing", "AC-17.13": "evidence_missing", "AC-17.14": "evidence_missing", "AC-17.15": "evidence_missing", "AC-17.16": "evidence_missing"}},
	{"check": "AC-17.13", "host": "cis", "why": "forwarding", "status": "fail", "edit": [["/ssh/sshd_config_raw", "disableforwarding yes", "disableforwarding no"]]},
	{"check": "AC-17.14", "host": "cis", "why": "two minutes", "status": "fail", "edit": [["/ssh/sshd_config_raw", "logingracetime 60", "logingracetime 2m"]]},
	{"check": "AC-17.14", "host": "cis", "why": "0 means no limit", "status": "fail", "edit": [["/ssh/sshd_config_raw", "logingracetime 60", "logingracetime 0"]]},
	{"check": "AC-17.14", "host": "cis", "why": "one minute in another form", "status": "pass", "edit": [["/ssh/sshd_config_raw", "logingracetime 60", "logingracetime 1m"]]},
	{"check": "AC-17.15", "host": "cis", "why": "full above 60", "status": "fail", "edit": [["/ssh/sshd_config_raw", "10:30:60", "10:30:100"]]},
	{"check": "AC-17.15", "host": "stig", "why": "start above 10", "status": "fail", "edit": [["/ssh/sshd_config_raw", "10:30:60", "20"]]},
	{"check": "AC-17.16", "host": "cis", "why": "passwords accepted", "status": "fail", "edit": [["/ssh/sshd_config_raw", "\npasswordauthentication no", "\npasswordauthentication yes"]]},
	{"check": "AC-17.16", "host": "stig", "why": "keyboard-interactive still asks for one", "status": "fail", "edit": [["/ssh/sshd_config_raw", "kbdinteractiveauthentication no", "kbdinteractiveauthentication yes"]]},
	{"check": "AC-17.16", "host": "cis", "why": "half the answer is no answer", "status": "evidence_missing", "edit": [["/ssh/sshd_config_raw", "\nkbdinteractiveauthentication no", ""]]},
	{"check": "AC-17.17", "host": "stig", "why": "daemon is not logged", "status": "fail", "set": {"/rsyslog/config_lines": ["auth.*;authpriv.* /var/log/secure"]}},
	{"check": "AC-17.17", "host": "stig", "why": "a list with a null", "status": "evidence_missing", "set": {"/rsyslog/config_lines": [null]}},
	{"check": "AC-17.18", "host": "stig", "why": "off", "status": "fail", "set": {"/fips/fips_enabled": "0"}},
	{"check": "AC-17.18", "host": "cis", "why": "a boolean is not the file's text", "status": "evidence_missing", "set": {"/fips/fips_enabled": true}},
	{"check": "AC-17.19", "host": "stig", "why": "no include", "status": "fail", "set": {"/ipsec/include_lines": []}},
	{"check": "AC-17.19", "host": "stig", "why": "installed and not collected", "status": "evidence_missing", "remove": ["/ipsec"]},
	{"check": "AC-17.19", "host": "cis", "why": "not installed", "status": "not_applicable"},
	{"check": "AC-17.20", "host": "stig", "why": "commented out", "status": "fail", "set": {"/openssl_cnf/lines": ["# .include = /etc/crypto-policies/back-ends/opensslcnf.config"]}},
]

test_ac_17_passes_in_both_shapes if {
	mod.compliance_report.compliant with input as host_stig
	mod.compliance_report.compliant with input as host_cis
}

test_ac_17_cases_0_to_11 if {
	count(_facts(0, 11)) == 12
	wrong := _wrong(0, 11)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_17_cases_12_to_23 if {
	count(_facts(12, 23)) == 12
	wrong := _wrong(12, 23)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_17_cases_24_to_35 if {
	count(_facts(24, 35)) == 12
	wrong := _wrong(24, 35)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_17_cases_36_to_39 if {
	count(_facts(36, 39)) == 4
	wrong := _wrong(36, 39)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_17_no_case_is_left_out if count(cases) == 40

# the damaged facts of cases lo..hi: a case whose damage cannot be applied has no facts, and the count shows it
_facts(lo, hi) := {i: support.facts(cases[i]) | some i in numbers.range(lo, hi)}

_wrong(lo, hi) := [{"why": cases[i].why, "got": got, "status": status} |
	some i, facts in _facts(lo, hi)
	results := mod.control_results with input as facts
	got := support.not_passing(results)
	status := support.status_of(results, cases[i].check)
	not _as_expected(cases[i], got, status)
]

_as_expected(c, got, status) if {
	status == c.status
	got == support.expected(c)
}

test_ac_17_every_check_has_a_failing_case if {
	object.keys(mod.CHECKS) == {id | some c in cases; some id, status in support.expected(c); status == "fail"}
}

test_ac_17_no_facts_no_pass if {
	every facts in [{}, {"hostname": "host.example.com"}, {"parameters": {}}] {
		rows := mod.control_results with input as facts
		{r.status | some r in rows} == {"evidence_missing"}
	}
}

test_ac_17_beyond_benchmark_check_says_why if {
	c := mod.CHECKS["AC-17.16"]
	c.origin == "aac"
	count(c.stig) + count(c.cis) == 0
	count(c.attack) > 0
	r := mod.compliance_report with input as object.union(host_cis, {"ssh": {"sshd_config_raw": replace(host_cis.ssh.sshd_config_raw, "\npasswordauthentication no", "\npasswordauthentication yes")}})
	startswith(r.violations[0], "AC-17 (golden AC-17.16; AAC, ATT&CK T1021.004): sshd refuses passwords — observed ssh.sshd_config_raw: passwordauthentication = \"yes\"")
}

test_ac_17_startups_override_is_reported_as_replaced if {
	r := mod.compliance_report with input as object.union(host_cis, {"parameters": {"sshd_max_startups": "5:50:20"}})
	not r.compliant
	[e.relation | some e in r.parameter_exceptions] == ["replaced"]
}
