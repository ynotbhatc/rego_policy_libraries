package golden.rhel_9.sc_13_test

import data.golden.rhel_9.fixtures_test as fixtures
import data.golden.rhel_9.sc_13 as mod
import data.golden.rhel_9.support_test as support
import rego.v1

# the two passing hosts, without the facts this control is not judged by, under names of this package: make
# check-bad-input damages them one fact at a time
host_stig := json.remove(fixtures.host_stig_facts, ["services"])

host_cis := json.remove(fixtures.host_cis_facts, ["services"])

cases := [
	{"check": "SC-13.01", "host": "stig", "why": "not installed", "status": "fail", "set": {"/packages/crypto-policies": false}},
	{"check": "SC-13.02", "host": "cis", "why": "DEFAULT satisfies CIS and not the golden default", "status": "fail", "set": {"/initial_setup/crypto_policy": "DEFAULT"}},
	{"check": "SC-13.02", "host": "cis", "why": "a subpolicy is another policy", "status": "fail", "set": {"/initial_setup/crypto_policy": "FIPS:PQ"}},
	{"check": "SC-13.02", "host": "cis", "why": "not collected", "status": "evidence_missing", "remove": ["/initial_setup/crypto_policy"]},
	{"check": "SC-13.03", "host": "cis", "why": "SHA-1 signatures", "status": "fail", "edit": [["/crypto_policy/current_pol_raw", "sign = RSA", "sign = RSA-SHA1 RSA"]]},
	{"check": "SC-13.03", "host": "cis", "why": "SHA-1 in certificates", "status": "fail", "edit": [["/crypto_policy/current_pol_raw", "sha1_in_certs = 0", "sha1_in_certs = 1"]]},
	{"check": "SC-13.03", "host": "stig", "why": "a required hash is gone", "status": "fail", "edit": [["/crypto_policy/current_pol_raw", "SHA3-512 ", ""]]},
	{"check": "SC-13.04", "host": "cis", "why": "1024 bits", "status": "fail", "edit": [["/crypto_policy/current_pol_raw", "min_rsa_size = 2048", "min_rsa_size = 1024"]]},
	{"check": "SC-13.05", "host": "cis", "why": "a 64-bit code", "status": "fail", "edit": [["/crypto_policy/current_pol_raw", "mac = HMAC", "mac = UMAC-64 HMAC"]]},
	{"check": "SC-13.05", "host": "cis", "why": "no mac line at all", "status": "evidence_missing", "edit": [["/crypto_policy/current_pol_raw", "mac = ", "other = "]]},
	{"check": "SC-13.06", "host": "cis", "why": "CBC for SSH", "status": "fail", "edit": [["/crypto_policy/current_pol_raw", "cipher@openssh-server = ", "cipher@openssh-server = AES-256-CBC "]]},
	{"check": "SC-13.07", "host": "stig", "why": "overridden", "status": "fail", "set": {"/crypto_policy_check/output": "The configured policy does NOT match the generated policy"}},
	{"check": "SC-13.07", "host": "stig", "why": "a back-end of another policy", "status": "fail", "set": {"/crypto_backends/0/target": "/usr/share/crypto-policies/DEFAULT/openssh.txt"}},
	{"check": "SC-13.07", "host": "cis", "why": "links not collected", "status": "evidence_missing", "remove": ["/crypto_backends"]},
	{"check": "SC-13.08", "host": "cis", "why": "off", "status": "fail", "set": {"/fips/fips_enabled": "0"}},
]

test_sc_13_passes_in_both_shapes if {
	mod.compliance_report.compliant with input as host_stig
	mod.compliance_report.compliant with input as host_cis
}

test_sc_13_cases_0_to_11 if {
	count(_facts(0, 11)) == 12
	wrong := _wrong(0, 11)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_sc_13_cases_12_to_14 if {
	count(_facts(12, 14)) == 3
	wrong := _wrong(12, 14)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_sc_13_no_case_is_left_out if count(cases) == 15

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

test_sc_13_every_check_has_a_failing_case if {
	object.keys(mod.CHECKS) == {id | some c in cases; some id, status in support.expected(c); status == "fail"}
}

test_sc_13_no_facts_no_pass if {
	every facts in [{}, {"hostname": "host.example.com"}, {"parameters": {}}] {
		rows := mod.control_results with input as facts
		{r.status | some r in rows} == {"evidence_missing"}
	}
}

# the STIG shape: crypto_policy is the policy's name and the state is parsed. The text of CURRENT.pol has no place in it.
_stig_shape := object.union(object.remove(host_stig, ["crypto_policy"]), {
	"crypto_policy": "FIPS",
	"initial_setup": {"crypto_policy": null},
	"crypto_policy_state": {"hash": data.golden.parameters.rhel_9.crypto_policy_hashes["default"], "min_rsa_size": 2048},
})

test_sc_13_reads_the_stig_shape if {
	rows := mod.control_results with input as _stig_shape
	support.not_passing(rows) == {"SC-13.05": "evidence_missing", "SC-13.06": "evidence_missing"}
	weak := mod.control_results with input as object.union(_stig_shape, {"crypto_policy": "LEGACY", "crypto_policy_state": {"hash": ["SHA1"], "min_rsa_size": 1024}})
	every id in ["SC-13.02", "SC-13.03", "SC-13.04"] { support.status_of(weak, id) == "fail" }
}
