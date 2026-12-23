package cis.apache_2_4_unreadable_evidence_test

import rego.v1

# Evidence that cannot be read, or that holds a form the product's grammar does not have, is a finding of the named
# recommendation. Each case is [recommendation, JSON patch on the passing fixture].
_bad := [
	["9.5", [{"op": "replace", "path": "/apache/directives/RequestReadTimeout", "value": ["header=20,MinRate=500 body=20,MinRate=500"]}]],
	["9.5", [{"op": "replace", "path": "/apache/directives/RequestReadTimeout", "value": ["header=0 body=20"]}]],
	["9.5", [{"op": "replace", "path": "/apache/directives/RequestReadTimeout", "value": ["header=20-0,MinRate=500 body=20"]}]],
	["9.6", [{"op": "replace", "path": "/apache/directives/RequestReadTimeout", "value": ["header=20-40,MinRate=500 body=0"]}]],
	["9.5", [{"op": "replace", "path": "/apache/directives/RequestReadTimeout", "value": "unreadable"}]],
	["9.6", [{"op": "replace", "path": "/apache/directives/RequestReadTimeout", "value": [""]}]],
	["5.15", [{"op": "replace", "path": "/apache/directives/Listen", "value": "unreadable"}]],
	["7.10", [{"op": "replace", "path": "/apache/directives/SSLStaplingCache", "value": "unreadable"}]],
	["2.2", [{"op": "replace", "path": "/apache/modules/0", "value": ""}]],
	["4.4", [{"op": "replace", "path": "/apache/directories/0/allow_override_list", "value": null}]],
	["4.1", [{"op": "replace", "path": "/apache/directories/0/allow", "value": null}]],
	["4.1", [{"op": "replace", "path": "/apache/directories/0/deny", "value": null}]],
	["5.3", [{"op": "replace", "path": "/apache/directories/1/options/0", "value": ""}]],
	["5.7", [{"op": "replace", "path": "/apache/directories/1/limit_except/methods", "value": null}]],
	["5.7", [{"op": "replace", "path": "/apache/directories/1/limit_except/methods", "value": {"0": "GET"}}]],
	# a <Directory> path is a full path, a wild-card string or a "~" regular expression: a word is no directory
	["4.1", [{"op": "replace", "path": "/apache/directories/0/path", "value": "banana"}]],
	["4.3", [{"op": "replace", "path": "/apache/directories/0/path", "value": "var/www"}]],
]

# valid forms that must keep passing: [what it is, JSON patch]
_good := [
	["body without a maximum, as the benchmark recommends", [{"op": "replace", "path": "/apache/directives/RequestReadTimeout", "value": ["header=20-40,MinRate=500 body=20,MinRate=500"]}]],
	["no directive: the httpd default", [{"op": "remove", "path": "/apache/directives/RequestReadTimeout"}]],
	["a fixed header limit", [{"op": "replace", "path": "/apache/directives/RequestReadTimeout", "value": ["header=40 body=20"]}]],
	["a wild-card directory", [{"op": "replace", "path": "/apache/directories/2/path", "value": "/var/www/*/cgi-bin"}]],
	["a regular-expression directory", [{"op": "replace", "path": "/apache/directories/2/path", "value": "~ \"^/var/www/[a-z]+/cgi-bin\""}]],
	["a Windows directory", [{"op": "replace", "path": "/apache/directories/2/path", "value": "C:/Apache24/cgi-bin"}]],
]

_violations(patch) := vs if {
	vs := data.cis.apache_2_4.violations with input as json.patch(data.cis.apache_2_4_test.green, patch)
}

_survivors := [c |
	some c in _bad
	vs := _violations(c[1])
	count([v | some v in vs; startswith(v, sprintf("%s: ", [c[0]]))]) == 0
]

test_unreadable_evidence_is_a_finding if _survivors == []

_refused := [c[0] | some c in _good; count(_violations(c[1])) > 0]

test_valid_forms_still_pass if _refused == []
