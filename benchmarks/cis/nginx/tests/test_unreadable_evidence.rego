package cis_nginx_1_20_unreadable_evidence_test

import rego.v1

# Evidence that cannot be read, or that holds a form the product's grammar does not have, is a finding of the named
# recommendation. Each case is [recommendation, JSON patch on the passing fixture].
_bad := [
	["5.2.2", [{"op": "replace", "path": "/nginx/directives/client_max_body_size", "value": ["0"]}]],
	["5.2.2", [{"op": "replace", "path": "/nginx/directives/client_max_body_size", "value": ["00"]}]],
	["5.2.2", [{"op": "replace", "path": "/nginx/directives/client_max_body_size", "value": ["0m"]}]],
	["5.2.2", [{"op": "replace", "path": "/nginx/directives/client_max_body_size", "value": ["unreadable"]}]],
	["5.2.2", [{"op": "replace", "path": "/nginx/directives/client_max_body_size", "value": [""]}]],
	["4.1.4", [{"op": "add", "path": "/nginx/directives/proxy_ssl_protocols", "value": [""]}]],
	["4.1.4", [{"op": "add", "path": "/nginx/directives/grpc_ssl_protocols", "value": ["TLSv1.2 TLSv1.3"]}]],
	["4.1.4", [{"op": "add", "path": "/nginx/directives/proxy_ssl_protocols", "value": ["TLSv1.2"]}]],
	["4.1.4", [{"op": "add", "path": "/nginx/directives/grpc_pass", "value": ["grpcs://backend"]}]],
	["4.1.4", [{"op": "remove", "path": "/nginx/directives/proxy_ssl_protocols"}, {"op": "add", "path": "/nginx/directives/proxy_pass", "value": ["$upstream"]}]],
	["4.1.4", [{"op": "remove", "path": "/nginx/directives/proxy_ssl_protocols"}, {"op": "add", "path": "/nginx/directives/proxy_pass", "value": ["\"https://backend\""]}]],
	["4.1.4", [{"op": "remove", "path": "/nginx/directives/proxy_ssl_protocols"}, {"op": "add", "path": "/nginx/directives/proxy_pass", "value": ["http://a", "https://b"]}]],
	["4.1.4", [{"op": "add", "path": "/nginx/directives/grpc_pass", "value": ["$backend"]}]],
	["4.1.7", [{"op": "replace", "path": "/nginx/directives/resolver", "value": [""]}]],
	["4.1.7", [{"op": "replace", "path": "/nginx/directives/ssl_trusted_certificate", "value": [""]}]],
	["4.1.9", [{"op": "replace", "path": "/nginx/directives/proxy_ssl_certificate", "value": [""]}]],
	["4.1.9", [{"op": "replace", "path": "/nginx/directives/proxy_ssl_certificate_key", "value": [""]}]],
	["4.1.10", [{"op": "replace", "path": "/nginx/directives/proxy_ssl_name", "value": [""]}]],
	["5.1.2", [{"op": "replace", "path": "/nginx/directives/limit_except", "value": "unreadable"}]],
]

# valid forms that must keep passing: [what it is, JSON patch]
_good := [
	["plain upstreams need no TLS protocols", [{"op": "remove", "path": "/nginx/directives/proxy_ssl_protocols"}, {"op": "add", "path": "/nginx/directives/proxy_pass", "value": ["http://a", "'http://b'"]}]],
	["plaintext gRPC to an address", [{"op": "add", "path": "/nginx/directives/grpc_pass", "value": ["127.0.0.1:9000"]}]],
	["grpc over TLS 1.3", [{"op": "add", "path": "/nginx/directives/grpc_pass", "value": ["grpcs://b"]}, {"op": "add", "path": "/nginx/directives/grpc_ssl_protocols", "value": ["TLSv1.3"]}]],
	["size with a unit", [{"op": "replace", "path": "/nginx/directives/client_max_body_size", "value": ["10M"]}]],
]

_violations(patch) := vs if {
	vs := data.cis_nginx_1_20.violations with input as json.patch(data.cis_nginx_1_20_test.green, patch)
}

_survivors := [c |
	some c in _bad
	vs := _violations(c[1])
	count([v | some v in vs; startswith(v, sprintf("%s: ", [c[0]]))]) == 0
]

test_unreadable_evidence_is_a_finding if _survivors == []

_refused := [c[0] | some c in _good; count(_violations(c[1])) > 0]

test_valid_forms_still_pass if _refused == []
