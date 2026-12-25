# METADATA
# title: "Test - CIS Kubernetes: file entries without a path and an unreadable etcd data directory are not collected"
# custom:
#   class: test
package cis_kubernetes.unreadable_rows_test

import rego.v1

import data.cis_kubernetes as b
import data.cis_kubernetes_test.green

_cites(vs, id) if {
	some v in vs
	startswith(v, sprintf("%s: evidence missing", [id]))
}

# an entry is picked by its path: without one, a world-readable key left the check unseen
test_file_entry_without_a_path_is_not_collected if {
	every path in [null, "", 5] {
		vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "/files/pki/0/path", "value": path}])
		_cites(vs, "1.1.20")
		_cites(vs, "1.1.21")
	}
	vs := b.violations with input as json.patch(green, [{"op": "remove", "path": "/files/pki/0/path"}])
	_cites(vs, "1.1.21")
}

test_etcd_data_dir_must_be_readable if {
	every dir in [null, "", 5] {
		vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "/etcd/flags/data-dir", "value": dir}])
		_cites(vs, "1.1.11")
	}

	# etcd has no fixed default directory: without the flag nobody knows which one to check
	vs := b.violations with input as json.patch(green, [{"op": "remove", "path": "/etcd/flags/data-dir"}])
	_cites(vs, "1.1.11")
	_cites(vs, "1.1.12")
}

# every spelling Go's strconv.ParseBool reads, and nothing else
test_boolean_flag_spellings if {
	every v in ["true", "TRUE", "T", "1"] {
		vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "/api_server/flags/anonymous-auth", "value": v}])
		some m in vs
		startswith(m, "1.2.1: ")
	}
	every v in ["false", "False", "F", "0"] {
		vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "/api_server/flags/anonymous-auth", "value": v}])
		count(vs) == 0
	}
}

# Webhook is the one mode besides AlwaysAllow; another word is not a mode
test_kubelet_authorization_mode if {
	every mode in ["AlwaysAllow", "webhook", "x", ""] {
		vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "/kubelet/config/authorization/mode", "value": mode}])
		some m in vs
		startswith(m, "4.2.2: ")
	}
}

# 3.2.1: a rule that is not an object with a level records nothing; it used to count as a rule
test_audit_policy_rule_must_name_a_level if {
	every rule in [null, "unreadable", {}, {"level": "banana"}] {
		vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "/api_server/audit_policy/rules/0", "value": rule}])
		"3.2.1: kube-apiserver --audit-policy-file must be given and the file must hold a Policy with rules" in vs
	}
	every level in ["None", "Metadata", "Request", "RequestResponse"] {
		vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "/api_server/audit_policy/rules/0", "value": {"level": level}}])
		not "3.2.1: kube-apiserver --audit-policy-file must be given and the file must hold a Policy with rules" in vs
	}
}
