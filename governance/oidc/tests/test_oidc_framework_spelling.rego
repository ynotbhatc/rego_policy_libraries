package governance.oidc_framework_spelling_test

import rego.v1

# Regrade 2026-12-20, L3: the OT role check compared the framework name literally, so "NERC_CIP" or a list let a
# viewer read what "nerc_cip" refuses.
_authorized(role, resource) if {
	data.governance.oidc.authorized with input as {"token": data.governance.oidc_test.tok([role]), "resource": object.union({"type": "results"}, resource)}
}

test_spelling_of_an_ot_framework if {
	every name in [
		"nerc_cip", "NERC_CIP", "nerc-cip", " NERC CIP ", "nerc_cip_ocp", "nerc_cip_ocp_baseline", "nerc_cip_cip015",
		"NERC CIP-007", "CIP-007", "IEC 62443", "IEC 62443-3-3", "ISA/IEC 62443", "ami", "ami_headend", "AMI NIST IR 7628",
		"NIST SP 800-82", "nist_800_82_r3", "tsa_pipeline", "nrc_73_54", "n\u0435rc_cip", "nerc\u200b_cip", "all", "*",
		["nerc_cip"], ["cis_rhel9"], null, "", {"a": "nerc_cip"},
	] {
		every role in ["viewer", "analyst"] {
			not _authorized(role, {"framework": name})
		}
		_authorized("auditor", {"framework": name})
	}
}

# a request that names no framework, or names it under another key, is for auditors
test_no_framework_stated if {
	every resource in [{}, {"Framework": "nerc_cip"}, {"framework_id": "nerc_cip"}, {"frameworks": ["nerc_cip"]}] {
		every role in ["viewer", "analyst"] {
			not _authorized(role, resource)
		}
		every role in ["auditor", "admin"] {
			_authorized(role, resource)
		}
	}
}

test_other_frameworks if {
	every name in ["cis_rhel9", "CIS RHEL 9", "nist_800_53", "NIST SP 800-171", "iso27001", "stig.rhel_9", "pci_dss", "hipaa", "cmmc"] {
		_authorized("viewer", {"framework": name})
	}
}
