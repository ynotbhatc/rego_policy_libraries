# ALMA-09-009920 (CAT I): a repository that turns repo_gpgcheck off is found in every spelling dnf reads as no. Only the
# text "0" was found until 2026-12.
package stig.almalinux_9.software_integrity_repo_gpgcheck_test

import data.stig.almalinux_9.software_integrity
import rego.v1

_doc(v) := {"dnf_config": {"repo_gpgcheck": "1"}, "yum_repos": [{"name": "baseos", "gpgcheck": "1", "repo_gpgcheck": v}]}

test_every_spelling_of_off_fails if {
	every v in ["0", 0, "no", "No", "off", "false", "False", false, "", "maybe", [], {}] {
		not software_integrity.alma_repo_gpgcheck with input as _doc(v)
	}
}

test_a_repository_nobody_read_the_setting_of_fails if {
	not software_integrity.alma_repo_gpgcheck with input as {"dnf_config": {"repo_gpgcheck": "1"}, "yum_repos": [{"id": "x", "gpgcheck": true}]}
}

test_on_or_unset_passes if {
	every v in ["1", 1, "yes", "True", "on", true, null] {
		software_integrity.alma_repo_gpgcheck with input as _doc(v)
	}
}
