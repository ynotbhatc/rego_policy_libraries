package cis_ubuntu_20_04.unreadable_lists_test

import rego.v1

import data.cis_ubuntu_20_04.all_pass_fixture_test.fixture_compliant as good

# Lists the checks iterate. A list that is null, a text or an object, and an entry that is not the kind its rule
# reads, used to give no finding at all: the control passed. Each case names the finding it must give; the fixture
# is the module's all-pass host, so the case is the only thing wrong with it.

put(path, value) := json.patch(good, [{"op": "add", "path": path, "value": value}])

has(vs, start) if {
	some v in vs
	startswith(v, start)
}

wrong_containers := [null, "unreadable", {"a": 1}, 1, true]

bad_rows := [[null], ["text"], [1], [{"file": "x"}, null]]

test_the_fixture_is_compliant if data.cis_ubuntu_20_04.compliant with input as good

# ── 1.1 filesystem (H5 of the regrade of 2026-12-20: null lists) ──
test_filesystem_lists if {
	every path, id in {
		"/disabled_filesystem_modules/modules": "CIS 1.1.1.x: evidence missing",
		"/required_partitions/partitions": "CIS 1.1.2: evidence missing",
		"/mount_options/mounts": "CIS 1.1.x: evidence missing",
		"/sticky_bit_check/world_writable_dirs": "CIS 1.1.22: evidence missing",
	} {
		every value in array.concat(wrong_containers, [[null], ["text"], [1]]) {
			vs := data.cis_ubuntu_20_04.filesystem.violations with input as put(path, value)
			has(vs, id)
		}
	}
}

test_filesystem_empty_lists if {
	every path in ["/disabled_filesystem_modules/modules", "/required_partitions/partitions", "/mount_options/mounts"] {
		not data.cis_ubuntu_20_04.filesystem.compliant with input as put(path, [])
	}

	# no world-writable directory is an answer
	data.cis_ubuntu_20_04.filesystem.compliant with input as put("/sticky_bit_check/world_writable_dirs", [])
}

test_unreadable_option_names_do_not_hide_the_mount if {
	every names in [null, "noexec", [null], {}] {
		vs := data.cis_ubuntu_20_04.filesystem.violations with input as put("/mount_options/mounts", [{"cis_id": "1.1.3", "mount_point": "/tmp", "compliant": false, "missing_options": names}])
		has(vs, "CIS 1.1.3: /tmp is missing mount options")
	}
}

# ── 6.1 file permissions ──
test_file_permission_lists if {
	every path, id in {
		"/critical_files/analysis": "CIS 6.1.x: evidence missing",
		"/ssh_private_keys/analysis": "SSH Private Key: evidence missing",
		"/world_writable/files": "CIS 6.1.10: evidence missing",
		"/unowned_files/files": "CIS 6.1.11: evidence missing",
		"/ungrouped_files/files": "CIS 6.1.12: evidence missing",
		"/suid_files/unknown_binaries": "CIS 6.1.13: evidence missing",
	} {
		every value in array.concat(wrong_containers, [[null], [1], [["a"]]]) {
			vs := data.cis_ubuntu_20_04.file_permissions.violations with input as put(path, value)
			has(vs, id)
		}
	}
}

# a collector may list a file as its path alone: that is the finding itself, not missing evidence
test_files_listed_by_path_are_findings if {
	every path, msg in {
		"/world_writable/files": "CIS 6.1.10: World-writable file found: /x ",
		"/unowned_files/files": "CIS 6.1.11: Unowned file found: /x ",
		"/ungrouped_files/files": "CIS 6.1.12: Ungrouped file found: /x ",
		"/suid_files/unknown_binaries": "CIS 6.1.13: Unknown SUID binary requires review: /x ",
	} {
		vs := data.cis_ubuntu_20_04.file_permissions.violations with input as put(path, ["/x"])
		has(vs, msg)
	}
}

test_unknown_suid_binaries_must_be_named if {
	vs := data.cis_ubuntu_20_04.file_permissions.violations with input as json.remove(good, ["/suid_files/unknown_binaries"])
	has(vs, "CIS 6.1.13: evidence missing")
	none := json.patch(good, [{"op": "remove", "path": "/suid_files/unknown_binaries"}, {"op": "replace", "path": "/suid_files/unknown_count", "value": 0}])
	data.cis_ubuntu_20_04.file_permissions.compliant with input as none
}

test_each_account_file_needs_an_entry if {
	every file, id in {"/etc/passwd": "CIS 6.1.2", "/etc/group": "CIS 6.1.4", "/etc/shadow": "CIS 6.1.6", "/etc/gshadow": "CIS 6.1.8"} {
		rows := [r | some r in good.critical_files.analysis; r.file != file]
		vs := data.cis_ubuntu_20_04.file_permissions.violations with input as put("/critical_files/analysis", rows)
		vs == [sprintf("%s: evidence missing — critical_files.analysis has no entry for %s", [id, file])]
	}
}

# ── 6.2 users and groups ──
test_user_lists if {
	every key, id in {
		"users_without_shadow": "CIS 6.2.1", "users_with_empty_password": "CIS 6.2.2",
		"passwd_groups_not_in_group_file": "CIS 6.2.3", "root_path_dirs": "CIS 6.2.8",
		"root_path_writable_dirs": "CIS 6.2.8", "uid_zero_accounts": "CIS 6.2.9",
		"users_without_home_directory": "CIS 6.2.10", "users_not_owning_home": "CIS 6.2.11",
		"home_dirs_too_permissive": "CIS 6.2.12", "users_with_netrc": "CIS 6.2.13",
		"users_with_forward": "CIS 6.2.14", "users_with_rhosts": "CIS 6.2.15",
		"dotfiles_group_or_world_writable": "CIS 6.2.16",
	} {
		every value in ["root", {"a": 1}, 1, [null], [1]] {
			vs := data.cis_ubuntu_20_04.user_group.violations with input as put(sprintf("/user_group/%s", [key]), value)
			has(vs, sprintf("%s: evidence missing", [id]))
		}
	}
}

test_user_maps_and_texts if {
	every key, value in {
		"duplicate_uids": {"0": "root,toor"}, "duplicate_gids": [], "duplicate_usernames": "bob",
		"duplicate_groupnames": ["wheel"], "root_path": 1, "passwd_content": ["+::"],
		"shadow_content": 5, "group_content": {},
	} {
		vs := data.cis_ubuntu_20_04.user_group.violations with input as put(sprintf("/user_group/%s", [key]), value)
		count([v | some v in vs; contains(v, sprintf("evidence missing — user_group.%s", [key]))]) == 1
	}
}

# ── 2 services ──
test_service_and_package_lists if {
	every path, id in {
		"/unnecessary_services/analysis": "CIS 2.2.x", "/unnecessary_services/non_compliant": "CIS 2.2.x",
		"/webserver/packages": "CIS 2.2.12", "/client_packages/analysis": "CIS 2.3.x",
		"/client_packages/installed_packages": "CIS 2.3.x", "/x11/packages": "CIS 2.2.1",
	} {
		every value in array.concat(wrong_containers, [[null], ["text"], [1]]) {
			vs := data.cis_ubuntu_20_04.services.violations with input as put(path, value)
			has(vs, sprintf("%s: evidence missing", [id]))
		}
	}
}

# the summary and the rows state the same thing: neither can hide the other
test_installed_packages_are_findings_whatever_the_summary_says if {
	every section, msg in {"webserver": "CIS 2.2.12: ", "x11": "CIS 2.2.1: "} {
		rows := put(sprintf("/%s/packages", [section]), [{"package": "p", "installed": true}])
		has(data.cis_ubuntu_20_04.services.violations, concat("", [msg, ""])) with input as rows
		summary := json.patch(good, [{"op": "replace", "path": sprintf("/%s/any_installed", [section]), "value": true}])
		has(data.cis_ubuntu_20_04.services.violations, concat("", [msg, section, ".any_installed is true"])) with input as summary
		has(data.cis_ubuntu_20_04.services.violations, concat("", [msg, section, ".any_installed is true"])) with input as json.remove(summary, [sprintf("/%s/packages", [section])])
	}
}

test_client_package_without_a_name_is_missing_evidence if {
	vs := data.cis_ubuntu_20_04.services.violations with input as put("/client_packages/analysis", [{"installed": true}])
	has(vs, "CIS 2.3.x: evidence missing — client_packages.analysis[0].package not collected")
}

# ── 3, 4.2, 1.6, 5.3 ──
test_network_logging_apparmor_lists if {
	every value in wrong_containers {
		has(data.cis_ubuntu_20_04.network.violations, "CIS 3.x: evidence missing") with input as put("/sysctl_parameters/analysis", value)
		has(data.cis_ubuntu_20_04.network.violations, "CIS 3.x: evidence missing") with input as put("/sysctl_parameters/non_compliant_params", value)
		has(data.cis_ubuntu_20_04.network.violations, "CIS 3.3.2: evidence missing") with input as put("/wireless_interfaces/interfaces", value)
		has(data.cis_ubuntu_20_04.logging.violations, "CIS 4.2.3: evidence missing") with input as put("/log_file_permissions/analysis", value)
		has(data.cis_ubuntu_20_04.logging.violations, "CIS 4.2.3: evidence missing") with input as put("/excessive_permissions", {"files": value})
		has(data.cis_ubuntu_20_04.apparmor.violations, "CIS 1.6.1.3: evidence missing") with input as put("/apparmor/profiles", value)
	}
	every rows in bad_rows {
		has(data.cis_ubuntu_20_04.network.violations, "CIS 3.x: evidence missing") with input as put("/sysctl_parameters/non_compliant_params", rows)
		has(data.cis_ubuntu_20_04.logging.violations, "CIS 4.2.3: evidence missing") with input as put("/log_file_permissions/analysis", rows)
		has(data.cis_ubuntu_20_04.apparmor.violations, "CIS 1.6.1.3: evidence missing") with input as put("/apparmor/profiles", rows)
	}
}

test_wireless_interface_without_a_name_is_a_finding if {
	i := json.patch(good, [{"op": "replace", "path": "/wireless_interfaces/has_wireless", "value": true}])
	has(data.cis_ubuntu_20_04.network.violations, "CIS 3.3.2: wireless_interfaces.has_wireless is true") with input as i
	has(data.cis_ubuntu_20_04.network.violations, "CIS 3.3.2: wireless_interfaces.has_wireless is true") with input as json.remove(i, ["/wireless_interfaces/interfaces"])
}

test_sudo_lists_and_su_group if {
	every key, id in {"nopasswd_entries": "CIS 5.3.4", "noauthenticate_entries": "CIS 5.3.5"} {
		every value in array.concat(wrong_containers, [[null], [{}], [1]]) {
			vs := data.cis_ubuntu_20_04.sudo.violations with input as put(sprintf("/sudo/%s", [key]), value)
			has(vs, sprintf("%s: evidence missing", [id]))
		}
	}
	every group in [null, false, 0, "", "users", ["sudo"]] {
		vs := data.cis_ubuntu_20_04.sudo.violations with input as put("/sudo/su_allowed_group", group)
		has(vs, "CIS 5.3.7: ")
	}
	data.cis_ubuntu_20_04.sudo.compliant with input as json.remove(good, ["/sudo/su_allowed_group"])
}
