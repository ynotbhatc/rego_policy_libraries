package stig.oracle_database_19c_test

import rego.v1

# Validation 2026-12-25 (Oracle Database 19c STIG V1R6):
# O19C-00-009900 reads the lsnrctl `Security` value of every running listener; only "ON: Local OS Authentication"
# passes, and no running listener (an empty list) is not a finding, as the check text says.
# O19C-00-014800 also needs the review of files, scripts, environment and password stores DISA asks for.

_core := data.stig.oracle_database_19c.core

_with_modes(modes) := json.patch(green_fixture, [{"op": "replace", "path": "/oracle/listener/security_modes", "value": modes}])

test_listener_local_os_authentication_passes if {
	_core.status_r_o19c_00_009900 == "Not_a_Finding" with input as _with_modes(["ON: Local OS Authentication"])
	_core.status_r_o19c_00_009900 == "Not_a_Finding" with input as _with_modes(["ON: Local OS Authentication", "on: local os authentication"])
}

test_no_running_listener_is_not_a_finding if {
	_core.status_r_o19c_00_009900 == "Not_a_Finding" with input as _with_modes([])
}

test_listener_password_or_off_is_open if {
	every modes in [
		["OFF"],
		["ON: Password or Local OS Authentication"],
		["ON: Local OS Authentication", "OFF"],
		["ON: Local OS Authentication", true],
		["ON: Local OS Authentication extra"],
	] {
		_core.status_r_o19c_00_009900 == "Open" with input as _with_modes(modes)
	}
}

test_listener_security_not_collected_is_open if {
	_core.status_r_o19c_00_009900 == "Open" with input as json.remove(green_fixture, ["/oracle/listener/security_modes"])
	_core.status_r_o19c_00_009900 == "Open" with input as _with_modes("ON: Local OS Authentication")
	_core.status_r_o19c_00_009900 == "Open" with input as json.patch(json.remove(green_fixture, ["/oracle/listener/security_modes"]), [{"op": "add", "path": "/oracle/listener/admin_authentication_required", "value": true}])
}

test_stored_passwords_need_the_review_and_the_query if {
	_core.status_r_o19c_00_014800 == "Not_a_Finding" with input as green_fixture
	_core.status_r_o19c_00_014800 == "Open" with input as json.remove(green_fixture, ["/oracle/attest/stored_passwords_not_clear_or_reversible"])
	_core.status_r_o19c_00_014800 == "Open" with input as json.patch(green_fixture, [{"op": "replace", "path": "/oracle/attest/stored_passwords_not_clear_or_reversible", "value": "true"}])
	_core.status_r_o19c_00_014800 == "Open" with input as json.patch(green_fixture, [{"op": "replace", "path": "/oracle/users_with_10g_password_verifier", "value": ["SCOTT"]}])
}
