# METADATA
# title: "Test - STIG Office 365 ProPlus: an installed program's application must match its Office executable"
# custom:
#   class: test
package stig.office_365_proplus_program_labels_test

import rego.v1

# 2026-12-25: winword.exe labelled with another application name used to pass, and the Word toolbar key was not read.
_valid(programs) if data.stig.office_365_proplus.lib.programs_valid with input as {"office": {"installed_programs": programs}}

test_matching_labels_are_valid if {
	_valid([{"application": "word", "executable": "winword.exe"}, {"application": "PowerPoint", "executable": "POWERPNT.EXE"}])
	_valid([{"application": "teams", "executable": "ms-teams.exe"}])
}

test_mislabelled_office_executable_is_invalid if {
	every app in ["banana", "excel", ""] {
		not _valid([{"application": app, "executable": "winword.exe"}])
	}
}
