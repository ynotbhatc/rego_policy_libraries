package corporate.git_approval_test

import data.corporate.git_approval
import rego.v1

_protected := [".github/workflows/approval-check.yml"]

_unprotected := ["README.md"]

# ansible/ was removed from protected_paths 2026-09-01 — an ordinary
# playbook change must no longer demand the trailer, and the gate on the
# gate itself (enforcement/git/) must hold.
_formerly_protected := ["ansible/playbooks/some_playbook.yml"]

_gate_itself := ["enforcement/git/approval_policy.rego"]

test_ansible_no_longer_protected if {
	d := git_approval.decision with input as {
		"commit_message": "feat: change a playbook with no trailer",
		"changed_files": _formerly_protected,
		"author": "ynotbhatc",
		"pr_number": 5,
	}
	d.approved
	d.requires_approval == false
}

test_gate_itself_is_protected if {
	d := git_approval.decision with input as {
		"commit_message": "feat: loosen the gate with no trailer",
		"changed_files": _gate_itself,
		"author": "ynotbhatc",
		"pr_number": 6,
	}
	d.requires_approval == true
	not d.approved
}

# The exact shape that broke evaluation: a real trailer PLUS prose that
# mentions the trailer. Previously produced eval_conflict_error.
_msg_trailer_and_prose := concat("\n", [
	"fix(ci): something",
	"",
	"Approved-By: ynotbha@aisle-five.com",
	"",
	"Body text explaining that a commit may lose `Approved-By:` when truncated.",
])

test_trailer_with_prose_mention_does_not_conflict if {
	d := git_approval.decision with input as {
		"commit_message": _msg_trailer_and_prose,
		"changed_files": _protected,
		"author": "ynotbhatc",
		"pr_number": 1,
	}
	d.approved
	d.requires_approval == false
}

# Two trailers, the authorized one SECOND. Under the old single-valued
# function this was an eval_conflict_error; a set-valued extractor must find
# both and approve on the authorized one regardless of order.
test_two_approver_trailers_both_extracted if {
	msg := concat("\n", [
		"chore: dual approval",
		"",
		"Approved-By: someone-else@example.com",
		"Approved-By: ynotbha@aisle-five.com",
	])
	d := git_approval.decision with input as {
		"commit_message": msg,
		"changed_files": _protected,
		"author": "ynotbhatc",
		"pr_number": 6,
	}
	d.approved
	d.requires_approval == false
}

test_prose_only_mention_is_not_an_approval if {
	msg := concat("\n", [
		"docs: describe the convention",
		"",
		"Protected paths need `Approved-By:` in the message.",
	])
	d := git_approval.decision with input as {
		"commit_message": msg,
		"changed_files": _protected,
		"author": "ynotbhatc",
		"pr_number": 2,
	}
	not d.approved
	d.requires_approval
}

test_unauthorized_approver_rejected if {
	msg := "chore: x\n\nApproved-By: stranger@example.com"
	d := git_approval.decision with input as {
		"commit_message": msg,
		"changed_files": _protected,
		"author": "ynotbhatc",
		"pr_number": 3,
	}
	not d.approved
}

test_unprotected_path_needs_no_approval if {
	d := git_approval.decision with input as {
		"commit_message": "docs: tweak",
		"changed_files": _unprotected,
		"author": "ynotbhatc",
		"pr_number": 4,
	}
	d.approved
	d.requires_approval == false
}

test_long_message_trailer_at_end_still_found if {
	body := [sprintf("line %d of a long explanation", [i]) | some i in numbers.range(1, 40)]
	msg := concat("\n", array.concat(
		array.concat(["feat: big change", ""], body),
		["", "Approved-By: ynotbha@aisle-five.com"],
	))
	d := git_approval.decision with input as {
		"commit_message": msg,
		"changed_files": _protected,
		"author": "ynotbhatc",
		"pr_number": 5,
	}
	d.approved
}

# Until 2026-08-29 the approver set carried example.com placeholders, and any of them approved a protected path.
test_placeholder_approver_is_rejected if {
	every who in ["john.doe@example.com", "security-team@example.com"] {
		not git_approval.approved with input as {
			"commit_message": sprintf("Update policies\n\nApproved-By: %s", [who]),
			"changed_files": _protected,
		}
	}
}

test_protected_change_with_the_trailer_is_approved if {
	git_approval.approved with input as {
		"commit_message": "Update policies\n\nApproved-By: ynotbha@aisle-five.com",
		"changed_files": ["policies/cis_rhel9/test.rego"],
	}
}

test_protected_change_without_a_trailer_needs_approval if {
	d := git_approval.decision with input as {"commit_message": "x", "changed_files": ["policies/a.rego", "README.md"]}
	d.requires_approval
	d.affected_protected_paths == ["policies/a.rego"]
	contains(d.message, "policies/a.rego")
}

# Without a readable list nothing is known about what changed (rubric regrade 2026-12-20, H1: all were approved).
_unreadable_lists := [
	null, [], {}, "policies/a.rego", true, 1, {"a": "README.md"},
	[null], [""], [1], [["README.md"]], [{"filename": "policies/a.rego"}],
	["./policies/a.rego"], ["/policies/a.rego"], ["docs/../policies/a.rego"], ["docs//a.md"], [" policies/a.rego"],
	["\"policies/caf\\303\\251.rego\""], ["policies\\a.rego"],
	["README.md", null], ["README.md", "./policies/a.rego"],
]

test_unreadable_list_needs_approval if {
	every files in _unreadable_lists {
		d := git_approval.decision with input as {"commit_message": "docs: tweak", "changed_files": files}
		d.approved == false
		d.requires_approval == true
		contains(d.message, "cannot be read")
	}
}

test_missing_list_and_missing_input_need_approval if {
	every doc in [{}, {"commit_message": "docs: tweak"}, {"pr_number": 1}, null, [], "x"] {
		d := git_approval.decision with input as doc
		d.approved == false
		d.requires_approval == true
	}
}

test_unreadable_commit_message_is_no_approval if {
	every msg in [null, 1, true, [], {}, ["Approved-By: ynotbha@aisle-five.com"]] {
		not git_approval.approved with input as {"commit_message": msg, "changed_files": _protected}
	}
}

test_the_trailer_approves_an_unreadable_list if {
	d := git_approval.decision with input as {"commit_message": "x\n\nApproved-By: ynotbha@aisle-five.com", "changed_files": null}
	d.approved
	d.requires_approval == false
}

# git lists a submodule update as the directory, without a slash.
test_submodule_update_is_protected if {
	d := git_approval.decision with input as {"commit_message": "bump policies", "changed_files": ["policies"]}
	d.requires_approval
	d.affected_protected_paths == ["policies"]
}

test_ordinary_paths_need_no_approval if {
	every f in ["README.md", "docs/a b.md", "policies.md", "policies_old/a.rego", "docs/policies/a.md", ".github/CODEOWNERS", "a..b/c", ".gitignore", "docs/café.md"] {
		git_approval.approved with input as {"commit_message": "x", "changed_files": [f]}
	}
}
