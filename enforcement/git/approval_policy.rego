package corporate.git_approval

# Git Change Approval Policy
# Ensures changes to critical paths require proper approval

import rego.v1

# Protected paths that require approval.
#
# Narrowed 2026-09-01 (compliance CHANGE_GOVERNANCE §8: "a control that
# fires on everything signals nothing"):
#   - "ansible/" removed — it was nearly the whole compliance repository,
#     so the Approved-By trailer had become reflex rather than decision.
#   - "opa/" and "aap-integration/" removed — those directories no longer
#     exist in any consuming repository (dead paths in an allowlist are
#     latent scope the moment someone recreates the name).
#   - "enforcement/git/" added — this policy itself is the gate; changing
#     the gate requires approval in the policy-library repository.
protected_paths := {
	"policies/",
	".github/workflows/",
	"enforcement/git/",
}

# Users authorized to approve changes.
#
# EVERY ENTRY MUST BE A REAL, DELIVERABLE ADDRESS BELONGING TO SOMEONE
# ACCOUNTABLE FOR THE CHANGE.
#
# This set previously carried four example.com placeholders --
# tcoulter@example.com, john.doe@example.com, security-team@example.com,
# compliance-admin@example.com. example.com is RFC 2606 reserved: those
# addresses can never belong to anyone. Because approval is satisfied by any
# trailer matching this set, `Approved-By: john.doe@example.com` evaluated to
# `true` and passed the gate on protected paths. Verified against this policy
# on 2026-08-29 before removal.
#
# A placeholder in an allowlist is not a placeholder. It is a working key.
#
# To add an approver, add the address they actually receive mail at. Do not add
# a role address unless it resolves to people who will read it.
authorized_approvers := {"ynotbha@aisle-five.com"}

# Default: changes are not approved
default approved := false

# Changes are approved if:
# 1. the commit message carries an "Approved-By:" trailer of an authorized approver, or
# 2. the list of changed files can be read and none of them is in a protected path.
#
# Input: commit_message (text) and changed_files, a non-empty list of paths relative to the repository root as
# `git diff --name-only` prints them. A list that is missing, null, empty or not a list, or that holds an entry
# that cannot be compared with the protected paths, says nothing about what changed: approval is then required.
approved if {
	some approver in extract_approvers(input.commit_message)
	approver in authorized_approvers
}

approved if {
	changed_files_readable
	not affects_protected_paths
}

affects_protected_paths if count(affected_protected_paths) > 0

default changed_files_readable := false

changed_files_readable if {
	is_array(input.changed_files)
	count(input.changed_files) > 0
	count(unreadable_entries) == 0
}

# Entries that cannot be compared with a protected path: not text, empty, or not a plain path from the repository
# root ("./policies/x", "/policies/x", "docs/../policies/x", "docs//x", and the quoted form git prints for a name
# with special characters). Pass such names with `git -c core.quotePath=false diff --name-only`.
unreadable_entries := [file | some file in input.changed_files; not _plain_path(file)]

_plain_path(file) if {
	is_string(file)
	trim_space(file) == file
	not startswith(file, "\"")
	not contains(file, "\\")
	every segment in split(file, "/") {
		not segment in {"", ".", ".."}
	}
}

# A protected directory covers what is below it and the path itself: git lists a submodule update as "policies".
_protected(file) if {
	some path in protected_paths
	startswith(file, path)
}

_protected(file) if sprintf("%v/", [file]) in protected_paths

# Extract every approver email from the commit message.
#
# Returns a SET, not a single value. A function that yields more than one
# output for the same input is an eval_conflict_error, and a commit message can
# legitimately contain more than one line mentioning the trailer — a real
# trailer plus prose discussing it, or two co-approvers. The previous
# single-valued form aborted evaluation in that case; it only appeared to work
# because the calling workflow truncated the message to 20 lines first.
#
# Only a line that *starts with* the trailer counts, so prose that merely
# mentions "Approved-By:" mid-sentence is correctly ignored.
extract_approvers(msg) := {approver |
	some line in split(msg, "\n")
	trimmed := trim_space(line)
	startswith(trimmed, "Approved-By:")
	approver := trim_space(substring(trimmed, count("Approved-By:"), -1))
}

# Approval is required and missing
default requires_approval := false

requires_approval if not approved

# Why approval is required
approval_message := sprintf("Changes to protected paths require approval: %v", [affected_protected_paths]) if {
	requires_approval
	changed_files_readable
}

approval_message := sprintf("The list of changed files cannot be read, so approval is required: %v", [_unreadable]) if {
	requires_approval
	not changed_files_readable
}

_unreadable := unreadable_entries if {
	is_array(input.changed_files)
	count(unreadable_entries) > 0
} else := "changed_files must be a non-empty list of paths"

# Policy decision
decision := {
	"approved": approved,
	"requires_approval": requires_approval,
	"affected_protected_paths": affected_protected_paths,
	"message": _message,
}

default _message := "Check complete"

_message := approval_message if requires_approval

default affected_protected_paths := []

affected_protected_paths := [file | some file in input.changed_files; _protected(file)] if is_array(input.changed_files)
