# METADATA
# title: "Corporate Password Policy Implementation"
# custom:
#   class: compliance
#   framework: corporate
#   source: aac
#   domains: [corporate]
#   coverage:
#     checks: 3
#     cited: 3
#     density: sparse
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package corporate.password

import rego.v1

# Corporate Password Policy Implementation
# Based on typical enterprise password requirements
# Maps corporate policy documents to technical enforcement

# Date normaliser: RFC3339 string or epoch nanoseconds; anything else is
# undefined, so callers fail closed (a missing or unparseable date is never a pass).
date_ns(v) := n if {
	is_string(v)
	n := time.parse_rfc3339_ns(v)
}

date_ns(v) := v if is_number(v)

# Rules used as values inside the violations / score arrays must be false, not
# undefined, or the whole array is undefined and a failing check disappears.
default length_requirements_met := false

default complexity_requirements_met := false

default history_requirements_met := false

default age_requirements_met := false

# Not compliant until every part below holds: without the default the verdict was undefined on empty input, and
# an undefined verdict is not a failed one to a consumer that reads it (audit 2026-12-14 carry-over, smoke tests).
default password_compliant := false

# False, not undefined, until it holds: an undefined verdict is not a failed one to a consumer that reads it, and it
# left a score or report that embeds it undefined (audit 2026-12-14 follow-up).
default service_account_compliant := false

default temporary_password_compliant := false

default sox_password_compliant := false

default pci_dss_password_compliant := false

# Main password policy evaluation
password_compliant if {
	length_requirements_met
	complexity_requirements_met
	history_requirements_met
	age_requirements_met
	not contains_forbidden_patterns
}

# Password Length Requirements
# Corporate Policy: "Passwords must be at least 12 characters for standard users, 14 for privileged accounts"
length_requirements_met if {
	is_number(input.password.length)
	input.password.length >= minimum_length_for_role
}

minimum_length_for_role := 14 if {
	_word(input.user.role) in ["admin", "privileged", "service_account", "database_admin"]
}

minimum_length_for_role := 12 if {
	_word(input.user.role) in ["standard", "contractor", "guest"]
}

minimum_length_for_role := 16 if {
	_word(input.user.role) in ["system_admin", "security_admin", "compliance_officer"]
}

# Password Complexity Requirements
# Corporate Policy: "Passwords must contain characters from at least 3 of 4 character classes"
complexity_requirements_met if {
	is_number(character_classes_used)
	character_classes_used >= 3
}

character_classes_used := count([class |
	class_name := ["uppercase", "lowercase", "digits", "special"][_]
	character_class_present(input.password.value, class_name)
	class := class_name
])

character_class_present(password, "uppercase") if {
	regex.match(`[A-Z]`, password)
}

character_class_present(password, "lowercase") if {
	regex.match(`[a-z]`, password)
}

character_class_present(password, "digits") if {
	regex.match(`[0-9]`, password)
}

character_class_present(password, "special") if {
	regex.match(`[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]`, password)
}

# Password History Requirements
# Corporate Policy: "Users cannot reuse their last 12 passwords"
# The history must be knowable: without the pre-hashed candidate and the history list there is
# nothing to compare, which is not a pass (audit 2026-11-29 sweep).
history_requirements_met if {
	is_string(input.password.value_hash)
	is_array(input.user.password_history)
	_history_covers_last_12
	every entry in input.user.password_history {
		is_string(entry.hash) # an entry without its hash could be the candidate
	}
	not password_in_history
}

# The policy is "the last 12": the history must hold 12 entries, or every password the account has had when it has
# had fewer (input.user.password_changes_total, a number). One stored hash used to pass (validation 2026-12-25).
_history_covers_last_12 if count(input.user.password_history) >= 12

_history_covers_last_12 if {
	is_number(input.user.password_changes_total)
	count(input.user.password_history) >= input.user.password_changes_total
}

# password_in_history — expects the caller to have pre-hashed input.password.value
# with the same algorithm used to populate input.user.password_history[].hash.
# Rego is NOT the place to compute password hashes; the fact-collection layer
# (Ansible playbook / PAM history reader) must provide comparable hash values.
password_in_history if {
	some i
	input.user.password_history[i].hash == input.password.value_hash
}

# Password Age Requirements
# Corporate Policy: "Passwords must be changed every 90 days, cannot be changed more than once per day"
age_requirements_met if {
	# The age must be knowable: a missing or unparseable last_password_change is
	# not a pass (days_since_last_change would be undefined, so "not expired").
	days_since_last_change

	# a change dated later than the evaluation time is not a change that happened. It already failed, as
	# "changed too recently"; the guard states the reason here
	is_number(days_since_last_change)
	days_since_last_change >= 0
	not password_expired
	not changed_too_recently
}

password_expired if {
	days_since_last_change > maximum_password_age
}

days_since_last_change := (time.now_ns() - date_ns(input.user.last_password_change)) / (((24 * 60) * 60) * 1000000000)

# Roles not listed below get the general 90-day rule (previously undefined, which
# made password_expired undefined and the age check pass).
default maximum_password_age := 90

maximum_password_age := 60 if {
	_word(input.user.role) in ["admin", "privileged", "service_account"]
}

maximum_password_age := 45 if {
	_word(input.user.role) in ["system_admin", "security_admin", "compliance_officer"]
}

changed_too_recently if {
	is_number(days_since_last_change)
	days_since_last_change < 1
}

# Forbidden Password Patterns
# Corporate Policy: "Passwords cannot contain dictionary words, personal information, or common patterns"
contains_forbidden_patterns if {
	contains_personal_info
}

contains_forbidden_patterns if {
	contains_company_info
}

contains_forbidden_patterns if {
	contains_sequential_chars
}

contains_forbidden_patterns if {
	contains_repeated_chars
}

contains_forbidden_patterns if {
	is_common_password
}

# Personal Information Checks
contains_personal_info if {
	personal_fields := ["username", "first_name", "last_name", "employee_id", "email"]
	some field in personal_fields
	user_field := object.get(input.user, field, "")
	user_field != ""
	contains(lower(input.password.value), lower(user_field))
}

# Company Information Checks
# The organisation's name, and each word of it of four letters or more, are forbidden in a password. The
# substrings "inc", "corp", "llc" and "company" were checked until 2026-12-25 and rejected ordinary passwords
# (princess, incorrect); and because input.organization.name sat in the same array, a missing name made the
# whole check undefined, so it never fired at all (validation 2026-12-25).
_org_name := lower(trim_space(n)) if {
	n := object.get(input, ["organization", "name"], null)
	is_string(n)
	trim_space(n) != ""
}

_company_terms contains _org_name

_company_terms contains w if {
	some w in split(regex.replace(_org_name, `[^a-z0-9]+`, " "), " ")
	count(w) >= 4
	not w in {"corp", "corporation", "company", "limited", "group", "holdings"}
}

contains_company_info if {
	is_string(input.password.value)
	some company_term in _company_terms
	contains(lower(input.password.value), company_term)
}

# Sequential Character Detection
contains_sequential_chars if {
	chars := regex.find_n(`(?s).`, lower(input.password.value), -1)
	count(chars) >= 3
	some i in numbers.range(0, count(chars) - 3)
	window := concat("", array.slice(chars, i, i + 3))
	some alphabet in ["abcdefghijklmnopqrstuvwxyz", "0123456789"]
	contains(alphabet, window)
}

# Repeated Character Detection
contains_repeated_chars if {
	chars := regex.find_n(`(?s).`, input.password.value, -1)
	some char in chars
	char_count := count([c | some c in chars; c == char])
	char_count > 3 # More than 3 of the same character
}

# Common Password Dictionary
is_common_password if {
	lower(input.password.value) in common_passwords
}

common_passwords := {
	"password", "123456", "123456789", "qwerty", "abc123", "password123",
	"admin", "letmein", "welcome", "monkey", "dragon", "master",
	"shadow", "12345678", "football", "baseball", "trustno1",
}

# Service Account Specific Rules
# Corporate Policy: "Service accounts have additional restrictions"
service_account_compliant if {
	# the role must be stated: null, or a boolean written as text, does not say that the account is no service account
	is_string(input.user.role)
	not _word(input.user.role) in {"service_account", "", "true", "false", "yes", "no", "null"}
}

service_account_compliant if {
	_word(input.user.role) == "service_account"
	service_account_length_met
	service_account_entropy_met
	not contains_predictable_patterns
}

service_account_length_met if {
	is_number(input.password.length)
	input.password.length >= 20
}

service_account_entropy_met if {
	is_number(password_entropy)
	password_entropy >= 60
}

# Entropy calculation (simplified approximation)
# Estimates entropy based on character set size and password length
password_entropy := entropy if {
	chars := regex.find_n(`(?s).`, input.password.value, -1)
	unique_chars := {char | some char in chars}

	# Estimate bits per character based on character diversity
	# Lowercase: ~4.7 bits, Uppercase: ~4.7 bits, Digits: ~3.3 bits, Symbols: ~5 bits
	# We approximate using character set size: log2(charset_size) ≈ charset_size/3 for simplicity
	charset_size := count(unique_chars)
	bits_per_char := charset_size / 3

	# Total entropy = bits per position * number of positions
	entropy := bits_per_char * count(chars)
}

# Service-account-only restriction (decisions 2026-10-19): the corporate policy gives
# service accounts "additional restrictions", so predictable patterns are deliberately
# NOT part of contains_forbidden_patterns for ordinary users.
# Three identical characters in a row. (The old `(.)\1{2,}` back-reference is not
# valid RE2, so it never matched.)
contains_predictable_patterns if {
	chars := regex.find_n(`(?s).`, input.password.value, -1)
	count(chars) >= 3
	some i in numbers.range(0, count(chars) - 3)
	chars[i] == chars[i + 1]
	chars[i + 1] == chars[i + 2]
}

no_forbidden_patterns if {
	not contains_forbidden_patterns
}

default no_forbidden_patterns := false

contains_predictable_patterns if {
	regex.match(`(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def)`, lower(input.password.value))
}

# Temporary Password Rules
# Corporate Policy: "Temporary passwords must be changed on first login"
# is_temporary and must_change_password are yes/no facts: only a boolean decides. A missing or
# non-boolean is_temporary is not a pass (audit 2026-11-29 sweep: `not input.password.is_temporary`
# passed when the flag was missing or the string "false").
temporary_password_compliant if {
	input.password.is_temporary == false
}

temporary_password_compliant if {
	input.password.is_temporary == true
	input.user.must_change_password == true
	temporary_password_not_expired
}

temporary_password_not_expired if {
	temp_age_days := (time.now_ns() - date_ns(input.password.created_date)) / (((24 * 60) * 60) * 1000000000)

	# a creation date later than the evaluation time gave a negative age and passed until 2026-12-16
	temp_age_days >= 0
	temp_age_days <= 7 # Temporary passwords expire in 7 days
}

# Multi-Factor Authentication Integration
# Corporate Policy: "Strong passwords may reduce MFA frequency requirements"
mfa_frequency_reduced if {
	is_number(password_strength_score)
	password_strength_score >= 85
	input.user.mfa_enabled == true
}

password_strength_score := score if {
	length_score := min([100, input.password.length * 5])
	complexity_score := character_classes_used * 20
	entropy_score := min([40, password_entropy])

	score := (length_score + complexity_score) + entropy_score
}

# Compliance Integration
# Map password policy to compliance frameworks
pci_dss_password_compliant if {
	password_compliant
	_word(input.user.access_level) in ["cardholder_data", "payment_processing"]
	is_number(input.password.length)
	input.password.length >= 12
	is_number(character_classes_used)
	character_classes_used >= 3
}

sox_password_compliant if {
	password_compliant
	_word(input.user.access_level) in ["financial_reporting", "sox_relevant"]
	is_number(input.password.length)
	input.password.length >= 14
	is_number(maximum_password_age)
	maximum_password_age <= 60
}

# Password Policy Violations and Remediation
length_requirement_text := sprintf("Minimum %d characters", [minimum_length_for_role]) if {
	minimum_length_for_role
} else := "Minimum length for the user's role (role not recognised)"

password_violations := violations if {
	violations = [violation |
		checks = [
			{"check": "length", "passed": length_requirements_met, "requirement": length_requirement_text},
			{"check": "complexity", "passed": complexity_requirements_met, "requirement": "At least 3 character classes"},
			{"check": "history", "passed": history_requirements_met, "requirement": "Cannot reuse last 12 passwords"},
			{"check": "age", "passed": age_requirements_met, "requirement": sprintf("Must change every %d days%s", [maximum_password_age, age_evidence_note])},
			{"check": "forbidden_patterns", "passed": no_forbidden_patterns, "requirement": "No personal info or common patterns"},
		]
		check = checks[_]
		not check.passed
		violation = {
			"type": check.check,
			"requirement": check.requirement,
			"current_status": "non_compliant",
			"remediation": get_remediation(check.check),
		}
	]
}

# The date of the last change is evidence. When it is missing, not a date (RFC 3339 or epoch ns) or later than the
# evaluation time, the age check cannot pass and the finding names the fact instead of reading as "expired".
age_evidence_note := "" if {
	is_number(days_since_last_change)
	days_since_last_change >= 0
} else := " [evidence missing: input.user.last_password_change not collected, not a date, or later than the evaluation time]"

get_remediation("length") := "Increase password length to meet role requirements"
get_remediation("complexity") := "Add uppercase, lowercase, numbers, or special characters"
get_remediation("history") := "Choose a password not used in the last 12 changes"
get_remediation("age") := "Password has expired and must be changed"
get_remediation("forbidden_patterns") := "Remove personal information and common patterns"

# Password Policy Score (0-100)
password_policy_score := score if {
	total_checks := 5
	passed_checks = count([check |
		checks = [
			length_requirements_met,
			complexity_requirements_met,
			history_requirements_met,
			age_requirements_met,
			no_forbidden_patterns,
		]
		check = checks[_]
		check == true
	])
	score := (passed_checks * 100) / total_checks
}

# Policy Metadata for Automation
policy_metadata := {
	"policy_name": "Corporate Password Policy",
	"version": "2.1",
	"effective_date": "2025-01-01",
	"last_updated": "2025-10-05",
	"policy_owner": "Chief Information Security Officer",
	"compliance_frameworks": ["PCI DSS", "SOX", "ISO 27001"],
	"enforcement_level": "mandatory",
	"grace_period_days": 30,
	"exception_approval_required": true,
}

# NOTE: A fake `hash_password()` helper previously lived here that returned
# `"hash_" + password` (literally a prefix + plaintext). It was called from the
# password-reuse check above and would have silently produced FALSE COMPLIANCE
# in any real deployment (real password history stores bcrypt/argon2/sha512-crypt
# hashes; the fake would never match). Removed. The reuse check now expects the
# caller to pre-hash `input.password.value` using the same algorithm as the
# password history and pass it in as `input.password.value_hash`.

# A word as it is compared: without letter case, blanks and hyphens. "Production" is production, "Terminated" terminated.
_word(v) := replace(replace(lower(trim_space(v)), " ", "_"), "-", "_") if {
	is_string(v)
} else := null
