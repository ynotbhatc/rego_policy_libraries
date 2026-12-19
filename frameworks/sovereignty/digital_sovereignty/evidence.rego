# METADATA
# title: "Digital sovereignty — shared row-evidence helpers"
# custom:
#   class: compliance
#   framework: digital_sovereignty
#   source: aac
#   domains: [sovereignty, data-residency]
#   coverage:
#     checks: 0
#     cited: 0
#     density: unrecognised
#     basis: role
#     tested: false
#     entrypoint: none
#     guard: n/a
#     as_of: v2.8.0
package digital_sovereignty.evidence

import rego.v1

# Helpers for the row-level selectors of the eleven sovereignty domains (a classification, a deployment type, an
# HQ country, an access level, a flag). A row whose selector is missing, null or of the wrong type stays in
# scope: it is read as the strictest class, never as "not regulated", and the module reports it as evidence
# missing / evidence invalid on the controls that read the selector.

classes := {"public", "internal", "sensitive", "restricted", "sovereign"}

regulated_classes := {"sensitive", "restricted", "sovereign"}

strict_classes := {"sovereign", "restricted"}

# The class of a row's classification field; missing, null, a non-string or an unrecognised value is "sovereign".
class(row, field) := c if {
	c := object.get(row, field, null)
	is_string(c)
	c in classes
} else := "sovereign"

regulated(row, field) if class(row, field) in regulated_classes

strict(row, field) if class(row, field) in strict_classes

recognised_class(row, field) if {
	c := object.get(row, field, null)
	is_string(c)
	c in classes
}

# Why a row's field is not usable evidence, or undefined when it is. `allowed` is the set of recognised values
# ({true, false} for a boolean).
problem(row, field, allowed) := "evidence invalid — row is not an object" if {
	not is_object(row)
} else := sprintf("evidence missing — %s not recorded", [field]) if {
	object.get(row, field, null) == null
} else := sprintf("evidence invalid — %s is %s, expected one of %s", [field, json.marshal(object.get(row, field, null)), concat(", ", sort([json.marshal(a) | some a in allowed]))]) if {
	not object.get(row, field, null) in allowed
}

# The evidence findings of a domain, as sets of violation objects. They live here once: each domain says only which
# sections and fields its controls read. The specs are lists, not tables keyed by control.

_finding(domain, control, problem_text, remediation) := {
	"domain": domain,
	"control": control,
	"severity": "high",
	"description": concat(": ", [control, problem_text]),
	"remediation": remediation,
}

# Row fields that are missing, null, of the wrong type or not a recognised value. specs: [[section, field, allowed, controls]].
unreadable_rows(domain, doc, specs) := {f |
	some [section, field, allowed, controls] in specs
	rows := object.get(doc, section, null)
	is_array(rows)
	some i, row in rows
	text := problem(row, field, allowed)
	some control in controls
	f := _finding(
		domain, control, sprintf("%s in %s[%d]", [text, section, i]),
		sprintf("Record %s on every %s row so the row can be assessed; an unrecorded or unrecognised value is read as the strictest case", [field, section]),
	)
}

# Rows that are not objects. specs: [[section, controls]].
malformed_rows(domain, doc, specs) := {f |
	some [section, controls] in specs
	rows := object.get(doc, section, null)
	is_array(rows)
	some i, row in rows
	not is_object(row)
	some control in controls
	f := _finding(domain, control, sprintf("evidence invalid — %s[%d] is not an object", [section, i]), sprintf("Send every %s row as an object", [section]))
}

# List sections that were not sent as a list: "none" is an empty list. specs: [[path, controls]], path "a.b" for input.a.b.
undeclared_lists(domain, doc, specs) := {f |
	some [path, controls] in specs
	not is_array(object.get(doc, split(path, "."), null))
	some control in controls
	f := _finding(domain, control, sprintf("evidence missing — %s not declared", [path]), sprintf("Provide %s (an empty list when there is none) so the controls that read it can be assessed", [path]))
}
