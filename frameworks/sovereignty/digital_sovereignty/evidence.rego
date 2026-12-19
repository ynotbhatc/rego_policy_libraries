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
#     tested: true
#     entrypoint: none
#     guard: self
#     as_of: v2.7.0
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
