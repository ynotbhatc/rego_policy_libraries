# NO is the ISO code of Norway. It was dropped from the approved jurisdictions as a yes/no word.
package digital_sovereignty.norway_test

import rego.v1

test_norway_is_a_jurisdiction if {
	doc := json.unmarshal(replace(json.marshal(data.digital_sovereignty.all_pass_test.digital_sovereignty_all_pass), "\"DE\"", "\"NO\""))
	r := data.digital_sovereignty.main.compliance_report with input as doc
	r.compliant == true
	r.failed_controls == 0
}
