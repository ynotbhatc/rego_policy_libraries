package finops.tagging_bad_input_test

import rego.v1

import data.finops.tagging

# Bad input never passes (issue #301): an inventory that is missing, null or not a list is reported, a resource
# that cannot be named is reported by position, and a tag value passes only as a string.

inventory_pass := {"resources": [
	{
		"id": "i-0001", "type": "aws_instance", "name": "web-prod-1",
		"tags": {"team": "platform", "environment": "prod", "cost-center": "CC-1234", "owner": "owner@example.com", "project": "shop"},
	},
	{
		"id": "bkt-0001", "type": "aws_s3_bucket", "name": "shop-prod-assets",
		"tags": {
			"team": "platform", "environment": "prod", "cost-center": "CC-1234", "owner": "owner@example.com", "project": "shop",
			"data-classification": "internal",
		},
	},
]}

_fail_closed := "FINOPS: FAIL-CLOSED - facts 'input.resources' were not supplied; this module cannot be evaluated and is reported non-compliant"

test_inventory_pass_fixture if {
	r := tagging.compliance_report with input as inventory_pass
	r.compliant == true
	r.violation_count == 0
	r.total_resources == 2
	r.compliant_resources == 2
}

# no `with input`: no input document at all
test_report_defined_without_input_document if {
	tagging.compliance_report.compliant == false
	tagging.compliance_report.total_resources == 0
	_fail_closed in tagging.compliance_report.violations
}

test_inventory_null_is_not_supplied if {
	r := tagging.compliance_report with input as {"resources": null, "policy": null, "budget_registry": null, "current_spend": null}
	r.compliant == false
	r.total_resources == 0
	_fail_closed in r.violations
}

test_inventory_that_is_not_a_list_is_refused if {
	every bad in ["true", "1", 7, true, {"id": "i-0001"}] {
		r := tagging.compliance_report with input as {"resources": bad}
		r.compliant == false
		r.total_resources == 0
		sprintf("FINOPS: evidence invalid - input.resources is not an array (got %s); no resource was evaluated", [type_name(bad)]) in r.violations
	}
}

test_resource_that_cannot_be_named_is_reported_by_position if {
	not_object := tagging.compliance_report with input as json.patch(inventory_pass, [{"op": "replace", "path": "/resources/1", "value": "bkt-0001"}])
	not_object.compliant == false
	"FINOPS: evidence invalid - input.resources[1] is not an object (got string); it was not evaluated" in not_object.violations
	every field in ["id", "type"] {
		every bad in [null, false, 7, "", "  "] {
			r := tagging.compliance_report with input as json.patch(inventory_pass, [{"op": "replace", "path": sprintf("/resources/0/%s", [field]), "value": bad}])
			r.compliant == false
			sprintf("FINOPS: evidence invalid - input.resources[0] has no %s (a non-empty string); its findings cannot be attributed", [field]) in r.violations
		}
		absent := tagging.compliance_report with input as json.remove(inventory_pass, [sprintf("/resources/0/%s", [field])])
		absent.compliant == false
	}
}

# An untagged resource with no id used to produce no finding at all: every message needs the id.
test_untagged_resource_without_id_no_longer_passes if {
	r := tagging.compliance_report with input as {"resources": [{"type": "aws_instance", "name": "web-prod-1"}]}
	r.compliant == false
	r.violation_count > 0
}

test_required_tag_value_must_be_a_string if {
	every tag in ["team", "environment", "cost-center", "owner", "project"] {
		every bad in [null, true, false, 7] {
			inp := json.patch(inventory_pass, [{"op": "replace", "path": sprintf("/resources/0/tags/%s", [tag]), "value": bad}])
			r := tagging.compliance_report with input as inp
			r.compliant == false
			sprintf("Tagging: Resource 'i-0001' (aws_instance) required tag '%s' is not a string (evidence invalid, got %s)", [tag, type_name(bad)]) in r.violations
		}
		absent := tagging.compliance_report with input as json.remove(inventory_pass, [sprintf("/resources/0/tags/%s", [tag])])
		sprintf("Tagging: Resource 'i-0001' (aws_instance) is missing required tag '%s'", [tag]) in absent.violations
		empty := tagging.compliance_report with input as json.patch(inventory_pass, [{"op": "replace", "path": sprintf("/resources/0/tags/%s", [tag]), "value": " "}])
		sprintf("Tagging: Resource 'i-0001' (aws_instance) has empty value for required tag '%s'", [tag]) in empty.violations
	}
}

test_tags_must_be_a_map if {
	every bad in ["team=platform", ["team"], 7, true] {
		r := tagging.compliance_report with input as json.patch(inventory_pass, [{"op": "replace", "path": "/resources/0/tags", "value": bad}])
		r.compliant == false
		sprintf("Untagged: Resource 'i-0001' (aws_instance) tags is not a map of tag name to value (evidence invalid, got %s)", [type_name(bad)]) in r.violations
		"Tagging: Resource 'i-0001' (aws_instance) is missing required tag 'team'" in r.violations
	}
	every gone in [null] {
		r := tagging.compliance_report with input as json.patch(inventory_pass, [{"op": "replace", "path": "/resources/0/tags", "value": gone}])
		"Untagged: Resource 'i-0001' (aws_instance) has no tags at all — add required tags for cost attribution" in r.violations
	}
}

test_data_classification_null_is_not_a_classification if {
	every bad in [null, true, 7] {
		inp := json.patch(inventory_pass, [{"op": "replace", "path": "/resources/1/tags/data-classification", "value": bad}])
		not tagging.compliant with input as inp
		sprintf("Classification: Resource 'bkt-0001' (aws_s3_bucket) 'data-classification' tag is not a string (evidence invalid, got %s)", [type_name(bad)]) in tagging.violations with input as inp
	}
	absent := json.remove(inventory_pass, ["/resources/1/tags/data-classification"])
	"Classification: Data-bearing resource 'bkt-0001' (aws_s3_bucket) missing 'data-classification' tag — required for compliance and security controls" in tagging.violations with input as absent
}
