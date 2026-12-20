# METADATA
# title: "Test - CIS M365 v7: an unreadable list of uncollected facts, or of offenders, decides nothing"
# custom:
#   class: test
package cis_m365_v7.unreadable_rows_test

import rego.v1

import data.cis_m365_v7 as m

# an offender list with a row that says nothing
test_offender_rows_must_be_objects if {
	every row in [null, "x", {}, 5] {
		not "1.2.1" in m.admin_center.decidable with input as {"admin_center": {"collected": true, "unavailable": {}, "public_groups": [row]}}
		not "6.1.3" in m.exchange.decidable with input as {"exchange": {"collected": true, "unavailable": {}, "audit_bypass_associations": [row]}}
		not "5.2.3.4" in m.entra.decidable with input as {"entra": {"collected": true, "unavailable": {}, "mfa_registration": {"members_not_mfa_capable": [row]}}}
		not "5.1.2.1" in m.entra.decidable with input as {"entra": {"collected": true, "unavailable": {}, "per_user_mfa": {"legacy_per_user_mfa": [row]}}}
	}
	"1.2.1" in m.admin_center.decidable with input as {"admin_center": {"collected": true, "unavailable": {}, "public_groups": []}}
	"6.1.3" in m.exchange.decidable with input as {"exchange": {"collected": true, "unavailable": {}, "audit_bypass_associations": []}}
	"5.2.3.4" in m.entra.decidable with input as {"entra": {"collected": true, "unavailable": {}, "mfa_registration": {"members_not_mfa_capable": [{"user_principal_name": "a"}]}}}
}

# the map of facts that could not be collected: null, a text or a list may have named any of them
test_unreadable_unavailable_map_covers_every_fact if {
	every bad in [null, "mailbox_audit", ["mailbox_audit"], false] {
		every key, _ in m.exchange.FACT_CONTROLS {
			not m.exchange.available(key) with input as {"exchange": {"collected": true, "unavailable": bad}}
		}
		not "6.1.3" in m.exchange.decidable with input as {"exchange": {"collected": true, "unavailable": bad, "audit_bypass_associations": []}}
		not m.teams.available("client_configuration") with input as {"teams": {"collected": true, "unavailable": bad}}
		not m.intune.available("enrollment_configurations") with input as {"intune": {"collected": true, "unavailable": bad}}
		not m.entra.available("authorization_policy") with input as {"entra": {"collected": true, "unavailable": bad}}
		not m.admin_center.available("global_admins") with input as {"admin_center": {"collected": true, "unavailable": bad}}
	}
	m.exchange.available("transport_config") with input as {"exchange": {"collected": true}}
}

# Graph returns the enforcement date with every restriction; a rule without it is not shown to apply
test_app_restriction_without_its_date_does_not_apply if {
	not m.entra._applies_now({"restrictionType": "passwordAddition", "state": "enabled"})
	m.entra._applies_now({"restrictForAppsCreatedAfterDateTime": null})
	m.entra._applies_now({"restrictForAppsCreatedAfterDateTime": "2020-01-01T00:00:00Z"})
	not m.entra._applies_now({"restrictForAppsCreatedAfterDateTime": "soon"})
}
