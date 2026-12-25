package stig.active_directory_domain_enumerated_test

import rego.v1

import data.stig.active_directory_domain.core
import data.stig.active_directory_domain_test.green_fixture

# object_class and trust_type take the values the product documents (ENUMS in tools/stig_generators/evidence_accepted.py):
# an unknown word must not hide a member or a trust from the rules that select by it; every documented value stays readable.

_member(cls, delegated) := {
	"name": "x", "sam_account_name": "x", "sid": "S-1-5-21-1-2-3-1999", "object_class": cls,
	"domain": "example.com", "account_not_delegated": delegated,
}

_with_member(g, m) := json.patch(green_fixture, [{"op": "add", "path": sprintf("/ad/groups/%s/-", [g]), "value": m}])

_status(fs, id) := [f | some f in fs; f.stig_id == id][0]

test_an_unknown_object_class_does_not_hide_a_delegable_admin if {
	f := _status(core.findings, "AD.0005") with input as _with_member("Backup Operators", _member("banana", false))
	f.status == "Open"
	contains(f.detail, "evidence invalid")
}

test_a_delegable_user_admin_is_open if {
	f := _status(core.findings, "AD.0005") with input as _with_member("Backup Operators", _member("user", false))
	f.status == "Open"
	not contains(f.detail, "evidence invalid")
}

test_every_documented_object_class_is_readable if {
	every cls in [
		"computer", "group", "inetOrgPerson", "msDS-ManagedServiceAccount", "msDS-GroupManagedServiceAccount",
		"msDS-DelegatedManagedServiceAccount", "foreignSecurityPrincipal",
	] {
		f := _status(core.findings, "AD.0005") with input as _with_member("Backup Operators", _member(cls, true))
		not contains(f.detail, "evidence invalid")
	}
}

_with_trust(t) := json.patch(green_fixture, [{"op": "replace", "path": "/ad/trusts", "value": [t]}])

_trust(kind, dir) := {
	"name": "partner.example.net", "trust_type": kind, "direction": dir, "selective_authentication": false,
	"sid_filtering_enabled": true, "sid_history_disabled": false,
}

test_an_unknown_trust_type_is_open if {
	f := _status(core.findings, "AD.0190") with input as _with_trust(_trust("banana", "BiDirectional"))
	f.status == "Open"
	contains(f.detail, "evidence invalid")
}

test_an_unknown_trust_direction_is_open if {
	f := _status(core.findings, "AD.0190") with input as _with_trust(_trust("External", "banana"))
	f.status == "Open"
	contains(f.detail, "evidence invalid")
}

test_documented_trust_types_and_directions_are_readable if {
	every kind in ["External", "Forest", "Realm", "Kerberos", "ParentChild", "TreeRoot", "CrossLink", "Shortcut"] {
		every dir in ["Disabled", "Inbound", "Outbound", "BiDirectional"] {
			f := _status(core.findings, "AD.0190") with input as _with_trust(_trust(kind, dir))
			not contains(f.detail, "evidence invalid")
		}
	}
}

# inetOrgPerson is a subclass of user ([MS-ADSC]): an inetOrgPerson administrator is a user account to every rule
test_a_delegable_inetorgperson_admin_is_open if {
	f := _status(core.findings, "AD.0005") with input as _with_member("Backup Operators", _member("inetOrgPerson", false))
	f.status == "Open"
	not contains(f.detail, "evidence invalid")
}

test_a_non_delegable_inetorgperson_admin_passes if {
	f := _status(core.findings, "AD.0005") with input as _with_member("Backup Operators", _member("inetOrgPerson", true))
	f.status == "Not_a_Finding"
}

test_an_inetorgperson_admin_outside_protected_users_is_open if {
	f := _status(core.findings, "AD.0017") with input as _with_member("Backup Operators", _member("inetOrgPerson", true))
	f.status == "Open"
	not contains(f.detail, "evidence invalid")
}

# a managed service account is a privileged account like any other (AD.0005: "all privileged accounts"; AD.0002: Domain
# Admins restricted to accounts that manage the domain), but it is no personnel account for Protected Users (AD.0017)
test_a_delegable_gmsa_in_domain_admins_is_open if {
	f := _status(core.findings, "AD.0005") with input as _with_member("Domain Admins", _member("msDS-GroupManagedServiceAccount", false))
	f.status == "Open"
	not contains(f.detail, "evidence invalid")
}

test_a_gmsa_in_domain_admins_and_enterprise_admins_is_open if {
	m := _member("msDS-GroupManagedServiceAccount", true)
	doc := json.patch(_with_member("Domain Admins", m), [{"op": "add", "path": "/ad/groups/Enterprise Admins/-", "value": m}])
	f := _status(core.findings, "AD.0002") with input as doc
	f.status == "Open"
}

test_a_non_delegable_gmsa_is_not_held_to_protected_users if {
	f := _status(core.findings, "AD.0017") with input as _with_member("Domain Admins", _member("msDS-GroupManagedServiceAccount", true))
	f.status == "Not_a_Finding"
}

test_an_unknown_class_in_domain_admins_is_open if {
	every id in ["AD.0001", "AD.0002", "AD.0005", "AD.0017"] {
		f := _status(core.findings, id) with input as _with_member("Domain Admins", _member("banana", true))
		f.status == "Open"
		contains(f.detail, "evidence invalid")
	}
}
