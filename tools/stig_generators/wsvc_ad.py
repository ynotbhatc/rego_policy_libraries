"""Active Directory Domain (V3R8) and Forest (V3R2) STIG logic tables for gen_windows_services.py.

Every entry was written against the rule's own check text in catalogs/active_directory_{domain,forest}.json.
"""
from gen_windows_services import R, attest, or_attest, with_attest, setv, mutate, U
from evidence_guard import P

# ════════════════════════════════════ FOREST ════════════════════════════════════════════════════
FOREST_CONTRACT = """
Active Directory Forest input contract (one evaluation per forest, on a forest-root domain controller;
facts from microsoft.ad modules / the ActiveDirectory PowerShell module via ansible.windows.win_powershell):
  input.ad_forest.schema_admins             : Get-ADGroupMember "Schema Admins" -> [{name, sid, object_class}]
  input.ad_forest.directory_service         : the CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration
                                              object (Get-ADObject -Properties dsHeuristics) as an object;
                                              .dsHeuristics is absent / null when the attribute is not defined
  input.ad_forest.host_is_root_pdc_emulator : bool, this DC holds the forest-root PDC Emulator role
                                              (Get-ADDomain -Identity <root>).PDCEmulator == this host
  input.w32time.type / input.w32time.ntp_server : "W32tm /query /configuration" NtpClient Type and NtpServer
                                              (NtpServer as printed: "tick.example.mil,0x9 tock.example.mil,0x9")
  input.ad_forest.approved_time_sources     : the organization's list of external DoD time sources (host names)
  input.ad_forest.schema_acl                : Get-Acl "AD:CN=Schema,CN=Configuration,<root>" .Access ->
                                              [{identity ("CONTOSO\\Schema Admins"), access_type ("Allow"|"Deny"),
                                                rights ("ReadProperty, GenericExecute"), object_type (the ACE's
                                                ObjectType resolved to the extended right's display name, or
                                                its rightsGuid; null for an ACE without one)}]
  input.adcs.installed                      : bool, AD CS Certification Authority role installed (win_feature ADCS-Cert-Authority)
  input.adcs.templates                      : published certificate templates [{name, enrollee_supplies_subject (bool,
                                              CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT), manual_approval_required (bool,
                                              CT_FLAG_PEND_ALL_REQUESTS)}]
  input.collection_status.<query>           : "ok" when a list query (adcs_templates) ran to completion
  input.attest.<key>                        : organizational attestations (see each rule)
"""

FOREST_GREEN = {
    # no system_info: the report names the host from it, but no rule reads it, so it is not evidence
    "ad_forest": {
        "schema_admins": [],
        "directory_service": {"distinguishedName": "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,DC=example,DC=com",
                              "dsHeuristics": "0000000001"},
        "host_is_root_pdc_emulator": True,
        "approved_time_sources": ["tick.example.mil", "tock.example.mil"],
        "schema_acl": [
            {"identity": "NT AUTHORITY\\Authenticated Users", "access_type": "Allow", "rights": "GenericRead"},
            {"identity": "NT AUTHORITY\\SYSTEM", "access_type": "Allow", "rights": "GenericAll"},
            {"identity": "EXAMPLE\\Enterprise Read-only Domain Controllers", "access_type": "Allow", "rights": "ExtendedRight",
             "object_type": "Replicating Directory Changes"},
            {"identity": "EXAMPLE\\Schema Admins", "access_type": "Allow",
             "rights": "CreateChild, Self, WriteProperty, GenericRead, WriteDacl, WriteOwner, ExtendedRight"},
            {"identity": "BUILTIN\\Administrators", "access_type": "Allow", "rights": "ExtendedRight",
             "object_type": "1131f6ac-9c07-11d1-f79f-00c04fc2dcd2"},
            {"identity": "EXAMPLE\\Enterprise Domain Controllers", "access_type": "Allow", "rights": "ExtendedRight",
             "object_type": "Replication Synchronization"},
        ],
    },
    "w32time": {"type": "NTP", "ntp_server": "tick.example.mil,0x9 tock.example.mil,0x9"},
    "adcs": {"installed": True,
             "templates": [{"name": "WebServerManual", "enrollee_supplies_subject": True, "manual_approval_required": True},
                           {"name": "User", "enrollee_supplies_subject": False}]},  # approval is read only where the enrollee supplies the subject
    "collection_status": {"adcs_templates": "ok"},
}

FOREST_HELPERS = r'''
# ── forest helpers ─────────────────────────────────────────────────────────────────────────────
# dsHeuristics: a finding only when the attribute is defined and its 7th character is "2"
_ds_heuristics_ok(ds) if {
	is_object(ds)
	object.get(ds, "dsHeuristics", null) == null
	some v in ds
	v != null
}

_ds_heuristics_ok(ds) if {
	is_string(ds.dsHeuristics)
	count(ds.dsHeuristics) < 7
}

_ds_heuristics_ok(ds) if {
	is_string(ds.dsHeuristics)
	count(ds.dsHeuristics) >= 7
	substring(ds.dsHeuristics, 6, 1) != "2"
}

# NtpServer "a,0x9 b,0x8" -> {"a", "b"}
_ntp_servers(s) := {lower(split(p, ",")[0]) | some p in split(trim_space(s), " "); trim_space(p) != ""} if is_string(s)

# Schema object permissions "at least as restrictive as" the check lists. Deny entries only restrict.
_schema_read := {"GenericRead", "ReadProperty", "ListChildren", "ListObject", "ReadControl"}

_schema_ace_ok(a) if a.access_type == "Deny"

_schema_ace_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) in {"system"}
}

_schema_ace_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) == "authenticated users"
	every r in _rights(a.rights) {
		r in _schema_read
	}
}

# replication extended rights are ExtendedRight entries whose object_type names the right (display name or
# rightsGuid). An ExtendedRight with no object_type grants EVERY extended right (Change Schema Master
# included), so it is not "at least as restrictive". Read is permitted as well.
_xr := {
	"replicating directory changes": "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
	"replicating directory changes all": "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
	"replicating directory changes in filtered set": "89e95b76-444d-4c62-991a-0facbeda640c",
	"manage replication topology": "1131f6ac-9c07-11d1-f79f-00c04fc2dcd2",
	"replication synchronization": "1131f6ab-9c07-11d1-f79f-00c04fc2dcd2",
}

_xr_allowed := {
	"enterprise read-only domain controllers": {"replicating directory changes", "replicating directory changes all",
		"replicating directory changes in filtered set"},
	"administrators": object.keys(_xr),
	"enterprise domain controllers": object.keys(_xr),
}

_xr_named(a, who) if {
	is_string(a.object_type)
	some n in _xr_allowed[who]
	lower(trim_space(a.object_type)) in {n, _xr[n]}
}

_schema_ace_ok(a) if {
	a.access_type == "Allow"
	who := _short(a.identity)
	who in object.keys(_xr_allowed)
	every r in _rights(a.rights) {
		r in _schema_read | {"ExtendedRight"}
	}
	_xr_ok(a, who)
}

_xr_ok(a, _) if not "ExtendedRight" in _rights(a.rights)

_xr_ok(a, who) if _xr_named(a, who)

# Schema Admins: all except Full Control, Delete and Delete subtree
_schema_ace_ok(a) if {
	a.access_type == "Allow"
	_short(a.identity) == "schema admins"
	count(_rights(a.rights) & {"GenericAll", "Delete", "DeleteTree"}) == 0
}
'''

FOREST = {
    "AD.0017": or_attest(R([["is_array(input.ad_forest.schema_admins)", "count(input.ad_forest.schema_admins) == 0"]],
                            ["ad_forest.schema_admins"],
                            {"ad_forest": {"schema_admins": [{"name": "alice-sa", "sid": "S-1-5-21-1-2-3-1105", "object_class": "user"}]}},
                            "Schema Admins must have no members when schema changes are not being made"),
                          "schema_change_in_progress", "a schema change is being made now and each Schema Admins member was verified necessary with the ISSO"),
    "AD.0230": R([["_ds_heuristics_ok(input.ad_forest.directory_service)"]], ["ad_forest.directory_service"],
                 {"ad_forest": {"directory_service": {"dsHeuristics": "0000002"}}},
                 'dsHeuristics, if defined, must not have "2" as its 7th character (anonymous access above rootDSE)'),
    "AD.0295": or_attest(R([['input.w32time.type == "NTP"', "count(_ntp_servers(input.w32time.ntp_server)) > 0",
                             "every s in _ntp_servers(input.w32time.ntp_server) {\n\t\ts in {lower(a) | some a in input.ad_forest.approved_time_sources}\n\t}"]],
                           ["w32time.type", "w32time.ntp_server", "ad_forest.approved_time_sources", "ad_forest.host_is_root_pdc_emulator"],
                           {"w32time": {"type": "NT5DS"}},
                           'forest-root PDC Emulator: NtpClient Type must be "NTP" and every NtpServer an approved external DoD time source',
                           na=[["input.ad_forest.host_is_root_pdc_emulator == false"]],
                           na_patch={"ad_forest": {"host_is_root_pdc_emulator": False}},
                           na_expect="this domain controller does not hold the forest-root PDC Emulator role"),
                         "alternate_time_sync_tool_dod_source", "an alternate time synchronization tool is enabled and synchronizes with an external DoD time source"),
    "DS00.0100_AD": attest("schema_changes_configuration_managed", "a local policy requires AD schema changes to go through a configuration management process"),
    "DS00.3140_AD": R([["is_array(input.ad_forest.schema_acl)", "count(input.ad_forest.schema_acl) > 0",
                        "every a in input.ad_forest.schema_acl {\n\t\t_schema_ace_ok(a)\n\t}"]], ["ad_forest.schema_acl"],
                      lambda g: mutate(g, "ad_forest.schema_acl", lambda l: l + [{"identity": "EXAMPLE\\Domain Users", "access_type": "Allow", "rights": "WriteProperty"}]),
                      "every Allow entry on the Schema object must be one of the principals and rights the check lists"),
    "AD.3145_AD": R([["is_array(input.adcs.templates)", 'input.collection_status.adcs_templates == "ok"',
                      "every t in input.adcs.templates {\n\t\t_template_ok(t)\n\t}"]], ["adcs.templates", "adcs.installed", "collection_status.adcs_templates"],
                    lambda g: setv(g, "adcs.templates", [{"name": "VulnerableCertTemplate", "enrollee_supplies_subject": True, "manual_approval_required": False}]),
                    "every certificate template that lets the requester supply the subject name must require CA certificate manager approval",
                    na=[["input.adcs.installed == false"]], na_patch={"adcs": {"installed": False}},
                    na_expect="AD CS is not installed"),
    "AD.3150_AD": attest("adcs_managed_from_tier0_paw", "one or more tier 0 PAWs are set aside for AD CS management with a dedicated AD CS admin account",
                         na=[["input.adcs.installed == false"]], na_patch={"adcs": {"installed": False}},
                         na_expect="AD CS is not installed"),
}

FOREST_HELPERS += r'''
# a template that lets the requester supply the subject must require manual (CA manager) approval
_template_ok(t) if t.enrollee_supplies_subject == false

_template_ok(t) if {
	t.enrollee_supplies_subject == true
	t.manual_approval_required == true
}
'''

FOREST_PROBES = [
    ("AD.0230", U({"ad_forest": {"directory_service": {"dsHeuristics": "0010002000001"}}}), "Open"),
    ("AD.0230", U({"ad_forest": {"directory_service": {"dsHeuristics": "001000"}}}), "Not_a_Finding"),
    ("AD.0230", "json.remove(green_fixture, [\"ad_forest/directory_service/dsHeuristics\"])", "Not_a_Finding"),
    ("AD.0295", U({"w32time": {"ntp_server": "tick.example.mil,0x9 pool.example.org,0x9"}}), "Open"),
    ("AD.0295", U({"ad_forest": {"host_is_root_pdc_emulator": "false"}, "w32time": {"type": "NT5DS"}}), "Open"),
    ("DS00.3140_AD", lambda g: U(mutate(g, "ad_forest.schema_acl", lambda l: l[:3] + [
        {"identity": "EXAMPLE\\Schema Admins", "access_type": "Allow", "rights": "GenericAll"}])), "Open"),
    ("DS00.3140_AD", lambda g: U(mutate(g, "ad_forest.schema_acl", lambda l: l + [
        {"identity": "Everyone", "access_type": "Deny", "rights": "GenericAll"}])), "Not_a_Finding"),
    ("DS00.3140_AD", lambda g: U(mutate(g, "ad_forest.schema_acl", lambda l: l + [
        {"identity": "BUILTIN\\Administrators", "access_type": "Allow", "rights": "ExtendedRight", "object_type": None}])), "Open"),
    ("DS00.3140_AD", lambda g: U(mutate(g, "ad_forest.schema_acl", lambda l: l + [
        {"identity": "BUILTIN\\Administrators", "access_type": "Allow", "rights": "ExtendedRight", "object_type": "Change Schema Master"}])), "Open"),
    ("DS00.3140_AD", lambda g: U(mutate(g, "ad_forest.schema_acl", lambda l: l + [
        {"identity": "EXAMPLE\\Enterprise Read-only Domain Controllers", "access_type": "Allow", "rights": "ExtendedRight",
         "object_type": "Manage Replication Topology"}])), "Open"),
    ("AD.3145_AD", U({"adcs": {"templates": [{"name": "T", "enrollee_supplies_subject": True}]}}), "Open"),
    ("AD.3145_AD", "json.remove(green_fixture, [\"collection_status/adcs_templates\"])", "Open"),
]

# ════════════════════════════════════ DOMAIN ════════════════════════════════════════════════════
DOMAIN_CONTRACT = """
Active Directory Domain input contract (one evaluation per domain, on a domain controller of that domain;
facts from microsoft.ad modules / the ActiveDirectory PowerShell module via ansible.windows.win_powershell):
  input.ad.domain                 : Get-ADDomain {dns_root, domain_mode ("Windows2016Domain"),
                                    expire_ntlm_secrets_on_smart_card (bool, msDS-ExpirePasswordsOnSmartCardOnlyAccounts)}
  input.ad.forest_domains         : Get-ADForest .Domains (DNS names of every domain in this forest)
  input.ad.groups[<group name>]   : recursive members of the group (Get-ADGroupMember -Recursive, users and computers;
                                    the Pre-Windows 2000 Compatible Access entry is the DIRECT membership including
                                    foreign security principals) -> [{name, sam_account_name, sid, object_class,
                                    domain (DNS name of the member's domain), account_not_delegated (bool)}]
                                    Required groups: Enterprise Admins, Domain Admins, Schema Admins, Administrators,
                                    Account Operators, Backup Operators, Server Operators, Print Operators, Protected Users,
                                    Pre-Windows 2000 Compatible Access, Incoming Forest Trust Builders,
                                    Group Policy Creator Owners, and every designated group named below
  input.ad.designations           : organization data the checks compare against
      .member_server_admin_groups  : names of the domain member server administrator groups
      .workstation_admin_groups    : names of the domain workstation administrator groups
      .service_accounts            : sAMAccountNames of service (non-personnel) accounts
      .availability_exclusion      : at most one sAMAccountName left out of Protected Users for Kerberos availability ([] for none)
      .documented_members          : {"Incoming Forest Trust Builders": [sam...], "Group Policy Creator Owners": [sam...]}
                                     the members documented as necessary with the ISSO
      .same_org_forest_domains     : DNS names of outside domains maintained by the same organization / same policies
      .public_facing_servers_present : bool
      .dcs_span_enclaves           : bool, domain controllers are located in more than one enclave
      .vpn_used_between_enclaves   : bool
      .availability_categorization : "low" | "moderate" | "high" (RMF availability of the domain)
  input.ad.computers_without_laps  : Get-ADComputer -Filter * -Properties msLAPS-EncryptedPassword (or msLAPS-Password)
                                    where the attribute is null -> [{name, enabled}]
  input.ad.unconstrained_delegation_computers : Get-ADComputer -Filter {(TrustedForDelegation -eq $True) -and
                                    (PrimaryGroupID -eq 515)} -> [{name}]
  input.ad.trusts                 : Get-ADTrust -Filter * plus netdom output -> [{name, trust_type ("External"|"Forest"|
                                    "Realm"|...), direction ("Inbound"|"Outbound"|"BiDirectional"),
                                    selective_authentication (bool), sid_filtering_enabled (bool: netdom /quarantine
                                    reports "SID filtering is enabled for this trust"), sid_history_disabled (bool:
                                    netdom /enablesidhistory reports "SID history is disabled for this trust"; forest trusts)}]
  input.ad.domain_controllers     : Get-ADDomainController -Filter * -> [{name, is_read_only}]
  input.ad.sites                  : Get-ADReplicationSite -Filter * -> [{name}]
  input.ad.site_links             : Get-ADReplicationSiteLink -Filter * (IP transport) -> [{name, replication_frequency_minutes,
                                    replication_available_daily (bool: the ReplicationSchedule allows replication at least daily)}]
  input.ad.host_is_domain_controller : bool
  input.audit_policy[<subcategory>] : auditpol /get /category:* setting ("Success and Failure", "Success", "Failure", "No Auditing")
  input.collection_status.<query> : "ok" when a list query ran to completion (computers_without_laps,
                                    unconstrained_delegation, trusts, domain_controllers, sites)
  input.attest.<key>              : organizational attestations (see each rule)
"""


def _m(name, sam, sid, dom="example.com", nd=True):
    return {"name": name, "sam_account_name": sam, "sid": sid, "object_class": "user", "domain": dom,
            "account_not_delegated": nd}


_EA = _m("ea-admin", "ea-admin", "S-1-5-21-1-2-3-1101")
_DA = _m("da-admin", "da-admin", "S-1-5-21-1-2-3-1102")
_SRV = _m("srv-admin", "srv-admin", "S-1-5-21-1-2-3-1103")
_WKS = _m("wks-admin", "wks-admin", "S-1-5-21-1-2-3-1104")
_BREAK = _m("breakglass", "breakglass", "S-1-5-21-1-2-3-1199")

DOMAIN_GREEN = {
    # no system_info: the report names the host from it, but no rule reads it, so it is not evidence
    "ad": {
        "domain": {"dns_root": "example.com", "domain_mode": "Windows2016Domain", "expire_ntlm_secrets_on_smart_card": True},
        "forest_domains": ["example.com"],
        "groups": {
            "Enterprise Admins": [_EA], "Domain Admins": [_DA], "Schema Admins": [],
            "Administrators": [_EA, _DA, _BREAK], "Account Operators": [], "Backup Operators": [],
            "Server Operators": [], "Print Operators": [],
            "Protected Users": [_EA, _DA],
            "Pre-Windows 2000 Compatible Access": [{"name": "Authenticated Users", "sam_account_name": "Authenticated Users",
                                                     "sid": "S-1-5-11", "object_class": "foreignSecurityPrincipal", "domain": "example.com"}],
            "Incoming Forest Trust Builders": [], "Group Policy Creator Owners": [_DA],
            "Member Server Admins": [_SRV], "Workstation Admins": [_WKS],
        },
        "designations": {
            "member_server_admin_groups": ["Member Server Admins"], "workstation_admin_groups": ["Workstation Admins"],
            "service_accounts": [], "availability_exclusion": ["breakglass"],
            "documented_members": {"Incoming Forest Trust Builders": [], "Group Policy Creator Owners": ["da-admin"]},
            "same_org_forest_domains": [], "public_facing_servers_present": True, "dcs_span_enclaves": True,
            "vpn_used_between_enclaves": True, "availability_categorization": "moderate",
        },
        "computers_without_laps": [],
        "unconstrained_delegation_computers": [],
        "trusts": [{"name": "partner.example.net", "trust_type": "Forest", "direction": "BiDirectional",
                    "selective_authentication": True, "sid_filtering_enabled": True, "sid_history_disabled": True}],
        "domain_controllers": [{"name": "dc01", "is_read_only": False}, {"name": "dc02", "is_read_only": True}],
        "sites": [{"name": "Site-A"}, {"name": "Site-B"}],
        "site_links": [{"name": "A-B", "replication_frequency_minutes": 180, "replication_available_daily": True}],
        "host_is_domain_controller": True,
    },
    "audit_policy": {"Kerberos Authentication Service": "Success and Failure",
                     "Kerberos Service Ticket Operations": "Success and Failure"},
    "collection_status": {"computers_without_laps": "ok", "unconstrained_delegation": "ok", "trusts": "ok",
                          "domain_controllers": "ok", "sites": "ok"},
}

DOMAIN_HELPERS = r'''
# ── domain helpers ─────────────────────────────────────────────────────────────────────────────
_mode_rank := {
	"Windows2000Domain": 0, "Windows2003InterimDomain": 1, "Windows2003Domain": 2, "Windows2008Domain": 3,
	"Windows2008R2Domain": 4, "Windows2012Domain": 5, "Windows2012R2Domain": 6, "Windows2016Domain": 7,
	"Windows2025Domain": 10,
}

_dfl := _mode_rank[input.ad.domain.domain_mode]

# the object classes of a personnel user account: user, and inetOrgPerson, a subclass of user ([MS-ADSC]); AD.0017
# (Protected Users) is about these only, service accounts excluded
_user_classes := {"user", "inetOrgPerson"}

# every account a privileged group can hold besides computers (AD.0018) and foreign principals: the user classes and the
# managed service accounts. AD.0001-AD.0005 judge "accounts" and "all privileged accounts", so a gMSA counts. A member
# of any other class is evidence that cannot be read (the object_class enumeration in the evidence guard)
_account_classes := _user_classes | {"msDS-ManagedServiceAccount", "msDS-GroupManagedServiceAccount", "msDS-DelegatedManagedServiceAccount"}

# account SIDs in a group (recursive membership as collected); undefined when the group was not collected
_user_sids(g) := {m.sid | some m in input.ad.groups[g]; m.object_class in _account_classes} if is_array(input.ad.groups[g])

_all_sids(g) := {m.sid | some m in input.ad.groups[g]} if is_array(input.ad.groups[g])

# union of the user SIDs of several groups; undefined when any of them was not collected
_users_of(gs) := u if {
	every g in gs {
		is_array(input.ad.groups[g])
	}
	u := {s | some g in gs; some s in _user_sids(g)}
}

# every group named in the designations is collected (a designated group without membership data proves nothing)
_designated_collected if {
	every g in array.concat(input.ad.designations.member_server_admin_groups, input.ad.designations.workstation_admin_groups) {
		is_array(input.ad.groups[g])
	}
}

_srv_groups := {g | some g in input.ad.designations.member_server_admin_groups}

_wks_groups := {g | some g in input.ad.designations.workstation_admin_groups}

_srv_wks_groups := _srv_groups | _wks_groups

# accounts no member of group set A may also hold (by SID)
_disjoint(a, b) if count(a & b) == 0

# privileged groups (built-in administrative groups and the designated administrator groups)
_privileged_groups := {"Enterprise Admins", "Domain Admins", "Schema Admins", "Administrators", "Account Operators",
	"Backup Operators", "Server Operators", "Print Operators"} | _srv_groups | _wks_groups

_privileged_members := [m | some g in _privileged_groups; some m in input.ad.groups[g]; m.object_class in _account_classes]

_protected_scope := {"Enterprise Admins", "Domain Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators"}

_protected_sids := _all_sids("Protected Users")

# personnel accounts of the local domain in the Protected Users scope groups, minus service accounts and the
# (at most one) availability exclusion
_needs_protected := {m.sid |
	some g in _protected_scope
	some m in input.ad.groups[g]
	m.object_class in _user_classes
	lower(m.domain) == lower(input.ad.domain.dns_root)
	not lower(m.sam_account_name) in {lower(s) | some s in input.ad.designations.service_accounts}
	not lower(m.sam_account_name) in {lower(s) | some s in input.ad.designations.availability_exclusion}
}

_outgoing(t) if t.direction in {"Outbound", "BiDirectional"}

_trust_sid_ok(t) if not _outgoing(t)

_trust_sid_ok(t) if {
	_outgoing(t)
	t.trust_type != "Forest"
	t.sid_filtering_enabled == true
}

_trust_sid_ok(t) if {
	_outgoing(t)
	t.trust_type == "Forest"
	t.sid_filtering_enabled == true
	t.sid_history_disabled == true
}

_selective_ok(t) if not _outgoing(t)

_selective_ok(t) if t.trust_type != "Forest"

_selective_ok(t) if {
	_outgoing(t)
	t.trust_type == "Forest"
	t.selective_authentication == true
}

_outside_ok(m) if lower(m.domain) in {lower(d) | some d in input.ad.forest_domains}

_outside_ok(m) if lower(m.domain) in {lower(d) | some d in input.ad.designations.same_org_forest_domains}

_documented(g) if {
	is_array(input.ad.groups[g])
	docs := {lower(s) | some s in input.ad.designations.documented_members[g]}
	every m in input.ad.groups[g] {
		lower(m.sam_account_name) in docs
	}
}

_site_link_ok(l) if {
	n := _num(l.replication_frequency_minutes)
	n > 0
	n <= 1440
	l.replication_available_daily == true
}
'''

_GROUPS = "ad.groups"
_DESIG = "ad.designations"


def _add_member(g, group, member):
    return mutate(g, f"ad.groups.{group}", lambda l: l + [member])


DOMAIN = {
    "AD.0001": R([["_designated_collected",
                   'ea := _user_sids("Enterprise Admins")',
                   'others := _users_of({"Domain Admins", "Schema Admins", "Backup Operators", "Server Operators"} | _srv_wks_groups)',
                   "_disjoint(ea, others)"]], [_GROUPS, _DESIG + ".workstation_admin_groups", _DESIG + ".member_server_admin_groups"],
                 lambda g: _add_member(g, "Domain Admins", _EA),
                 "no Enterprise Admins account may also be a member of Domain Admins, Schema Admins, Backup Operators, "
                 "Server Operators or a designated member server or workstation administrator group"),
    "AD.0002": R([["_designated_collected",
                   'da := _user_sids("Domain Admins")',
                   'others := _users_of({"Enterprise Admins"} | _srv_wks_groups)',
                   "_disjoint(da, others)"]], [_GROUPS, _DESIG + ".member_server_admin_groups", _DESIG + ".workstation_admin_groups"],
                 lambda g: _add_member(g, "Member Server Admins", _DA),
                 "no Domain Admins account may also be a member of Enterprise Admins or a designated member server or workstation administrator group"),
    "AD.0003": R([["_designated_collected", "count(_srv_groups) > 0",
                   "srv := _users_of(_srv_groups)",
                   'others := _users_of({"Enterprise Admins", "Domain Admins"} | _wks_groups)',
                   "_disjoint(srv, others)"]], [_GROUPS, _DESIG + ".member_server_admin_groups", _DESIG + ".workstation_admin_groups"],
                 lambda g: _add_member(g, "Workstation Admins", _SRV),
                 "member server administrator groups must be designated, and no member of one may also be in Enterprise Admins, "
                 "Domain Admins or a workstation administrator group"),
    "AD.0004": R([["_designated_collected", "count(_wks_groups) > 0",
                   "wks := _users_of(_wks_groups)",
                   'others := _users_of({"Enterprise Admins", "Domain Admins"} | _srv_groups)',
                   "_disjoint(wks, others)"]], [_GROUPS, _DESIG + ".workstation_admin_groups", _DESIG + ".member_server_admin_groups"],
                 lambda g: _add_member(g, "Domain Admins", _WKS),
                 "workstation administrator groups must be designated, and no member of one may also be in Enterprise Admins, "
                 "Domain Admins or a member server administrator group"),
    "AD.0005": R([["_designated_collected",
                   "every g in _privileged_groups {\n\t\tis_array(input.ad.groups[g])\n\t}",
                   "every m in _privileged_members {\n\t\tm.account_not_delegated == true\n\t}"]],
                 [_GROUPS, _DESIG + ".member_server_admin_groups", _DESIG + ".workstation_admin_groups"],
                 lambda g: _add_member(g, "Backup Operators", _m("bk-op", "bk-op", "S-1-5-21-1-2-3-1110", nd=False)),
                 '"Account is sensitive and cannot be delegated" must be set on every privileged account'),
    "AD.0008": or_attest(R([["is_array(input.ad.computers_without_laps)", 'input.collection_status.computers_without_laps == "ok"',
                             "count([c | some c in input.ad.computers_without_laps; not c.enabled == false]) == 0"]],
                           ["ad.computers_without_laps", "collection_status.computers_without_laps"],
                           {"ad": {"computers_without_laps": [{"name": "WKS042", "enabled": True}]}},
                           "every active computer must have a LAPS-managed local administrator password (no enabled computer without msLAPS-EncryptedPassword / msLAPS-Password)"),
                         "local_admin_passwords_unique_other_process", "every listed active system is managed by another AO-approved process that keeps local administrator passwords unique"),
    "AD.0009": attest("ea_da_separate_smart_cards", "EA and DA accounts use smart cards separate from those of any other account"),
    "AD.0013": attest("public_facing_servers_separate_admin_accounts",
                      "no domain account or group used to manage internal servers is in the local Administrators group of a public facing server",
                      na=[[f"input.ad.designations.public_facing_servers_present == false"]],
                      na_patch={"ad": {"designations": {"public_facing_servers_present": False}}},
                      na_expect="the domain has no public facing servers"),
    "AD.0015": attest("dc_internet_access_blocked", "domain controllers are blocked from Internet access; any critical exception is documented and approved"),
    "AD.0016": R([["is_number(_dfl)", "_dfl >= 7", "input.ad.domain.expire_ntlm_secrets_on_smart_card == true"],
                  ["is_number(_dfl)", "_dfl < 7", "input.attest.smartcard_nt_hash_rotated_60_days == true"]],
                 ["ad.domain.domain_mode"],
                 {"ad": {"domain": {"expire_ntlm_secrets_on_smart_card": False}}},
                 'at domain functional level Windows Server 2016 or higher "Enable rolling of expiring NTLM secrets" '
                 "(msDS-ExpirePasswordsOnSmartCardOnlyAccounts) must be on; below it, input.attest.smartcard_nt_hash_rotated_60_days",
                 "machine+attestation"),
    "AD.0017": R([["every g in _protected_scope | {\"Protected Users\"} {\n\t\tis_array(input.ad.groups[g])\n\t}",
                   "count(input.ad.designations.availability_exclusion) <= 1",
                   "every s in _needs_protected {\n\t\ts in _protected_sids\n\t}"]],
                 [_GROUPS, "ad.domain.dns_root", "ad.domain.domain_mode", _DESIG + ".service_accounts", _DESIG + ".availability_exclusion"],
                 lambda g: setv(g, "ad.groups.Protected Users", [_EA]),
                 "every personnel account of the local domain in Enterprise Admins, Domain Admins, Schema Admins, Administrators, "
                 "Account Operators or Backup Operators must be in Protected Users (one availability account may be excluded)",
                 na=[["is_number(_dfl)", "_dfl < 6"]], na_patch={"ad": {"domain": {"domain_mode": "Windows2012Domain"}}},
                 na_expect="domain functional level is below Windows Server 2012 R2"),
    "AD.0018": R([["is_array(input.ad.unconstrained_delegation_computers)", 'input.collection_status.unconstrained_delegation == "ok"',
                   "count(input.ad.unconstrained_delegation_computers) == 0"]],
                 ["ad.unconstrained_delegation_computers", "collection_status.unconstrained_delegation"],
                 {"ad": {"unconstrained_delegation_computers": [{"name": "APP01"}]}},
                 "no domain computer (PrimaryGroupID 515, excluding DCs) may be trusted for unconstrained delegation"),
    "AD.0151": attest("dsrm_passwords_changed_annually", "the DSRM password of every DC was changed within the last year (event 4794 or site process review)"),
    "AD.0160": R([["is_number(_dfl)", "_dfl >= 7"]], ["ad.domain.domain_mode"], {"ad": {"domain": {"domain_mode": "Windows2012R2Domain"}}},
                 "domain functional level must be Windows Server 2016 or higher"),
    "AD.0170": attest("trusts_need_to_know_documented", "the documentation of every approved trust justifies its need-to-know basis"),
    "AD.0180": attest("trusts_same_classification_or_cds", "no trust connects to a directory of a different classification level without an approved cross-domain solution"),
    "AD.0181": attest("non_dow_trusts_daa_approved", "every trust with a non-DoW entity has documented external connection approval and explicit DAA approval"),
    "AD.0190": R([], ["ad.trusts", "collection_status.trusts"],
                 lambda g: setv(g, "ad.trusts.0.sid_history_disabled", False),
                 "every outgoing trust must have SID filtering (quarantine) enabled, and every outgoing forest trust SID history disabled",
                 per={"list": "ad.trusts", "ok": [["_trust_sid_ok(x)"]], "empty": "trusts"},
                 # DISA: "If no trusts exist, this is NA."
                 na=[["is_array(input.ad.trusts)", 'input.collection_status.trusts == "ok"', "count(input.ad.trusts) == 0"]],
                 na_patch={"ad": {"trusts": []}}, na_expect="no trusts exist"),
    "AD.0200": R([], ["ad.trusts", "collection_status.trusts"],
                 lambda g: setv(g, "ad.trusts.0.selective_authentication", False),
                 "Selective Authentication must be enabled on every outgoing forest trust",
                 per={"list": "ad.trusts", "ok": [["_selective_ok(x)"]], "empty": "trusts"}),
    "AD.0220": R([['m := _all_sids("Pre-Windows 2000 Compatible Access")', 'not "S-1-5-7" in m', 'not "S-1-1-0" in m']],
                 [_GROUPS + ".Pre-Windows 2000 Compatible Access"],
                 lambda g: _add_member(g, "Pre-Windows 2000 Compatible Access",
                                       {"name": "Everyone", "sam_account_name": "Everyone", "sid": "S-1-1-0", "object_class": "foreignSecurityPrincipal", "domain": "example.com"}),
                 "Anonymous Logon (S-1-5-7) and Everyone (S-1-1-0) must not be members of Pre-Windows 2000 Compatible Access"),
    "AD.0240": R([['_documented("Incoming Forest Trust Builders")', '_documented("Group Policy Creator Owners")']],
                 [_GROUPS + ".Incoming Forest Trust Builders", _GROUPS + ".Group Policy Creator Owners", _DESIG + ".documented_members"],
                 lambda g: _add_member(g, "Group Policy Creator Owners", _SRV),
                 "every member of Incoming Forest Trust Builders and Group Policy Creator Owners must be documented as necessary with the ISSO"),
    "AD.0260": attest("delegated_authority_accounts_listed", "accounts with delegated AD authority are listed, and more than 10 are justified in documentation the IAM acknowledges"),
    "AD.0270": attest("rodc_complies_with_directory_requirements", "RODC VPN/IPSec per the Network Infrastructure STIG, minimal GPOs, DMZ inspection, patches",
                      na=[["is_array(input.ad.domain_controllers)", 'input.collection_status.domain_controllers == "ok"',
                           "count([d | some d in input.ad.domain_controllers; not d.is_read_only == false]) == 0"]],
                      na_patch=lambda g: {"ad": {"domain_controllers": [{"name": "dc01", "is_read_only": False}]}},
                      na_expect="the domain has no read-only domain controller"),
    "AD.AU.0001": attest("admin_account_usage_monitored", "events 4740, 4728, 4732, 4756, 4624, 4625 and 4648 for administrative accounts are monitored"),
    "AD.AU.0002": attest("local_account_remote_logon_monitored", "events 4624/4625 with logon type 3, NTLM, non-domain, non-anonymous are monitored"),
    "AD.AU.0003": attest("remote_desktop_logon_monitored", "event 4624 with logon type 10 and Negotiate is monitored"),
    "DS00.0160_AD": attest("ad_backed_up_per_availability", "AD data incl. System State is backed up daily (availability moderate/high) or weekly (low)"),
    "DS00.1120_AD": attest("trusts_documented", "every trust is documented with type, other party, C/I/A categorization, classification, direction, transitivity, Selective Authentication and SID filtering"),
    "DS00.1140_AD": attest("cross_enclave_directory_traffic_vpn", "a VPN carries directory traffic across enclave boundaries; any ADAM use has an RODC migration plan",
                           na=[[_DESIG.replace("ad.", "input.ad.") + ".dcs_span_enclaves == false"]],
                           na_patch={"ad": {"designations": {"dcs_span_enclaves": False}}},
                           na_expect="domain controllers are not located in multiple enclaves"),
    "DS00.3200_AD": R([["every g in {\"Incoming Forest Trust Builders\", \"Domain Admins\", \"Enterprise Admins\", \"Schema Admins\", \"Group Policy Creator Owners\"} {\n\t\tis_array(input.ad.groups[g])\n\t}",
                        "every g in {\"Incoming Forest Trust Builders\", \"Domain Admins\", \"Enterprise Admins\", \"Schema Admins\", \"Group Policy Creator Owners\"} {\n\t\tevery m in input.ad.groups[g] {\n\t\t\t_outside_ok(m)\n\t\t}\n\t}"]],
                      [_GROUPS, "ad.forest_domains", _DESIG + ".same_org_forest_domains"],
                      lambda g: _add_member(g, "Domain Admins", _m("jsmith", "jsmith", "S-1-5-21-9-9-9-1001", dom="aofn21.example.org")),
                      "no member of Incoming Forest Trust Builders, Domain Admins, Enterprise Admins, Schema Admins or Group Policy Creator Owners "
                      "may come from a domain outside the forest unless that domain is maintained by the same organization"),
    "DS00.3230_AD": R([["count(input.ad.sites) > 1", "is_array(input.ad.site_links)", "count(input.ad.site_links) > 0",
                        "every l in input.ad.site_links {\n\t\t_site_link_ok(l)\n\t}"]],
                      ["ad.sites", "ad.site_links", "collection_status.sites"],
                      lambda g: setv(g, "ad.site_links.0.replication_frequency_minutes", 2880),
                      'every inter-site IP site link must replicate every 1440 minutes or less with a schedule allowing replication at least daily',
                      na=[["is_array(input.ad.sites)", 'input.collection_status.sites == "ok"', "count(input.ad.sites) == 1"]],
                      na_patch={"ad": {"sites": [{"name": "Default-First-Site-Name"}]}},
                      na_expect="only a single site exists"),
    "DS00.4140_AD": attest("cross_enclave_vpn_traffic_ids_visible", "AD traffic carried by VPN between enclaves is visible to a network or host IDS",
                           na=[["input.ad.designations.dcs_span_enclaves == false"], ["input.ad.designations.vpn_used_between_enclaves == false"]],
                           na_patch={"ad": {"designations": {"vpn_used_between_enclaves": False}}},
                           na_expect="domain controllers are not in multiple enclaves, or no VPN is used"),
    "DS00.6120_AD": attest("contingency_plan_includes_ad_hierarchy", "the disaster recovery plan documents the AD forest, tree and domain structure",
                           na=[['input.ad.designations.availability_categorization == "low"']],
                           na_patch={"ad": {"designations": {"availability_categorization": "low"}}},
                           na_expect="availability categorization of the domain is low"),
    "DS00.6140_AD": R([['input.ad.designations.availability_categorization in {"moderate", "high"}', "is_array(input.ad.domain_controllers)",
                        'input.collection_status.domain_controllers == "ok"', "count(input.ad.domain_controllers) > 1"]],
                      [_DESIG + ".availability_categorization", "ad.domain_controllers", "collection_status.domain_controllers"],
                      {"ad": {"domain_controllers": [{"name": "dc01", "is_read_only": False}]}},
                      "the domain must be supported by more than one domain controller",
                      na=[['input.ad.designations.availability_categorization == "low"']],
                      na_patch={"ad": {"designations": {"availability_categorization": "low"}}},
                      na_expect="availability categorization of the domain is low"),
    "DS00.7100_AD": attest("cpcon_trust_procedures_evaluated", "the IAM evaluated whether CPCON actions must disable manual trusts, and documented the procedure where needed",
                           na=[["is_array(input.ad.trusts)", 'input.collection_status.trusts == "ok"', "count(input.ad.trusts) == 0"]],
                           na_patch={"ad": {"trusts": []}},
                           na_expect="no manual AD trusts (external, forest or realm) are defined"),
    "AD.0205": R([['input.audit_policy["Kerberos Authentication Service"] == "Success and Failure"',
                   'input.audit_policy["Kerberos Service Ticket Operations"] == "Success and Failure"']],
                 ["audit_policy.Kerberos Authentication Service", "audit_policy.Kerberos Service Ticket Operations"],
                 {"audit_policy": {"Kerberos Service Ticket Operations": "Success"}},
                 '"Audit Kerberos Authentication Service" and "Audit Kerberos Service Ticket Operations" must be "Success and Failure"',
                 na=[["input.ad.host_is_domain_controller == false"]], na_patch={"ad": {"host_is_domain_controller": False}},
                 na_expect="the system is not a domain controller"),
}

DOMAIN_PROBES = [
    ("AD.0001", lambda g: U(_add_member(g, "Workstation Admins", _EA)), "Open"),
    ("AD.0001", lambda g: U(_add_member(g, "Member Server Admins", _EA)), "Open"),
    ("AD.0001", lambda g: U(setv(g, "ad.designations.workstation_admin_groups", ["Not Collected Group"])), "Open"),
    ("AD.0005", lambda g: U(mutate(g, "ad.groups.Domain Admins", lambda l: [dict(l[0], account_not_delegated="true")])), "Open"),
    ("AD.0008", U({"ad": {"computers_without_laps": [{"name": "OLD01", "enabled": False}]}}), "Not_a_Finding"),
    ("AD.0016", U({"ad": {"domain": {"domain_mode": "Windows2012R2Domain"}}, "attest": {"smartcard_nt_hash_rotated_60_days": True}}), "Not_a_Finding"),
    ("AD.0016", U({"ad": {"domain": {"domain_mode": "Windows2012R2Domain"}}}), "Open"),
    ("AD.0017", U({"ad": {"designations": {"availability_exclusion": ["breakglass", "da-admin"]}}}), "Open"),
    ("AD.0018", "json.remove(green_fixture, [\"collection_status/unconstrained_delegation\"])", "Open"),
    ("AD.0160", U({"ad": {"domain": {"domain_mode": "Windows2025Domain"}}}), "Not_a_Finding"),
    ("AD.0160", U({"ad": {"domain": {"domain_mode": "2016"}}}), "Open"),
    ("AD.0190", U({"ad": {"trusts": [{"name": "in.example.net", "trust_type": "External", "direction": "Inbound"}]}}), "Not_a_Finding"),
    ("AD.0190", U({"ad": {"trusts": [{"name": "ext.example.net", "trust_type": "External", "direction": "Outbound", "sid_filtering_enabled": False}]}}), "Open", "ext.example.net"),
    ("AD.0190", U({"ad": {"trusts": []}}), "Not_Applicable"),
    ("AD.0190", "json.remove(object.union(green_fixture, {\"ad\": {\"trusts\": []}}), [\"collection_status/trusts\"])", "Open"),
    ("AD.0190", "json.remove(object.union(green_fixture, {\"ad\": {\"trusts\": []}}), [\"collection_status/trusts\"])", "Open"),
    ("DS00.3230_AD", lambda g: U(setv(g, "ad.site_links.0.replication_frequency_minutes", "180")), "Not_a_Finding"),
    ("DS00.3230_AD", lambda g: U(setv(g, "ad.site_links.0.replication_frequency_minutes", 0)), "Open"),
    ("DS00.3230_AD", lambda g: U(setv(g, "ad.site_links.0.replication_available_daily", False)), "Open"),
    ("DS00.3230_AD", U({"ad": {"site_links": []}}), "Open"),
    ("DS00.6140_AD", U({"ad": {"designations": {"availability_categorization": "Moderate"}}}), "Open"),
]

# AD.0270 is Not Applicable when no domain controller is read-only: every is_read_only must be a boolean, so a
# badly typed flag leaves the rule Open instead of quietly requiring the attestation
DOMAIN["AD.0270"]["typed_items"] = [("ad.domain_controllers", "is_read_only")]


DOMAIN_PROBES += [
    # evidence that cannot be read
    ("AD.0001", P(("ad", "groups", "Enterprise Admins", 0, "sid"), None), "Open"),
    ("AD.0003", P(("ad", "groups", "Administrators", 0), "unreadable"), "Open"),
    ("AD.0220", P(("ad", "groups", "Pre-Windows 2000 Compatible Access", 0), "unreadable"), "Open"),
    ("AD.0190", P(("ad", "trusts", 0), "unreadable"), "Open"),
    ("DS00.6140_AD", P(("ad", "domain_controllers", 0), "unreadable"), "Open"),
    ("DS00.3230_AD", P(("ad", "sites"), "unreadable"), "Open"),
    ("DS00.3230_AD", P(("ad", "sites", 0), "unreadable"), "Open"),
]

PLATFORMS = {
    "active_directory_domain": {"pkg": "active_directory_domain", "dir": "active_directory_domain",
                                "platform": "Active Directory Domain", "domains": "[windows, identity]",
                                "rules": DOMAIN, "green": DOMAIN_GREEN, "contract": DOMAIN_CONTRACT,
                                "helpers": DOMAIN_HELPERS, "probes": DOMAIN_PROBES},
    "active_directory_forest": {"pkg": "active_directory_forest", "dir": "active_directory_forest",
                                "platform": "Active Directory Forest", "domains": "[windows, identity]",
                                "rules": FOREST, "green": FOREST_GREEN, "contract": FOREST_CONTRACT,
                                "helpers": FOREST_HELPERS, "probes": FOREST_PROBES},
}
