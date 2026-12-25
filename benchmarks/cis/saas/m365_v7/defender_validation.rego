# CIS Microsoft 365 Foundations Benchmark v7.0.0
# Section 2 -- Microsoft Defender
#
# NOTE ON PLACEMENT: SPF / DKIM / DMARC are section 2 controls in v7.0.0,
# not Exchange controls. The pre-v7 library evaluated them under its own
# "Exchange" module, which was one of the reasons its control numbers did
# not correspond to the benchmark.
#
# Input contract (from the aac.m365 collection):
#   input.exchange.verified_domains[] - {id, is_default, is_initial,
#                                        spf_present, dkim_present,
#                                        dmarc_present}
#
# The policy controls (Safe Links, Safe Attachments, anti-phishing,
# anti-spam, connection filtering) come from Exchange Online PowerShell
# via aac.m365.m365_defender_ps_facts. That REPLACES the Microsoft Secure
# Score wrapper the pre-v7 library used: Secure Score is Microsoft's own
# scoring model with its own control set, and an implementationStatus
# from it does not establish a CIS recommendation.
#
# NOT EVALUATED: 2.2.1, 2.4.3 and 2.4.5. CIS marks all three Manual with
# no PowerShell audit procedure; they are reported as unresolved by the
# attestation module.
#
# Input contract (aac.m365.m365_defender_ps_facts) -- see that module for
# the control-to-cmdlet mapping. input.defender.unavailable records any
# cmdlet the tenant does not expose (a tenant without Defender for Office
# 365 lacks the ATP cmdlets entirely), so those controls report as
# unevaluable rather than compliant.

# Fields added 2026-12-07, when every value was checked against the benchmark
# text. Each is read fail closed (absent or of the wrong type is evidence
# missing or a failure, never a pass):
#   input.exchange.verified_domains[].spf_record           the domain's SPF TXT record ("" = none)
#   input.exchange.verified_domains[].spf_redirect_record  the SPF record of the redirect= target,
#                                                          when spf_record uses redirect=
#   input.exchange.verified_domains[].dmarc_record         the TXT record at _dmarc.<domain>,
#                                                          CNAME followed ("" = none)
#   input.exchange.verified_domains[].dmarc_org_record     for a subdomain without a record of
#                                                          its own: the organizational domain's record
#   input.exchange.verified_domains[].is_parked            true for a domain that sends no mail
#   input.defender.safe_links_policies[]      Get-SafeLinksPolicy: EnableSafeLinksForEmail,
#       EnableSafeLinksForTeams, TrackClicks, AllowClickThrough, ScanUrls,
#       EnableForInternalSenders, DeliverMessageAfterScan, DisableUrlRewrite
#   input.defender.malware_filter_policies[]  Get-MalwareFilterPolicy: IsDefault,
#       InternalSenderAdminAddress
#   input.defender.malware_filter_rules[]     Get-MalwareFilterRule: {MalwareFilterPolicy, State}
#   input.defender.safe_attachment_policies[] Get-SafeAttachmentPolicy: Action, QuarantineTag
#   input.defender.atp_policy_for_o365        Get-AtpPolicyForO365: EnableSafeDocs, AllowSafeDocsOpen
#   input.defender.outbound_spam_policies[]   Get-HostedOutboundSpamFilterPolicy:
#       BccSuspiciousOutboundMail, BccSuspiciousOutboundAdditionalRecipients
#   input.defender.anti_phish_policies[]      Get-AntiPhishPolicy: IsDefault, PhishThresholdLevel,
#       EnableTargetedUserProtection, EnableOrganizationDomainsProtection,
#       EnableMailboxIntelligence, EnableMailboxIntelligenceProtection, EnableSpoofIntelligence,
#       TargetedUserProtectionAction, TargetedDomainProtectionAction,
#       MailboxIntelligenceProtectionAction, EnableFirstContactSafetyTips,
#       EnableSimilarUsersSafetyTips, EnableSimilarDomainsSafetyTips,
#       EnableUnusualCharactersSafetyTips, TargetedUsersToProtect, HonorDmarcPolicy
#   input.defender.anti_phish_rules[]         Get-AntiPhishRule: {AntiPhishPolicy, State,
#       SentToMemberOf, RecipientDomainIs}

# METADATA
# title: "CIS Microsoft 365 Foundations Benchmark v7.0.0"
# custom:
#   class: security
#   framework: cis_saas
#   source: cis
#   domains: [saas, m365]
#   coverage:
#     checks: 37
#     cited: 18
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.6.0
package cis_m365_v7.defender

import rego.v1

default compliant := false

# Every rule below compares a field only when the field has the type the rule
# expects, and iterates a list only when it is a list. A missing field or a
# wrong shape is never read as a pass and never as a failure: the control is
# left out of `decidable` and the evidence rules at the end of the file report
# it by id as evidence missing.

default facts_present := false

facts_present if {
	is_array(input.exchange.verified_domains)
}

# Which domains each control audits (the benchmark's own lists):
#   SPF (2.1.8), DKIM (2.1.9)  every accepted domain except the Microsoft-managed
#                              initial domain (is_initial) and the coexistence domain
#   DMARC (2.1.10)             every accepted domain except the coexistence domain;
#                              the initial domain IS included
# The coexistence domain is <tenant>.mail.onmicrosoft.com (or is_coexistence true).
# An absent is_initial reads as a customer domain.
#
# A domain whose DNS records could not be queried carries `dns_unavailable`. Its
# SPF/DKIM/DMARC state is unknown, NOT absent: those domains are reported as
# not evaluated (see the catch below).
_coexistence(d) if d.is_coexistence == true

_coexistence(d) if {
	is_string(d.id)
	endswith(lower(d.id), ".mail.onmicrosoft.com")
}

dmarc_domains contains d if {
	facts_present
	some d in input.exchange.verified_domains
	not _coexistence(d)
}

customer_domains contains d if {
	some d in dmarc_domains
	object.get(d, "is_initial", false) != true
}

_dns_known(d) if not d.dns_unavailable

_name(d) := object.get(d, "id", "(unnamed)")

_text(v) := lower(trim_space(v)) if is_string(v)

# CIS 2.1.8 -- an SPF record for every customer domain, and one that fails
# unauthorised senders: it starts v=spf1 and ends -all or ~all. A record that
# hands off with redirect= is judged on the record it redirects to. A parked
# domain (sends no mail) must end -all. A record ending ?all or +all, or with
# no "all" at all, authorises anyone.
violation contains msg if {
	some d in customer_domains
	_dns_known(d)
	d.spf_present == false
	msg := sprintf("CIS 2.1.8: no SPF record published for domain '%s' -- receivers cannot distinguish legitimate senders from spoofed mail", [_name(d)])
}

violation contains msg if {
	some d in customer_domains
	_dns_known(d)
	not d.spf_present == false
	_text(d.spf_record) == ""
	msg := sprintf("CIS 2.1.8: no SPF record published for domain '%s' -- receivers cannot distinguish legitimate senders from spoofed mail", [_name(d)])
}

_spf_redirects(rec) if regex.match(`(^|\s)redirect=`, rec)

# the record whose ending decides: the domain's own, or the redirect target's
_spf_deciding(d) := rec if {
	rec := _text(d.spf_record)
	not _spf_redirects(rec)
}

_spf_deciding(d) := target if {
	_spf_redirects(_text(d.spf_record))
	target := _text(d.spf_redirect_record)
}

_spf_endings(d) := {"-all"} if d.is_parked == true

_spf_endings(d) := {"-all", "~all"} if not d.is_parked == true

_spf_compliant(d) if {
	startswith(_text(d.spf_record), "v=spf1")
	rec := _spf_deciding(d)
	startswith(rec, "v=spf1")
	some ending in _spf_endings(d)
	endswith(rec, concat("", [" ", ending]))
}

violation contains msg if {
	some d in customer_domains
	_dns_known(d)
	not d.spf_present == false
	_text(d.spf_record) != ""
	is_string(_spf_deciding(d))
	not _spf_compliant(d)
	msg := sprintf("CIS 2.1.8: the SPF record of domain '%s' does not start v=spf1 and end with %s ('%s'), so it does not fail unauthorised senders", [_name(d), concat(" or ", sort(_spf_endings(d))), _spf_deciding(d)])
}

_spf_readable(d) if d.dns_unavailable

_spf_readable(d) if {
	_dns_known(d)
	d.spf_present == false
}

_spf_readable(d) if {
	_dns_known(d)
	not d.spf_present == false
	is_string(d.spf_record)
	is_string(_spf_deciding(d))
}

# CIS 2.1.9 -- DKIM enabled for all customer Exchange Online domains. A
# published selector CNAME is necessary but does not show that Exchange Online
# signs the domain's mail, so the signing configuration is read as well:
# input.defender.dkim_signing_configs[] (Get-DkimSigningConfig: Domain or Name,
# Enabled, Status). A customer domain without a signing configuration, or with
# one that is disabled, or whose Status is not "Valid", fails; without the
# signing configurations, or without their Status, the control is evidence
# missing.
# https://learn.microsoft.com/en-us/powershell/module/exchange/get-dkimsigningconfig
# https://learn.microsoft.com/en-us/powershell/module/exchange/set-dkimsigningconfig
violation contains msg if {
	some d in customer_domains
	_dns_known(d)
	d.dkim_present == false
	msg := sprintf("CIS 2.1.9: DKIM not enabled for domain '%s' -- no DKIM selector record is published, so outbound mail carries no verifiable origin signature", [object.get(d, "id", "(unnamed)")])
}

_dkim_domain(c) := lower(c.Domain) if is_string(c.Domain)

_dkim_domain(c) := lower(c.Name) if {
	not is_string(object.get(c, "Domain", null))
	is_string(c.Name)
}

_dkim_configs(name) := [c |
	some c in _list("dkim_signing_configs")
	_dkim_domain(c) == lower(name)
]

violation contains msg if {
	some d in customer_domains
	is_string(d.id)
	is_array(_list("dkim_signing_configs"))
	count(_dkim_configs(d.id)) == 0
	msg := sprintf("CIS 2.1.9: DKIM not enabled for domain '%s' -- no DKIM signing configuration exists for it, so Exchange Online does not sign its mail", [object.get(d, "id", "(unnamed)")])
}

violation contains msg if {
	some d in customer_domains
	is_string(d.id)
	some c in _dkim_configs(d.id)
	c.Enabled == false
	msg := sprintf("CIS 2.1.9: DKIM not enabled for domain '%s' -- its DKIM signing configuration is disabled", [object.get(d, "id", "(unnamed)")])
}

violation contains msg if {
	some d in customer_domains
	is_string(d.id)
	some c in _dkim_configs(d.id)
	c.Enabled == true
	is_string(c.Status)
	c.Status != "Valid"
	msg := sprintf("CIS 2.1.9: DKIM signing for domain '%s' is enabled but its status is '%s', not Valid, so mail is not signed", [object.get(d, "id", "(unnamed)"), c.Status])
}

# CIS 2.1.10 -- a DMARC record for every domain (the initial domain included)
# that enforces: v=DMARC1, policy quarantine or reject, applied to all mail
# (pct 100 or no pct tag), with aggregate (rua) and failure (ruf) reporting
# addresses. A subdomain with no valid record of its own falls back to the
# organizational domain's record, where sp= (or, without it, p=) is the policy.
# A parked domain needs only v=DMARC1 with p=reject. p=none, the monitoring
# setting, enforces nothing.
violation contains msg if {
	some d in dmarc_domains
	_dns_known(d)
	d.dmarc_present == false
	msg := sprintf("CIS 2.1.10: no DMARC record published for domain '%s' -- SPF and DKIM failures have no enforcement disposition", [_name(d)])
}

# the value of the first `tag` in a DMARC record
_dmarc_tag(rec, tag) := vals[0] if {
	vals := [value |
		some part in split(rec, ";")
		at := indexof(part, "=")
		at > 0
		lower(trim_space(substring(part, 0, at))) == tag
		value := lower(trim_space(substring(part, at + 1, -1)))
	]
	count(vals) > 0
}

_dmarc_valid(rec) if {
	is_string(rec)
	_dmarc_tag(rec, "v") == "dmarc1"
	is_string(_dmarc_tag(rec, "p"))
}

# [record, policy] in force for the domain
_dmarc_in_force(d) := [d.dmarc_record, _dmarc_tag(d.dmarc_record, "p")] if _dmarc_valid(d.dmarc_record)

_dmarc_in_force(d) := [d.dmarc_org_record, _dmarc_tag(d.dmarc_org_record, "sp")] if {
	not _dmarc_valid(d.dmarc_record)
	_dmarc_valid(d.dmarc_org_record)
	is_string(_dmarc_tag(d.dmarc_org_record, "sp"))
}

_dmarc_in_force(d) := [d.dmarc_org_record, _dmarc_tag(d.dmarc_org_record, "p")] if {
	not _dmarc_valid(d.dmarc_record)
	_dmarc_valid(d.dmarc_org_record)
	not _dmarc_tag(d.dmarc_org_record, "sp")
}

_dmarc_all_mail(rec) if not _dmarc_tag(rec, "pct")

_dmarc_all_mail(rec) if _dmarc_tag(rec, "pct") == "100"

_dmarc_reports(rec, tag) if startswith(_dmarc_tag(rec, tag), "mailto:")

_dmarc_compliant(d) if {
	d.is_parked == true
	_dmarc_in_force(d)[1] == "reject"
}

_dmarc_compliant(d) if {
	not d.is_parked == true
	[rec, policy] := _dmarc_in_force(d)
	policy in {"quarantine", "reject"}
	_dmarc_all_mail(rec)
	_dmarc_reports(rec, "rua")
	_dmarc_reports(rec, "ruf")
}

violation contains msg if {
	some d in dmarc_domains
	_dns_known(d)
	not d.dmarc_present == false
	is_string(d.dmarc_record)
	not _dmarc_in_force(d)
	msg := sprintf("CIS 2.1.10: no valid DMARC record (v=DMARC1 with a p= policy) is published for domain '%s' or inherited from its organizational domain", [_name(d)])
}

violation contains msg if {
	some d in dmarc_domains
	_dns_known(d)
	not d.dmarc_present == false
	is_string(d.dmarc_record)
	[rec, policy] := _dmarc_in_force(d)
	not _dmarc_compliant(d)
	msg := sprintf("CIS 2.1.10: the DMARC record in force for domain '%s' does not enforce -- policy '%s'; quarantine or reject for all mail (pct 100) with rua and ruf reporting addresses is expected ('%s')", [_name(d), policy, rec])
}

_dmarc_readable(d) if d.dns_unavailable

_dmarc_readable(d) if {
	_dns_known(d)
	d.dmarc_present == false
}

_dmarc_readable(d) if {
	_dns_known(d)
	not d.dmarc_present == false
	is_string(d.dmarc_record)
	_org_record_readable(object.get(d, "dmarc_org_record", null))
}

_org_record_readable(v) if v == null

_org_record_readable(v) if is_string(v)

# Customer domain whose DNS records could not be queried -- not a pass, not a
# definite violation; SPF/DKIM/DMARC could not be evaluated for it.
violation contains msg if {
	some d in customer_domains
	d.dns_unavailable
	some pair in [["2.1.8", "SPF"], ["2.1.9", "DKIM"]]
	[id, record] := pair
	msg := sprintf("CIS %s: evidence missing -- the %s record of domain '%s' could not be evaluated: %v (this is not a pass)", [id, record, object.get(d, "id", "(unnamed)"), d.dns_unavailable])
}

violation contains msg if {
	some d in dmarc_domains
	d.dns_unavailable
	some pair in [["2.1.10", "DMARC"]]
	[id, record] := pair
	msg := sprintf("CIS %s: evidence missing -- the %s record of domain '%s' could not be evaluated: %v (this is not a pass)", [id, record, object.get(d, "id", "(unnamed)"), d.dns_unavailable])
}

# ── Defender policy controls (Exchange Online PowerShell) ─────────────

default defender_unavailable := {}

defender_unavailable := input.defender.unavailable if is_object(input.defender.unavailable)

# The collector always sends this map ({} when everything was read). Sent as anything else, it may have named any fact, so
# every fact it can name is taken as not collected.
defender_unavailable := {key: sprintf("the list of facts that could not be collected is not an object (got %s)", [type_name(input.defender.unavailable)]) | some key in object.keys(FACT_CONTROLS)} if {
	not is_object(input.defender.unavailable)
}

default defender_collected := false

defender_collected if {
	input.defender.collected == true
}

policy_available(key) if {
	defender_collected
	not defender_unavailable[key]
}

# a collected list; undefined when the fact is unavailable or is not a list (a
# list sent as an object must not be iterated: its values are not policies)
_list(key) := input.defender[key] if {
	policy_available(key)
	is_array(input.defender[key])
}

# a collected single object
_object(key) := input.defender[key] if {
	policy_available(key)
	is_object(input.defender[key])
}

# every key of `required` has the stated value in `p`
_matches(p, required) if {
	every field, value in required {
		p[field] == value
	}
}

# every key of `required` is a boolean in `p`
_carries(p, required) if {
	every field, _ in required {
		is_boolean(p[field])
	}
}

# a boolean in `p` has the value `required` rules out: the policy cannot meet
# the control whatever its other settings are
_ruled_out(p, required) if {
	some field, value in required
	is_boolean(p[field])
	p[field] != value
}

# a list property: a list; null is an empty one. Absent is not read.
_items(p, field) := p[field] if is_array(p[field])

_items(p, field) := [] if object.get(p, field, false) == null

# an address property: one string, a list of strings, or null
_addresses(v) := [a | some a in v; is_string(a); trim_space(a) != ""] if is_array(v)

_addresses(v) := [v] if {
	is_string(v)
	trim_space(v) != ""
}

_addresses(v) := [] if {
	is_string(v)
	trim_space(v) == ""
}

_addresses(v) := [] if v == null

_policy_name(p) := p.Name if is_string(p.Name)

_policy_name(p) := p.Identity if {
	not is_string(object.get(p, "Name", null))
	is_string(p.Identity)
}

# CIS 2.1.1 -- Safe Links: at least one policy with every one of these settings
# (email, Teams and Office apps on, clicks tracked, no click-through, real-time
# scanning, internal senders covered, delivery after the scan, URLs rewritten).
SAFE_LINKS_REQUIRED := {
	"EnableSafeLinksForEmail": true,
	"EnableSafeLinksForTeams": true,
	"EnableSafeLinksForOffice": true,
	"TrackClicks": true,
	"AllowClickThrough": false,
	"ScanUrls": true,
	"EnableForInternalSenders": true,
	"DeliverMessageAfterScan": true,
	"DisableUrlRewrite": false,
}

_safe_links_met if {
	some p in _list("safe_links_policies")
	_matches(p, SAFE_LINKS_REQUIRED)
}

_safe_links_all_readable if {
	every p in _list("safe_links_policies") {
		_safe_links_readable(p)
	}
}

_safe_links_readable(p) if _carries(p, SAFE_LINKS_REQUIRED)

_safe_links_readable(p) if _ruled_out(p, SAFE_LINKS_REQUIRED)

violation contains msg if {
	_safe_links_all_readable
	not _safe_links_met
	msg := "CIS 2.1.1: no Safe Links policy has every required protection on (email, Teams and Office applications, click tracking, no click-through, real-time URL scanning, internal senders, delivery after scanning, URL rewriting)"
}

# CIS 2.1.2 -- Common Attachment Types Filter: on, and on the default policy
# still blocking Microsoft's default file types. The list is Microsoft's:
# https://learn.microsoft.com/en-us/defender-office-365/anti-malware-protection-about
DEFAULT_FILE_TYPES := {
	"ace", "ani", "apk", "app", "appx", "arj", "bat", "cab", "cmd", "com", "deb", "dex", "dll", "docm",
	"elf", "exe", "hta", "img", "iso", "jar", "jnlp", "kext", "lha", "lib", "library", "lnk", "lzh",
	"macho", "msc", "msi", "msix", "msp", "mst", "pif", "ppa", "ppam", "reg", "rev", "scf", "scr",
	"sct", "sys", "uif", "vb", "vbe", "vbs", "vxd", "wsc", "wsf", "wsh", "xll", "xz", "z",
}

_is_default_malware_policy(p) if p.IsDefault == true

_is_default_malware_policy(p) if p.Identity == "Default"

_is_default_malware_policy(p) if p.Name == "Default"

_default_malware_policies := [p | some p in _list("malware_filter_policies"); _is_default_malware_policy(p)]

violation contains msg if {
	some p in _list("malware_filter_policies")
	p.EnableFileFilter == false
	msg := sprintf("CIS 2.1.2: malware filter policy '%s' has the common attachment types filter disabled, so executable attachment types are not blocked by type", [object.get(p, "Identity", "(unnamed)")])
}

violation contains msg if {
	some p in _default_malware_policies
	listed := _file_types(p)
	types := {lower(t) | some t in listed; is_string(t)}
	missing := DEFAULT_FILE_TYPES - types
	count(missing) > 0
	msg := sprintf("CIS 2.1.2: the default malware filter policy '%s' no longer blocks %d of the default file types (%s)", [object.get(p, "Identity", "(unnamed)"), count(missing), concat(", ", sort(missing))])
}

# CIS 2.1.3 -- notify an administrator of malware from internal senders: the
# notification on, with an address to send it to.
violation contains msg if {
	some p in _list("malware_filter_policies")
	p.EnableInternalSenderAdminNotifications == false
	msg := sprintf("CIS 2.1.3: malware filter policy '%s' does not send notifications for internal users sending malware, so a compromised internal mailbox goes unnoticed", [object.get(p, "Identity", "(unnamed)")])
}

violation contains msg if {
	some p in _list("malware_filter_policies")
	p.EnableInternalSenderAdminNotifications == true
	count(_addresses(object.get(p, "InternalSenderAdminAddress", false))) == 0
	msg := sprintf("CIS 2.1.3: malware filter policy '%s' has notifications for internal users sending malware on but names no administrator address to notify", [object.get(p, "Identity", "(unnamed)")])
}

# CIS 2.1.4 -- Safe Attachments: enabled, blocking, quarantined for administrators
# only. Which policy has the highest priority is not something the policy list
# states, so every policy is held to it.
violation contains msg if {
	count(_list("safe_attachment_policies")) == 0
	msg := "CIS 2.1.4: no Safe Attachments policy is enabled, so attachments are not detonated before delivery"
}

violation contains msg if {
	some p in _list("safe_attachment_policies")
	p.Enable == false
	msg := sprintf("CIS 2.1.4: Safe Attachments policy '%s' exists but is not enabled", [object.get(p, "Name", "(unnamed)")])
}

SAFE_ATTACHMENT_VALUES := {"Action": "Block", "QuarantineTag": "AdminOnlyAccessPolicy"}

violation contains msg if {
	some p in _list("safe_attachment_policies")
	some field, expected in SAFE_ATTACHMENT_VALUES
	is_string(p[field])
	p[field] != expected
	msg := sprintf("CIS 2.1.4: Safe Attachments policy '%s' has %s '%s' rather than '%s'", [object.get(p, "Name", "(unnamed)"), field, p[field], expected])
}

# CIS 2.1.5 -- Safe Attachments for SharePoint, OneDrive and Teams, with Safe
# Documents on and no click-through from Protected View.
ATP_O365_REQUIRED := {"EnableATPForSPOTeamsODB": true, "EnableSafeDocs": true, "AllowSafeDocsOpen": false}

ATP_O365_SUBJECTS := {
	"EnableATPForSPOTeamsODB": "Safe Attachments for SharePoint, OneDrive and Microsoft Teams is not enabled, so files stored there are not detonated",
	"EnableSafeDocs": "Safe Documents for Office clients is not enabled",
	"AllowSafeDocsOpen": "users may click through Protected View for a file Safe Documents found malicious",
}

violation contains msg if {
	some field, expected in ATP_O365_REQUIRED
	is_boolean(_object("atp_policy_for_o365")[field])
	_object("atp_policy_for_o365")[field] != expected
	msg := sprintf("CIS 2.1.5: Safe Attachments for SharePoint, OneDrive and Teams -- %s (%s is %v)", [ATP_O365_SUBJECTS[field], field, _object("atp_policy_for_o365")[field]])
}

# CIS 2.1.6 -- outbound spam policies copy suspicious mail to, and notify,
# someone: both switches on, each with a recipient.
SPAM_NOTIFICATIONS := {
	"NotifyOutboundSpam": "NotifyOutboundSpamRecipients",
	"BccSuspiciousOutboundMail": "BccSuspiciousOutboundAdditionalRecipients",
}

violation contains msg if {
	some p in _list("outbound_spam_policies")
	some switch, _ in SPAM_NOTIFICATIONS
	p[switch] == false
	msg := sprintf("CIS 2.1.6: Exchange Online spam policy '%s' is not set to notify administrators of outbound spam -- %s is False", [object.get(p, "Name", "(unnamed)"), switch])
}

violation contains msg if {
	some p in _list("outbound_spam_policies")
	some switch, recipients in SPAM_NOTIFICATIONS
	p[switch] == true
	count(_addresses(object.get(p, recipients, false))) == 0
	msg := sprintf("CIS 2.1.6: Exchange Online spam policy '%s' has %s on but %s names nobody", [object.get(p, "Name", "(unnamed)"), switch, recipients])
}

# CIS 2.1.7 -- an anti-phishing policy that is on, configured as the benchmark
# lists, and in force. Configured: phishing threshold 3 or higher, user and
# domain impersonation protection, mailbox and spoof intelligence, the three
# impersonation actions set to Quarantine, the four safety tips, DMARC policy
# honoured, and at least one user named for impersonation protection. In force:
# it is the default policy (which applies to every recipient), or an enabled
# anti-phishing rule applies it to named groups or domains. Whether those cover
# the majority of the organisation is the auditor's call and is not read.
MIN_PHISH_THRESHOLD_LEVEL := 3

ANTI_PHISH_REQUIRED := {
	"Enabled": true,
	"EnableTargetedUserProtection": true,
	"EnableOrganizationDomainsProtection": true,
	"EnableMailboxIntelligence": true,
	"EnableMailboxIntelligenceProtection": true,
	"EnableSpoofIntelligence": true,
	"EnableFirstContactSafetyTips": true,
	"EnableSimilarUsersSafetyTips": true,
	"EnableSimilarDomainsSafetyTips": true,
	"EnableUnusualCharactersSafetyTips": true,
	"HonorDmarcPolicy": true,
}

ANTI_PHISH_ACTIONS := ["TargetedUserProtectionAction", "TargetedDomainProtectionAction", "MailboxIntelligenceProtectionAction"]

_anti_phish_configured(p) if {
	_matches(p, ANTI_PHISH_REQUIRED)
	is_number(p.PhishThresholdLevel)
	p.PhishThresholdLevel >= MIN_PHISH_THRESHOLD_LEVEL
	every action in ANTI_PHISH_ACTIONS {
		p[action] == "Quarantine"
	}
	count(_addresses(_items(p, "TargetedUsersToProtect"))) > 0
}

_anti_phish_readable(p) if _ruled_out(p, ANTI_PHISH_REQUIRED)

_anti_phish_readable(p) if {
	_carries(p, ANTI_PHISH_REQUIRED)
	is_number(p.PhishThresholdLevel)
	every action in ANTI_PHISH_ACTIONS {
		is_string(p[action])
	}
	is_array(_items(p, "TargetedUsersToProtect"))
	_all_named(_items(p, "TargetedUsersToProtect"))
}

# every entry of a list of users, roles or addresses names one: null, {} and "" name nobody, and would otherwise
# count as a protected user or a notification recipient
_all_named(v) if {
	is_array(v)
	every x in v {
		is_string(x)
		trim_space(x) != ""
	}
}

_all_named(v) if {
	is_string(v)
	trim_space(v) != ""
}

_anti_phish_applied(p) if p.IsDefault == true

_anti_phish_applied(p) if {
	some r in _list("anti_phish_rules")
	r.AntiPhishPolicy == _policy_name(p)
	r.State == "Enabled"
	some field in ["SentToMemberOf", "RecipientDomainIs"]
	_populated(r[field])
}

_anti_phish_met if {
	some p in _list("anti_phish_policies")
	_anti_phish_configured(p)
	_anti_phish_applied(p)
}

_anti_phish_all_readable if {
	every p in _list("anti_phish_policies") {
		_anti_phish_readable(p)
	}
}

# whether each configured policy is in force can be told: it is the default, or
# the rules were collected
_anti_phish_application_readable if {
	every p in _list("anti_phish_policies") {
		_application_readable(p)
	}
}

_application_readable(p) if not _anti_phish_configured(p)

_application_readable(p) if p.IsDefault == true

_application_readable(p) if {
	is_boolean(p.IsDefault)
	is_string(_policy_name(p))
	every r in _list("anti_phish_rules") {
		is_string(r.AntiPhishPolicy)
		is_string(r.State)
	}
}

violation contains msg if {
	_anti_phish_all_readable
	_anti_phish_application_readable
	not _anti_phish_met
	msg := sprintf("CIS 2.1.7: no anti-phishing policy is on, in force and configured as required (phishing threshold %d or higher, user and domain impersonation protection with protected users named, mailbox and spoof intelligence, impersonation actions set to Quarantine, safety tips, DMARC policy honoured)", [MIN_PHISH_THRESHOLD_LEVEL])
}

# CIS 2.1.11 -- comprehensive attachment filtering: one malware filter policy
# that lists MORE than 120 file types, has the filter on and is in force (the
# default policy, or one applied by an enabled malware filter rule). The
# Exchange property is FileTypes (Set-MalwareFilterPolicy -FileTypes <String[]>);
# FileTypeFilter, the name this module used to read, is accepted only as a
# fallback when FileTypes is absent.
# https://learn.microsoft.com/en-us/powershell/module/exchange/set-malwarefilterpolicy
#
# NOT CHECKED: the benchmark also compares the policy's list with its own
# reference list of extensions and passes a policy missing fewer than a tenth
# of them. That reference list is not reproduced in this library, so the
# membership test is not made: a policy passes here on the size of its list.
MIN_COMPREHENSIVE_FILE_TYPES := 120

_file_types(p) := p.FileTypes if is_array(p.FileTypes)

_file_types(p) := p.FileTypeFilter if {
	not "FileTypes" in object.keys(p)
	is_array(p.FileTypeFilter)
}

_lists_comprehensively(p) if {
	p.EnableFileFilter == true
	count(_file_types(p)) > MIN_COMPREHENSIVE_FILE_TYPES
}

_malware_policy_applied(p) if _is_default_malware_policy(p)

_malware_policy_applied(p) if {
	some r in _list("malware_filter_rules")
	r.MalwareFilterPolicy in {object.get(p, "Identity", null), object.get(p, "Name", null)}
	is_string(r.MalwareFilterPolicy)
	r.State == "Enabled"
}

_comprehensive_filter_met if {
	some p in _list("malware_filter_policies")
	_lists_comprehensively(p)
	_malware_policy_applied(p)
}

_malware_policies_readable if {
	every p in _list("malware_filter_policies") {
		is_boolean(p.EnableFileFilter)
		is_array(_file_types(p))
	}
}

# a comprehensive list on a policy that is not the default: the rules decide
_malware_application_readable if {
	every p in _list("malware_filter_policies") {
		_malware_rule_readable(p)
	}
}

_malware_rule_readable(p) if not _lists_comprehensively(p)

_malware_rule_readable(p) if _is_default_malware_policy(p)

_malware_rule_readable(_) if {
	every r in _list("malware_filter_rules") {
		is_string(r.MalwareFilterPolicy)
		is_string(r.State)
	}
}

violation contains msg if {
	_malware_policies_readable
	_malware_application_readable
	not _comprehensive_filter_met
	msg := sprintf("CIS 2.1.11: no malware filter policy that is in force has the attachment filter on with more than %d file types listed, so comprehensive attachment filtering is not applied", [MIN_COMPREHENSIVE_FILE_TYPES])
}

# CIS 2.1.12 / 2.1.13 -- connection filter.
violation contains msg if {
	some p in _list("connection_filter_policies")
	is_array(p.IPAllowList)
	count(p.IPAllowList) > 0
	msg := sprintf("CIS 2.1.12: connection filter policy '%s' uses an IP allow list, which bypasses spam and phishing evaluation for those senders", [object.get(p, "Name", "(unnamed)")])
}

violation contains msg if {
	some p in _list("connection_filter_policies")
	p.EnableSafeList == true
	msg := sprintf("CIS 2.1.13: connection filter policy '%s' has the safe list on, which trusts a third-party sender list wholesale", [object.get(p, "Name", "(unnamed)")])
}

# CIS 2.1.14 -- inbound anti-spam allow lists.
violation contains msg if {
	some p in _list("content_filter_policies")
	is_array(p.AllowedSenderDomains)
	count(p.AllowedSenderDomains) > 0
	msg := sprintf("CIS 2.1.14: inbound anti-spam policy '%s' contains allowed sender domains; a spoofed sender in an allowed domain is delivered unfiltered", [object.get(p, "Name", "(unnamed)")])
}

# CIS 2.1.15 -- outbound spam message limits. Each limit must be set (0 means
# no limit of the policy's own) and no higher than the value below, the
# over-limit action must block the user, and a recipient must be notified.
OUTBOUND_LIMITS := {
	"RecipientLimitExternalPerHour": 500,
	"RecipientLimitInternalPerHour": 1000,
	"RecipientLimitPerDay": 1000,
}

violation contains msg if {
	some p in _list("outbound_spam_policies")
	some field, limit in OUTBOUND_LIMITS
	v := p[field]
	is_number(v)
	_over_limit(v, limit)
	msg := sprintf("CIS 2.1.15: outbound spam policy '%s' sets %s to %v; a limit above 0 and no higher than %d is expected, so a compromised mailbox is not throttled", [object.get(p, "Name", "(unnamed)"), field, v, limit])
}

# 0 is the service default (no limit of the policy's own); below 0 is not a limit
_over_limit(v, _) if v <= 0

_over_limit(v, limit) if v > limit

violation contains msg if {
	some p in _list("outbound_spam_policies")
	is_string(p.ActionWhenThresholdReached)
	p.ActionWhenThresholdReached != "BlockUser"
	msg := sprintf("CIS 2.1.15: outbound spam policy '%s' takes the action '%s' when a message limit is reached, so the sender is not restricted from sending mail", [object.get(p, "Name", "(unnamed)"), p.ActionWhenThresholdReached])
}

violation contains msg if {
	some p in _list("outbound_spam_policies")
	is_array(p.NotifyOutboundSpamRecipients)
	count(p.NotifyOutboundSpamRecipients) == 0
	msg := sprintf("CIS 2.1.15: outbound spam policy '%s' notifies nobody when a sender exceeds the message limits", [object.get(p, "Name", "(unnamed)")])
}

# CIS 2.4.2 -- strict protection for priority accounts. The Strict preset
# security policy is applied by two rules, one in EOP (Get-EOPProtectionPolicyRule)
# and one in Defender for Office 365 (Get-ATPProtectionPolicyRule), both named
# "Strict Preset Security Policy". Each must exist, be in State Enabled and
# name its recipients (SentTo, SentToMemberOf or RecipientDomainIs).
# https://learn.microsoft.com/en-us/powershell/module/exchange/get-eopprotectionpolicyrule
STRICT_PRESET := "Strict Preset Security Policy"

STRICT_RULE_FACTS := {
	"eop_protection_rules": "EOP",
	"atp_protection_rules": "Defender for Office 365",
}

RECIPIENT_FIELDS := ["SentTo", "SentToMemberOf", "RecipientDomainIs"]

_rule_name(r) := r.Name if is_string(r.Name)

_rule_name(r) := r.Identity if {
	not is_string(object.get(r, "Name", null))
	is_string(r.Identity)
}

_strict_rules(key) := [r |
	some r in _list(key)
	_rule_name(r) == STRICT_PRESET
]

# a recipient condition is set: a non-empty list or string (null = not set)
_names_recipients(r) if {
	some f in RECIPIENT_FIELDS
	_populated(r[f])
}

_populated(v) if {
	is_array(v)
	count(v) > 0
}

_populated(v) if {
	is_string(v)
	trim_space(v) != ""
}

_recipients_readable(r) if {
	every f in RECIPIENT_FIELDS {
		_recipient_field_readable(object.get(r, f, false))
	}
}

_recipient_field_readable(v) if v == null

_recipient_field_readable(v) if is_array(v)

_recipient_field_readable(v) if is_string(v)

violation contains msg if {
	some key, label in STRICT_RULE_FACTS
	every r in _list(key) {
		is_string(_rule_name(r))
	}
	count(_strict_rules(key)) == 0
	msg := sprintf("CIS 2.4.2: no %s rule for the Strict preset security policy exists, so priority accounts do not have strict protection applied", [label])
}

violation contains msg if {
	some key, label in STRICT_RULE_FACTS
	some r in _strict_rules(key)
	is_string(r.State)
	r.State != "Enabled"
	msg := sprintf("CIS 2.4.2: the %s rule of the Strict preset security policy is '%s', so strict protection is not applied", [label, r.State])
}

violation contains msg if {
	some key, label in STRICT_RULE_FACTS
	some r in _strict_rules(key)
	_recipients_readable(r)
	not _names_recipients(r)
	msg := sprintf("CIS 2.4.2: the %s rule of the Strict preset security policy names no recipients (SentTo, SentToMemberOf, RecipientDomainIs), so no priority account receives strict protection", [label])
}

# CIS 2.4.4 -- zero-hour auto purge for Teams.
violation contains msg if {
	_object("teams_protection_policy").ZapEnabled == false
	msg := "CIS 2.4.4: zero-hour auto purge for Microsoft Teams is off, so malicious messages already delivered to Teams are not retracted"
}

# ── CIS 2.4.1 -- priority account protection ──────────────────────────
# The only compound control in this section. CIS requires all three:
#
#   EnablePriorityAccountProtection is true                (Exchange)
#   a passing alert policy with ThreatType Phish           (Purview)
#   a passing alert policy with ThreatType Malware         (Purview)
#
# "Passing" is CIS's own list: severity High, inbound mail direction,
# tagged to priority accounts, notification enabled with a recipient, and
# not disabled. A tenant with the toggle on and no alerts configured is
# not compliant -- the toggle alone tags accounts, it does not watch them.
# RecipientTags, Filter and NotifyUser may arrive as a list or as a single
# string; both are read.

violation contains msg if {
	_object("email_tenant_settings").EnablePriorityAccountProtection == false
	msg := "CIS 2.4.1: priority account protection is not enabled for the tenant, so accounts tagged as priority receive no differentiated protection"
}

_texts(v) := [v] if is_string(v)

_texts(v) := [s | some s in v; is_string(s)] if is_array(v)

_has_text(v, s) if {
	some t in _texts(v)
	contains(t, s)
}

passing_alert(threat) if {
	some a in _list("priority_account_alerts")
	a.ThreatType == threat
	a.Severity == "High"
	a.Disabled == false
	a.NotificationEnabled == true
	count(_addresses(a.NotifyUser)) > 0
	_has_text(a.RecipientTags, "Priority account")
	_has_text(a.Filter, "Inbound")
}

# every field the passing test reads has a type it can read
_alert_readable(a) if {
	is_string(a.ThreatType)
	is_string(a.Severity)
	is_boolean(a.Disabled)
	is_boolean(a.NotificationEnabled)
	_all_named(a.NotifyUser)
	_texts(a.RecipientTags)
	_texts(a.Filter)
}

_alerts_readable if {
	every a in _list("priority_account_alerts") {
		_alert_readable(a)
	}
}

ALERT_THREATS := {
	"Phish": "phishing email detected at delivery",
	"Malware": "detected malware in email",
}

violation contains msg if {
	some threat, subject in ALERT_THREATS
	_alerts_readable
	not passing_alert(threat)
	msg := sprintf("CIS 2.4.1: no alert policy monitors priority accounts for %s -- a high-severity, inbound, priority-tagged alert with a notification recipient is required", [subject])
}

# ── Per-control results ──────────────────────────────────────────────
# `decidable` holds the controls of this section whose facts were all
# collected; CONTROL_EVIDENCE names the input paths each one reads ("[]"
# = every element of a list). A control that is not decidable is reported
# by id as evidence missing (rules at the end of the file) and the main
# report marks it "evidence_missing": an absent fact must never read as a
# pass. Each gate restates the condition of its rule above; change them
# together.
CONTROL_EVIDENCE := {
	"2.1.1": [concat("", ["defender.safe_links_policies[].", f]) | some f in sort(object.keys(SAFE_LINKS_REQUIRED))],
	"2.1.2": ["defender.malware_filter_policies[].EnableFileFilter", "defender.malware_filter_policies[].FileTypes", "defender.malware_filter_policies[].IsDefault"],
	"2.1.3": ["defender.malware_filter_policies[].EnableInternalSenderAdminNotifications", "defender.malware_filter_policies[].InternalSenderAdminAddress"],
	"2.1.4": ["defender.safe_attachment_policies[].Action", "defender.safe_attachment_policies[].Enable", "defender.safe_attachment_policies[].QuarantineTag"],
	"2.1.5": [concat("", ["defender.atp_policy_for_o365.", f]) | some f in sort(object.keys(ATP_O365_REQUIRED))],
	"2.1.6": ["defender.outbound_spam_policies[].BccSuspiciousOutboundAdditionalRecipients", "defender.outbound_spam_policies[].BccSuspiciousOutboundMail", "defender.outbound_spam_policies[].NotifyOutboundSpam", "defender.outbound_spam_policies[].NotifyOutboundSpamRecipients"],
	"2.1.7": array.concat(
		["defender.anti_phish_policies[].IsDefault", "defender.anti_phish_policies[].PhishThresholdLevel", "defender.anti_phish_policies[].TargetedUsersToProtect", "defender.anti_phish_rules[].AntiPhishPolicy", "defender.anti_phish_rules[].State"],
		[concat("", ["defender.anti_phish_policies[].", f]) | some f in array.concat(ANTI_PHISH_ACTIONS, sort(object.keys(ANTI_PHISH_REQUIRED)))],
	),
	"2.1.8": ["exchange.verified_domains[].dns_unavailable", "exchange.verified_domains[].is_initial", "exchange.verified_domains[].spf_present", "exchange.verified_domains[].spf_record", "exchange.verified_domains[].spf_redirect_record"],
	"2.1.9": ["defender.dkim_signing_configs[].Domain", "defender.dkim_signing_configs[].Enabled", "defender.dkim_signing_configs[].Status", "exchange.verified_domains[].dkim_present", "exchange.verified_domains[].dns_unavailable", "exchange.verified_domains[].is_initial"],
	"2.1.10": ["exchange.verified_domains[].dmarc_org_record", "exchange.verified_domains[].dmarc_present", "exchange.verified_domains[].dmarc_record", "exchange.verified_domains[].dns_unavailable"],
	"2.1.11": ["defender.malware_filter_policies[].EnableFileFilter", "defender.malware_filter_policies[].FileTypes", "defender.malware_filter_rules[].MalwareFilterPolicy", "defender.malware_filter_rules[].State"],
	"2.1.12": ["defender.connection_filter_policies[].IPAllowList"],
	"2.1.13": ["defender.connection_filter_policies[].EnableSafeList"],
	"2.1.14": ["defender.content_filter_policies[].AllowedSenderDomains"],
	"2.1.15": ["defender.outbound_spam_policies[].ActionWhenThresholdReached", "defender.outbound_spam_policies[].NotifyOutboundSpamRecipients", "defender.outbound_spam_policies[].RecipientLimitExternalPerHour", "defender.outbound_spam_policies[].RecipientLimitInternalPerHour", "defender.outbound_spam_policies[].RecipientLimitPerDay"],
	"2.4.1": ["defender.email_tenant_settings.EnablePriorityAccountProtection", "defender.priority_account_alerts[].Disabled", "defender.priority_account_alerts[].Filter", "defender.priority_account_alerts[].NotificationEnabled", "defender.priority_account_alerts[].NotifyUser", "defender.priority_account_alerts[].RecipientTags", "defender.priority_account_alerts[].Severity", "defender.priority_account_alerts[].ThreatType"],
	"2.4.2": ["defender.atp_protection_rules[].Name", "defender.atp_protection_rules[].RecipientDomainIs", "defender.atp_protection_rules[].SentTo", "defender.atp_protection_rules[].SentToMemberOf", "defender.atp_protection_rules[].State", "defender.eop_protection_rules[].Name", "defender.eop_protection_rules[].RecipientDomainIs", "defender.eop_protection_rules[].SentTo", "defender.eop_protection_rules[].SentToMemberOf", "defender.eop_protection_rules[].State"],
	"2.4.4": ["defender.teams_protection_policy.ZapEnabled"],
}

# every listed policy carries the boolean its rule compares: a policy
# without the field would never match "== false" and so read as a pass
_policies_carry(key, field) if {
	every p in _list(key) {
		is_boolean(p[field])
	}
}

# every listed policy carries a list in `field` (an absent list is not an empty one)
_policies_list(key, field) if {
	every p in _list(key) {
		is_array(p[field])
	}
}

_domain_flag_readable(d, _) if d.dns_unavailable

_domain_flag_readable(d, flag) if {
	_dns_known(d)
	is_boolean(d[flag])
}

_domains_listed if {
	facts_present
	every d in input.exchange.verified_domains {
		is_object(d)
		is_boolean(object.get(d, "is_initial", false))
	}
}

_domains_readable(flag) if {
	_domains_listed
	every d in customer_domains {
		_domain_flag_readable(d, flag)
	}
}

decidable contains "2.1.8" if {
	_domains_listed
	every d in customer_domains {
		_spf_readable(d)
	}
}

decidable contains "2.1.10" if {
	_domains_listed
	every d in dmarc_domains {
		_dmarc_readable(d)
	}
}

# no customer domain: nothing to sign, so no signing configuration is needed
decidable contains "2.1.9" if {
	_domains_readable("dkim_present")
	count(customer_domains) == 0
}

# the DKIM signing configurations must be collected and readable for every
# customer domain, whatever the CNAME evidence says
decidable contains "2.1.9" if {
	_domains_readable("dkim_present")
	every c in _list("dkim_signing_configs") {
		is_string(_dkim_domain(c))
		is_boolean(c.Enabled)
		is_string(c.Status)
	}
	every d in customer_domains {
		is_string(d.id)
	}
}

# a policy that meets the control decides it; otherwise every policy must be readable
decidable contains "2.1.1" if _safe_links_met

decidable contains "2.1.1" if _safe_links_all_readable

# the default policy must be identifiable and its file types readable
decidable contains "2.1.2" if {
	_policies_carry("malware_filter_policies", "EnableFileFilter")
	count(_default_malware_policies) > 0
	every p in _default_malware_policies {
		is_array(_file_types(p))
	}
}

decidable contains "2.1.3" if {
	_policies_carry("malware_filter_policies", "EnableInternalSenderAdminNotifications")
	every p in _list("malware_filter_policies") {
		_notification_address_readable(p)
	}
}

_notification_address_readable(p) if p.EnableInternalSenderAdminNotifications == false

_notification_address_readable(p) if {
	p.EnableInternalSenderAdminNotifications == true
	is_array(_addresses(object.get(p, "InternalSenderAdminAddress", false)))
}

decidable contains "2.1.4" if {
	_policies_carry("safe_attachment_policies", "Enable")
	every p in _list("safe_attachment_policies") {
		every field, _ in SAFE_ATTACHMENT_VALUES {
			is_string(p[field])
		}
	}
}

decidable contains "2.1.5" if _carries(_object("atp_policy_for_o365"), ATP_O365_REQUIRED)

decidable contains "2.1.6" if {
	every p in _list("outbound_spam_policies") {
		every switch, recipients in SPAM_NOTIFICATIONS {
			_notification_readable(p, switch, recipients)
		}
	}
}

_notification_readable(p, switch, _) if p[switch] == false

_notification_readable(p, switch, recipients) if {
	p[switch] == true
	is_array(_addresses(object.get(p, recipients, false)))
}

decidable contains "2.1.7" if _anti_phish_met

decidable contains "2.1.7" if {
	_anti_phish_all_readable
	_anti_phish_application_readable
}

decidable contains "2.1.11" if _comprehensive_filter_met

decidable contains "2.1.11" if {
	_malware_policies_readable
	_malware_application_readable
}

decidable contains "2.1.12" if _policies_list("connection_filter_policies", "IPAllowList")

decidable contains "2.1.13" if _policies_carry("connection_filter_policies", "EnableSafeList")

decidable contains "2.1.14" if _policies_list("content_filter_policies", "AllowedSenderDomains")

decidable contains "2.1.15" if {
	_policies_list("outbound_spam_policies", "NotifyOutboundSpamRecipients")
	every p in _list("outbound_spam_policies") {
		is_string(p.ActionWhenThresholdReached)
		every field, _ in OUTBOUND_LIMITS {
			is_number(p[field])
		}
	}
}

decidable contains "2.4.1" if {
	is_boolean(_object("email_tenant_settings").EnablePriorityAccountProtection)
	_alerts_readable
}

decidable contains "2.4.2" if {
	every key, _ in STRICT_RULE_FACTS {
		_strict_rules_readable(key)
	}
}

_strict_rules_readable(key) if {
	every r in _list(key) {
		is_string(_rule_name(r))
	}
	every r in _strict_rules(key) {
		is_string(r.State)
		_recipients_readable(r)
	}
}

decidable contains "2.4.4" if is_boolean(_object("teams_protection_policy").ZapEnabled)

# ── Evidence gaps, reported by control id ─────────────────────────────
# A gap names every control it blocks (the malware filter gap names 2.1.2, 2.1.3 and 2.1.11), so the
# per-control results and an exporter reading the ids agree on what was not
# evaluated. Each unavailable key maps to the controls that read it; a key this
# module does not know is reported on its own, attributed to no control.
FACT_CONTROLS := {
	"safe_links_policies": ["2.1.1"],
	"malware_filter_policies": ["2.1.2", "2.1.3", "2.1.11"],
	"safe_attachment_policies": ["2.1.4"],
	"atp_policy_for_o365": ["2.1.5"],
	"outbound_spam_policies": ["2.1.6", "2.1.15"],
	"anti_phish_policies": ["2.1.7"],
	"anti_phish_rules": ["2.1.7"],
	"malware_filter_rules": ["2.1.11"],
	"connection_filter_policies": ["2.1.12", "2.1.13"],
	"content_filter_policies": ["2.1.14"],
	"eop_protection_rules": ["2.4.2"],
	"atp_protection_rules": ["2.4.2"],
	"teams_protection_policy": ["2.4.4"],
	"email_tenant_settings": ["2.4.1"],
	"priority_account_alerts": ["2.4.1"],
	"dkim_signing_configs": ["2.1.9"],
}

# the controls that read a defender.* fact
_defender_controls := _natural_sort({id |
	some id, paths in CONTROL_EVIDENCE
	some p in paths
	startswith(p, "defender.")
})

# ids in benchmark order (2.1.2 before 2.1.11)
_natural_sort(ids) := [pair[1] | some pair in sort([[key, id] |
	some id in ids
	parts := split(id, ".")
	key := concat(".", [sprintf("%03d", [to_number(x)]) | some x in parts])
])]

_gap(ids, why) := sprintf("CIS %s: evidence missing -- %s (this is not a pass)", [concat("/", ids), why])

_source_gaps contains [_defender_controls, "Defender policy facts were not collected (defender.collected is not true)"] if not defender_collected

_source_gaps contains [FACT_CONTROLS[key], sprintf("defender.unavailable.%s: %v", [key, reason])] if {
	defender_collected
	some key, reason in defender_unavailable
}

_gap_ids contains id if {
	some g in _source_gaps
	some id in g[0]
}

# a source gap names each control it leaves undecided in a message of its own, so the
# violation count is never smaller than the number of controls that are not a pass
_evidence_gaps contains _gap([id], concat("; ", sort(whys))) if {
	some id in _gap_ids
	not id in decidable
	whys := {g[1] | some g in _source_gaps; id in g[0]}
}

# Defender facts another section reads and reports itself (8.6.1)
OTHER_SECTION_KEYS := {"report_submission_policy"}

_evidence_gaps contains msg if {
	some key, reason in defender_unavailable
	not FACT_CONTROLS[key]
	not key in OTHER_SECTION_KEYS
	msg := sprintf("M365 section 2 (Defender): unrecognised unavailable key '%s' (%v) -- this module reads no fact of that name, so it is attributed to no control (this is not a pass)", [key, reason])
}

_evidence_gaps contains _gap([id], why) if {
	some id, paths in CONTROL_EVIDENCE
	not id in decidable
	not id in _gap_ids
	why := sprintf("%s not collected or not of the expected type", [concat(", ", paths)])
}

violation contains msg if some msg in _evidence_gaps

compliant if {
	facts_present
	count(violation) == 0
}

compliance_report := {
	"benchmark": "CIS Microsoft 365 Foundations Benchmark",
	"benchmark_version": "7.0.0",
	"section": "2",
	"name": "Microsoft Defender",
	"section_total_controls": 21,
	"controls_evaluated": 18,
	"controls": [
		"2.1.1", "2.1.2", "2.1.3", "2.1.4", "2.1.5", "2.1.6", "2.1.7",
		"2.1.8", "2.1.9", "2.1.10", "2.1.11", "2.1.12", "2.1.13",
		"2.1.14", "2.1.15", "2.4.1", "2.4.2", "2.4.4",
	],
	"facts_present": facts_present,
	"violations": violation,
	"violation_count": count(violation),
	"compliant": compliant,
}
