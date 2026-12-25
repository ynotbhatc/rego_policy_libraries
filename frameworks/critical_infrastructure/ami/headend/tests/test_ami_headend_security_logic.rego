package ami.headend.security_test

import rego.v1

# Validation 2026-10-17: a missing retention_days must still raise HEADEND-AUD-2.

test_missing_retention_days_raises_aud2 if {
	v := data.ami.headend.security.violations with input as {"mdms": {"audit_logging": {"encrypted": true}}}
	count([m | some m in v; startswith(m, "HEADEND-AUD-2")]) == 1
}

test_short_retention_days_raises_aud2 if {
	v := data.ami.headend.security.violations with input as {"mdms": {"audit_logging": {"retention_days": 30}}}
	count([m | some m in v; startswith(m, "HEADEND-AUD-2")]) == 1
}

test_adequate_retention_no_aud2 if {
	v := data.ami.headend.security.violations with input as {"mdms": {"audit_logging": {"retention_days": 400}}}
	count([m | some m in v; startswith(m, "HEADEND-AUD-2")]) == 0
}

# Validation 2026-12-25: HEADEND-NET-2 asks for a DMZ only when the head-end is internet-facing.
test_net_2_not_internet_facing_without_dmz_passes if {
	data.ami.headend.security.headend_not_internet_facing with input as {"mdms": {"network": {"internet_facing": false, "dmz_used": false}}}
}

test_net_2_internet_facing_behind_dmz_passes if {
	data.ami.headend.security.headend_not_internet_facing with input as {"mdms": {"network": {"internet_facing": true, "dmz_used": true}}}
}

test_net_2_internet_facing_without_dmz_fails if {
	not data.ami.headend.security.headend_not_internet_facing with input as {"mdms": {"network": {"internet_facing": true, "dmz_used": false}}}
	not data.ami.headend.security.headend_not_internet_facing with input as {"mdms": {"network": {"dmz_used": true}}}
}
