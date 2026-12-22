package cis_postgresql.unlimited_values_test

import rego.v1

# a value that means "no limit" or "the operating system's default" is not within a limit

_limit(n) := {"postgresql": {"superuser_restrictions": {"connection_limit": n, "source_ip_restricted": true}}}

_idle(n) := {"postgresql": {"tcp_keepalives": {"tcp_keepalives_idle": n, "tcp_keepalives_interval": 30, "tcp_keepalives_count": 3}}}

test_superuser_connection_limit_minus_one_is_unlimited if {
	not data.cis.postgresql_13.superuser_connection_restricted with input as _limit(-1)
	not data.cis.postgresql_14.superuser_connection_restricted with input as _limit(-1)
	not data.cis.postgresql_15.superuser_connection_restricted with input as _limit(-1)
	data.cis.postgresql_13.superuser_connection_restricted with input as _limit(3)
	data.cis.postgresql_14.superuser_connection_restricted with input as _limit(3)
	data.cis.postgresql_15.superuser_connection_restricted with input as _limit(3)
}

test_keepalive_idle_zero_is_the_system_default if {
	not data.cis.postgresql_13.tcp_keepalives_configured with input as _idle(0)
	not data.cis.postgresql_14.tcp_keepalives_configured with input as _idle(0)
	not data.cis.postgresql_15.tcp_keepalives_configured with input as _idle(0)
	every v in ["13", "14", "15"] {
		every k in ["tcp_keepalives_interval", "tcp_keepalives_count"] {
			not data.cis[sprintf("postgresql_%s", [v])].tcp_keepalives_configured with input as json.patch(_idle(600), [{"op": "replace", "path": sprintf("/postgresql/tcp_keepalives/%s", [k]), "value": 0}])
		}
	}
	data.cis.postgresql_13.tcp_keepalives_configured with input as _idle(600)
	data.cis.postgresql_14.tcp_keepalives_configured with input as _idle(600)
	data.cis.postgresql_15.tcp_keepalives_configured with input as _idle(600)
}

# rows that cannot be read do not show that no row is a finding
test_unreadable_user_rows_are_not_few_superusers if {
	every v in [null, "unreadable", [null], [{}]] {
		not data.cis.postgresql_13.excessive_admin_privileges_revoked with input as {"postgresql": {"users": v}}
		not data.cis.postgresql_14.excessive_admin_privileges_revoked with input as {"postgresql": {"users": v}}
		not data.cis.postgresql_15.excessive_admin_privileges_revoked with input as {"postgresql": {"users": v}}
	}
	data.cis.postgresql_14.excessive_admin_privileges_revoked with input as {"postgresql": {"users": [{"name": "app", "is_superuser": false}]}}
}
