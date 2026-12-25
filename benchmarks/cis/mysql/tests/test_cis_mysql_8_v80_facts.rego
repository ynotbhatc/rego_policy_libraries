package cis.mysql_8_v80_facts_test

import rego.v1

# Validation 2026-12-25: rules that asked for MySQL 5.x settings an 8.0 server cannot have.

pkg := data.cis.mysql_8

default_80_sql_mode := "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"

# 2.9: the 8.0 default sql_mode (no NO_AUTO_CREATE_USER, which 8.0 removed) passes; an unread sql_mode does not.
test_2_9_default_80_sql_mode_passes if {
	pkg.no_auto_create_user with input as {"mysql": {"config": {"sql_mode": default_80_sql_mode}}}
}

test_2_9_missing_or_wrong_type_sql_mode_fails if {
	not pkg.no_auto_create_user with input as {"mysql": {"config": {}}}
	not pkg.no_auto_create_user with input as {"mysql": {"config": {"sql_mode": null}}}
	not pkg.no_auto_create_user with input as {}
}

# 4.3: old_passwords is absent on 8.0 (passes); sent as 0 passes; any other value, or no configuration, fails.
test_4_3_old_passwords_absent_or_zero_passes if {
	pkg.old_passwords_disabled with input as {"mysql": {"config": {"sql_mode": default_80_sql_mode}}}
	pkg.old_passwords_disabled with input as {"mysql": {"config": {"old_passwords": 0}}}
}

test_4_3_old_passwords_set_or_config_missing_fails if {
	not pkg.old_passwords_disabled with input as {"mysql": {"config": {"old_passwords": 1}}}
	not pkg.old_passwords_disabled with input as {"mysql": {"config": {"old_passwords": "0"}}}
	not pkg.old_passwords_disabled with input as {"mysql": {}}
	not pkg.old_passwords_disabled with input as {}
}

# 6.22: binlog_expire_logs_seconds (8.0) is read first; expire_logs_days only when the seconds value is 0 or absent.
test_6_22_binlog_expire_logs_seconds_passes if {
	pkg.expire_logs_days_30 with input as {"mysql": {"config": {"expire_logs_days": 0, "binlog_expire_logs_seconds": 2592000}}}
	pkg.expire_logs_days_30 with input as {"mysql": {"config": {"binlog_expire_logs_seconds": 604800}}}
	pkg.expire_logs_days_30 with input as {"mysql": {"config": {"expire_logs_days": 90, "binlog_expire_logs_seconds": 604800}}}
}

test_6_22_expire_logs_days_used_when_seconds_unset if {
	pkg.expire_logs_days_30 with input as {"mysql": {"config": {"expire_logs_days": 7}}}
	pkg.expire_logs_days_30 with input as {"mysql": {"config": {"expire_logs_days": 7, "binlog_expire_logs_seconds": 0}}}
}

test_6_22_too_long_or_unlimited_fails if {
	not pkg.expire_logs_days_30 with input as {"mysql": {"config": {"binlog_expire_logs_seconds": 2592001}}}
	not pkg.expire_logs_days_30 with input as {"mysql": {"config": {"expire_logs_days": 0, "binlog_expire_logs_seconds": 0}}}
	not pkg.expire_logs_days_30 with input as {"mysql": {"config": {"expire_logs_days": 31}}}
	not pkg.expire_logs_days_30 with input as {"mysql": {"config": {"binlog_expire_logs_seconds": "2592000"}}}
	not pkg.expire_logs_days_30 with input as {"mysql": {"config": {"binlog_expire_logs_seconds": "2592000", "expire_logs_days": 7}}}
	not pkg.expire_logs_days_30 with input as {"mysql": {}}
}
