package golden.rhel_9.cm_7_test

import data.golden.rhel_9.cm_7 as mod
import data.golden.rhel_9.fixtures_test as fixtures
import data.golden.rhel_9.support_test as support
import rego.v1

# the two passing hosts, without the facts this control is not judged by, under names of this package: make
# check-bad-input damages them one fact at a time
host_stig := json.remove(fixtures.host_stig_facts, ["packages/audit"])

host_cis := json.remove(fixtures.host_cis_facts, ["packages/audit"])

cases := [
	{"check": "CM-7.01", "host": "stig", "why": "atm is not on the deny list", "status": "fail", "set": {"/modprobe/atm/blacklisted": false}},
	{"check": "CM-7.02", "host": "cis", "why": "can is loaded", "status": "fail", "set": {"/disabled_network_modules/modules/1/loaded": true}},
	{"check": "CM-7.03", "host": "stig", "why": "firewire-core is not on the deny list", "status": "fail", "set": {"/modprobe/firewire-core/blacklisted": false}},
	{"check": "CM-7.04", "host": "cis", "why": "sctp is loaded", "status": "fail", "set": {"/disabled_network_modules/modules/2/loaded": true}},
	{"check": "CM-7.05", "host": "stig", "why": "tipc is not on the deny list", "status": "fail", "set": {"/modprobe/tipc/blacklisted": false}},
	{"check": "CM-7.06", "host": "cis", "why": "cramfs is loaded", "status": "fail", "set": {"/disabled_filesystem_modules/modules/1/loaded": true}},
	{"check": "CM-7.07", "host": "stig", "why": "usb-storage is not on the deny list", "status": "fail", "set": {"/modprobe/usb-storage/blacklisted": false}},
	{"check": "CM-7.08", "host": "cis", "why": "bluetooth is loaded", "status": "fail", "set": {"/disabled_network_modules/modules/6/loaded": true}},
	{"check": "CM-7.09", "host": "cis", "why": "dccp is loaded", "status": "fail", "set": {"/disabled_network_modules/modules/4/loaded": true}},
	{"check": "CM-7.10", "host": "cis", "why": "rds is loaded", "status": "fail", "set": {"/disabled_network_modules/modules/5/loaded": true}},
	{"check": "CM-7.11", "host": "cis", "why": "freevxfs is loaded", "status": "fail", "set": {"/disabled_filesystem_modules/modules/3/loaded": true}},
	{"check": "CM-7.12", "host": "cis", "why": "hfs is loaded", "status": "fail", "set": {"/disabled_filesystem_modules/modules/4/loaded": true}},
	{"check": "CM-7.13", "host": "cis", "why": "hfsplus is loaded", "status": "fail", "set": {"/disabled_filesystem_modules/modules/5/loaded": true}},
	{"check": "CM-7.14", "host": "cis", "why": "jffs2 is loaded", "status": "fail", "set": {"/disabled_filesystem_modules/modules/6/loaded": true}},
	{"check": "CM-7.15", "host": "cis", "why": "overlay is loaded", "status": "fail", "set": {"/disabled_filesystem_modules/modules/7/loaded": true}},
	{"check": "CM-7.16", "host": "cis", "why": "squashfs is loaded", "status": "fail", "set": {"/disabled_filesystem_modules/modules/8/loaded": true}},
	{"check": "CM-7.17", "host": "cis", "why": "udf is loaded", "status": "fail", "set": {"/disabled_filesystem_modules/modules/9/loaded": true}},
	{"check": "CM-7.18", "host": "cis", "why": "sendmail is installed", "status": "fail", "set": {"/packages/sendmail": true}},
	{"check": "CM-7.19", "host": "stig", "why": "nfs-utils is installed", "status": "fail", "set": {"/packages/nfs-utils": true}},
	{"check": "CM-7.20", "host": "cis", "why": "telnet-server is installed", "status": "fail", "set": {"/packages/telnet-server": true}},
	{"check": "CM-7.21", "host": "stig", "why": "vsftpd is installed", "status": "fail", "set": {"/packages/vsftpd": true}},
	{"check": "CM-7.22", "host": "cis", "why": "gssproxy is installed", "status": "fail", "set": {"/packages/gssproxy": true}},
	{"check": "CM-7.23", "host": "stig", "why": "iprutils is installed", "status": "fail", "set": {"/packages/iprutils": true}},
	{"check": "CM-7.24", "host": "cis", "why": "tuned is installed", "status": "fail", "set": {"/packages/tuned": true}},
	{"check": "CM-7.25", "host": "stig", "why": "ftp is installed", "status": "fail", "set": {"/packages/ftp": true}},
	{"check": "CM-7.26", "host": "cis", "why": "openldap-clients is installed", "status": "fail", "set": {"/packages/openldap-clients": true}},
	{"check": "CM-7.27", "host": "stig", "why": "telnet is installed", "status": "fail", "set": {"/packages/telnet": true}},
	{"check": "CM-7.28", "host": "cis", "why": "tftp is installed", "status": "fail", "set": {"/packages/tftp": true}},
	{"check": "CM-7.29", "host": "cis", "why": "autofs is installed and its last unit is on", "status": "fail", "set": {"/packages/autofs": true, "/services/autofs.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.30", "host": "cis", "why": "avahi is installed and its last unit is on", "status": "fail", "set": {"/packages/avahi": true, "/services/avahi-daemon.socket": {"status": "disabled", "state": "inactive"}, "/services/avahi-daemon.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.31", "host": "cis", "why": "cockpit-ws is installed and its last unit is on", "status": "fail", "set": {"/packages/cockpit-ws": true, "/services/cockpit.socket": {"status": "disabled", "state": "inactive"}, "/services/cockpit.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.32", "host": "cis", "why": "dhcp-server is installed and its last unit is on", "status": "fail", "set": {"/packages/dhcp-server": true, "/services/dhcpd.service": {"status": "disabled", "state": "inactive"}, "/services/dhcpd6.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.33", "host": "cis", "why": "bind is installed and its last unit is on", "status": "fail", "set": {"/packages/bind": true, "/services/named.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.34", "host": "cis", "why": "dnsmasq is installed and its last unit is on", "status": "fail", "set": {"/packages/dnsmasq": true, "/services/dnsmasq.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.35", "host": "cis", "why": "samba is installed and its last unit is on", "status": "fail", "set": {"/packages/samba": true, "/services/smb.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.36", "host": "cis", "why": "dovecot is installed and its last unit is on", "status": "fail", "set": {"/packages/dovecot": true, "/services/dovecot.socket": {"status": "disabled", "state": "inactive"}, "/services/dovecot.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.37", "host": "cis", "why": "cyrus-imapd is installed and its last unit is on", "status": "fail", "set": {"/packages/cyrus-imapd": true, "/services/cyrus-imapd.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.38", "host": "cis", "why": "cups is installed and its last unit is on", "status": "fail", "set": {"/packages/cups": true, "/services/cups.socket": {"status": "disabled", "state": "inactive"}, "/services/cups.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.39", "host": "cis", "why": "rpcbind is installed and its last unit is on", "status": "fail", "set": {"/packages/rpcbind": true, "/services/rpcbind.socket": {"status": "disabled", "state": "inactive"}, "/services/rpcbind.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.40", "host": "cis", "why": "rsync-daemon is installed and its last unit is on", "status": "fail", "set": {"/packages/rsync-daemon": true, "/services/rsyncd.socket": {"status": "disabled", "state": "inactive"}, "/services/rsyncd.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.41", "host": "cis", "why": "net-snmp is installed and its last unit is on", "status": "fail", "set": {"/packages/net-snmp": true, "/services/snmpd.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.42", "host": "cis", "why": "tftp-server is installed and its last unit is on", "status": "fail", "set": {"/packages/tftp-server": true, "/services/tftp.socket": {"status": "disabled", "state": "inactive"}, "/services/tftp.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.43", "host": "cis", "why": "squid is installed and its last unit is on", "status": "fail", "set": {"/packages/squid": true, "/services/squid.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.44", "host": "cis", "why": "httpd is installed and its last unit is on", "status": "fail", "set": {"/packages/httpd": true, "/services/httpd.socket": {"status": "disabled", "state": "inactive"}, "/services/httpd.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.45", "host": "cis", "why": "nginx is installed and its last unit is on", "status": "fail", "set": {"/packages/nginx": true, "/services/nginx.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.46", "host": "cis", "why": "bluez is installed and its last unit is on", "status": "fail", "set": {"/packages/bluez": true, "/services/bluetooth.service": {"status": "enabled", "state": "running"}}},
	{"check": "CM-7.47", "host": "stig", "why": "/home without nosuid", "status": "fail", "set": {"/filesystem_mounts/1/options": ["rw", "nodev"]}},
	{"check": "CM-7.47", "host": "cis", "why": "/home is not a mount", "status": "fail", "remove": ["/ansible_facts/ansible_mounts/1"]},
	{"check": "CM-7.48", "host": "stig", "why": "/boot without nosuid", "status": "fail", "set": {"/filesystem_mounts/2/options": ["rw", "nodev"]}},
	{"check": "CM-7.48", "host": "cis", "why": "/boot is not a mount", "status": "fail", "remove": ["/ansible_facts/ansible_mounts/2"]},
	{"check": "CM-7.49", "host": "stig", "why": "/dev/shm without noexec", "status": "fail", "set": {"/filesystem_mounts/4/options": ["rw", "nodev", "nosuid"]}},
	{"check": "CM-7.50", "host": "stig", "why": "/tmp without noexec", "status": "fail", "set": {"/filesystem_mounts/5/options": ["rw", "nodev", "nosuid"]}},
	{"check": "CM-7.51", "host": "stig", "why": "/var without nosuid", "status": "fail", "set": {"/filesystem_mounts/6/options": ["rw", "nodev"]}},
	{"check": "CM-7.51", "host": "cis", "why": "/var is not a mount", "status": "fail", "remove": ["/ansible_facts/ansible_mounts/4"]},
	{"check": "CM-7.52", "host": "stig", "why": "/var/log without noexec", "status": "fail", "set": {"/filesystem_mounts/7/options": ["rw", "nodev", "nosuid"]}},
	{"check": "CM-7.52", "host": "cis", "why": "/var/log is not a mount", "status": "fail", "remove": ["/ansible_facts/ansible_mounts/5"]},
	{"check": "CM-7.53", "host": "stig", "why": "/var/log/audit without noexec", "status": "fail", "set": {"/filesystem_mounts/8/options": ["rw", "nodev", "nosuid"]}},
	{"check": "CM-7.53", "host": "cis", "why": "/var/log/audit is not a mount", "status": "fail", "remove": ["/ansible_facts/ansible_mounts/6"]},
	{"check": "CM-7.54", "host": "stig", "why": "/var/tmp without noexec", "status": "fail", "set": {"/filesystem_mounts/9/options": ["rw", "nodev", "nosuid"]}},
	{"check": "CM-7.54", "host": "cis", "why": "/var/tmp is not a mount", "status": "fail", "remove": ["/ansible_facts/ansible_mounts/7"]},
	{"check": "CM-7.55", "host": "stig", "why": "/boot/efi without nosuid", "status": "fail", "set": {"/filesystem_mounts/3/options": ["rw"]}},
	{"check": "CM-7.55", "host": "cis", "why": "/boot/efi is not a mount", "status": "fail", "remove": ["/ansible_facts/ansible_mounts/3"]},
	{"check": "CM-7.01", "host": "stig", "why": "install line to another program", "status": "fail", "set": {"/modprobe/atm/install": "/bin/true"}},
	{"check": "CM-7.01", "host": "stig", "why": "not collected", "status": "evidence_missing", "remove": ["/modprobe/atm"]},
	{"check": "CM-7.45", "host": "cis", "why": "installed, unit not reported", "status": "evidence_missing", "set": {"/packages/nginx": true}},
	{"check": "CM-7.44", "host": "cis", "why": "installed with its units off", "status": "pass"},
	{"check": "CM-7.50", "host": "cis", "why": "noexec is off", "status": "fail", "set": {"/mount_options/tmp/has_noexec": false}},
	{"check": "CM-7.50", "host": "cis", "why": "systemd will not mount it at boot", "status": "fail", "set": {"/services/tmp.mount": {"status": "masked", "state": "inactive"}}},
	{"check": "CM-7.49", "host": "cis", "why": "a flag is missing", "status": "evidence_missing", "remove": ["/mount_options/dev_shm/has_nosuid"]},
	{"check": "CM-7.55", "host": "stig", "why": "a BIOS host", "status": "not_applicable", "remove": ["/filesystem_mounts/3"], "set": {"/boot_firmware": "bios"}},
	{"check": "CM-7.55", "host": "stig", "why": "vfat has no set-user-ID bit", "status": "not_applicable", "set": {"/filesystem_mounts/3": {"mount": "/boot/efi", "fstype": "vfat", "options": ["rw"]}}},
	{"check": "CM-7.55", "host": "cis", "why": "vfat, from Ansible's own facts", "status": "not_applicable", "set": {"/ansible_facts/ansible_mounts/3": {"mount": "/boot/efi", "fstype": "vfat", "options": "rw,relatime"}}},
	{"check": "CM-7.56", "host": "stig", "why": "no pti", "status": "fail", "set": {"/grub/default_cmdline_linux": "audit=1"}},
	{"check": "CM-7.56", "host": "cis", "why": "no pti", "status": "fail", "edit": [["/bootloader/grub_config", "pti=on ", ""]]},
	{"check": "CM-7.57", "host": "stig", "why": "EPEL", "status": "fail", "set": {"/dnf_repolist": [{"id": "epel", "name": "Extra Packages"}]}},
	{"check": "CM-7.57", "host": "stig", "why": "a row without an id", "status": "evidence_missing", "set": {"/dnf_repolist": [{"name": "baseos"}]}},
	{"check": "CM-7.58", "host": "stig", "why": "not installed", "status": "fail", "set": {"/packages/firewalld": false}},
	{"check": "CM-7.59", "host": "cis", "why": "not enabled", "status": "fail", "set": {"/services/firewalld.service/status": "disabled"}},
	{"check": "CM-7.60", "host": "stig", "why": "serves time", "status": "fail", "set": {"/chrony_conf/port": "123"}},
	{"check": "CM-7.61", "host": "cis", "why": "takes commands", "status": "fail", "set": {"/chrony_conf/cmdport": "323"}},
	{"check": "CM-7.62", "host": "stig", "why": "autorun on", "status": "fail", "set": {"/gnome/autorun_never": "false"}},
	{"check": "CM-7.62", "host": "stig", "why": "a user can change it", "status": "fail", "set": {"/gnome_writable/autorun_never": "true"}},
	{"check": "CM-7.62", "host": "stig", "why": "the lock was not collected", "status": "evidence_missing", "remove": ["/gnome_writable/autorun_never"]},
	{"check": "CM-7.62", "host": "cis", "why": "a user can change it", "status": "fail", "set": {"/initial_setup/gdm_autorun_override_allowed": true}},
	{"check": "CM-7.62", "host": "cis", "why": "the lock was not collected", "status": "evidence_missing", "remove": ["/initial_setup/gdm_autorun_override_allowed"]},
	{"check": "CM-7.62", "host": "stig", "why": "no desktop", "status": "not_applicable", "set": {"/gui_installed": false}},
	{"check": "CM-7.63", "host": "stig", "why": "not installed", "status": "fail", "set": {"/packages/usbguard": false}},
	{"check": "CM-7.64", "host": "stig", "why": "stopped", "status": "fail", "set": {"/services/usbguard": "inactive"}},
	{"check": "CM-7.64", "host": "stig", "why": "a virtual machine without USB", "status": "not_applicable", "set": {"/virtual_machine": true, "/usb_peripherals": []}},
	{"check": "CM-7.65", "host": "cis", "why": "not installed", "status": "fail", "set": {"/packages/fapolicyd": false}},
	{"check": "CM-7.66", "host": "cis", "why": "stopped", "status": "fail", "set": {"/services/fapolicyd.service/state": "stopped"}},
	{"check": "CM-7.67", "host": "stig", "why": "permissive", "status": "fail", "set": {"/fapolicyd/permissive": "1"}},
	{"check": "CM-7.67", "host": "cis", "why": "the last rule allows", "status": "fail", "set": {"/fapolicyd/compiled_rules": ["allow perm=any all : all"]}},
	{"check": "CM-7.67", "host": "stig", "why": "half the facts", "status": "evidence_missing", "remove": ["/fapolicyd/permissive"]},
	{"check": "CM-7.68", "host": "cis", "why": "listens on the network", "status": "fail", "set": {"/mta/non_loopback_listeners": ["192.0.2.10:25"]}},
	{"check": "CM-7.68", "host": "stig", "why": "all interfaces", "status": "fail", "set": {"/mta/inet_interfaces": "all"}},
	{"check": "CM-7.68", "host": "cis", "why": "listeners not collected", "status": "evidence_missing", "remove": ["/mta/non_loopback_listeners"]},
	{"check": "CM-7.68", "host": "cis", "why": "no mail server", "status": "pass", "set": {"/mta": {"has_mta": false}}},
]

test_cm_7_passes_in_both_shapes if {
	mod.compliance_report.compliant with input as host_stig
	mod.compliance_report.compliant with input as host_cis
}

test_cm_7_cases_0_to_7 if {
	count(_facts(0, 7)) == 8
	wrong := _wrong(0, 7)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_8_to_15 if {
	count(_facts(8, 15)) == 8
	wrong := _wrong(8, 15)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_16_to_23 if {
	count(_facts(16, 23)) == 8
	wrong := _wrong(16, 23)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_24_to_31 if {
	count(_facts(24, 31)) == 8
	wrong := _wrong(24, 31)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_32_to_39 if {
	count(_facts(32, 39)) == 8
	wrong := _wrong(32, 39)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_40_to_47 if {
	count(_facts(40, 47)) == 8
	wrong := _wrong(40, 47)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_48_to_55 if {
	count(_facts(48, 55)) == 8
	wrong := _wrong(48, 55)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_56_to_63 if {
	count(_facts(56, 63)) == 8
	wrong := _wrong(56, 63)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_64_to_71 if {
	count(_facts(64, 71)) == 8
	wrong := _wrong(64, 71)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_72_to_79 if {
	count(_facts(72, 79)) == 8
	wrong := _wrong(72, 79)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_80_to_87 if {
	count(_facts(80, 87)) == 8
	wrong := _wrong(80, 87)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_88_to_95 if {
	count(_facts(88, 95)) == 8
	wrong := _wrong(88, 95)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_96_to_97 if {
	count(_facts(96, 97)) == 2
	wrong := _wrong(96, 97)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_no_case_is_left_out if count(cases) == 98

# the damaged facts of cases lo..hi: a case whose damage cannot be applied has no facts, and the count shows it
_facts(lo, hi) := {i: support.facts(cases[i]) | some i in numbers.range(lo, hi)}

_wrong(lo, hi) := [{"why": cases[i].why, "got": got, "status": status} |
	some i, facts in _facts(lo, hi)
	results := mod.control_results with input as facts
	got := support.not_passing(results)
	status := support.status_of(results, cases[i].check)
	not _as_expected(cases[i], got, status)
]

_as_expected(c, got, status) if {
	status == c.status
	got == support.expected(c)
}

test_cm_7_every_check_has_a_failing_case if {
	object.keys(mod.CHECKS) == {id | some c in cases; some id, status in support.expected(c); status == "fail"}
}

test_cm_7_no_facts_no_pass if {
	every facts in [{}, {"hostname": "host.example.com"}, {"parameters": {}}] {
		rows := mod.control_results with input as facts
		{r.status | some r in rows} == {"evidence_missing"}
	}
}

# a host whose role needs a module, a package or a service: the name leaves the list, the check does not apply, and the
# report says so
test_cm_7_a_role_is_a_looser_override if {
	kept := [m | some m in data.golden.parameters.rhel_9.disabled_kernel_modules["default"]; m != "overlay"]
	host := json.patch(host_stig, [{"op": "add", "path": "/parameters", "value": {"disabled_kernel_modules": kept}}, {"op": "replace", "path": "/disabled_filesystem_modules/modules/4", "value": {"module": "overlay", "disabled": false, "loaded": true}}])
	r := mod.compliance_report with input as host
	r.compliant
	[row.id | some row in r.control_results; "disabled_kernel_modules" in row.parameters; row.status == "not_applicable"] == ["CM-7.15"]
	[e.relation | some e in r.parameter_exceptions] == ["looser"]
}

# a name no check covers would look enforced and be ignored
test_cm_7_a_name_without_a_check_is_refused if {
	longer := array.concat(data.golden.parameters.rhel_9.absent_packages["default"], ["example-server"])
	r := mod.compliance_report with input as object.union(host_stig, {"parameters": {"absent_packages": longer}})
	[e.relation | some e in r.parameter_exceptions] == ["invalid"]
	r.parameters.absent_packages.value == data.golden.parameters.rhel_9.absent_packages["default"]
}
