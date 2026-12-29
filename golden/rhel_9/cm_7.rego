# METADATA
# title: "AAC Golden Benchmark, RHEL 9 - CM-7: least functionality"
# custom:
#   class: security
#   framework: golden_rhel_9
#   source: aac
#   domains: [linux, rhel]
#   coverage:
#     checks: 68
#     cited: 68
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package golden.rhel_9.cm_7

# Only what the host needs is installed, running, loadable and executable.
# This is the library's own benchmark: a pass here is not a STIG or a CIS result (docs/GOLDEN_BENCHMARK.md).
# Compared: DISA STIG for RHEL 9 V2R10 and CIS RHEL 9 Benchmark v3.0.0; golden defaults in golden/parameters/rhel_9/data.json.
#
# Input (the facts the STIG and CIS RHEL 9 modules read; either shape is enough, and both must agree when both are sent):
#   modprobe.<module>                                      {install, blacklisted} from /etc/modprobe.d
#   disabled_network_modules.modules, disabled_filesystem_modules.modules   list of {module, disabled, loaded, available}
#   packages.<name>                                        boolean
#   services.<name>, services["<unit>"]                    text of `systemctl is-active`; {status, state}
#   filesystem_mounts                                      list of {mount, options, fstype}
#   ansible_facts.ansible_mounts                           the same from Ansible's own facts (options as text)
#   mount_options.tmp, mount_options.dev_shm               {exists, has_nodev, has_nosuid, has_noexec}
#   boot_firmware                                          "bios" makes the EFI check not applicable
#   grub.kernel_args, grub.default_cmdline_linux / bootloader.grub_config, dnf_repolist, chrony_conf.{port, cmdport}
#   gnome.autorun_never, gnome_writable.autorun_never, initial_setup.{gdm_installed, gdm_autorun_never_enabled, gdm_autorun_override_allowed}
#   fapolicyd.{permissive, compiled_rules}, usb_peripherals, virtual_machine, mta
#
# Three parameters are lists of what a host must not have: disabled_kernel_modules, absent_packages and unused_services. A
# host with a role that needs one (a container host and overlay, a web server and httpd) removes the name from the list.
# Its check is then not applicable, and the report lists the override as looser than the golden default.
#
# CIS 2.1.20 to 2.1.22 (no graphical environment) depend on the role of the host and are left to cis_rhel_9.

import rego.v1

CONTROL := "CM-7"

CHECKS := {
	"CM-7.01": {
		"title": "the atm kernel module cannot be loaded",
		"requirement": "atm is blocked in modprobe.d, and not loaded where that is collected",
		"stig": ["RHEL-09-213045"],
		"cis": ["3.2.5"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["modprobe.atm", "disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "atm",
	},
	"CM-7.02": {
		"title": "the can kernel module cannot be loaded",
		"requirement": "can is blocked in modprobe.d, and not loaded where that is collected",
		"stig": ["RHEL-09-213050"],
		"cis": ["3.2.6"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["modprobe.can", "disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "can",
	},
	"CM-7.03": {
		"title": "the firewire-core kernel module cannot be loaded",
		"requirement": "firewire-core is blocked in modprobe.d, and not loaded where that is collected",
		"stig": ["RHEL-09-213055"],
		"cis": ["1.1.1.9"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["modprobe.firewire-core", "disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "firewire-core",
	},
	"CM-7.04": {
		"title": "the sctp kernel module cannot be loaded",
		"requirement": "sctp is blocked in modprobe.d, and not loaded where that is collected",
		"stig": ["RHEL-09-213060"],
		"cis": ["3.2.4"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["modprobe.sctp", "disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "sctp",
	},
	"CM-7.05": {
		"title": "the tipc kernel module cannot be loaded",
		"requirement": "tipc is blocked in modprobe.d, and not loaded where that is collected",
		"stig": ["RHEL-09-213065"],
		"cis": ["3.2.2"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["modprobe.tipc", "disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "tipc",
	},
	"CM-7.06": {
		"title": "the cramfs kernel module cannot be loaded",
		"requirement": "cramfs is blocked in modprobe.d, and not loaded where that is collected",
		"stig": ["RHEL-09-231195"],
		"cis": ["1.1.1.1"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["modprobe.cramfs", "disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "cramfs",
	},
	"CM-7.07": {
		"title": "the usb-storage kernel module cannot be loaded",
		"requirement": "usb-storage is blocked in modprobe.d, and not loaded where that is collected",
		"stig": ["RHEL-09-291010"],
		"cis": ["1.1.1.10"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["modprobe.usb-storage", "disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "usb-storage",
	},
	"CM-7.08": {
		"title": "the bluetooth kernel module cannot be loaded",
		"requirement": "bluetooth is blocked in modprobe.d, and not loaded where that is collected",
		"stig": ["RHEL-09-291035"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["modprobe.bluetooth", "disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "bluetooth",
	},
	"CM-7.09": {
		"title": "the dccp kernel module cannot be loaded",
		"requirement": "dccp is blocked in modprobe.d, and not loaded where that is collected",
		"stig": [],
		"cis": ["3.2.1"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "dccp",
	},
	"CM-7.10": {
		"title": "the rds kernel module cannot be loaded",
		"requirement": "rds is blocked in modprobe.d, and not loaded where that is collected",
		"stig": [],
		"cis": ["3.2.3"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "rds",
	},
	"CM-7.11": {
		"title": "the freevxfs kernel module cannot be loaded",
		"requirement": "freevxfs is blocked in modprobe.d, and not loaded where that is collected",
		"stig": [],
		"cis": ["1.1.1.2"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "freevxfs",
	},
	"CM-7.12": {
		"title": "the hfs kernel module cannot be loaded",
		"requirement": "hfs is blocked in modprobe.d, and not loaded where that is collected",
		"stig": [],
		"cis": ["1.1.1.3"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "hfs",
	},
	"CM-7.13": {
		"title": "the hfsplus kernel module cannot be loaded",
		"requirement": "hfsplus is blocked in modprobe.d, and not loaded where that is collected",
		"stig": [],
		"cis": ["1.1.1.4"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "hfsplus",
	},
	"CM-7.14": {
		"title": "the jffs2 kernel module cannot be loaded",
		"requirement": "jffs2 is blocked in modprobe.d, and not loaded where that is collected",
		"stig": [],
		"cis": ["1.1.1.5"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "jffs2",
	},
	"CM-7.15": {
		"title": "the overlay kernel module cannot be loaded",
		"requirement": "overlay is blocked in modprobe.d, and not loaded where that is collected",
		"stig": [],
		"cis": ["1.1.1.6"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "overlay",
	},
	"CM-7.16": {
		"title": "the squashfs kernel module cannot be loaded",
		"requirement": "squashfs is blocked in modprobe.d, and not loaded where that is collected",
		"stig": [],
		"cis": ["1.1.1.7"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "squashfs",
	},
	"CM-7.17": {
		"title": "the udf kernel module cannot be loaded",
		"requirement": "udf is blocked in modprobe.d, and not loaded where that is collected",
		"stig": [],
		"cis": ["1.1.1.8"],
		"origin": "benchmark",
		"parameters": ["disabled_kernel_modules"],
		"facts": ["disabled_network_modules.modules", "disabled_filesystem_modules.modules"],
		"module": "udf",
	},
	"CM-7.18": {
		"title": "the sendmail package is not installed",
		"requirement": "sendmail is not installed",
		"stig": ["RHEL-09-215020"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["absent_packages"],
		"facts": ["packages.sendmail"],
		"package": "sendmail",
	},
	"CM-7.19": {
		"title": "the nfs-utils package is not installed",
		"requirement": "nfs-utils is not installed",
		"stig": ["RHEL-09-215025"],
		"cis": ["2.1.10"],
		"origin": "benchmark",
		"parameters": ["absent_packages"],
		"facts": ["packages.nfs-utils"],
		"package": "nfs-utils",
	},
	"CM-7.20": {
		"title": "the telnet-server package is not installed",
		"requirement": "telnet-server is not installed",
		"stig": ["RHEL-09-215040"],
		"cis": ["2.1.15"],
		"origin": "benchmark",
		"parameters": ["absent_packages"],
		"facts": ["packages.telnet-server"],
		"package": "telnet-server",
	},
	"CM-7.21": {
		"title": "the vsftpd package is not installed",
		"requirement": "vsftpd is not installed",
		"stig": ["RHEL-09-215015"],
		"cis": ["2.1.8"],
		"origin": "benchmark",
		"parameters": ["absent_packages"],
		"facts": ["packages.vsftpd"],
		"package": "vsftpd",
	},
	"CM-7.22": {
		"title": "the gssproxy package is not installed",
		"requirement": "gssproxy is not installed",
		"stig": ["RHEL-09-215045"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["absent_packages"],
		"facts": ["packages.gssproxy"],
		"package": "gssproxy",
	},
	"CM-7.23": {
		"title": "the iprutils package is not installed",
		"requirement": "iprutils is not installed",
		"stig": ["RHEL-09-215050"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["absent_packages"],
		"facts": ["packages.iprutils"],
		"package": "iprutils",
	},
	"CM-7.24": {
		"title": "the tuned package is not installed",
		"requirement": "tuned is not installed",
		"stig": ["RHEL-09-215055"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["absent_packages"],
		"facts": ["packages.tuned"],
		"package": "tuned",
	},
	"CM-7.25": {
		"title": "the ftp package is not installed",
		"requirement": "ftp is not installed",
		"stig": [],
		"cis": ["2.2.1"],
		"origin": "benchmark",
		"parameters": ["absent_packages"],
		"facts": ["packages.ftp"],
		"package": "ftp",
	},
	"CM-7.26": {
		"title": "the openldap-clients package is not installed",
		"requirement": "openldap-clients is not installed",
		"stig": [],
		"cis": ["2.2.2"],
		"origin": "benchmark",
		"parameters": ["absent_packages"],
		"facts": ["packages.openldap-clients"],
		"package": "openldap-clients",
	},
	"CM-7.27": {
		"title": "the telnet package is not installed",
		"requirement": "telnet is not installed",
		"stig": [],
		"cis": ["2.2.3"],
		"origin": "benchmark",
		"parameters": ["absent_packages"],
		"facts": ["packages.telnet"],
		"package": "telnet",
	},
	"CM-7.28": {
		"title": "the tftp package is not installed",
		"requirement": "tftp is not installed",
		"stig": [],
		"cis": ["2.2.4"],
		"origin": "benchmark",
		"parameters": ["absent_packages"],
		"facts": ["packages.tftp"],
		"package": "tftp",
	},
	"CM-7.29": {
		"title": "autofs is not in use",
		"requirement": "the autofs package is not installed, or none of its units (autofs.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.1"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.autofs", "services[autofs.service]"],
		"service": "autofs",
		"units": ["autofs.service"],
	},
	"CM-7.30": {
		"title": "the Avahi daemon is not in use",
		"requirement": "the avahi package is not installed, or none of its units (avahi-daemon.socket, avahi-daemon.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.2"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.avahi", "services[avahi-daemon.socket]"],
		"service": "avahi",
		"units": ["avahi-daemon.socket", "avahi-daemon.service"],
	},
	"CM-7.31": {
		"title": "the Cockpit web console is not in use",
		"requirement": "the cockpit-ws package is not installed, or none of its units (cockpit.socket, cockpit.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.3"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.cockpit-ws", "services[cockpit.socket]"],
		"service": "cockpit-ws",
		"units": ["cockpit.socket", "cockpit.service"],
	},
	"CM-7.32": {
		"title": "the DHCP server is not in use",
		"requirement": "the dhcp-server package is not installed, or none of its units (dhcpd.service, dhcpd6.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.4"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.dhcp-server", "services[dhcpd.service]"],
		"service": "dhcp-server",
		"units": ["dhcpd.service", "dhcpd6.service"],
	},
	"CM-7.33": {
		"title": "the DNS server is not in use",
		"requirement": "the bind package is not installed, or none of its units (named.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.5"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.bind", "services[named.service]"],
		"service": "bind",
		"units": ["named.service"],
	},
	"CM-7.34": {
		"title": "dnsmasq is not in use",
		"requirement": "the dnsmasq package is not installed, or none of its units (dnsmasq.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.6"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.dnsmasq", "services[dnsmasq.service]"],
		"service": "dnsmasq",
		"units": ["dnsmasq.service"],
	},
	"CM-7.35": {
		"title": "the Samba file server is not in use",
		"requirement": "the samba package is not installed, or none of its units (smb.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.7"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.samba", "services[smb.service]"],
		"service": "samba",
		"units": ["smb.service"],
	},
	"CM-7.36": {
		"title": "the Dovecot mail server is not in use",
		"requirement": "the dovecot package is not installed, or none of its units (dovecot.socket, dovecot.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.9"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.dovecot", "services[dovecot.socket]"],
		"service": "dovecot",
		"units": ["dovecot.socket", "dovecot.service"],
	},
	"CM-7.37": {
		"title": "the Cyrus mail server is not in use",
		"requirement": "the cyrus-imapd package is not installed, or none of its units (cyrus-imapd.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.9"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.cyrus-imapd", "services[cyrus-imapd.service]"],
		"service": "cyrus-imapd",
		"units": ["cyrus-imapd.service"],
	},
	"CM-7.38": {
		"title": "the print server is not in use",
		"requirement": "the cups package is not installed, or none of its units (cups.socket, cups.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.11"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.cups", "services[cups.socket]"],
		"service": "cups",
		"units": ["cups.socket", "cups.service"],
	},
	"CM-7.39": {
		"title": "rpcbind is not in use",
		"requirement": "the rpcbind package is not installed, or none of its units (rpcbind.socket, rpcbind.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.12"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.rpcbind", "services[rpcbind.socket]"],
		"service": "rpcbind",
		"units": ["rpcbind.socket", "rpcbind.service"],
	},
	"CM-7.40": {
		"title": "the rsync daemon is not in use",
		"requirement": "the rsync-daemon package is not installed, or none of its units (rsyncd.socket, rsyncd.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.13"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.rsync-daemon", "services[rsyncd.socket]"],
		"service": "rsync-daemon",
		"units": ["rsyncd.socket", "rsyncd.service"],
	},
	"CM-7.41": {
		"title": "the SNMP agent is not in use",
		"requirement": "the net-snmp package is not installed, or none of its units (snmpd.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.14"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.net-snmp", "services[snmpd.service]"],
		"service": "net-snmp",
		"units": ["snmpd.service"],
	},
	"CM-7.42": {
		"title": "the TFTP server is not in use",
		"requirement": "the tftp-server package is not installed, or none of its units (tftp.socket, tftp.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.16"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.tftp-server", "services[tftp.socket]"],
		"service": "tftp-server",
		"units": ["tftp.socket", "tftp.service"],
	},
	"CM-7.43": {
		"title": "the Squid proxy is not in use",
		"requirement": "the squid package is not installed, or none of its units (squid.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.17"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.squid", "services[squid.service]"],
		"service": "squid",
		"units": ["squid.service"],
	},
	"CM-7.44": {
		"title": "the Apache web server is not in use",
		"requirement": "the httpd package is not installed, or none of its units (httpd.socket, httpd.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.18"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.httpd", "services[httpd.socket]"],
		"service": "httpd",
		"units": ["httpd.socket", "httpd.service"],
	},
	"CM-7.45": {
		"title": "the nginx web server is not in use",
		"requirement": "the nginx package is not installed, or none of its units (nginx.service) is enabled or running",
		"stig": [],
		"cis": ["2.1.18"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.nginx", "services[nginx.service]"],
		"service": "nginx",
		"units": ["nginx.service"],
	},
	"CM-7.46": {
		"title": "the Bluetooth service is not in use",
		"requirement": "the bluez package is not installed, or none of its units (bluetooth.service) is enabled or running",
		"stig": [],
		"cis": ["3.1.3"],
		"origin": "benchmark",
		"parameters": ["unused_services"],
		"facts": ["packages.bluez", "services[bluetooth.service]"],
		"service": "bluez",
		"units": ["bluetooth.service"],
	},
	"CM-7.47": {
		"title": "/home is a file system of its own and allows only what it needs",
		"requirement": "/home is a separate mount with nodev, nosuid",
		"stig": ["RHEL-09-231045", "RHEL-09-231050"],
		"cis": ["1.1.2.3.1", "1.1.2.3.2", "1.1.2.3.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["filesystem_mounts", "ansible_facts.ansible_mounts"],
		"mount": "/home",
		"options": ["nodev", "nosuid"],
	},
	"CM-7.48": {
		"title": "/boot is a file system of its own and allows only what it needs",
		"requirement": "/boot is a separate mount with nodev, nosuid",
		"stig": ["RHEL-09-231095", "RHEL-09-231100"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["filesystem_mounts", "ansible_facts.ansible_mounts"],
		"mount": "/boot",
		"options": ["nodev", "nosuid"],
	},
	"CM-7.49": {
		"title": "/dev/shm is a file system of its own and allows only what it needs",
		"requirement": "/dev/shm is a separate mount with nodev, nosuid, noexec",
		"stig": ["RHEL-09-231110", "RHEL-09-231115", "RHEL-09-231120"],
		"cis": ["1.1.2.2.1", "1.1.2.2.2", "1.1.2.2.3", "1.1.2.2.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["filesystem_mounts", "ansible_facts.ansible_mounts", "mount_options.dev_shm"],
		"mount": "/dev/shm",
		"options": ["nodev", "nosuid", "noexec"],
	},
	"CM-7.50": {
		"title": "/tmp is a file system of its own and allows only what it needs",
		"requirement": "/tmp is a separate mount with nodev, nosuid, noexec",
		"stig": ["RHEL-09-231125", "RHEL-09-231130", "RHEL-09-231135"],
		"cis": ["1.1.2.1.1", "1.1.2.1.2", "1.1.2.1.3", "1.1.2.1.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["filesystem_mounts", "ansible_facts.ansible_mounts", "mount_options.tmp"],
		"mount": "/tmp",
		"options": ["nodev", "nosuid", "noexec"],
	},
	"CM-7.51": {
		"title": "/var is a file system of its own and allows only what it needs",
		"requirement": "/var is a separate mount with nodev, nosuid",
		"stig": ["RHEL-09-231140"],
		"cis": ["1.1.2.4.1", "1.1.2.4.2", "1.1.2.4.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["filesystem_mounts", "ansible_facts.ansible_mounts"],
		"mount": "/var",
		"options": ["nodev", "nosuid"],
	},
	"CM-7.52": {
		"title": "/var/log is a file system of its own and allows only what it needs",
		"requirement": "/var/log is a separate mount with nodev, nosuid, noexec",
		"stig": ["RHEL-09-231145", "RHEL-09-231150", "RHEL-09-231155"],
		"cis": ["1.1.2.6.1", "1.1.2.6.2", "1.1.2.6.3", "1.1.2.6.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["filesystem_mounts", "ansible_facts.ansible_mounts"],
		"mount": "/var/log",
		"options": ["nodev", "nosuid", "noexec"],
	},
	"CM-7.53": {
		"title": "/var/log/audit is a file system of its own and allows only what it needs",
		"requirement": "/var/log/audit is a separate mount with nodev, nosuid, noexec",
		"stig": ["RHEL-09-231160", "RHEL-09-231165", "RHEL-09-231170"],
		"cis": ["1.1.2.7.1", "1.1.2.7.2", "1.1.2.7.3", "1.1.2.7.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["filesystem_mounts", "ansible_facts.ansible_mounts"],
		"mount": "/var/log/audit",
		"options": ["nodev", "nosuid", "noexec"],
	},
	"CM-7.54": {
		"title": "/var/tmp is a file system of its own and allows only what it needs",
		"requirement": "/var/tmp is a separate mount with nodev, nosuid, noexec",
		"stig": ["RHEL-09-231175", "RHEL-09-231180", "RHEL-09-231185"],
		"cis": ["1.1.2.5.1", "1.1.2.5.2", "1.1.2.5.3", "1.1.2.5.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["filesystem_mounts", "ansible_facts.ansible_mounts"],
		"mount": "/var/tmp",
		"options": ["nodev", "nosuid", "noexec"],
	},
	"CM-7.55": {
		"title": "programs on the EFI partition cannot gain privileges",
		"requirement": "/boot/efi is mounted with nosuid",
		"stig": ["RHEL-09-231105"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["filesystem_mounts"],
		"mount": "/boot/efi",
		"options": ["nosuid"],
	},
	"CM-7.56": {
		"title": "the kernel keeps user and kernel page tables apart",
		"requirement": "pti=on on every boot entry and in GRUB_CMDLINE_LINUX",
		"stig": ["RHEL-09-212050"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["grub.kernel_args with grub.default_cmdline_linux", "bootloader.grub_config"],
	},
	"CM-7.57": {
		"title": "packages come from supported repositories",
		"requirement": "no enabled repository is EPEL",
		"stig": ["RHEL-09-215035"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["dnf_repolist"],
	},
	"CM-7.58": {
		"title": "the firewall is installed",
		"requirement": "the firewalld package is installed",
		"stig": ["RHEL-09-251010"],
		"cis": ["4.1.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["packages.firewalld"],
	},
	"CM-7.59": {
		"title": "the firewall is running",
		"requirement": "firewalld.service is enabled and running",
		"stig": ["RHEL-09-251015"],
		"cis": ["4.1.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["services.firewalld", "services[firewalld.service]"],
	},
	"CM-7.60": {
		"title": "chrony does not serve time",
		"requirement": "port is 0 in chrony.conf",
		"stig": ["RHEL-09-252025"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["chrony_conf.port"],
	},
	"CM-7.61": {
		"title": "chrony takes no commands from the network",
		"requirement": "cmdport is 0 in chrony.conf",
		"stig": ["RHEL-09-252030"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["chrony_conf.cmdport"],
	},
	"CM-7.62": {
		"title": "the desktop starts nothing from removable media",
		"requirement": "autorun-never is true and locked",
		"stig": ["RHEL-09-271030"],
		"cis": ["1.8.5"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["gnome.autorun_never with gnome_writable.autorun_never", "initial_setup.gdm_autorun_never_enabled with gdm_autorun_override_allowed"],
	},
	"CM-7.63": {
		"title": "USBGuard is installed",
		"requirement": "the usbguard package is installed",
		"stig": ["RHEL-09-291015"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["packages.usbguard"],
	},
	"CM-7.64": {
		"title": "USBGuard is running",
		"requirement": "usbguard is active, and enabled where the unit state is known",
		"stig": ["RHEL-09-291020"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["services.usbguard", "services[usbguard.service]"],
	},
	"CM-7.65": {
		"title": "the application allow-list is installed",
		"requirement": "the fapolicyd package is installed",
		"stig": ["RHEL-09-433010"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["packages.fapolicyd"],
	},
	"CM-7.66": {
		"title": "the application allow-list is running",
		"requirement": "fapolicyd is active, and enabled where the unit state is known",
		"stig": ["RHEL-09-433015"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["services.fapolicyd", "services[fapolicyd.service]"],
	},
	"CM-7.67": {
		"title": "the application allow-list denies what it does not name",
		"requirement": "permissive is 0, and the last compiled rule denies everything",
		"stig": ["RHEL-09-433016"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["fapolicyd.permissive with fapolicyd.compiled_rules"],
	},
	"CM-7.68": {
		"title": "mail is accepted from this host only",
		"requirement": "no mail transfer agent listens on an address other than loopback",
		"stig": [],
		"cis": ["2.1.19"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["mta.has_mta", "mta.non_loopback_listeners"],
	},
}

# STIG rules the spine puts on this control that no check covers, each with its reason
NOT_COVERED := {"RHEL-09-251035": "It is decided by a written attestation that the open services match the site's register of ports and services (PPSM). No collected fact decides it; stig_rhel_9 asks for the attestation."}

# a name the adopting organisation took out of a list, a host with no EFI partition to protect, a host without a desktop,
# and a virtual machine with no USB device attached
_not_applicable contains id if {
	some id, c in CHECKS
	some field, name in {"module": "disabled_kernel_modules", "package": "absent_packages", "service": "unused_services"}
	subject := c[field]
	not lower(subject) in {lower(x) | some x in _p(name)}
}

_not_applicable contains id if {
	some id, c in CHECKS
	c.mount == "/boot/efi"
	_no_efi_options
}

_no_efi_options if {
	is_string(input.boot_firmware)
	lower(trim_space(input.boot_firmware)) == "bios"
}

# vfat has no owner or set-user-ID bit to honour
_no_efi_options if {
	some path in [["filesystem_mounts"], ["ansible_facts", "ansible_mounts"]]
	some m in object.get(input, path, [])
	m.mount == "/boot/efi"
	lower(m.fstype) == "vfat"
}

_not_applicable contains "CM-7.62" if _no_gui

_not_applicable contains id if {
	some id in ["CM-7.63", "CM-7.64"]
	input.virtual_machine == true
	input.usb_peripherals == []
}

not_applicable := _not_applicable

# ---- kernel modules, packages and services: the parameter lists say which apply (see not_applicable)

readings contains _reading(id, sprintf("modprobe.%s", [c.module]), _modprobe_state(v), v) if {
	some id, c in CHECKS
	count(c.stig) > 0
	v := object.get(input, ["modprobe", c.module], null)
	v != null
}

# blocked as the STIG asks: `install <module> /bin/false` and `blacklist <module>`
_modprobe_state(v) := "invalid" if {
	not is_boolean(_get(v, "blacklisted"))
} else := _state(v.blacklisted) if {
	v.install == "/bin/false"
} else := "unmet"

readings contains _reading(id, source, _kmod_state(m), m) if {
	some id, c in CHECKS
	some source, path in {
		"disabled_network_modules.modules": ["disabled_network_modules", "modules"],
		"disabled_filesystem_modules.modules": ["disabled_filesystem_modules", "modules"],
	}
	some m in object.get(input, path, [])
	m.module == c.module
}

_kmod_state(m) := _state(m.available == false) if {
	is_boolean(m.available)
	not _off(m)
} else := "invalid" if {
	not is_boolean(_get(m, "disabled"))
} else := "invalid" if {
	not is_boolean(_get(m, "loaded"))
} else := _state(_off(m)) if {
	_off(m)
} else := "unmet"

_off(m) if {
	m.disabled == true
	m.loaded == false
}

readings contains r if {
	some id, c in CHECKS
	some r in _package_readings(id, c.package, false)
}

readings contains _reading(id, sprintf("packages.%s", [c.service]), _bool_state(v, false), v) if {
	some id, c in CHECKS
	v := object.get(input, ["packages", c.service], null)
	v != null
	v != true
}

# installed: every unit has to be reported, and none may be enabled or running
readings contains _reading(id, sprintf("services[%s]", [u]), _unit_off_state(v), v) if {
	some id, c in CHECKS
	input.packages[c.service] == true
	some u in c.units
	v := object.get(input, ["services", u], null)
}

_unit_off_state(v) := "invalid" if {
	not _unit_readable(v)
} else := "unmet" if {
	lower(v.status) in {"enabled", "enabled-runtime", "linked", "linked-runtime"}
} else := "invalid" if {
	count({lower(v.status)} & _off_status) == 0
} else := _state(lower(v.state) in {"inactive", "stopped", "dead", "failed"})

# what `systemctl is-enabled` prints for a unit that nothing starts at boot by itself
_off_status := {"disabled", "masked", "masked-runtime", "static", "indirect", "generated", "transient", "alias", "not-found"}

# ---- mounts

readings contains _reading(id, "filesystem_mounts", _mount_state(v, c.mount, c.options), _at(v, c.mount)) if {
	some id, c in CHECKS
	v := object.get(input, ["filesystem_mounts"], null)
	v != null
	c.mount
}

# Ansible reports no mount whose device is not a path, so /dev/shm (and a tmpfs /tmp) come from mount_options instead
readings contains _reading(id, "ansible_facts.ansible_mounts", _mount_state(v, c.mount, c.options), _at(v, c.mount)) if {
	some id, c in CHECKS
	v := object.get(input, ["ansible_facts", "ansible_mounts"], null)
	v != null
	not c.mount in object.keys(_option_facts)
}

_mount_state(v, _, _) := "invalid" if not _mounts_readable(v)

_mount_state(v, point, options) := _state(count(_mount_problems(v, point, options)) == 0) if _mounts_readable(v)

_mounts_readable(v) if {
	is_array(v)
	count(v) > 0
	every m in v {
		is_string(m.mount)
		_options(m)
	}
}

_options(m) := {trim_space(o) | some o in split(m.options, ",")} if is_string(m.options)

_options(m) := {o | some o in m.options} if is_array(m.options)

_at(v, point) := [m | is_array(v); some m in v; m.mount == point]

_mount_problems(v, point, _) := ["not mounted"] if count(_at(v, point)) == 0

_mount_problems(v, point, options) := [o | some m in _at(v, point); some o in options; not o in _options(m)] if count(_at(v, point)) > 0

_option_facts := {"/tmp": "tmp", "/dev/shm": "dev_shm"}

readings contains _reading(id, sprintf("mount_options.%s", [_option_facts[c.mount]]), _option_state(v, c.options), v) if {
	some id, c in CHECKS
	v := object.get(input, ["mount_options", _option_facts[c.mount]], null)
	v != null
}

_option_state(v, options) := "invalid" if {
	not is_boolean(_get(v, "exists"))
} else := "unmet" if {
	v.exists == false
} else := "invalid" if {
	some o in options
	not is_boolean(object.get(v, sprintf("has_%s", [o]), null))
} else := _state(count([o | some o in options; v[sprintf("has_%s", [o])] == false]) == 0)

# a unit that systemd will not mount at boot undoes a /tmp that is mounted now
readings contains _reading(id, "services[tmp.mount]", "unmet", input.services["tmp.mount"]) if {
	some id, c in CHECKS
	c.mount == "/tmp"
	input.mount_options.tmp.exists == true
	input.services["tmp.mount"].status in {"masked", "disabled"}
}

# ---- single settings

_boot_args := object.get(input, ["grub", "kernel_args"], null)

_boot_default := object.get(input, ["grub", "default_cmdline_linux"], null)

readings contains _reading("CM-7.56", "grub", _boot_state, {"kernel_args": _boot_args, "default_cmdline_linux": _boot_default}) if {
	some v in [_boot_args, _boot_default]
	v != null
}

_boot_state := "invalid" if {
	not _boot_readable
} else := "met" if {
	_has_pti(_boot_default)
	every a in _boot_args { _has_pti(a) }
} else := "unmet"

_boot_readable if {
	is_string(_boot_default)
	is_array(_boot_args)
	count(_boot_args) > 0
	every a in _boot_args { is_string(a) }
}

readings contains _reading("CM-7.56", "bootloader.grub_config", _grub_text_state(v), "GRUB_CMDLINE_LINUX") if {
	v := object.get(input, ["bootloader", "grub_config"], null)
	v != null
}

_grub_text_state(v) := "invalid" if {
	not _usable_text(v)
} else := "met" if {
	some l in _lines(v)
	startswith(l, "GRUB_CMDLINE_LINUX=")
	_has_pti(trim_prefix(l, "GRUB_CMDLINE_LINUX="))
} else := "unmet"

_has_pti(s) if "pti=on" in regex.split(`[\s"]+`, s)

readings contains _reading("CM-7.57", "dnf_repolist", _repo_state(v), v) if {
	v := object.get(input, ["dnf_repolist"], null)
	v != null
}

_repo_state(v) := "invalid" if {
	not is_array(v)
} else := "invalid" if {
	some r in v
	not _usable_text(_get(r, "id"))
} else := _state(count([r | some r in v; contains(lower(sprintf("%v %v", [r.id, object.get(r, "name", "")])), "epel")]) == 0)

readings contains r if some r in _package_readings("CM-7.58", "firewalld", true)

readings contains r if some r in _unit_enabled_readings("CM-7.59", "firewalld")

readings contains _reading(id, sprintf("chrony_conf.%s", [key]), _zero_state(v), v) if {
	some id, key in {"CM-7.60": "port", "CM-7.61": "cmdport"}
	v := object.get(input, ["chrony_conf", key], null)
	v != null
}

_zero_state(v) := _state(trim_space(v) == "0") if is_string(v)

_zero_state(v) := _state(v == 0) if is_number(v)

_zero_state(v) := "invalid" if {
	not is_string(v)
	not is_number(v)
}

readings contains r if some r in _gs_readings("CM-7.62", ["gnome", "autorun_never"], true)

# the setting without its lock does not answer the check: a user could change it
readings contains _reading("CM-7.62", "gnome_writable.autorun_never", _autorun_lock_state(v), v) if {
	object.get(input, ["gnome", "autorun_never"], null) != null
	v := object.get(input, ["gnome_writable", "autorun_never"], null)
}

_autorun_lock_state(v) := "invalid" if v == null

_autorun_lock_state(v) := _gs_bool_state(v, false) if v != null

readings contains _reading("CM-7.62", "initial_setup.gdm_autorun_never_enabled", _bool_state(v, true), v) if {
	v := object.get(input, ["initial_setup", "gdm_autorun_never_enabled"], null)
	v != null
}

# the lock on the key belongs to the CIS shape: with the setting and without the lock there is no answer
readings contains _reading("CM-7.62", "initial_setup.gdm_autorun_override_allowed", _bool_state(v, false), v) if {
	object.get(input, ["initial_setup", "gdm_autorun_never_enabled"], null) != null
	v := object.get(input, ["initial_setup", "gdm_autorun_override_allowed"], null)
}

readings contains r if some r in _package_readings("CM-7.63", "usbguard", true)

readings contains r if some r in _unit_in_use_readings("CM-7.64", "usbguard")

readings contains r if some r in _package_readings("CM-7.65", "fapolicyd", true)

readings contains r if some r in _unit_in_use_readings("CM-7.66", "fapolicyd")

_permissive := object.get(input, ["fapolicyd", "permissive"], null)

_compiled := object.get(input, ["fapolicyd", "compiled_rules"], null)

readings contains _reading("CM-7.67", "fapolicyd", _fapolicyd_state, {"permissive": _permissive, "last_rule": _last_rule}) if {
	some v in [_permissive, _compiled]
	v != null
}

default _last_rule := null

_last_rule := _compiled[count(_compiled) - 1] if {
	is_array(_compiled)
	count(_compiled) > 0
}

_fapolicyd_state := "invalid" if {
	not is_string(_last_rule)
} else := "invalid" if {
	_zero_state(_permissive) == "invalid"
} else := _state(regex.match(`^\s*deny(_audit|_log)?\s+perm=any\s+all\s*:\s*all\s*$`, _last_rule)) if {
	_zero_state(_permissive) == "met"
} else := "unmet"

readings contains _reading("CM-7.68", "mta", _mta_state(v), v) if {
	v := object.get(input, ["mta"], null)
	v != null
}

_mta_state(v) := "met" if {
	v.has_mta == false
} else := "invalid" if {
	not is_object(v)
} else := "invalid" if {
	not is_boolean(object.get(v, "has_mta", true))
} else := "invalid" if {
	not is_array(_get(v, "non_loopback_listeners"))
} else := "unmet" if {
	count(v.non_loopback_listeners) > 0
} else := "invalid" if {
	not _interfaces_readable(v)
} else := _state(count(_open_interfaces(v)) == 0)

# Postfix states inet_interfaces on every host that has it; where it is reported absent the listeners alone answer
_interfaces_readable(v) if is_string(v.inet_interfaces)

_interfaces_readable(v) if {
	object.get(v, "inet_interfaces", null) == null
	input.packages.postfix == false
}

_loopback := {"127.0.0.1", "::1", "[::1]", "localhost", "loopback-only"}

_open_interfaces(v) := [t | some t in regex.split(`[\s,]+`, lower(trim_space(object.get(v, "inet_interfaces", "localhost")))); not t in _loopback] if is_string(v.inet_interfaces)

_open_interfaces(v) := [] if not is_string(_get(v, "inet_interfaces"))

# BEGIN golden block: core (stamped by scripts/gen_golden_index.py; edit golden/blocks/core.rego.tmpl)

# How a verdict is reached. The module above states CHECKS (what is checked) and `readings` (what the facts say).
# A reading is {check, source, state, observed}; `source` is the input path it came from, and `state` is
#   met      the fact was read and satisfies the check
#   unmet    the fact was read and does not
#   unset    the file was read and does not set the option
#   invalid  the fact was sent and cannot be read (wrong type, unreadable text, or unable to decide)
# When one setting is collected in two shapes, each gives a reading. Any unmet reading fails the check, then any
# invalid one leaves it without evidence, then one met reading passes it; unset counts when nothing else was read,
# because another source may see a drop-in file the first does not. No reading at all is evidence_missing.

CONTROL_STATUSES := ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

# (the underscores keep the library's check counter from reading this object as a table of checks)
_reading(_id, _path, _verdict, _seen) := {"check": _id, "source": _path, "state": _verdict, "observed": _seen}

# the state of a yes/no comparison made on a readable fact
_state(true) := "met"

_state(false) := "unmet"

# a boolean fact that must hold the wanted value; anything that is not a boolean is not read
_bool_state(v, want) := _state(v == want) if is_boolean(v)

_bool_state(v, _) := "invalid" if not is_boolean(v)

# a field of a row, null when the row lacks it. `not is_string(row.x)` is undefined, not true, when x is missing, and a
# row would drop out of the check without a word: test a field through _get before negating a test on it.
_get(row, key) := object.get(row, key, null) if {
	is_object(row)
} else := null

_whole(v) if {
	is_number(v)
	v == floor(v)
}

# ---- parameters: data.golden.parameters.rhel_9 holds the golden defaults, input.parameters.<name> replaces one

default _specs := {}

_specs := data.golden.parameters.rhel_9

_parameter_names := {p | some _, c in CHECKS; some p in c.parameters}

# {kind, golden, given, value, relation}: `value` is what the checks use. An override that is not a usable value is
# not applied: the golden default stays in force and the override is reported.
parameters[name] := row if {
	some name in _parameter_names
	spec := _specs[name]
	given := object.get(input, ["parameters", name], null)
	relation := _relation(spec, given)
	row := {
		"kind": spec.kind,
		"floor": object.get(spec, "floor", null),
		"golden": spec.default,
		"given": given,
		"value": _effective(spec, given, relation),
		"relation": relation,
	}
}

_effective(spec, _, relation) := spec.default if relation in {"default", "invalid"}

_effective(_, given, relation) := given if not relation in {"default", "invalid"}

_relation(spec, given) := "default" if {
	given == null
} else := _number_relation(spec, given) if {
	spec.kind in {"at_most", "at_least", "zero_or_at_least"}
} else := _list_relation(spec, given) if {
	spec.kind in {"allowed", "required"}
} else := _text_relation(spec, given)

_number_relation(spec, given) := "invalid" if {
	not _usable_number(spec, given)
} else := "equal" if {
	given == spec.default
} else := "stricter" if {
	_stricter_number(spec, given)
} else := "looser"

_usable_number(spec, n) if {
	_whole(n)
	is_number(spec.floor)
	n >= spec.floor
}

_stricter_number(spec, n) if {
	spec.kind == "at_most"
	n < spec.default
}

_stricter_number(spec, n) if {
	spec.kind == "at_least"
	n > spec.default
}

_stricter_number(spec, n) if {
	spec.kind == "zero_or_at_least"
	n == 0
}

_stricter_number(spec, n) if {
	spec.kind == "zero_or_at_least"
	spec.default != 0
	n > spec.default
}

_list_relation(spec, given) := "invalid" if {
	not _usable_list(spec, given)
} else := "equal" if {
	{x | some x in given} == {x | some x in spec.default}
} else := "stricter" if {
	_stricter_list(spec, {x | some x in given}, {x | some x in spec.default})
} else := "looser"

# `closed`: each entry has a check of its own, so a name no check covers cannot be enforced and is refused
_usable_list(spec, given) if {
	is_array(given)
	count(given) > 0
	every x in given {
		is_string(x)
		trim_space(x) != ""
	}
	every x in given { _enforceable(spec, x) }
}

_enforceable(spec, _) if object.get(spec, "closed", false) == false

_enforceable(spec, x) if x in spec.default

# allowed: fewer permitted values is stricter; required: more required values is stricter. A list that neither
# contains nor is contained in the golden one is not shown to be as strict, and reads as looser.
_stricter_list(spec, given, golden) if {
	spec.kind == "allowed"
	count(given - golden) == 0
}

_stricter_list(spec, given, golden) if {
	spec.kind == "required"
	count(golden - given) == 0
}

# a text has no order: any other text replaces the golden one and is reported as replaced
_text_relation(spec, given) := "invalid" if {
	not _usable_text(given)
} else := "equal" if {
	given == spec.default
} else := "replaced"

_usable_text(v) if {
	is_string(v)
	trim_space(v) != ""
}

_p(name) := parameters[name].value

# a number against the parameter `name`; undefined when the parameters are not loaded
_num_state(name, v) := "invalid" if {
	not _whole(v)
} else := "met" if {
	_num_ok(parameters[name], v)
} else := "unmet" if {
	is_number(_p(name))
}

_num_ok(p, n) if {
	p.kind == "at_most"
	n >= p.floor
	n <= p.value
}

_num_ok(p, n) if {
	p.kind == "at_least"
	n >= p.value
}

_num_ok(p, n) if {
	p.kind == "zero_or_at_least"
	n == 0
}

_num_ok(p, n) if {
	p.kind == "zero_or_at_least"
	p.value != 0
	n >= p.value
}

# one value against an `allowed` list, letters case-insensitive; undefined when the parameters are not loaded
_allowed_state(name, v) := "invalid" if {
	not is_string(v)
} else := _state(lower(trim_space(v)) in {lower(x) | some x in _p(name)})

# every entry of a comma-separated value is in an `allowed` list, and there is at least one entry
_csv_state(name, v) := "invalid" if {
	not is_string(v)
} else := _state(count({x | some x in _csv(v)} - {lower(x) | some x in _p(name)}) == 0) if {
	count(_csv(v)) > 0
} else := "unmet"

_csv(v) := [x | some part in split(lower(v), ","); x := trim_space(part); x != ""]

# overrides that are not at least as strict as the golden default, or that could not be used
parameter_exceptions := [row |
	some name in sort(object.keys(parameters))
	p := parameters[name]
	p.relation in {"looser", "replaced", "invalid"}
	row := {
		"parameter": name,
		"control": CONTROL,
		"relation": p.relation,
		"golden": p.golden,
		"given": p.given,
		"in_force": p.value,
		"message": sprintf("%s parameter %s: %s", [CONTROL, name, _exception_text(p)]),
	}
]

_exception_text(p) := sprintf("override %s is looser than the golden default %s", [_show(p.given), _show(p.golden)]) if p.relation == "looser"

_exception_text(p) := "override replaces the golden text; it has no order to compare" if p.relation == "replaced"

_exception_text(p) := sprintf("override %s is not a usable value and was not applied; the golden default %s is in force", [_show(p.given), _show(p.golden)]) if p.relation == "invalid"

# ---- status, one row per check

_states[r.check] contains r.state if some r in readings

_parameters_missing(id) if {
	some p in CHECKS[id].parameters
	not p in object.keys(parameters)
}

_status(id) := "evidence_missing" if {
	not _facts_supplied
} else := "evidence_missing" if {
	_parameters_missing(id)
} else := "not_applicable" if {
	id in not_applicable
} else := "fail" if {
	"unmet" in _states[id]
} else := "evidence_missing" if {
	"invalid" in _states[id]
} else := "pass" if {
	"met" in _states[id]
} else := "fail" if {
	"unset" in _states[id]
} else := "evidence_missing"

_show(v) := s if {
	s := json.marshal(v)
	count(s) <= 200
} else := concat("", [substring(json.marshal(v), 0, 200), "..."])

_observed(id, state) := concat("; ", sort([concat(" = ", [r.source, _show(r.observed)]) | some r in readings; r.check == id; r.state == state]))

_sources(id, state) := concat(", ", sort([r.source | some r in readings; r.check == id; r.state == state]))

_plain(v) := concat(", ", v) if is_array(v)

_plain(v) := v if is_string(v)

_plain(v) := format_int(v, 10) if is_number(v)

_required(id) := strings.replace_n({sprintf("{%s}", [n]): _plain(p.value) | some n, p in parameters}, CHECKS[id].requirement)

_cites(c) := concat(", ", array.concat(
	array.concat([concat(" ", ["STIG", s]) | some s in c.stig], [concat(" ", ["CIS", s]) | some s in c.cis]),
	[concat(" ", ["AAC, ATT&CK", s]) | some s in object.get(c, "attack", [])],
))

_detail(id, "evidence_missing") := "evidence missing — no facts supplied" if {
	not _facts_supplied
} else := "evidence missing — golden parameters not loaded (data.golden.parameters.rhel_9)" if {
	_parameters_missing(id)
} else := sprintf("evidence invalid — %s cannot be read; required: %s", [_observed(id, "invalid"), _required(id)]) if {
	"invalid" in _states[id]
} else := sprintf("evidence missing — none of %s collected; required: %s", [concat(", ", CHECKS[id].facts), _required(id)])

_detail(id, "fail") := sprintf("observed %s; required: %s", [_observed(id, "unmet"), _required(id)]) if {
	"unmet" in _states[id]
} else := sprintf("not set in %s; required: %s", [_sources(id, "unset"), _required(id)])

_message(id, status) := sprintf("%s (golden %s; %s): %s — %s", [CONTROL, id, _cites(CHECKS[id]), CHECKS[id].title, _detail(id, status)])

_row_findings(id, status) := [_message(id, status)] if status in {"fail", "evidence_missing"}

_row_findings(_, status) := [] if not status in {"fail", "evidence_missing"}

control_results := [row |
	some id in sort(object.keys(CHECKS))
	c := CHECKS[id]
	status := _status(id)
	row := {
		"id": id,
		"control": CONTROL,
		"title": c.title,
		"status": status,
		"basis": "evidence",
		"in_scope": status != "not_applicable",
		"profile": [],
		"origin": c.origin,
		"stig": c.stig,
		"cis": c.cis,
		"parameters": c.parameters,
		"findings": _row_findings(id, status),
	}
]

control_result_counts := {s: n |
	some s in CONTROL_STATUSES
	n := count([r | some r in control_results; r.status == s])
}

violations := [f | some r in control_results; some f in r.findings]

default compliant := false

compliant if {
	_facts_supplied
	count(control_results) > 0
	every r in control_results { r.status in {"pass", "not_applicable"} }
}

compliance_report := {
	"control": CONTROL,
	"platform": "rhel_9",
	"compliant": compliant,
	"facts_supplied": _facts_supplied,
	"total_controls": count(control_results),
	"passed_controls": control_result_counts.pass,
	"failed_controls": count(violations),
	"not_applicable_controls": control_result_counts.not_applicable,
	"violations": violations,
	"violation_count": count(violations),
	"control_results": control_results,
	"control_result_counts": control_result_counts,
	"parameters": parameters,
	"parameter_exceptions": parameter_exceptions,
}

# END golden block: core

# BEGIN golden block: conf (stamped by scripts/gen_golden_index.py; edit golden/blocks/conf.rego.tmpl)

# Configuration text as collected: comment and blank lines are dropped, "key = value" and "key value" are both read,
# and the last occurrence of a key wins.

_lines(text) := [l |
	some raw in split(text, "\n")
	l := trim_space(raw)
	l != ""
	not startswith(l, "#")
]

_conf_values(text, key) := [trim(m[1], "\"' ") |
	some l in _lines(text)
	some m in regex.find_all_string_submatch_n(sprintf(`(?i)^%s(?:\s*=\s*|\s+)(.*?)\s*$`, [key]), l, 1)
]

_conf_last(text, key) := vs[count(vs) - 1] if {
	vs := _conf_values(text, key)
	count(vs) > 0
}

# a bare option line such as `even_deny_root`
_conf_flag(text, option) if {
	some l in _lines(text)
	regex.match(sprintf(`(?i)^%s(\s|=|$)`, [option]), l)
}

# {state, observed} of a numeric key in configuration text, against the parameter `name`
_conf_num(name, text, key) := {"state": "invalid", "observed": type_name(text)} if {
	not _usable_text(text)
} else := {"state": "unset", "observed": null} if {
	not _conf_last(text, key)
} else := {"state": _num_state(name, _decimal(_conf_last(text, key))), "observed": _conf_last(text, key)} if {
	_is_decimal(_conf_last(text, key))
} else := {"state": "unmet", "observed": _conf_last(text, key)}

_conf_flag_state(text, _) := "invalid" if not _usable_text(text)

_conf_flag_state(text, option) := "met" if {
	_usable_text(text)
	_conf_flag(text, option)
}

_conf_flag_state(text, option) := "unset" if {
	_usable_text(text)
	not _conf_flag(text, option)
}

_is_decimal(s) if regex.match(`^\s*-?[0-9]+\s*$`, s)

_decimal(s) := to_number(regex.replace(trim_space(s), `^(-?)0+([0-9])`, "$1$2"))

# a number the collector reports as its own field, in a shape where an Ansible template may give "365" for 365:
# the CIS modules of this library read both, so the golden modules do
_field_num(v) := to_number(v) if {
	is_string(v)
	regex.match(`^-?(0|[1-9][0-9]*)$`, v)
} else := v

# END golden block: conf

# BEGIN golden block: host (stamped by scripts/gen_golden_index.py; edit golden/blocks/host.rego.tmpl)

# Packages, units and the desktop. input.packages.<name> is a boolean in both shapes. input.services holds two
# shapes: services.<name> is the text of `systemctl is-active` (STIG shape) and services["<name>.service"] is
# {status, state} (CIS shape), where "in use" means enabled and running.

_package_readings(check, name, want) := {_reading(check, sprintf("packages.%s", [name]), _bool_state(v, want), v) |
	v := object.get(input, ["packages", name], null)
	v != null
}

_unit_in_use_readings(check, name) := (_is_active_readings(check, name) | _unit_entry_readings(check, name)) | _unit_absent_readings(check, name)

# a unit that has to come back after a restart as well. `systemctl is-active` says nothing about that, so its text can
# fail the check and cannot pass it: without the unit's entry the check has no answer.
_unit_enabled_readings(check, name) := (_unit_entry_readings(check, name) | _unit_absent_readings(check, name)) | _is_active_only_readings(check, name)

_is_active_only_readings(check, name) := {r | some r in _is_active_readings(check, name); r.state != "met"} | {_reading(check, sprintf("services[%s.service]", [name]), "invalid", "active, and whether it is enabled was not collected") |
	some r in _is_active_readings(check, name)
	r.state == "met"
	unit := concat("", [name, ".service"])
	object.get(input, ["services", unit], null) == null
}

_is_active_readings(check, name) := {_reading(check, sprintf("services.%s", [name]), _is_active_state(v), v) |
	v := object.get(input, ["services", name], null)
	v != null
}

_is_active_state(v) := _state(lower(trim_space(v)) == "active") if is_string(v)

_is_active_state(v) := "invalid" if not is_string(v)

_unit_entry_readings(check, name) := {_reading(check, sprintf("services[%s.service]", [name]), _unit_in_use_state(v), v) |
	unit := concat("", [name, ".service"])
	v := object.get(input, ["services", unit], null)
	v != null
}

_unit_readable(v) if {
	_usable_text(v.status)
	_usable_text(v.state)
}

_unit_in_use_state(v) := "invalid" if {
	not _unit_readable(v)
} else := "met" if {
	v.status == "enabled"
	lower(v.state) in {"running", "active"}
} else := "unmet"

# the unit inventory was collected and does not list the unit
_unit_absent_readings(check, name) := {_reading(check, sprintf("services[%s.service]", [name]), "unset", null) |
	unit := concat("", [name, ".service"])
	is_object(input.services)
	object.get(input.services, unit, null) == null
	some u, _ in input.services
	endswith(u, ".service")
}

# A host without a graphical login has nothing for the GNOME checks to read: input.gui_installed (STIG shape) or
# input.initial_setup.gdm_installed (CIS shape) is false. When both are sent, both must be.
default _no_gui := false

_no_gui if {
	flags := [v |
		some path in [["gui_installed"], ["initial_setup", "gdm_installed"]]
		v := object.get(input, path, null)
		v != null
	]
	count(flags) > 0
	every v in flags { v == false }
}

# `gsettings get` / `gsettings writable` output, or a JSON boolean
_gs_bool_state(v, want) := _state(v == want) if is_boolean(v)

_gs_bool_state(v, want) := _state((lower(trim_space(v)) == "true") == want) if {
	is_string(v)
	lower(trim_space(v)) in {"true", "false"}
} else := "invalid" if not is_boolean(v)

_gs_readings(check, path, want) := {_reading(check, concat(".", path), _gs_bool_state(v, want), v) |
	v := object.get(input, path, null)
	v != null
}

# a GNOME unsigned value: a JSON number or the text gsettings prints ("uint32 600")
_gs_number(v) := to_number(regex.find_all_string_submatch_n(`^\s*uint32\s+([0-9]+)\s*$`, v, 1)[0][1]) if {
	is_string(v)
	regex.match(`^\s*uint32\s+[0-9]+\s*$`, v)
} else := v

# END golden block: host
