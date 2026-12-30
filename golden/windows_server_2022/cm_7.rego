# METADATA
# title: "AAC Golden Benchmark, Windows Server 2022 - CM-7: least functionality"
# custom:
#   class: security
#   framework: golden_windows_server_2022
#   source: aac
#   domains: [windows]
#   coverage:
#     checks: 87
#     cited: 87
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package golden.windows_server_2022.cm_7

# Only what the host needs runs, listens or talks to the internet.
# This is the library's own benchmark: a pass here is not a STIG or a CIS result (docs/GOLDEN_BENCHMARK.md).
# Compared: DISA STIG for Windows Server 2022 V2R11 and CIS Windows Server 2022 Benchmark v5.1.0; golden defaults in
# golden/parameters/windows_server_2022/data.json. Settings of both CIS levels are checked.
#
# Input (the facts the library's STIG and CIS Windows Server 2022 modules read):
#   registry["<HKLM key>"]["<value name>"]             REG_DWORD: number; REG_SZ: text. Keys and names: `registry` in CHECKS
#   registry_users["<SID>"]["<key>"]["<value name>"]   the same for every loaded user profile
#   cis_profile.role or system_info.domain_role        member_server or domain_controller; member, standalone or domain_controller
#   windows_features.<name>                            Installed, Available, Removed or Absent
#   parameters.<name>                                  optional overrides of the golden defaults

import rego.v1

CONTROL := "CM-7"

CHECKS := {
	"CM-7.01": {
		"title": "the locked screen shows no slide show",
		"requirement": "NoLockScreenSlideshow is 1",
		"stig": ["WN22-CC-000010"],
		"cis": ["18.1.1.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization].NoLockScreenSlideshow"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization", "NoLockScreenSlideshow", "number", 1]],
	},
	"CM-7.02": {
		"title": "WDigest keeps no password in memory",
		"requirement": "UseLogonCredential is 0",
		"stig": ["WN22-CC-000020"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\Wdigest].UseLogonCredential"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\Wdigest", "UseLogonCredential", "number", 0]],
	},
	"CM-7.03": {
		"title": "printer drivers are not downloaded over HTTP",
		"requirement": "DisableWebPnPDownload is 1",
		"stig": ["WN22-CC-000150"],
		"cis": ["18.9.20.1.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers].DisableWebPnPDownload"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers", "DisableWebPnPDownload", "number", 1]],
	},
	"CM-7.04": {
		"title": "nothing is printed over HTTP",
		"requirement": "DisableHTTPPrinting is 1",
		"stig": ["WN22-CC-000160"],
		"cis": ["18.9.20.1.6"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers].DisableHTTPPrinting"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers", "DisableHTTPPrinting", "number", 1]],
	},
	"CM-7.05": {
		"title": "the logon screen offers no choice of network",
		"requirement": "DontDisplayNetworkSelectionUI is 1",
		"stig": ["WN22-CC-000170"],
		"cis": ["18.9.29.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System].DontDisplayNetworkSelectionUI"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "DontDisplayNetworkSelectionUI", "number", 1]],
	},
	"CM-7.06": {
		"title": "the program inventory is not sent out",
		"requirement": "DisableInventory is 1",
		"stig": ["WN22-CC-000200"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat].DisableInventory"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat", "DisableInventory", "number", 1]],
	},
	"CM-7.07": {
		"title": "AutoPlay is off for devices without a volume",
		"requirement": "NoAutoplayfornonVolume is 1",
		"stig": ["WN22-CC-000210"],
		"cis": ["18.10.8.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer].NoAutoplayfornonVolume"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer", "NoAutoplayfornonVolume", "number", 1]],
	},
	"CM-7.08": {
		"title": "AutoRun commands are not run",
		"requirement": "NoAutorun is 1",
		"stig": ["WN22-CC-000220"],
		"cis": ["18.10.8.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer].NoAutorun"],
		"registry": [["HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoAutorun", "number", 1]],
	},
	"CM-7.09": {
		"title": "AutoPlay is off for every drive",
		"requirement": "NoDriveTypeAutoRun is 255",
		"stig": ["WN22-CC-000230"],
		"cis": ["18.10.8.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer].NoDriveTypeAutoRun"],
		"registry": [["HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoDriveTypeAutoRun", "number", 255]],
	},
	"CM-7.10": {
		"title": "SmartScreen blocks what it warns about",
		"requirement": "EnableSmartScreen is 1 and ShellSmartScreenLevel is Block",
		"stig": ["WN22-CC-000300"],
		"cis": ["18.10.77.2.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System].EnableSmartScreen", "registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System].ShellSmartScreenLevel"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "EnableSmartScreen", "number", 1], ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "ShellSmartScreenLevel", "text", "Block"]],
	},
	"CM-7.11": {
		"title": "news feeds send no password unencrypted",
		"requirement": "AllowBasicAuthInClear is 0",
		"stig": ["WN22-CC-000400"],
		"cis": ["18.10.58.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\Software\\Policies\\Microsoft\\Internet Explorer\\Feeds].AllowBasicAuthInClear"],
		"registry": [["HKLM\\Software\\Policies\\Microsoft\\Internet Explorer\\Feeds", "AllowBasicAuthInClear", "number", 0]],
	},
	"CM-7.12": {
		"title": "encrypted files are not indexed",
		"requirement": "AllowIndexingEncryptedStoresOrItems is 0",
		"stig": ["WN22-CC-000410"],
		"cis": ["18.10.59.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search].AllowIndexingEncryptedStoresOrItems"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search", "AllowIndexingEncryptedStoresOrItems", "number", 0]],
	},
	"CM-7.13": {
		"title": "a member server does not list its local users",
		"requirement": "EnumerateLocalUsers is 0",
		"stig": ["WN22-MS-000030"],
		"cis": ["18.9.29.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System].EnumerateLocalUsers", "cis_profile.role or system_info.domain_role"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "EnumerateLocalUsers", "number", 0]],
		"role": "member_server",
	},
	"CM-7.14": {
		"title": "the SMB version 1 server is off",
		"requirement": "SMB1 is 0",
		"stig": ["WN22-00-000390"],
		"cis": ["18.4.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters].SMB1"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "SMB1", "number", 0]],
	},
	"CM-7.15": {
		"title": "the SMB version 1 client is off",
		"requirement": "Start is 4",
		"stig": ["WN22-00-000400"],
		"cis": ["18.4.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10].Start"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10", "Start", "number", 4]],
	},
	"CM-7.16": {
		"title": "the print spooler is disabled",
		"requirement": "Start is 4",
		"stig": [],
		"cis": ["5.1", "5.2"],
		"origin": "benchmark",
		"parameters": ["unused_functions"],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler].Start"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler", "Start", "number", 4]],
		"function": "print_spooler",
	},
	"CM-7.17": {
		"title": "the print spooler takes no remote clients",
		"requirement": "RegisterSpoolerRemoteRpcEndPoint is 2",
		"stig": [],
		"cis": ["18.7.1"],
		"origin": "benchmark",
		"parameters": ["unused_functions"],
		"facts": ["registry[HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Printers].RegisterSpoolerRemoteRpcEndPoint"],
		"registry": [["HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Printers", "RegisterSpoolerRemoteRpcEndPoint", "number", 2]],
		"function": "print_server",
	},
	"CM-7.18": {
		"title": "a member server gives no time to others",
		"requirement": "Enabled is 0",
		"stig": [],
		"cis": ["18.9.53.1.2"],
		"origin": "benchmark",
		"parameters": ["unused_functions"],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\W32Time\\TimeProviders\\NtpServer].Enabled", "cis_profile.role or system_info.domain_role"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\W32Time\\TimeProviders\\NtpServer", "Enabled", "number", 0]],
		"role": "member_server",
		"function": "ntp_server",
	},
	"CM-7.19": {
		"title": "IPv6 is off",
		"requirement": "DisabledComponents is 255",
		"stig": [],
		"cis": ["18.6.19.2.1"],
		"origin": "benchmark",
		"parameters": ["unused_functions"],
		"facts": ["registry[HKLM\\SYSTEM\\CurrentControlSet\\Services\\TCPIP6\\Parameters].DisabledComponents"],
		"registry": [["HKLM\\SYSTEM\\CurrentControlSet\\Services\\TCPIP6\\Parameters", "DisabledComponents", "number", 255]],
		"function": "ipv6",
	},
	"CM-7.20": {
		"title": "App Installer is off",
		"requirement": "EnableAppInstaller is 0",
		"stig": [],
		"cis": ["18.10.18.1"],
		"origin": "benchmark",
		"parameters": ["unused_functions"],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller].EnableAppInstaller"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller", "EnableAppInstaller", "number", 0]],
		"function": "app_installer",
	},
	"CM-7.21": {
		"title": "the Windows package manager command line is off",
		"requirement": "EnableWindowsPackageManagerCommandLineInterfaces is 0",
		"stig": [],
		"cis": ["18.10.18.7"],
		"origin": "benchmark",
		"parameters": ["unused_functions"],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller].EnableWindowsPackageManagerCommandLineInterfaces"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller", "EnableWindowsPackageManagerCommandLineInterfaces", "number", 0]],
		"function": "package_manager_cli",
	},
	"CM-7.22": {
		"title": "the locked screen has no camera",
		"requirement": "NoLockScreenCamera is 1",
		"stig": [],
		"cis": ["18.1.1.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization].NoLockScreenCamera"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization", "NoLockScreenCamera", "number", 1]],
	},
	"CM-7.23": {
		"title": "no app uses the camera",
		"requirement": "AllowCamera is 0",
		"stig": [],
		"cis": ["18.10.11.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Camera].AllowCamera"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Camera", "AllowCamera", "number", 0]],
	},
	"CM-7.24": {
		"title": "speech is not sent to an online service",
		"requirement": "AllowInputPersonalization is 0",
		"stig": [],
		"cis": ["18.1.2.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\InputPersonalization].AllowInputPersonalization"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\InputPersonalization", "AllowInputPersonalization", "number", 0]],
	},
	"CM-7.25": {
		"title": "Settings loads no online tips",
		"requirement": "AllowOnlineTips is 0",
		"stig": [],
		"cis": ["18.1.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer].AllowOnlineTips"],
		"registry": [["HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "AllowOnlineTips", "number", 0]],
	},
	"CM-7.26": {
		"title": "multicast DNS is off",
		"requirement": "EnableMDNS is 0",
		"stig": [],
		"cis": ["18.6.4.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient].EnableMDNS"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "EnableMDNS", "number", 0]],
	},
	"CM-7.27": {
		"title": "multicast name resolution (LLMNR) is off",
		"requirement": "EnableMulticast is 0",
		"stig": [],
		"cis": ["18.6.4.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient].EnableMulticast"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "EnableMulticast", "number", 0]],
	},
	"CM-7.28": {
		"title": "fonts are not downloaded",
		"requirement": "EnableFontProviders is 0",
		"stig": [],
		"cis": ["18.6.5.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System].EnableFontProviders"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "EnableFontProviders", "number", 0]],
	},
	"CM-7.29": {
		"title": "peer-to-peer networking is off",
		"requirement": "Disabled is 1",
		"stig": [],
		"cis": ["18.6.10.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Peernet].Disabled"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Peernet", "Disabled", "number", 1]],
	},
	"CM-7.30": {
		"title": "nobody can set up a network bridge",
		"requirement": "NC_AllowNetBridge_NLA is 0",
		"stig": [],
		"cis": ["18.6.11.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Network Connections].NC_AllowNetBridge_NLA"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Network Connections", "NC_AllowNetBridge_NLA", "number", 0]],
	},
	"CM-7.31": {
		"title": "nobody can share the internet connection",
		"requirement": "NC_ShowSharedAccessUI is 0",
		"stig": [],
		"cis": ["18.6.11.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Network Connections].NC_ShowSharedAccessUI"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Network Connections", "NC_ShowSharedAccessUI", "number", 0]],
	},
	"CM-7.32": {
		"title": "the Windows Connect Now wizards are off",
		"requirement": "DisableWcnUi is 1",
		"stig": [],
		"cis": ["18.6.20.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\UI].DisableWcnUi"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\UI", "DisableWcnUi", "number", 1]],
	},
	"CM-7.33": {
		"title": "notifications do not come from the cloud",
		"requirement": "NoCloudApplicationNotification is 1",
		"stig": [],
		"cis": ["18.8.1.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\PushNotifications].NoCloudApplicationNotification"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\PushNotifications", "NoCloudApplicationNotification", "number", 1]],
	},
	"CM-7.34": {
		"title": "device apps are not downloaded by themselves",
		"requirement": "PreventDeviceMetadataFromNetwork is 1",
		"stig": [],
		"cis": ["18.9.7.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Device Metadata].PreventDeviceMetadataFromNetwork"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Device Metadata", "PreventDeviceMetadataFromNetwork", "number", 1]],
	},
	"CM-7.35": {
		"title": "sessions do not move between devices",
		"requirement": "EnableCdp is 0",
		"stig": [],
		"cis": ["18.9.19.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System].EnableCdp"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "EnableCdp", "number", 0]],
	},
	"CM-7.36": {
		"title": "handwriting samples are not shared",
		"requirement": "PreventHandwritingDataSharing is 1",
		"stig": [],
		"cis": ["18.9.20.1.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\TabletPC].PreventHandwritingDataSharing"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\TabletPC", "PreventHandwritingDataSharing", "number", 1]],
	},
	"CM-7.37": {
		"title": "handwriting errors are not reported",
		"requirement": "PreventHandwritingErrorReports is 1",
		"stig": [],
		"cis": ["18.9.20.1.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\HandwritingErrorReports].PreventHandwritingErrorReports"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\HandwritingErrorReports", "PreventHandwritingErrorReports", "number", 1]],
	},
	"CM-7.38": {
		"title": "the internet connection wizard does not call Microsoft",
		"requirement": "ExitOnMSICW is 1",
		"stig": [],
		"cis": ["18.9.20.1.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Internet Connection Wizard].ExitOnMSICW"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Internet Connection Wizard", "ExitOnMSICW", "number", 1]],
	},
	"CM-7.39": {
		"title": "web publishing wizards download nothing",
		"requirement": "NoWebServices is 1",
		"stig": [],
		"cis": ["18.9.20.1.5"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer].NoWebServices"],
		"registry": [["HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoWebServices", "number", 1]],
	},
	"CM-7.40": {
		"title": "online registration is off",
		"requirement": "NoRegistration is 1",
		"stig": [],
		"cis": ["18.9.20.1.7"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Registration Wizard Control].NoRegistration"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Registration Wizard Control", "NoRegistration", "number", 1]],
	},
	"CM-7.41": {
		"title": "search files are not updated from the internet",
		"requirement": "DisableContentFileUpdates is 1",
		"stig": [],
		"cis": ["18.9.20.1.8"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\SearchCompanion].DisableContentFileUpdates"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\SearchCompanion", "DisableContentFileUpdates", "number", 1]],
	},
	"CM-7.42": {
		"title": "Explorer offers no online print orders",
		"requirement": "NoOnlinePrintsWizard is 1",
		"stig": [],
		"cis": ["18.9.20.1.9"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer].NoOnlinePrintsWizard"],
		"registry": [["HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoOnlinePrintsWizard", "number", 1]],
	},
	"CM-7.43": {
		"title": "Explorer offers no publishing to the web",
		"requirement": "NoPublishingWizard is 1",
		"stig": [],
		"cis": ["18.9.20.1.10"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer].NoPublishingWizard"],
		"registry": [["HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoPublishingWizard", "number", 1]],
	},
	"CM-7.44": {
		"title": "Messenger sends no usage data",
		"requirement": "CEIP is 2",
		"stig": [],
		"cis": ["18.9.20.1.11"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Messenger\\Client].CEIP"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Messenger\\Client", "CEIP", "number", 2]],
	},
	"CM-7.45": {
		"title": "Windows sends no usage data",
		"requirement": "CEIPEnable is 0",
		"stig": [],
		"cis": ["18.9.20.1.12"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\SQMClient\\Windows].CEIPEnable"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\SQMClient\\Windows", "CEIPEnable", "number", 0]],
	},
	"CM-7.46": {
		"title": "the clipboard is not shared between devices",
		"requirement": "AllowCrossDeviceClipboard is 0",
		"stig": [],
		"cis": ["18.9.33.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System].AllowCrossDeviceClipboard"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "AllowCrossDeviceClipboard", "number", 0]],
	},
	"CM-7.47": {
		"title": "user activity is not uploaded",
		"requirement": "UploadUserActivities is 0",
		"stig": [],
		"cis": ["18.9.33.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System].UploadUserActivities"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", "UploadUserActivities", "number", 0]],
	},
	"CM-7.48": {
		"title": "the support tool does not talk to a provider",
		"requirement": "DisableQueryRemoteServer is 0",
		"stig": [],
		"cis": ["18.9.49.5.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\ScriptedDiagnosticsProvider\\Policy].DisableQueryRemoteServer"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\ScriptedDiagnosticsProvider\\Policy", "DisableQueryRemoteServer", "number", 0]],
	},
	"CM-7.49": {
		"title": "PerfTrack is off",
		"requirement": "ScenarioExecutionEnabled is 0",
		"stig": [],
		"cis": ["18.9.49.11.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WDI\\{9c5a40da-b965-4fc3-8781-88dd50a6299d}].ScenarioExecutionEnabled"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WDI\\{9c5a40da-b965-4fc3-8781-88dd50a6299d}", "ScenarioExecutionEnabled", "number", 0]],
	},
	"CM-7.50": {
		"title": "the advertising ID is off",
		"requirement": "DisabledByGroupPolicy is 1",
		"stig": [],
		"cis": ["18.9.51.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AdvertisingInfo].DisabledByGroupPolicy"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AdvertisingInfo", "DisabledByGroupPolicy", "number", 1]],
	},
	"CM-7.51": {
		"title": "apps do not share data between users",
		"requirement": "AllowSharedLocalAppData is 0",
		"stig": [],
		"cis": ["18.10.4.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\AppModel\\StateManager].AllowSharedLocalAppData"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\AppModel\\StateManager", "AllowSharedLocalAppData", "number", 0]],
	},
	"CM-7.52": {
		"title": "no content of consumer accounts is shown",
		"requirement": "DisableConsumerAccountStateContent is 1",
		"stig": [],
		"cis": ["18.10.13.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent].DisableConsumerAccountStateContent"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent", "DisableConsumerAccountStateContent", "number", 1]],
	},
	"CM-7.53": {
		"title": "no cloud optimized content is shown",
		"requirement": "DisableCloudOptimizedContent is 1",
		"stig": [],
		"cis": ["18.10.13.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent].DisableCloudOptimizedContent"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent", "DisableCloudOptimizedContent", "number", 1]],
	},
	"CM-7.54": {
		"title": "App Installer has no experimental features",
		"requirement": "EnableExperimentalFeatures is 0",
		"stig": [],
		"cis": ["18.10.18.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller].EnableExperimentalFeatures"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller", "EnableExperimentalFeatures", "number", 0]],
	},
	"CM-7.55": {
		"title": "App Installer does not skip the hash check",
		"requirement": "EnableHashOverride is 0",
		"stig": [],
		"cis": ["18.10.18.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller].EnableHashOverride"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller", "EnableHashOverride", "number", 0]],
	},
	"CM-7.56": {
		"title": "App Installer does not skip the malware scan",
		"requirement": "EnableLocalArchiveMalwareScanOverride is 0",
		"stig": [],
		"cis": ["18.10.18.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller].EnableLocalArchiveMalwareScanOverride"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller", "EnableLocalArchiveMalwareScanOverride", "number", 0]],
	},
	"CM-7.57": {
		"title": "App Installer does not skip the certificate check",
		"requirement": "EnableBypassCertificatePinningForMicrosoftStore is 0",
		"stig": [],
		"cis": ["18.10.18.5"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller].EnableBypassCertificatePinningForMicrosoftStore"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller", "EnableBypassCertificatePinningForMicrosoftStore", "number", 0]],
	},
	"CM-7.58": {
		"title": "a web page cannot start App Installer",
		"requirement": "EnableMSAppInstallerProtocol is 0",
		"stig": [],
		"cis": ["18.10.18.6"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller].EnableMSAppInstallerProtocol"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller", "EnableMSAppInstallerProtocol", "number", 0]],
	},
	"CM-7.59": {
		"title": "the location service is off",
		"requirement": "DisableLocation is 1",
		"stig": [],
		"cis": ["18.10.36.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors].DisableLocation"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors", "DisableLocation", "number", 1]],
	},
	"CM-7.60": {
		"title": "messages are not kept in the cloud",
		"requirement": "AllowMessageSync is 0",
		"stig": [],
		"cis": ["18.10.40.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Messaging].AllowMessageSync"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Messaging", "AllowMessageSync", "number", 0]],
	},
	"CM-7.61": {
		"title": "apps cannot be pushed to the host",
		"requirement": "DisablePushToInstall is 1",
		"stig": [],
		"cis": ["18.10.56.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\PushToInstall].DisablePushToInstall"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\PushToInstall", "DisablePushToInstall", "number", 1]],
	},
	"CM-7.62": {
		"title": "a search does not reach the cloud",
		"requirement": "AllowCloudSearch is 0",
		"stig": [],
		"cis": ["18.10.59.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search].AllowCloudSearch"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search", "AllowCloudSearch", "number", 0]],
	},
	"CM-7.63": {
		"title": "the search box shows no highlights",
		"requirement": "EnableDynamicContentInWSB is 0",
		"stig": [],
		"cis": ["18.10.59.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search].EnableDynamicContentInWSB"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search", "EnableDynamicContentInWSB", "number", 0]],
	},
	"CM-7.64": {
		"title": "the ink workspace suggests no apps",
		"requirement": "AllowSuggestedAppsInWindowsInkWorkspace is 0",
		"stig": [],
		"cis": ["18.10.81.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsInkWorkspace].AllowSuggestedAppsInWindowsInkWorkspace"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsInkWorkspace", "AllowSuggestedAppsInWindowsInkWorkspace", "number", 0]],
	},
	"CM-7.65": {
		"title": "the web proxy is not discovered by itself (WPAD)",
		"requirement": "DisableWpad is 1",
		"stig": [],
		"cis": ["18.11.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp].DisableWpad"],
		"registry": [["HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp", "DisableWpad", "number", 1]],
	},
	"CM-7.66": {
		"title": "NetBIOS names are not resolved on public networks",
		"requirement": "EnableNetbios is 0 or 2",
		"stig": [],
		"cis": ["18.6.4.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient].EnableNetbios"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "EnableNetbios", "one_of", [0, 2]]],
	},
	"CM-7.67": {
		"title": "the ink workspace is off above the lock",
		"requirement": "AllowWindowsInkWorkspace is 0 or 1",
		"stig": [],
		"cis": ["18.10.81.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsInkWorkspace].AllowWindowsInkWorkspace"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsInkWorkspace", "AllowWindowsInkWorkspace", "one_of", [0, 1]]],
	},
	"CM-7.68": {
		"title": "the network mapper is off",
		"requirement": "AllowLLTDIOOnDomain, AllowLLTDIOOnPublicNet, EnableLLTDIO and ProhibitLLTDIOOnPrivateNet are 0",
		"stig": [],
		"cis": ["18.6.9.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD].AllowLLTDIOOnDomain", "registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD].AllowLLTDIOOnPublicNet", "registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD].EnableLLTDIO", "registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD].ProhibitLLTDIOOnPrivateNet"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "AllowLLTDIOOnDomain", "number", 0], ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "AllowLLTDIOOnPublicNet", "number", 0], ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "EnableLLTDIO", "number", 0], ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "ProhibitLLTDIOOnPrivateNet", "number", 0]],
	},
	"CM-7.69": {
		"title": "the network responder is off",
		"requirement": "AllowRspndrOnDomain, AllowRspndrOnPublicNet, EnableRspndr and ProhibitRspndrOnPrivateNet are 0",
		"stig": [],
		"cis": ["18.6.9.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD].AllowRspndrOnDomain", "registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD].AllowRspndrOnPublicNet", "registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD].EnableRspndr", "registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD].ProhibitRspndrOnPrivateNet"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "AllowRspndrOnDomain", "number", 0], ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "AllowRspndrOnPublicNet", "number", 0], ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "EnableRspndr", "number", 0], ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD", "ProhibitRspndrOnPrivateNet", "number", 0]],
	},
	"CM-7.70": {
		"title": "Windows Connect Now sets up no wireless network",
		"requirement": "EnableRegistrars, DisableUPnPRegistrar, DisableInBand802DOT11Registrar, DisableFlashConfigRegistrar and DisableWPDRegistrar are 0",
		"stig": [],
		"cis": ["18.6.20.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars].EnableRegistrars", "registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars].DisableUPnPRegistrar", "registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars].DisableInBand802DOT11Registrar", "registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars].DisableFlashConfigRegistrar", "registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars].DisableWPDRegistrar"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars", "EnableRegistrars", "number", 0], ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars", "DisableUPnPRegistrar", "number", 0], ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars", "DisableInBand802DOT11Registrar", "number", 0], ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars", "DisableFlashConfigRegistrar", "number", 0], ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars", "DisableWPDRegistrar", "number", 0]],
	},
	"CM-7.71": {
		"title": "Windows sends no error reports",
		"requirement": "Disabled is 1 and DoReport is 0",
		"stig": [],
		"cis": ["18.9.20.1.13"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Error Reporting].Disabled", "registry[HKLM\\SOFTWARE\\Policies\\Microsoft\\PCHealth\\ErrorReporting].DoReport"],
		"registry": [["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Error Reporting", "Disabled", "number", 1], ["HKLM\\SOFTWARE\\Policies\\Microsoft\\PCHealth\\ErrorReporting", "DoReport", "number", 0]],
	},
	"CM-7.72": {
		"title": "Help sends no feedback",
		"requirement": "NoImplicitFeedback is 1 in every loaded user profile",
		"stig": [],
		"cis": ["19.6.6.1.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry_users[<SID>][Software\\Policies\\Microsoft\\Assistance\\Client\\1.0].NoImplicitFeedback"],
		"user_registry": [["Software\\Policies\\Microsoft\\Assistance\\Client\\1.0", "NoImplicitFeedback", "number", 1]],
	},
	"CM-7.73": {
		"title": "Windows spotlight is off on the locked screen",
		"requirement": "ConfigureWindowsSpotlight is 2 in every loaded user profile",
		"stig": [],
		"cis": ["19.7.8.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry_users[<SID>][Software\\Policies\\Microsoft\\Windows\\CloudContent].ConfigureWindowsSpotlight"],
		"user_registry": [["Software\\Policies\\Microsoft\\Windows\\CloudContent", "ConfigureWindowsSpotlight", "number", 2]],
	},
	"CM-7.74": {
		"title": "spotlight shows nothing of third parties",
		"requirement": "DisableThirdPartySuggestions is 1 in every loaded user profile",
		"stig": [],
		"cis": ["19.7.8.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry_users[<SID>][Software\\Policies\\Microsoft\\Windows\\CloudContent].DisableThirdPartySuggestions"],
		"user_registry": [["Software\\Policies\\Microsoft\\Windows\\CloudContent", "DisableThirdPartySuggestions", "number", 1]],
	},
	"CM-7.75": {
		"title": "diagnostic data is not used for suggestions",
		"requirement": "DisableTailoredExperiencesWithDiagnosticData is 1 in every loaded user profile",
		"stig": [],
		"cis": ["19.7.8.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry_users[<SID>][Software\\Policies\\Microsoft\\Windows\\CloudContent].DisableTailoredExperiencesWithDiagnosticData"],
		"user_registry": [["Software\\Policies\\Microsoft\\Windows\\CloudContent", "DisableTailoredExperiencesWithDiagnosticData", "number", 1]],
	},
	"CM-7.76": {
		"title": "every spotlight feature is off",
		"requirement": "DisableWindowsSpotlightFeatures is 1 in every loaded user profile",
		"stig": [],
		"cis": ["19.7.8.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry_users[<SID>][Software\\Policies\\Microsoft\\Windows\\CloudContent].DisableWindowsSpotlightFeatures"],
		"user_registry": [["Software\\Policies\\Microsoft\\Windows\\CloudContent", "DisableWindowsSpotlightFeatures", "number", 1]],
	},
	"CM-7.77": {
		"title": "the desktop has no spotlight pictures",
		"requirement": "DisableSpotlightCollectionOnDesktop is 1 in every loaded user profile",
		"stig": [],
		"cis": ["19.7.8.5"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry_users[<SID>][SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent].DisableSpotlightCollectionOnDesktop"],
		"user_registry": [["SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent", "DisableSpotlightCollectionOnDesktop", "number", 1]],
	},
	"CM-7.78": {
		"title": "users do not share files of their profile",
		"requirement": "NoInplaceSharing is 1 in every loaded user profile",
		"stig": [],
		"cis": ["19.7.26.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry_users[<SID>][Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer].NoInplaceSharing"],
		"user_registry": [["Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoInplaceSharing", "number", 1]],
	},
	"CM-7.79": {
		"title": "codecs are not downloaded",
		"requirement": "PreventCodecDownload is 1 in every loaded user profile",
		"stig": [],
		"cis": ["19.7.46.2.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["registry_users[<SID>][Software\\Policies\\Microsoft\\WindowsMediaPlayer].PreventCodecDownload"],
		"user_registry": [["Software\\Policies\\Microsoft\\WindowsMediaPlayer", "PreventCodecDownload", "number", 1]],
	},
	"CM-7.80": {
		"title": "the fax server is not installed",
		"requirement": "Fax is not Installed",
		"stig": ["WN22-00-000320"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["windows_features.Fax"],
		"feature": "Fax",
	},
	"CM-7.81": {
		"title": "the FTP server is not installed",
		"requirement": "Web-Ftp-Service is not Installed, unless {unused_functions} leaves ftp_server out",
		"stig": ["WN22-00-000330"],
		"cis": [],
		"origin": "benchmark",
		"parameters": ["unused_functions"],
		"facts": ["windows_features.Web-Ftp-Service"],
		"feature": "Web-Ftp-Service",
		"function": "ftp_server",
	},
	"CM-7.82": {
		"title": "the Peer Name Resolution Protocol is not installed",
		"requirement": "PNRP is not Installed",
		"stig": ["WN22-00-000340"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["windows_features.PNRP"],
		"feature": "PNRP",
	},
	"CM-7.83": {
		"title": "the simple TCP/IP services are not installed",
		"requirement": "Simple-TCPIP is not Installed",
		"stig": ["WN22-00-000350"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["windows_features.Simple-TCPIP"],
		"feature": "Simple-TCPIP",
	},
	"CM-7.84": {
		"title": "the Telnet client is not installed",
		"requirement": "Telnet-Client is not Installed",
		"stig": ["WN22-00-000360"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["windows_features.Telnet-Client"],
		"feature": "Telnet-Client",
	},
	"CM-7.85": {
		"title": "the TFTP client is not installed",
		"requirement": "TFTP-Client is not Installed",
		"stig": ["WN22-00-000370"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["windows_features.TFTP-Client"],
		"feature": "TFTP-Client",
	},
	"CM-7.86": {
		"title": "the SMB version 1 feature is not installed",
		"requirement": "FS-SMB1 is not Installed",
		"stig": ["WN22-00-000380"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["windows_features.FS-SMB1"],
		"feature": "FS-SMB1",
	},
	"CM-7.87": {
		"title": "PowerShell 2.0 is not installed",
		"requirement": "PowerShell-v2 is not Installed",
		"stig": ["WN22-00-000410"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["windows_features.PowerShell-v2"],
		"feature": "PowerShell-v2",
	},
}

# STIG rules the spine puts on this control that no check covers, each with its reason
NOT_COVERED := {
	"WN22-00-000080": "Decided by a person, not from facts: any allowlisting product may be used, and its rules are judged. The STIG module reads the result as input.attest.wn22_00_000080_met.",
	"WN22-00-000270": "Decided by a person, not from facts: it asks for the documentation of the roles. The STIG module reads the result as input.attest.wn22_00_000270_met.",
	"WN22-DC-000130": "Decided by a person, not from facts: which roles and applications a domain controller needs is a judgement. The STIG module reads the result as input.attest.wn22_dc_000130_met.",
}

# The STIG takes three of these settings out of scope: SMBv1 when the feature is removed, SmartScreen on a classified
# system and the listing of local users on a standalone host. CIS does not, and CIS is the stricter here.
not_applicable := _windows_not_applicable

# BEGIN golden block: windows (stamped by scripts/gen_golden_index.py; edit golden/blocks/windows.rego.tmpl)

# Windows facts, in the shape the library's STIG and CIS Windows modules read. A check names what it reads in its row:
#   registry        list of [key, value name, comparison, wanted]     input.registry
#   user_registry   the same, required in every loaded user profile   input.registry_users.<SID>
#   policy          [key, comparison, wanted]                         input.secedit.system_access
#   right           a privilege constant, held by SIDs; the row's first parameter lists them, and its kind says whether
#                   they are the only ones allowed or the ones required            input.secedit.privilege_rights
#   audit           a subcategory GUID; the row's first parameter lists the events required    input.audit_policy
#   role            domain_controller or member_server, when the check is for one role only
#   function        a name the row's first parameter lists; the check applies while the list holds it
#   feature         a Windows feature that must not be installed               input.windows_features
#   fact            [path in the input, comparison, wanted]; null is read as "not set"
#
# A key or a value name is matched without regard to case, as Windows does: the two modules spell some differently.
# A key that is not in the facts was not read, and the check has no answer. The collector sends {} for a key it looked up
# that holds none of the values: then a required value is not set and the check fails.
# Role: input.system_info.domain_role (STIG shape) or input.cis_profile.role (CIS shape). A check for one role has no
# answer until one of them is sent, and none when they disagree.

_registry_values[[lower(path), lower(name)]] contains {"source": sprintf("registry[%s].%s", [path, name]), "value": v} if {
	some path, values in input.registry
	some name, v in values
}

_registry_unreadable[lower(path)] contains {"source": sprintf("registry[%s]", [path]), "value": values} if {
	some path, values in input.registry
	not is_object(values)
}

# {check id: what the row's field names}, for the rows that have the field
_rows(field) := {id: v |
	some id, c in CHECKS
	v := object.get(c, field, null)
	v != null
}

_first_parameter(id) := object.get(CHECKS, [id, "parameters", 0], null)

_keys_read contains lower(path) if {
	some path, values in input.registry
	is_object(values)
}

_section_state(v) := "sent" if {
	is_object(v)
	count(v) > 0
} else := "not collected" if {
	v in {null, {}}
} else := "invalid"

_section(path) := object.get(input, path, null)

# ---- role

_role_facts["system_info.domain_role"] := v if {
	v := _section(["system_info", "domain_role"])
	v != null
}

_role_facts["cis_profile.role"] := v if {
	v := _section(["cis_profile", "role"])
	v != null
}

_role_named := {"domain_controller": "domain_controller", "member": "member_server", "standalone": "member_server", "member_server": "member_server"}

_role_of(v) := _role_named[v] if {
	is_string(v)
} else := "not readable"

_role := r if {
	roles := {_role_of(v) | some v in _role_facts}
	count(roles) == 1
	some r in roles
	r in {"domain_controller", "member_server"}
}

# the checks that apply whatever the role is, and those of the role the host has
_judged := (object.keys(CHECKS) - object.keys(_rows("role"))) | {id | some id, role in _rows("role"); role == _role}

readings contains _reading(id, "system_info.domain_role, cis_profile.role", "invalid", _role_facts) if {
	some id, _ in _rows("role")
	not _role
	_facts_supplied
}

# the host has the other role, or the adopting organisation took the function out of the list
_windows_not_applicable contains id if {
	some id, role in _rows("role")
	role != _role
}

_windows_not_applicable contains id if {
	some id, name in _rows("function")
	count({name} - {f | some f in _p(_first_parameter(id))}) == 1
}

# ---- registry

readings contains _reading(id, "registry", "invalid", type_name(input.registry)) if {
	some id, _ in _rows("registry")
	_section_state(_section(["registry"])) == "invalid"
}

readings contains r if {
	_section_state(_section(["registry"])) == "sent"
	some id, settings in _rows("registry")
	id in _judged
	some s in settings
	some r in _registry_readings(id, CHECKS[id], s)
}

_registry_readings(id, c, s) := (_present | _unreadable) | {_missing_reading(id, c, s) | count(_present | _unreadable) == 0} if {
	key := lower(s[0])
	_present := {_reading(id, row.source, _setting_state(s[2], s[3], row.value), row.value) | some row in _registry_values[[key, lower(s[1])]]}
	_unreadable := {_reading(id, row.source, "invalid", row.value) | some row in _registry_unreadable[key]}
}

# the registry was read and the value is not in it. The collector leaves out a value that does not exist, and a key it could
# not open: without the key nothing shows that it was read, whatever the check asks of the value. When the key is there, a
# value that must be absent is met, and a check of several values fails at once: `unset` would give way to another value
# that is met.
_missing_reading(id, c, s) := _reading(id, sprintf("registry[%s].%s", [s[0], s[1]]), _missing_state(c, s), _missing_seen(s))

_missing_seen(s) := "the value is not in the key" if {
	lower(s[0]) in _keys_read
} else := "the key is not in the facts"

_missing_state(c, s) := "met" if {
	lower(s[0]) in _keys_read
	s[2] == "absent"
} else := "unmet" if {
	lower(s[0]) in _keys_read
	count(c.registry) > 1
} else := "unset" if {
	lower(s[0]) in _keys_read
} else := "invalid"

# comparisons. A REG_DWORD arrives as a JSON number and a REG_SZ as text, also when it holds a number; the wrong type
# is a fault of the collection and leaves the check without an answer.
_setting_state("number", want, v) := "invalid" if {
	not is_number(v)
} else := _state(v == want)

_setting_state("one_of", want, v) := "invalid" if {
	not is_number(v)
} else := _state(v in {x | some x in want})

_setting_state("parameter", name, v) := _num_state(name, v)

_setting_state("digits", want, v) := "invalid" if {
	not _digits(v)
} else := _state(to_number(trim_space(v)) == want)

_setting_state("text", want, v) := "invalid" if {
	not is_string(v)
} else := _state(lower(trim_space(v)) == lower(want))

_setting_state("any text", _, v) := "invalid" if {
	not is_string(v)
} else := _state(trim_space(v) != "")

_setting_state("absent", _, v) := "invalid" if {
	v == null
} else := _state(v in {"", []})

_digits(v) if {
	is_string(v)
	regex.match(`^\s*[0-9]+\s*$`, v)
}

# ---- user profiles: each loaded one must comply. Every hive is a user's, whatever the form of its SID (a Microsoft Entra ID
# account is S-1-12-1-...), except the default one, the service accounts (S-1-5-18, -19, -20), the virtual accounts of
# services (S-1-5-80-...) and IIS application pools (S-1-5-82-...), and the _Classes hives.

_user_hives := {sid: hive |
	some sid, hive in input.registry_users
	regex.match(`^(\.default|s-1-5-(18|19|20)|s-1-5-(80|82)-.*|.*_classes)$`, lower(sid)) == false
}

readings contains _reading(id, "registry_users", "invalid", type_name(input.registry_users)) if {
	some id, _ in _rows("user_registry")
	_section_state(_section(["registry_users"])) == "invalid"
}

readings contains _reading(id, sprintf("registry_users[%s][%s].%s", [sid, s[0], s[1]]), _user_state(hive, s), _user_value(hive, s)) if {
	some id, settings in _rows("user_registry")
	some s in settings
	some sid, hive in _user_hives
}

_user_values(hive, s) := [v |
	some path, values in hive
	lower(path) == lower(s[0])
	some name, v in values
	lower(name) == lower(s[1])
]

_user_unreadable(hive, _) if not is_object(hive)

_user_unreadable(hive, s) if {
	some path, values in hive
	lower(path) == lower(s[0])
	not is_object(values)
}

# the profile holds the key, with or without the value
_user_key_read(hive, s) if {
	some path, _ in hive
	lower(path) == lower(s[0])
}

_user_state(hive, s) := "invalid" if {
	_user_unreadable(hive, s)
} else := "invalid" if {
	not _user_key_read(hive, s)
} else := "unmet" if {
	count(_user_values(hive, s)) == 0
} else := "unmet" if {
	some v in _user_values(hive, s)
	_setting_state(s[2], s[3], v) == "unmet"
} else := "invalid" if {
	some v in _user_values(hive, s)
	_setting_state(s[2], s[3], v) == "invalid"
} else := "met"

_user_value(hive, s) := "not readable" if {
	_user_unreadable(hive, s)
} else := "the key is not in the facts" if {
	not _user_key_read(hive, s)
} else := "not set" if {
	count(_user_values(hive, s)) == 0
} else := _user_values(hive, s)

# ---- account policy (secedit)

readings contains _reading(id, "secedit.system_access", "invalid", "not an object") if {
	some id, _ in _rows("policy")
	_section_state(_section(["secedit", "system_access"])) == "invalid"
}

readings contains _reading(id, sprintf("secedit.system_access.%s", [policy[0]]), state, v) if {
	_section_state(_section(["secedit", "system_access"])) == "sent"
	some id, policy in _rows("policy")
	some k, v in input.secedit.system_access
	k == policy[0]
	state := _setting_state(policy[1], policy[2], v)
}

readings contains _reading(id, sprintf("secedit.system_access.%s", [policy[0]]), "unset", null) if {
	_section_state(_section(["secedit", "system_access"])) == "sent"
	some id, policy in _rows("policy")
	count({policy[0]} - object.keys(input.secedit.system_access)) == 1
}

# ---- user rights (secedit): a right nobody holds is left out of the export, so an absent one is an empty list

readings contains _reading(id, "secedit.privilege_rights", "invalid", "not an object") if {
	some id, _ in _rows("right")
	_section_state(_section(["secedit", "privilege_rights"])) == "invalid"
}

readings contains _reading(id, sprintf("secedit.privilege_rights.%s", [right]), _right_state(parameters[_first_parameter(id)], v), v) if {
	_section_state(_section(["secedit", "privilege_rights"])) == "sent"
	some id, right in _rows("right")
	id in _judged
	some v in _holders_sent(right)
}

# what the facts say of a right, under any spelling of its name; an empty list when it is not there
_holders_sent(right) := found if {
	found := [v | some name, v in input.secedit.privilege_rights; lower(name) == lower(right)]
	count(found) > 0
} else := [[]]

_right_state(p, v) := "invalid" if {
	not _sid_list(v)
} else := _state(count(_sids(v) - _sids(p.value)) == 0) if {
	p.kind == "allowed"
} else := _state(count(_sids(p.value) - _sids(v)) == 0)

_sid_list(v) if {
	is_array(v)
	every s in v { is_string(s) }
}

_sids(v) := {upper(trim_left(trim_space(s), "*")) | some s in v}

# ---- advanced audit policy: 0 none, 1 success, 2 failure, 3 both

readings contains _reading(id, "audit_policy", "invalid", type_name(input.audit_policy)) if {
	some id, _ in _rows("audit")
	_section_state(_section(["audit_policy"])) == "invalid"
}

# a subcategory that is not in the facts gives no reading: the collector leaves out one it could not tell apart
readings contains _reading(id, sprintf("audit_policy[%s]", [guid]), _audit_state(_p(_first_parameter(id)), v), v) if {
	_section_state(_section(["audit_policy"])) == "sent"
	some id, audit in _rows("audit")
	id in _judged
	some guid, v in input.audit_policy
	lower(guid) == audit
}

_audit_events := {0: set(), 1: {"success"}, 2: {"failure"}, 3: {"success", "failure"}}

_audit_state(want, v) := "invalid" if {
	not v in object.keys(_audit_events)
} else := _state(count({lower(trim_space(e)) | some e in want} - _audit_events[v]) == 0)

# ---- Windows features: "Absent" is a name the host's Windows does not know

readings contains _reading(id, "windows_features", "invalid", type_name(input.windows_features)) if {
	some id, _ in _rows("feature")
	_section_state(_section(["windows_features"])) == "invalid"
}

readings contains _reading(id, sprintf("windows_features.%s", [name]), _feature_state(v), v) if {
	_section_state(_section(["windows_features"])) == "sent"
	some id, name in _rows("feature")
	v := input.windows_features[name]
}

_feature_state(v) := "unmet" if {
	v == "Installed"
} else := "met" if {
	v in {"Available", "Removed", "Absent"}
} else := "invalid"

# ---- one value at a path of its own

readings contains _reading(id, concat(".", fact[0]), _fact_state(fact, v), v) if {
	some id, fact in _rows("fact")
	id in _judged
	v := object.get(input, fact[0], _not_sent)
	v != _not_sent
}

_not_sent := {"golden": "not sent"}

_fact_state(_, v) := "unset" if v == null

_fact_state(fact, v) := _setting_state(fact[1], fact[2], v) if v != null

# END golden block: windows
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

# ---- parameters: data.golden.parameters.windows_server_2022 holds the golden defaults, input.parameters.<name> replaces one

default _specs := {}

_specs := data.golden.parameters.windows_server_2022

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
} else := "evidence missing — golden parameters not loaded (data.golden.parameters.windows_server_2022)" if {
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
	"platform": "windows_server_2022",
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
