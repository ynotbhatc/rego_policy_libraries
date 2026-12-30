package golden.windows_server_2022.cm_7_test

import data.golden.windows_server_2022.cm_7 as mod
import data.golden.windows_server_2022.fixtures_test as fixtures
import data.golden.windows_server_2022.support_test as support
import rego.v1

# the two passing hosts with the facts this control reads, under names of this package: make check-bad-input damages them
# one fact at a time
host_member := support.narrow(fixtures.host_member, mod.CHECKS)

host_dc := support.narrow(fixtures.host_dc, mod.CHECKS)

cases := [
	{"check": "CM-7.01", "host": "member", "why": "NoLockScreenSlideshow is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization/NoLockScreenSlideshow": 2}},
	{"check": "CM-7.02", "host": "dc", "why": "UseLogonCredential is 1", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\Wdigest/UseLogonCredential": 1}},
	{"check": "CM-7.03", "host": "member", "why": "DisableWebPnPDownload is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers/DisableWebPnPDownload": 2}},
	{"check": "CM-7.04", "host": "dc", "why": "DisableHTTPPrinting is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers/DisableHTTPPrinting": 2}},
	{"check": "CM-7.05", "host": "member", "why": "DontDisplayNetworkSelectionUI is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System/DontDisplayNetworkSelectionUI": 2}},
	{"check": "CM-7.06", "host": "dc", "why": "DisableInventory is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat/DisableInventory": 2}},
	{"check": "CM-7.07", "host": "member", "why": "NoAutoplayfornonVolume is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer/NoAutoplayfornonVolume": 2}},
	{"check": "CM-7.08", "host": "dc", "why": "NoAutorun is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer/NoAutorun": 2}},
	{"check": "CM-7.09", "host": "member", "why": "NoDriveTypeAutoRun is 256", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer/NoDriveTypeAutoRun": 256}},
	{"check": "CM-7.10", "host": "dc", "why": "EnableSmartScreen is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System/EnableSmartScreen": 2}},
	{"check": "CM-7.10", "host": "dc", "why": "ShellSmartScreenLevel is Warn", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System/ShellSmartScreenLevel": "Warn"}},
	{"check": "CM-7.11", "host": "member", "why": "AllowBasicAuthInClear is 1", "status": "fail", "set": {"/registry/HKLM\\Software\\Policies\\Microsoft\\Internet Explorer\\Feeds/AllowBasicAuthInClear": 1}},
	{"check": "CM-7.12", "host": "dc", "why": "AllowIndexingEncryptedStoresOrItems is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search/AllowIndexingEncryptedStoresOrItems": 1}},
	{"check": "CM-7.13", "host": "member", "why": "EnumerateLocalUsers is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System/EnumerateLocalUsers": 1}},
	{"check": "CM-7.14", "host": "dc", "why": "SMB1 is 1", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters/SMB1": 1}},
	{"check": "CM-7.15", "host": "member", "why": "Start is 5", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10/Start": 5}},
	{"check": "CM-7.16", "host": "dc", "why": "Start is 5", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler/Start": 5}},
	{"check": "CM-7.17", "host": "member", "why": "RegisterSpoolerRemoteRpcEndPoint is 3", "status": "fail", "set": {"/registry/HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Printers/RegisterSpoolerRemoteRpcEndPoint": 3}},
	{"check": "CM-7.18", "host": "member", "why": "Enabled is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\W32Time\\TimeProviders\\NtpServer/Enabled": 1}},
	{"check": "CM-7.19", "host": "member", "why": "DisabledComponents is 256", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\TCPIP6\\Parameters/DisabledComponents": 256}},
	{"check": "CM-7.20", "host": "dc", "why": "EnableAppInstaller is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller/EnableAppInstaller": 1}},
	{"check": "CM-7.21", "host": "member", "why": "EnableWindowsPackageManagerCommandLineInterfaces is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller/EnableWindowsPackageManagerCommandLineInterfaces": 1}},
	{"check": "CM-7.22", "host": "dc", "why": "NoLockScreenCamera is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization/NoLockScreenCamera": 2}},
	{"check": "CM-7.23", "host": "member", "why": "AllowCamera is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Camera/AllowCamera": 1}},
	{"check": "CM-7.24", "host": "dc", "why": "AllowInputPersonalization is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\InputPersonalization/AllowInputPersonalization": 1}},
	{"check": "CM-7.25", "host": "member", "why": "AllowOnlineTips is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer/AllowOnlineTips": 1}},
	{"check": "CM-7.26", "host": "dc", "why": "EnableMDNS is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient/EnableMDNS": 1}},
	{"check": "CM-7.27", "host": "member", "why": "EnableMulticast is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient/EnableMulticast": 1}},
	{"check": "CM-7.28", "host": "dc", "why": "EnableFontProviders is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System/EnableFontProviders": 1}},
	{"check": "CM-7.29", "host": "member", "why": "Disabled is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Peernet/Disabled": 2}},
	{"check": "CM-7.30", "host": "dc", "why": "NC_AllowNetBridge_NLA is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Network Connections/NC_AllowNetBridge_NLA": 1}},
	{"check": "CM-7.31", "host": "member", "why": "NC_ShowSharedAccessUI is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Network Connections/NC_ShowSharedAccessUI": 1}},
	{"check": "CM-7.32", "host": "dc", "why": "DisableWcnUi is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\UI/DisableWcnUi": 2}},
	{"check": "CM-7.33", "host": "member", "why": "NoCloudApplicationNotification is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\PushNotifications/NoCloudApplicationNotification": 2}},
	{"check": "CM-7.34", "host": "dc", "why": "PreventDeviceMetadataFromNetwork is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Device Metadata/PreventDeviceMetadataFromNetwork": 2}},
	{"check": "CM-7.35", "host": "member", "why": "EnableCdp is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System/EnableCdp": 1}},
	{"check": "CM-7.36", "host": "dc", "why": "PreventHandwritingDataSharing is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\TabletPC/PreventHandwritingDataSharing": 2}},
	{"check": "CM-7.37", "host": "member", "why": "PreventHandwritingErrorReports is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\HandwritingErrorReports/PreventHandwritingErrorReports": 2}},
	{"check": "CM-7.38", "host": "dc", "why": "ExitOnMSICW is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Internet Connection Wizard/ExitOnMSICW": 2}},
	{"check": "CM-7.39", "host": "member", "why": "NoWebServices is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer/NoWebServices": 2}},
	{"check": "CM-7.40", "host": "dc", "why": "NoRegistration is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Registration Wizard Control/NoRegistration": 2}},
	{"check": "CM-7.41", "host": "member", "why": "DisableContentFileUpdates is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\SearchCompanion/DisableContentFileUpdates": 2}},
	{"check": "CM-7.42", "host": "dc", "why": "NoOnlinePrintsWizard is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer/NoOnlinePrintsWizard": 2}},
	{"check": "CM-7.43", "host": "member", "why": "NoPublishingWizard is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer/NoPublishingWizard": 2}},
	{"check": "CM-7.44", "host": "dc", "why": "CEIP is 3", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Messenger\\Client/CEIP": 3}},
	{"check": "CM-7.45", "host": "member", "why": "CEIPEnable is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\SQMClient\\Windows/CEIPEnable": 1}},
	{"check": "CM-7.46", "host": "dc", "why": "AllowCrossDeviceClipboard is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System/AllowCrossDeviceClipboard": 1}},
	{"check": "CM-7.47", "host": "member", "why": "UploadUserActivities is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System/UploadUserActivities": 1}},
	{"check": "CM-7.48", "host": "dc", "why": "DisableQueryRemoteServer is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\ScriptedDiagnosticsProvider\\Policy/DisableQueryRemoteServer": 1}},
	{"check": "CM-7.49", "host": "member", "why": "ScenarioExecutionEnabled is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WDI\\{9c5a40da-b965-4fc3-8781-88dd50a6299d}/ScenarioExecutionEnabled": 1}},
	{"check": "CM-7.50", "host": "dc", "why": "DisabledByGroupPolicy is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AdvertisingInfo/DisabledByGroupPolicy": 2}},
	{"check": "CM-7.51", "host": "member", "why": "AllowSharedLocalAppData is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\AppModel\\StateManager/AllowSharedLocalAppData": 1}},
	{"check": "CM-7.52", "host": "dc", "why": "DisableConsumerAccountStateContent is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent/DisableConsumerAccountStateContent": 2}},
	{"check": "CM-7.53", "host": "member", "why": "DisableCloudOptimizedContent is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent/DisableCloudOptimizedContent": 2}},
	{"check": "CM-7.54", "host": "dc", "why": "EnableExperimentalFeatures is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller/EnableExperimentalFeatures": 1}},
	{"check": "CM-7.55", "host": "member", "why": "EnableHashOverride is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller/EnableHashOverride": 1}},
	{"check": "CM-7.56", "host": "dc", "why": "EnableLocalArchiveMalwareScanOverride is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller/EnableLocalArchiveMalwareScanOverride": 1}},
	{"check": "CM-7.57", "host": "member", "why": "EnableBypassCertificatePinningForMicrosoftStore is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller/EnableBypassCertificatePinningForMicrosoftStore": 1}},
	{"check": "CM-7.58", "host": "dc", "why": "EnableMSAppInstallerProtocol is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller/EnableMSAppInstallerProtocol": 1}},
	{"check": "CM-7.59", "host": "member", "why": "DisableLocation is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors/DisableLocation": 2}},
	{"check": "CM-7.60", "host": "dc", "why": "AllowMessageSync is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Messaging/AllowMessageSync": 1}},
	{"check": "CM-7.61", "host": "member", "why": "DisablePushToInstall is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\PushToInstall/DisablePushToInstall": 2}},
	{"check": "CM-7.62", "host": "dc", "why": "AllowCloudSearch is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search/AllowCloudSearch": 1}},
	{"check": "CM-7.63", "host": "member", "why": "EnableDynamicContentInWSB is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search/EnableDynamicContentInWSB": 1}},
	{"check": "CM-7.64", "host": "dc", "why": "AllowSuggestedAppsInWindowsInkWorkspace is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsInkWorkspace/AllowSuggestedAppsInWindowsInkWorkspace": 1}},
	{"check": "CM-7.65", "host": "member", "why": "DisableWpad is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp/DisableWpad": 2}},
	{"check": "CM-7.66", "host": "dc", "why": "EnableNetbios is 3", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient/EnableNetbios": 3}},
	{"check": "CM-7.67", "host": "member", "why": "AllowWindowsInkWorkspace is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsInkWorkspace/AllowWindowsInkWorkspace": 2}},
	{"check": "CM-7.68", "host": "dc", "why": "AllowLLTDIOOnDomain is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD/AllowLLTDIOOnDomain": 1}},
	{"check": "CM-7.68", "host": "dc", "why": "AllowLLTDIOOnPublicNet is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD/AllowLLTDIOOnPublicNet": 1}},
	{"check": "CM-7.68", "host": "dc", "why": "EnableLLTDIO is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD/EnableLLTDIO": 1}},
	{"check": "CM-7.68", "host": "dc", "why": "ProhibitLLTDIOOnPrivateNet is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD/ProhibitLLTDIOOnPrivateNet": 1}},
	{"check": "CM-7.69", "host": "member", "why": "AllowRspndrOnDomain is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD/AllowRspndrOnDomain": 1}},
	{"check": "CM-7.69", "host": "member", "why": "AllowRspndrOnPublicNet is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD/AllowRspndrOnPublicNet": 1}},
	{"check": "CM-7.69", "host": "member", "why": "EnableRspndr is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD/EnableRspndr": 1}},
	{"check": "CM-7.69", "host": "member", "why": "ProhibitRspndrOnPrivateNet is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD/ProhibitRspndrOnPrivateNet": 1}},
	{"check": "CM-7.70", "host": "dc", "why": "EnableRegistrars is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars/EnableRegistrars": 1}},
	{"check": "CM-7.70", "host": "dc", "why": "DisableUPnPRegistrar is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars/DisableUPnPRegistrar": 1}},
	{"check": "CM-7.70", "host": "dc", "why": "DisableInBand802DOT11Registrar is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars/DisableInBand802DOT11Registrar": 1}},
	{"check": "CM-7.70", "host": "dc", "why": "DisableFlashConfigRegistrar is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars/DisableFlashConfigRegistrar": 1}},
	{"check": "CM-7.70", "host": "dc", "why": "DisableWPDRegistrar is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WCN\\Registrars/DisableWPDRegistrar": 1}},
	{"check": "CM-7.71", "host": "member", "why": "Disabled is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Error Reporting/Disabled": 2}},
	{"check": "CM-7.71", "host": "member", "why": "DoReport is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\PCHealth\\ErrorReporting/DoReport": 1}},
	{"check": "CM-7.72", "host": "dc", "why": "NoImplicitFeedback is 2 in one profile", "status": "fail", "set": {"/registry_users/S-1-5-21-1000000001-1000000002-1000000003-1002/Software\\Policies\\Microsoft\\Assistance\\Client\\1.0/NoImplicitFeedback": 2}},
	{"check": "CM-7.73", "host": "member", "why": "ConfigureWindowsSpotlight is 3 in one profile", "status": "fail", "set": {"/registry_users/S-1-5-21-1000000001-1000000002-1000000003-1002/Software\\Policies\\Microsoft\\Windows\\CloudContent/ConfigureWindowsSpotlight": 3}},
	{"check": "CM-7.74", "host": "dc", "why": "DisableThirdPartySuggestions is 2 in one profile", "status": "fail", "set": {"/registry_users/S-1-5-21-1000000001-1000000002-1000000003-1002/Software\\Policies\\Microsoft\\Windows\\CloudContent/DisableThirdPartySuggestions": 2}},
	{"check": "CM-7.75", "host": "member", "why": "DisableTailoredExperiencesWithDiagnosticData is 2 in one profile", "status": "fail", "set": {"/registry_users/S-1-5-21-1000000001-1000000002-1000000003-1002/Software\\Policies\\Microsoft\\Windows\\CloudContent/DisableTailoredExperiencesWithDiagnosticData": 2}},
	{"check": "CM-7.76", "host": "dc", "why": "DisableWindowsSpotlightFeatures is 2 in one profile", "status": "fail", "set": {"/registry_users/S-1-5-21-1000000001-1000000002-1000000003-1002/Software\\Policies\\Microsoft\\Windows\\CloudContent/DisableWindowsSpotlightFeatures": 2}},
	{"check": "CM-7.77", "host": "member", "why": "DisableSpotlightCollectionOnDesktop is 2 in one profile", "status": "fail", "set": {"/registry_users/S-1-5-21-1000000001-1000000002-1000000003-1002/SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent/DisableSpotlightCollectionOnDesktop": 2}},
	{"check": "CM-7.78", "host": "dc", "why": "NoInplaceSharing is 2 in one profile", "status": "fail", "set": {"/registry_users/S-1-5-21-1000000001-1000000002-1000000003-1002/Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer/NoInplaceSharing": 2}},
	{"check": "CM-7.79", "host": "member", "why": "PreventCodecDownload is 2 in one profile", "status": "fail", "set": {"/registry_users/S-1-5-21-1000000001-1000000002-1000000003-1002/Software\\Policies\\Microsoft\\WindowsMediaPlayer/PreventCodecDownload": 2}},
	{"check": "CM-7.02", "host": "member", "why": "the value is not set", "status": "fail", "remove": ["/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\Wdigest/UseLogonCredential"]},
	{"check": "CM-7.09", "host": "dc", "why": "the value is not set", "status": "fail", "remove": ["/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\policies\\Explorer/NoDriveTypeAutoRun"]},
	{"check": "CM-7.10", "host": "member", "why": "SmartScreen has no level", "status": "fail", "remove": ["/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System/ShellSmartScreenLevel"]},
	{"check": "CM-7.13", "host": "dc", "why": "a check for a member server", "status": "not_applicable"},
	{"check": "CM-7.80", "host": "member", "why": "Fax is installed", "status": "fail", "set": {"/windows_features/Fax": "Installed"}},
	{"check": "CM-7.81", "host": "dc", "why": "Web-Ftp-Service is installed", "status": "fail", "set": {"/windows_features/Web-Ftp-Service": "Installed"}},
	{"check": "CM-7.82", "host": "member", "why": "PNRP is installed", "status": "fail", "set": {"/windows_features/PNRP": "Installed"}},
	{"check": "CM-7.83", "host": "dc", "why": "Simple-TCPIP is installed", "status": "fail", "set": {"/windows_features/Simple-TCPIP": "Installed"}},
	{"check": "CM-7.84", "host": "member", "why": "Telnet-Client is installed", "status": "fail", "set": {"/windows_features/Telnet-Client": "Installed"}},
	{"check": "CM-7.85", "host": "dc", "why": "TFTP-Client is installed", "status": "fail", "set": {"/windows_features/TFTP-Client": "Installed"}},
	{"check": "CM-7.86", "host": "member", "why": "FS-SMB1 is installed", "status": "fail", "set": {"/windows_features/FS-SMB1": "Installed"}},
	{"check": "CM-7.87", "host": "dc", "why": "PowerShell-v2 is installed", "status": "fail", "set": {"/windows_features/PowerShell-v2": "Installed"}},
	{"check": "CM-7.80", "host": "member", "why": "the feature was not asked for", "status": "evidence_missing", "remove": ["/windows_features/Fax"]},
	{"check": "CM-7.80", "host": "dc", "why": "a state that is not known", "status": "evidence_missing", "set": {"/windows_features/Fax": "installed"}},
	{"check": "CM-7.80", "host": "dc", "why": "the feature was removed", "status": "pass", "set": {"/windows_features/Fax": "Removed"}},
	{"check": "CM-7.80", "host": "member", "why": "the features are not readable", "status": "evidence_missing", "set": {"/windows_features": "Fax"}, "also": {"CM-7.81": "evidence_missing", "CM-7.82": "evidence_missing", "CM-7.83": "evidence_missing", "CM-7.84": "evidence_missing", "CM-7.85": "evidence_missing", "CM-7.86": "evidence_missing", "CM-7.87": "evidence_missing"}},
	{"check": "CM-7.68", "host": "dc", "why": "the key of several values holds none of them", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD": {}}, "also": {"CM-7.69": "fail"}},
	{"check": "CM-7.68", "host": "dc", "why": "the key of several values is not in the facts", "status": "evidence_missing", "remove": ["/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LLTD"], "also": {"CM-7.69": "evidence_missing"}},
]

test_cm_7_passes_on_both_hosts if {
	every host in [host_member, host_dc, fixtures.host_member, fixtures.host_dc] {
		mod.compliance_report.compliant with input as host
	}
}

test_cm_7_cases_0_to_19 if {
	count(_facts(0, 19)) == 20
	wrong := _wrong(0, 19)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_20_to_39 if {
	count(_facts(20, 39)) == 20
	wrong := _wrong(20, 39)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_40_to_59 if {
	count(_facts(40, 59)) == 20
	wrong := _wrong(40, 59)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_60_to_79 if {
	count(_facts(60, 79)) == 20
	wrong := _wrong(60, 79)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_80_to_99 if {
	count(_facts(80, 99)) == 20
	wrong := _wrong(80, 99)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_cases_100_to_108 if {
	count(_facts(100, 108)) == 9
	wrong := _wrong(100, 108)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_cm_7_no_case_is_left_out if count(cases) == 109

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

test_cm_7_nothing_that_needs_a_parameter_passes_without_it if {
	rows := mod.control_results with input as host_member with data.golden.parameters.windows_server_2022 as {}
	every r in rows { _decided_only_without_parameters(r) }
}

_decided_only_without_parameters(r) if {
	count(r.parameters) == 0
	r.status in {"pass", "not_applicable"}
}

_decided_only_without_parameters(r) if {
	count(r.parameters) > 0
	r.status == "evidence_missing"
	contains(r.findings[0], "golden parameters not loaded")
}

test_cm_7_a_role_is_a_looser_override if {
	kept := [f | some f in data.golden.parameters.windows_server_2022.unused_functions["default"]; f != "print_spooler"]
	facts := json.patch(support.host("member"), [
		{"op": "add", "path": "/parameters", "value": {"unused_functions": kept}},
		{"op": "add", "path": "/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler/Start", "value": 2},
	])
	r := mod.compliance_report with input as facts
	r.compliant
	support.status_of(r.control_results, "CM-7.16") == "not_applicable"
	[e.relation | some e in r.parameter_exceptions] == ["looser"]
}

# a name no check covers would look enforced and be ignored
test_cm_7_a_name_without_a_check_is_refused if {
	longer := array.concat(data.golden.parameters.windows_server_2022.unused_functions["default"], ["example_function"])
	r := mod.compliance_report with input as object.union(host_member, {"parameters": {"unused_functions": longer}})
	[e.relation | some e in r.parameter_exceptions] == ["invalid"]
	r.parameters.unused_functions.value == data.golden.parameters.windows_server_2022.unused_functions["default"]
}

# every function the parameter names has a check, and the other way round
test_cm_7_every_function_has_a_check if {
	{f | some f in data.golden.parameters.windows_server_2022.unused_functions["default"]} == {f | some c in mod.CHECKS; f := object.get(c, "function", null); f != null}
}
