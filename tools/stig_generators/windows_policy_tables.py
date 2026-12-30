"""Reviewed tables for the Windows Server STIG rules that name no registry value (windows_policy_rules.py reads them).

Audit, user-right and account-policy values are parsed from DISA's check text by windows_policy_rules.py. This file holds
only what the check text does not state in a form a program can read: identifiers of the product, and, for the rules
decided by a review, why and what could read the evidence.
"""

# Microsoft, [MS-GPAC] "Subcategory and SubcategoryGUID" (read 2026-12-30). DISA's name -> GUID. MS-GPAC calls the
# subcategory of Plug and Play Events "PNP Activity".
AUDIT_GUIDS = {
    "Security State Change": "0cce9210", "Security System Extension": "0cce9211", "System Integrity": "0cce9212",
    "IPsec Driver": "0cce9213", "Other System Events": "0cce9214", "Logon": "0cce9215", "Logoff": "0cce9216",
    "Account Lockout": "0cce9217", "Special Logon": "0cce921b", "Registry": "0cce921e",
    "Handle Manipulation": "0cce9223", "Other Object Access Events": "0cce9227", "Sensitive Privilege Use": "0cce9228",
    "Process Creation": "0cce922b", "Audit Policy Change": "0cce922f", "Authentication Policy Change": "0cce9230",
    "Authorization Policy Change": "0cce9231", "User Account Management": "0cce9235",
    "Computer Account Management": "0cce9236", "Security Group Management": "0cce9237",
    "Other Account Management Events": "0cce923a", "Directory Service Access": "0cce923b",
    "Directory Service Changes": "0cce923c", "Credential Validation": "0cce923f", "Removable Storage": "0cce9245",
    "Plug and Play Events": "0cce9248", "Group Membership": "0cce9249",
}
AUDIT_GUID_TAIL = "-69ae-11d9-bed3-505054503030"

# rule number -> (section of the secedit export, key, test, wanted, text the check must hold). The text pins the value: a
# release that changes it stops generation. LSAAnonymousNameLookup is the key [MS-GPSB] and the CIS module give for
# "Allow anonymous SID/Name translation"; the Kerberos keys and units are those of [MS-GPSB] "Kerberos Policy".
S, K = "system_access", "kerberos_policy"
ACCOUNT = {
    "AC-000010": (S, "LockoutDuration", "forever_or_at_least", 15, r'"LockoutDuration" is less than "15" \(excluding "0"\)'),
    "AC-000020": (S, "LockoutBadCount", "between", [1, 3], r'"LockoutBadCount" equals "0" or is greater than "3"'),
    "AC-000030": (S, "ResetLockoutCount", "at_least", 15, r'"ResetLockoutCount" is less than "15"'),
    "AC-000040": (S, "PasswordHistorySize", "at_least", 24, r'"PasswordHistorySize" is less than "24"'),
    "AC-000050": (S, "MaximumPasswordAge", "between", [1, 180], r'"MaximumPasswordAge" is greater than "180" or equal to "0"'),
    "AC-000060": (S, "MinimumPasswordAge", "at_least", 1, r'"MinimumPasswordAge" equals "0"'),
    "AC-000070": (S, "MinimumPasswordLength", "at_least", 14, r'"MinimumPasswordLength" is less than "14"'),
    "AC-000080": (S, "PasswordComplexity", "is", 1, r'"PasswordComplexity" equals "0"'),
    "AC-000090": (S, "ClearTextPassword", "is", 0, r'"ClearTextPassword" equals "1"'),
    "SO-000010": (S, "EnableGuestAccount", "is", 0, r'"EnableGuestAccount" equals "1"'),
    "SO-000030": (S, "NewAdministratorName", "renamed_from", "Administrator", r'"NewAdministratorName" is not something other than "Administrator"'),
    "SO-000040": (S, "NewGuestName", "renamed_from", "Guest", r'"NewGuestName" is not something other than "Guest"'),
    "SO-000210": (S, "LSAAnonymousNameLookup", "is", 0, r'Allow anonymous SID/Name translation" is not set to "Disabled"'),
    "DC-000020": (K, "TicketValidateClient", "is", 1, r'"Enforce user logon restrictions" is not set to "Enabled"'),
    "DC-000030": (K, "MaxServiceAge", "between", [1, 600], r'"Maximum lifetime for service ticket" is "0" or greater than "600" minutes'),
    "DC-000040": (K, "MaxTicketAge", "between", [1, 10], r'"Maximum lifetime for user ticket" is "0" or greater than "10" hours'),
    "DC-000050": (K, "MaxRenewAge", "between", [0, 7], r'"Maximum lifetime for user ticket renewal" is greater than "7" days'),
    "DC-000060": (K, "MaxClockSkew", "between", [0, 5], r'"Maximum tolerance for computer clock synchronization" is greater than "5" minutes'),
}

# rule number -> (test, path, what is required, text the check must hold)
STATE = {
    "00-000090": ("tpm", ["tpm"], "a TPM of version 2.0 is present and ready", r"Specific Version = 2\.0"),
    "00-000130": ("volumes", ["volumes"], "every volume that is not a recovery or EFI system partition is NTFS, ReFS or CSVFS", r'does not indicate "NTFS", this is a finding'),
    "00-000200": ("password_required", ["accounts"], "every enabled account requires a password", r'"PasswordRequired" status of "False"'),
    "00-000460": ("uefi", ["firmware", "mode"], "the firmware runs in UEFI mode", r'"BIOS Mode" does not display "UEFI"'),
    "00-000470": ("secure_boot", ["firmware", "secure_boot"], "Secure Boot is on", r'"Secure Boot State" does not display "On"'),
    "DC-000160": ("ldap_idle", ["directory_service", "max_conn_idle_time"], "MaxConnIdleTime is set, and at most 300 seconds", r'MaxConnIdleTime is greater than "300" \(5 minutes\) or is not specified'),
    "DC-000310": ("smartcard", ["accounts"], "every enabled account requires a smart card for interactive logon", r"\(SmartcardLogonRequired -eq \$False\)"),
    "DC-000430": ("krbtgt", ["krbtgt", "password_age_days"], "the krbtgt password is at most 180 days old", r"more than 180 days old"),
}

PS = "ansible.windows.win_powershell"
AD = "microsoft.ad.object_info"
NONE = "none: it is not a setting of the host"
# rule number -> (why a person decides, the Ansible module that reads supporting evidence)
REVIEW = {
    "00-000010": ("who holds which accounts is known to the organisation", NONE),
    "00-000020": ("the built-in account's password age, the LAPS policy and the LAPS operational log are judged together", f"{PS} (Get-LocalUser, Get-WinEvent); ansible.windows.win_reg_stat for the LAPS policy"),
    "00-000030": ("it asks for a written policy and approved exceptions", NONE),
    "00-000040": ("who holds separate backup accounts is known to the organisation", f"{PS} (Get-LocalGroupMember) lists the group"),
    "00-000050": ("it asks for a policy on the passwords of application accounts", NONE),
    "00-000060": ("which accounts are managed application accounts is known to the organisation", f"{PS} (Get-LocalUser) or {AD} (pwdLastSet)"),
    "00-000070": ("whether an account is shared, and approved, is known to the organisation", NONE),
    "00-000080": ("any allowlisting product may be used, and its rules are judged", f"{PS} (Get-AppLockerPolicy -Effective -Xml)"),
    "00-000100": ("the support date and the latest build are published by Microsoft and change", "ansible.builtin.setup (os_version); ansible.windows.win_updates with state=searched"),
    "00-000110": ("any antivirus product is accepted", "ansible.windows.win_service_info"),
    "00-000120": ("any intrusion detection and prevention product is accepted", "ansible.windows.win_service_info"),
    "00-000140": ("the access list is compared with a default that allows variations", f"{PS} (Get-Acl)"),
    "00-000150": ("the access list is compared with a default that allows variations", f"{PS} (Get-Acl)"),
    "00-000160": ("the access list is compared with a default that allows variations", f"{PS} (Get-Acl)"),
    "00-000170": ("the access list is compared with a default that allows variations", f"{PS} (Get-Acl)"),
    "00-000180": ("which accounts are standard users is known to the organisation", f"{PS} (Get-Printer -Full)"),
    "00-000190": ("application accounts and documented inactive accounts are left out by the organisation", f"{PS} (Get-LocalUser, Search-ADAccount)"),
    "00-000210": ("application accounts are left out, and the organisation knows which they are", f"{PS} (Get-LocalUser, Search-ADAccount)"),
    "00-000220": ("any file integrity product or process is accepted", NONE),
    "00-000230": ("which groups need a share is known to the organisation", f"{PS} (Get-SmbShareAccess)"),
    "00-000240": ("files an application needs are documented exceptions", "ansible.windows.win_find"),
    "00-000250": ("whether the data needs protection, and where it is encrypted, is decided by the organisation", f"{PS} (Get-BitLockerVolume)"),
    "00-000260": ("it depends on what the data owner requires", NONE),
    "00-000270": ("it asks for the documentation of the roles", "ansible.windows.win_feature_info lists what is installed"),
    "00-000280": ("any host firewall product is accepted", f"{PS} (Get-NetFirewallProfile)"),
    "00-000300": ("which accounts are temporary is known to the organisation", f"{PS} (Get-LocalUser, Search-ADAccount)"),
    "00-000310": ("which accounts are for emergencies is known to the organisation", f"{PS} (Get-LocalUser, Search-ADAccount)"),
    "00-000420": ("the authentication of each FTP site is read in IIS Manager", f"{PS} (Get-WebConfigurationProperty)"),
    "00-000430": ("whether a folder is meant for shared FTP files is a judgement", f"{PS} (Get-Website)"),
    "00-000440": ("the approved time source is chosen by the organisation", f"{PS} (w32tm /query /configuration)"),
    "00-000450": ("whether an unresolved SID belongs to a valid account needs the domain it came from", "community.windows.win_security_policy and secedit.privilege_rights list the SIDs"),
    "AU-000010": ("it asks whether a backup process exists", NONE),
    "AU-000020": ("it asks whether an offload process exists and how often it runs", NONE),
    "AU-000030": ("the access list of the log file is compared with a default", f"{PS} (Get-Acl)"),
    "AU-000040": ("the access list of the log file is compared with a default", f"{PS} (Get-Acl)"),
    "AU-000050": ("the access list of the log file is compared with a default", f"{PS} (Get-Acl)"),
    "AU-000060": ("the access list of Eventvwr.exe is compared with a default", f"{PS} (Get-Acl)"),
    "DC-000010": ("who is responsible for the domain controller is known to the organisation", f"{PS} (Get-ADGroupMember)"),
    "DC-000070": ("the access lists of the directory files are compared with a default", f"{PS} (Get-Acl)"),
    "DC-000080": ("the access list of SYSVOL is compared with a default", f"{PS} (Get-Acl)"),
    "DC-000090": ("the access lists of the Group Policy objects are judged, with documented exceptions", f"{PS} (Get-GPPermission)"),
    "DC-000100": ("the access list of the organizational unit is compared with a default", f"{PS} (Get-Acl AD:)"),
    "DC-000110": ("the access lists of the organizational units are judged, with an approved delegation model", f"{PS} (Get-Acl AD:)"),
    "DC-000120": ("which shares hold user data is known to the organisation", f"{PS} (Get-SmbShare)"),
    "DC-000130": ("which roles and applications a domain controller needs is a judgement", "ansible.windows.win_feature_info; community.windows.win_product_facts"),
    "DC-000140": ("it compares the classification of the networks and the approval of the encryption", NONE),
    "DC-000150": ("it is a test of an anonymous bind from a client", f"{PS} (System.DirectoryServices.Protocols)"),
    "DC-000170": ("the audit entries of the Group Policy objects are compared with a default", f"{PS} (Get-Acl -Audit AD:)"),
    "DC-000180": ("the audit entries of the object are compared with a default", f"{PS} (Get-Acl -Audit AD:)"),
    "DC-000190": ("the audit entries of the object are compared with a default", f"{PS} (Get-Acl -Audit AD:)"),
    "DC-000200": ("the audit entries of the object are compared with a default", f"{PS} (Get-Acl -Audit AD:)"),
    "DC-000210": ("the audit entries of the object are compared with a default", f"{PS} (Get-Acl -Audit AD:)"),
    "DC-000220": ("the audit entries of the object are compared with a default", f"{PS} (Get-Acl -Audit AD:)"),
    "DC-000280": ("whether a certificate in the store is the one for the domain controller is judged", "community.windows.win_certificate_info"),
    "DC-000290": ("the list of approved issuers is published outside the host and changes", "community.windows.win_certificate_info"),
    "DC-000300": ("the form of a user's certificate name differs between networks and token types", f"{AD} (userPrincipalName)"),
    "DC-000406": ("the STIG names the policy and no registry value", "ansible.windows.win_reg_stat, once DISA or Microsoft gives the value"),
    "MS-000010": ("who is responsible for the server is known to the organisation", f"{PS} (Get-LocalGroupMember)"),
    "PK-000010": ("the list of valid root certificates is published outside the host and changes", "community.windows.win_certificate_info"),
    "PK-000020": ("the list of valid cross-certificates is published outside the host and changes", "community.windows.win_certificate_info"),
    "PK-000030": ("the list of valid cross-certificates is published outside the host and changes", "community.windows.win_certificate_info"),
}
