"""Places where a rule passes on absent or odd evidence, and is right to: read by evidence_guard.py.

(platform directory, stig id or "*", place, damage or "*", why). The reason names the default the product documents, the
clause of DISA's check, or the collector contract. A line that matches nothing stops the build.
"""
GECOS = "the comment field of an /etc/passwd entry may be empty (passwd(5)), and the checks read the shell and the uid"
LINES = "the fact is the lines of a file or of a command's output, which hold blank lines; the lines a rule needs are still required"
FLAG = "a flag or setting may be given with an empty value (--cloud-provider=); a rule that reads the flag compares its value"
ACCEPTED = [
    *[(p, "*", at, "blank", LINES) for p, places in {
        "cisco_asa_firewall": ["config.lines[]", "config.sections*"],
        "cisco_asa_ips": ["config.lines[]", "config.sections*"],
        "cisco_asa_ndm": ["config.lines[]", "config.sections*", "config_all.lines[]"],
        "cisco_asa_vpn": ["config.lines[]", "config.sections*", "config_all.lines[]"],
        "cisco_nx_os_switch_l2s": ["config.lines[]", "config.sections*"],
        "cisco_nx_os_switch_ndm": ["config.lines[]", "config.sections*"],
        "cisco_nx_os_switch_rtr": ["config.lines[]", "config.sections*"],
        "apple_macos_26": ["macos.files_text.*", "macos.sudo_v[]", "macos.pam.*"],
        "openshift_4": ["rhcos.nodes[].audit_rules[]"],
        "rhel_8": ["sshd_sysconfig.lines[]", "openssl_cnf.lines[]", "audit_rules[]"],
    }.items() for at in places],
    *[("oracle_database_19c", sid, at, dmg, "either auditing mode meets the rule: standard auditing (audit_trail) or an enabled unified "
       "audit policy; the one that is not used may be absent or null") for sid in ("O19C-00-001800", "O19C-00-002000")
      for at in ("oracle.unified_audit_policies_enabled", "oracle.parameters.audit_trail") for dmg in ("null",)],
    *[(p, "*", "registry[]", "empty object",
       "a key that was read and holds none of the values asked for is sent as {}; DISA's check says an absent value is not a finding")
      for p in ("windows_11", "windows_server_2016", "windows_server_2019", "windows_server_2022", "windows_server_2025")],
    ("kubernetes", "*", "*.flags[]", "blank", FLAG),
    *[(p, "*", "*[]", "blank", LINES + " (LINUX_COLLECTOR_CONTRACT.md)")
      for p in ("rhel_9", "rhel_10", "oracle_linux_8", "oracle_linux_9", "almalinux_9")],
    ("rke2", "*", "rke2.args.*", "blank", FLAG),
    ("rke2", "*", "rke2.config[]", "blank", FLAG),
    ("google_chrome", "*", "registry[].values[]", "blank", "a registry value may be an empty text; a rule compares the value it reads"),
    ("microsoft_edge", "*", "registry[].values[]", "blank", "a registry value may be an empty text; a rule compares the value it reads"),
    ("apache_tomcat_9", "*", "host.getent_passwd[][]", "blank", GECOS),
    ("apache_tomcat_9", "*", "tomcat.server_xml.attrs[]", "blank", "an XML attribute may be empty"),
    ("ansible_automation_controller_as", "APAS-AT-000055", "controller.ldap_server_uris[]", "blank",
     "AWX keeps an empty text in an LDAP server URI setting that is not configured"),
    ("jboss_eap_6_3", "*", "host.getent_passwd[][]", "blank", GECOS),
    ("jboss_eap_6_3", "JBOS-AS-000305", "jboss.management.security_realms[].authentication.ldap.allow-empty-passwords", "removed",
     "DISA's check: only allow-empty-passwords=true is a finding; the attribute is false when it is not set"),
    ("ansible_automation_controller_ws", "APWS-AT-000030", "controller.databases[].HOST", "removed",
     "DISA's own script reads an absent HOST as a database that is not local, and then sslmode must be verify-full"),
    ("ansible_automation_controller_ws", "APWS-AT-000270", "nginx.upstreams.*", "removed",
     "DISA's command reports only a server line that differs inside an upstream block; a block that does not exist is no finding"),
    ("ansible_automation_controller_ws", "APWS-AT-000850", "nginx.servers[].return", "removed",
     "a server block without a return directive: the input contract sends null, and the listen directives decide"),
    ("active_directory_forest", "AD.0230", "ad_forest.directory_service[]", "*",
     "any attribute of the Directory Service object shows that the object was read; the check reads dsHeuristics only"),
    ("active_directory_forest", "AD.0230", "ad_forest.directory_service.dsHeuristics", "blank",
     "an empty value has no 7th character, so it is no finding in DISA's check"),
    ("openshift_4", "CNTR-OS-000660", "scc.items[].allow*", "removed",
     "DISA's jq filter selects an SCC by .allowHostIPC and the like; jq reads an absent field and null as false"),
    ("openshift_4", "CNTR-OS-000660", "scc.items[].allow*", "null",
     "DISA's jq filter selects an SCC by .allowHostIPC and the like; jq reads an absent field and null as false"),
    ("openshift_4", "CNTR-OS-000010", "openshift.image_config.spec.allowedRegistriesForImport", "removed",
     "DISA's check: \"Empty output is not a finding\"; a cluster without the list has no insecure entry in it"),
    ("openshift_4", "CNTR-OS-000010", "openshift.image_config.spec.allowedRegistriesForImport[].insecure", "removed",
     "DISA's jq filter selects .insecure == true; the field is optional and false when it is not set"),
    ("openshift_4", "CNTR-OS-000010", "openshift.image_config.spec.registrySources", "empty object",
     "DISA's check: \"Empty output is not a finding\"; registrySources without insecureRegistries holds none"),
    ("jboss_eap_6_3", "JBOS-AS-000470", "jboss.management.interfaces.http-interface.console-enabled", "null",
     "read only for a DOMAIN launch on a host that is not the domain controller, where only false passes; the CLI shows an "
     "undefined attribute as null"),
]
# (platform directory, place): (the values the product documents for a text there, where they are documented[, the separator
# of a text that lists several of them]). A text outside them is evidence that cannot be read: a rule that compares the text
# with one of them must not pass on another.
ENUMS = {
    ("active_directory_domain", "ad.groups*[].object_class"): (
        ["user", "inetOrgPerson", "computer", "group", "foreignSecurityPrincipal", "msDS-ManagedServiceAccount",
         "msDS-GroupManagedServiceAccount", "msDS-DelegatedManagedServiceAccount"],
        "the objectClass of an ADPrincipal returned by Get-ADGroupMember: the security-principal classes of the Active "
        "Directory schema ([MS-ADSC] Active Directory Schema Classes)"),
    ("active_directory_domain", "ad.trusts[].direction"): (
        ["Disabled", "Inbound", "Outbound", "BiDirectional"],
        "the Direction of Get-ADTrust (Microsoft.ActiveDirectory.Management.ADTrustDirection); input contract in core.rego"),
    ("active_directory_domain", "ad.trusts[].trust_type"): (
        ["External", "Forest", "Realm", "Kerberos", "ParentChild", "TreeRoot", "CrossLink", "Shortcut"],
        "the trust types of System.DirectoryServices.ActiveDirectory.TrustType and of Active Directory Domains and Trusts "
        "(Realm and Shortcut as that console names Kerberos and CrossLink trusts); input contract in core.rego"),
    ("active_directory_forest", "ad_forest.*[].rights"): (
        ["CreateChild", "DeleteChild", "ListChildren", "Self", "ReadProperty", "WriteProperty", "DeleteTree", "ListObject",
         "ExtendedRight", "Delete", "ReadControl", "GenericExecute", "GenericWrite", "GenericRead", "WriteDacl", "WriteOwner",
         "GenericAll", "Synchronize", "AccessSystemSecurity"],
        "the names of System.DirectoryServices.ActiveDirectoryRights, as Get-Acl prints them comma-separated; input contract "
        "in core.rego", ","),
    ("apple_macos_26", "macos.launchd.print_disabled*"): (
        ["enabled", "disabled"],
        "launchctl print-disabled prints each label as \"<label>\" => enabled or disabled; input contract in core.rego"),
}
