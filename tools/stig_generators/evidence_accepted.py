"""Places where a rule passes on absent or odd evidence, and is right to: read by evidence_guard.py.

(platform directory, stig id or "*", place, damage or "*", why). The reason names the default the product documents, the
clause of DISA's check, or the collector contract. A line that matches nothing stops the build.
"""
GECOS = "the comment field of an /etc/passwd entry may be empty (passwd(5)), and the checks read the shell and the uid"
ACCEPTED = [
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
]
