package stig.ansible_automation_controller_ws_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"attest": {"nginx_host_update_source_and_30_day_cadence": true}, "collection_status": {"fstab": "ok", "modules_path_entries": "ok", "nginx_conf_files": "ok", "sudo_privileged_users": "ok", "tower_cookie_overrides": "ok"}, "controller": {"authenticators": [{"enabled": true, "name": "Enterprise LDAP", "type": "ansible_base.authentication.authenticator_plugins.ldap"}], "databases": {"default": {"HOST": "db.example.com", "OPTIONS": {"sslmode": "verify-full"}, "PORT": "5432"}}, "db_server_ssl": true, "http_redirect_ping": {"location": "https://controller.example.com/api/v2/ping/", "status": 301}, "settings": {"authentication": {"ALLOW_OAUTH2_FOR_EXTERNAL_USERS": false, "AUTH_BASIC_ENABLED": false, "DISABLE_LOCAL_AUTH": true, "LOGIN_REDIRECT_OVERRIDE": "", "OAUTH2_PROVIDER": {"ACCESS_TOKEN_EXPIRE_SECONDS": 31536000000, "AUTHORIZATION_CODE_EXPIRE_SECONDS": 600, "REFRESH_TOKEN_EXPIRE_SECONDS": 2628000}, "SESSIONS_PER_USER": 5, "SESSION_COOKIE_AGE": 900, "SOCIAL_AUTH_ORGANIZATION_MAP": null, "SOCIAL_AUTH_TEAM_MAP": null, "SOCIAL_AUTH_USER_FIELDS": null}, "system": {"ACTIVITY_STREAM_ENABLED": true, "ACTIVITY_STREAM_ENABLED_FOR_INVENTORY_SYNC": true, "MANAGE_ORGANIZATION_AUTH": true, "ORG_ADMINS_CAN_SEE_ALL_USERS": true}}}, "host": {"aide": {"check_rc": 0}, "files": {"/etc/nginx": {"group": "root", "mode": "0755", "owner": "root"}, "/etc/nginx/conf.d": {"group": "root", "mode": "0755", "owner": "root"}, "/etc/nginx/nginx.conf": {"group": "root", "mode": "0644", "owner": "root"}, "/usr/lib/systemd/system/automation-controller.service": {"group": "root", "mode": "0644", "owner": "root"}, "/usr/lib/systemd/system/nginx.service": {"group": "root", "mode": "0644", "owner": "root"}, "/usr/lib/systemd/system/supervisord.service": {"group": "root", "mode": "0644", "owner": "root"}, "/var/lib/awx/public/static": {"group": "awx", "mode": "0755", "owner": "root"}, "/var/log/nginx": {"group": "root", "mode": "0770", "owner": "nginx"}}, "fstab": [{"fstype": "xfs", "mountpoint": "/", "src": "/dev/mapper/rhel-root"}, {"fstype": "xfs", "mountpoint": "/var/lib/awx/public", "src": "/dev/mapper/vg-awxpublic"}], "getent_passwd": {"awx": ["x", "991", "989", "", "/var/lib/awx", "/bin/bash"], "nginx": ["x", "990", "988", "Nginx web server", "/var/lib/nginx", "/sbin/nologin"], "root": ["x", "0", "0", "root", "/root", "/bin/bash"]}, "nginx_conf_files": [{"group": "root", "mode": "0644", "owner": "root", "path": "/etc/nginx/nginx.conf"}], "selinux": {"mode": "enforcing", "status": "enabled"}, "services": {"automation-controller.service": {"state": "running", "status": "enabled"}, "nginx.service": {"state": "running", "status": "enabled"}, "supervisord.service": {"state": "running", "status": "enabled"}}, "sudo_privileged_users": ["root"], "supervisord_ini_files": [{"group": "root", "mode": "0644", "owner": "root", "path": "/etc/supervisord.d/tower.ini"}], "supervisord_programs": {"program:awx-daphne": {"autorestart": "true", "autostart": "true"}, "program:awx-dispatcher": {"autorestart": "true", "autostart": "true"}, "program:awx-rsyslogd": {"autorestart": "true", "autostart": "true"}, "program:awx-uwsgi": {"autorestart": "true", "autostart": "true"}}, "tower_cookie_overrides": []}, "nginx": {"build_module_args": ["http_ssl_module", "http_v2_module", "http_realip_module", "http_gzip_static_module", "http_stub_status_module", "http_perl_module=dynamic", "stream_ssl_module"], "conf_path": "/etc/nginx/nginx.conf", "conf_path_exists": true, "directives": [{"args": ["nginx"], "directive": "user", "file": "/etc/nginx/nginx.conf"}, {"args": ["/dev/stderr", "warn"], "directive": "error_log", "file": "/etc/nginx/nginx.conf"}, {"args": ["/etc/nginx/mime.types"], "directive": "include", "file": "/etc/nginx/nginx.conf"}, {"args": ["utf-8"], "directive": "charset", "file": "/etc/nginx/nginx.conf"}, {"args": ["off"], "directive": "autoindex", "file": "/etc/nginx/nginx.conf"}, {"args": ["192.0.2.10:443", "ssl"], "directive": "listen", "file": "/etc/nginx/nginx.conf"}, {"args": ["192.0.2.10:80"], "directive": "listen", "file": "/etc/nginx/nginx.conf"}, {"args": ["/etc/tower/tower.cert"], "directive": "ssl_certificate", "file": "/etc/nginx/nginx.conf"}, {"args": ["/etc/tower/tower.key"], "directive": "ssl_certificate_key", "file": "/etc/nginx/nginx.conf"}, {"args": ["TLSv1.2"], "directive": "ssl_protocols", "file": "/etc/nginx/nginx.conf"}, {"args": ["PROFILE=SYSTEM"], "directive": "ssl_ciphers", "file": "/etc/nginx/nginx.conf"}, {"args": ["http://daphne"], "directive": "proxy_pass", "file": "/etc/nginx/nginx.conf"}, {"args": ["uwsgi"], "directive": "uwsgi_pass", "file": "/etc/nginx/nginx.conf"}], "mime_types": [{"extensions": ["html", "htm"], "type": "text/html"}, {"extensions": ["json"], "type": "application/json"}], "modules_path_entries": [], "servers": [{"listen": [["192.0.2.10:80"]], "return": ["301", "https://$host$request_uri"], "rewrite": []}, {"listen": [["192.0.2.10:443", "ssl"]], "return": null, "rewrite": []}], "service_user": "root", "ssl_certificate_key_file": {"group": "root", "mode": "0600", "owner": "root", "path": "/etc/tower/tower.key"}, "upstreams": {"daphne": [["unix:/var/run/tower/daphne.sock"]], "uwsgi": [["unix:/var/run/tower/uwsgi.sock"]]}}, "org_policy": {"max_sessions_per_user": 5}}

_core_cases := [
	{"at": "controller.authenticators", "damage": "as an object", "rule": "APWS-AT-000250", "finding": "finding_r_apws_at_000250", "patch": [{"op": "replace", "path": "/controller/authenticators", "value": {"0": {"enabled": true, "name": "Enterprise LDAP", "type": "ansible_base.authentication.authenticator_plugins.ldap"}}}]},
	{"at": "controller.authenticators[]", "damage": "blank", "rule": "APWS-AT-000250", "finding": "finding_r_apws_at_000250", "patch": [{"op": "add", "path": "/controller/authenticators/-", "value": ""}]},
	{"at": "controller.authenticators[]", "damage": "number", "rule": "APWS-AT-000250", "finding": "finding_r_apws_at_000250", "patch": [{"op": "add", "path": "/controller/authenticators/-", "value": 7}]},
	{"at": "controller.authenticators[]", "damage": "text", "rule": "APWS-AT-000250", "finding": "finding_r_apws_at_000250", "patch": [{"op": "add", "path": "/controller/authenticators/-", "value": "unreadable"}]},
	{"at": "controller.authenticators[].type", "damage": "blank", "rule": "APWS-AT-000250", "finding": "finding_r_apws_at_000250", "patch": [{"op": "replace", "path": "/controller/authenticators/0/name", "value": "Local"}, {"op": "replace", "path": "/controller/authenticators/0/type", "value": ""}]},
	{"at": "controller.databases[]", "damage": "blank", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "add", "path": "/controller/databases/zz_unreadable", "value": ""}]},
	{"at": "controller.databases[]", "damage": "in a list", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "replace", "path": "/controller/databases/default", "value": [{"HOST": "db.example.com", "OPTIONS": {"sslmode": "verify-full"}, "PORT": "5432"}]}]},
	{"at": "controller.databases[]", "damage": "null", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "add", "path": "/controller/databases/zz_unreadable", "value": null}]},
	{"at": "controller.databases[]", "damage": "number", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "add", "path": "/controller/databases/zz_unreadable", "value": 7}]},
	{"at": "controller.databases[]", "damage": "text", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "add", "path": "/controller/databases/zz_unreadable", "value": "unreadable"}]},
	{"at": "controller.databases[].HOST", "damage": "in a list", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "replace", "path": "/controller/databases/default/HOST", "value": ["db.example.com"]}]},
	{"at": "controller.databases[].HOST", "damage": "in an object", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "replace", "path": "/controller/databases/default/HOST", "value": {"name": "db.example.com"}}]},
	{"at": "controller.databases[].HOST", "damage": "null", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "replace", "path": "/controller/databases/default/HOST", "value": null}]},
	{"at": "controller.databases[].HOST", "damage": "number", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "replace", "path": "/controller/databases/default/HOST", "value": 7}]},
	{"at": "host.fstab[]", "damage": "blank", "rule": "APWS-AT-000590", "finding": "finding_r_apws_at_000590", "patch": [{"op": "add", "path": "/host/fstab/-", "value": ""}]},
	{"at": "host.fstab[]", "damage": "in a list", "rule": "APWS-AT-000590", "finding": "finding_r_apws_at_000590", "patch": [{"op": "replace", "path": "/host/fstab/0", "value": [{"fstype": "xfs", "mountpoint": "/", "src": "/dev/mapper/rhel-root"}]}]},
	{"at": "host.fstab[]", "damage": "number", "rule": "APWS-AT-000590", "finding": "finding_r_apws_at_000590", "patch": [{"op": "add", "path": "/host/fstab/-", "value": 7}]},
	{"at": "host.fstab[]", "damage": "text", "rule": "APWS-AT-000590", "finding": "finding_r_apws_at_000590", "patch": [{"op": "add", "path": "/host/fstab/-", "value": "unreadable"}]},
	{"at": "host.fstab[].mountpoint", "damage": "in a list", "rule": "APWS-AT-000590", "finding": "finding_r_apws_at_000590", "patch": [{"op": "replace", "path": "/host/fstab/0/mountpoint", "value": ["/"]}]},
	{"at": "host.fstab[].mountpoint", "damage": "in an object", "rule": "APWS-AT-000590", "finding": "finding_r_apws_at_000590", "patch": [{"op": "replace", "path": "/host/fstab/0/mountpoint", "value": {"name": "/"}}]},
	{"at": "host.fstab[].mountpoint", "damage": "null", "rule": "APWS-AT-000590", "finding": "finding_r_apws_at_000590", "patch": [{"op": "replace", "path": "/host/fstab/0/mountpoint", "value": null}]},
	{"at": "host.fstab[].mountpoint", "damage": "number", "rule": "APWS-AT-000590", "finding": "finding_r_apws_at_000590", "patch": [{"op": "replace", "path": "/host/fstab/0/mountpoint", "value": 7}]},
	{"at": "host.fstab[].mountpoint", "damage": "removed", "rule": "APWS-AT-000590", "finding": "finding_r_apws_at_000590", "patch": [{"op": "remove", "path": "/host/fstab/0/mountpoint"}]},
	{"at": "host.fstab[].src", "damage": "in a list", "rule": "APWS-AT-000590", "finding": "finding_r_apws_at_000590", "patch": [{"op": "replace", "path": "/host/fstab/0/src", "value": ["/dev/mapper/rhel-root"]}]},
	{"at": "host.fstab[].src", "damage": "in an object", "rule": "APWS-AT-000590", "finding": "finding_r_apws_at_000590", "patch": [{"op": "replace", "path": "/host/fstab/0/src", "value": {"name": "/dev/mapper/rhel-root"}}]},
	{"at": "host.fstab[].src", "damage": "null", "rule": "APWS-AT-000590", "finding": "finding_r_apws_at_000590", "patch": [{"op": "replace", "path": "/host/fstab/0/src", "value": null}]},
	{"at": "host.fstab[].src", "damage": "number", "rule": "APWS-AT-000590", "finding": "finding_r_apws_at_000590", "patch": [{"op": "replace", "path": "/host/fstab/0/src", "value": 7}]},
	{"at": "host.fstab[].src", "damage": "removed", "rule": "APWS-AT-000590", "finding": "finding_r_apws_at_000590", "patch": [{"op": "remove", "path": "/host/fstab/0/src"}]},
	{"at": "host.getent_passwd.nginx[]", "damage": "in a list", "rule": "APWS-AT-000950", "finding": "finding_r_apws_at_000950", "patch": [{"op": "replace", "path": "/host/getent_passwd/nginx/0", "value": ["x"]}]},
	{"at": "host.getent_passwd.nginx[]", "damage": "in an object", "rule": "APWS-AT-000950", "finding": "finding_r_apws_at_000950", "patch": [{"op": "replace", "path": "/host/getent_passwd/nginx/0", "value": {"name": "x"}}]},
	{"at": "host.getent_passwd.nginx[]", "damage": "number", "rule": "APWS-AT-000950", "finding": "finding_r_apws_at_000950", "patch": [{"op": "add", "path": "/host/getent_passwd/nginx/-", "value": 7}]},
	{"at": "host.getent_passwd.nginx[]", "damage": "object", "rule": "APWS-AT-000950", "finding": "finding_r_apws_at_000950", "patch": [{"op": "add", "path": "/host/getent_passwd/nginx/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "host.getent_passwd[]", "damage": "as an object", "rule": "APWS-AT-000290", "finding": "finding_r_apws_at_000290", "patch": [{"op": "replace", "path": "/host/getent_passwd/awx", "value": {"0": "x"}}]},
	{"at": "host.getent_passwd[]", "damage": "blank", "rule": "APWS-AT-000290", "finding": "finding_r_apws_at_000290", "patch": [{"op": "add", "path": "/host/getent_passwd/zz_unreadable", "value": ""}]},
	{"at": "host.getent_passwd[]", "damage": "empty object", "rule": "APWS-AT-000290", "finding": "finding_r_apws_at_000290", "patch": [{"op": "add", "path": "/host/getent_passwd/zz_unreadable", "value": {}}]},
	{"at": "host.getent_passwd[]", "damage": "null", "rule": "APWS-AT-000290", "finding": "finding_r_apws_at_000290", "patch": [{"op": "add", "path": "/host/getent_passwd/zz_unreadable", "value": null}]},
	{"at": "host.getent_passwd[]", "damage": "number", "rule": "APWS-AT-000290", "finding": "finding_r_apws_at_000290", "patch": [{"op": "add", "path": "/host/getent_passwd/zz_unreadable", "value": 7}]},
	{"at": "host.getent_passwd[]", "damage": "object", "rule": "APWS-AT-000290", "finding": "finding_r_apws_at_000290", "patch": [{"op": "add", "path": "/host/getent_passwd/zz_unreadable", "value": {"name": "zz_unreadable"}}]},
	{"at": "host.getent_passwd[]", "damage": "text", "rule": "APWS-AT-000290", "finding": "finding_r_apws_at_000290", "patch": [{"op": "add", "path": "/host/getent_passwd/zz_unreadable", "value": "unreadable"}]},
	{"at": "host.getent_passwd[][]", "damage": "in a list", "rule": "APWS-AT-000290", "finding": "finding_r_apws_at_000290", "patch": [{"op": "replace", "path": "/host/getent_passwd/awx", "value": [["x", "991", "989", "", "/var/lib/awx", "/bin/bash"]]}]},
	{"at": "host.getent_passwd[][]", "damage": "number", "rule": "APWS-AT-000290", "finding": "finding_r_apws_at_000290", "patch": [{"op": "add", "path": "/host/getent_passwd/awx/-", "value": 7}]},
	{"at": "host.getent_passwd[][]", "damage": "object", "rule": "APWS-AT-000290", "finding": "finding_r_apws_at_000290", "patch": [{"op": "add", "path": "/host/getent_passwd/awx/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "nginx.build_module_args[]", "damage": "blank", "rule": "APWS-AT-000340", "finding": "finding_r_apws_at_000340", "patch": [{"op": "add", "path": "/nginx/build_module_args/-", "value": ""}]},
	{"at": "nginx.directives", "damage": "as an object", "rule": "APWS-AT-000240", "finding": "finding_r_apws_at_000240", "patch": [{"op": "replace", "path": "/nginx/directives", "value": {"0": {"args": ["nginx"], "directive": "user", "file": "/etc/nginx/nginx.conf"}}}]},
	{"at": "nginx.directives", "damage": "number", "rule": "APWS-AT-000240", "finding": "finding_r_apws_at_000240", "patch": [{"op": "replace", "path": "/nginx/directives", "value": 7}]},
	{"at": "nginx.directives", "damage": "text", "rule": "APWS-AT-000240", "finding": "finding_r_apws_at_000240", "patch": [{"op": "replace", "path": "/nginx/directives", "value": "unreadable"}]},
	{"at": "nginx.directives[]", "damage": "blank", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "add", "path": "/nginx/directives/-", "value": ""}]},
	{"at": "nginx.directives[]", "damage": "in a list", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "replace", "path": "/nginx/directives/0", "value": [{"args": ["nginx"], "directive": "user", "file": "/etc/nginx/nginx.conf"}]}]},
	{"at": "nginx.directives[]", "damage": "number", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "add", "path": "/nginx/directives/-", "value": 7}]},
	{"at": "nginx.directives[]", "damage": "text", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "add", "path": "/nginx/directives/-", "value": "unreadable"}]},
	{"at": "nginx.directives[].directive", "damage": "blank", "rule": "APWS-AT-000340", "finding": "finding_r_apws_at_000340", "patch": [{"op": "add", "path": "/nginx/directives/-", "value": {"args": ["PROPFIND", "OPTIONS"], "directive": "", "file": "/etc/nginx/nginx.conf"}}]},
	{"at": "nginx.directives[].directive", "damage": "in a list", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "replace", "path": "/nginx/directives/0/directive", "value": ["user"]}]},
	{"at": "nginx.directives[].directive", "damage": "in an object", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "replace", "path": "/nginx/directives/0/directive", "value": {"name": "user"}}]},
	{"at": "nginx.directives[].directive", "damage": "null", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "replace", "path": "/nginx/directives/0/directive", "value": null}]},
	{"at": "nginx.directives[].directive", "damage": "number", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "replace", "path": "/nginx/directives/0/directive", "value": 7}]},
	{"at": "nginx.directives[].directive", "damage": "removed", "rule": "APWS-AT-000030", "finding": "finding_r_apws_at_000030", "patch": [{"op": "remove", "path": "/nginx/directives/0/directive"}]},
	{"at": "nginx.mime_types[].extensions[]", "damage": "blank", "rule": "APWS-AT-000310", "finding": "finding_r_apws_at_000310", "patch": [{"op": "add", "path": "/nginx/mime_types/0/extensions/-", "value": ""}]},
	{"at": "nginx.mime_types[].type", "damage": "blank", "rule": "APWS-AT-000310", "finding": "finding_r_apws_at_000310", "patch": [{"op": "replace", "path": "/nginx/mime_types", "value": [{"extensions": ["bin", "exe", "dll"], "type": ""}]}]},
	{"at": "nginx.servers[].listen", "damage": "as an object", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers/0/listen", "value": {"0": ["192.0.2.10:80"]}}]},
	{"at": "nginx.servers[].listen", "damage": "null", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers/0/listen", "value": null}]},
	{"at": "nginx.servers[].listen", "damage": "number", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers/0/listen", "value": 7}]},
	{"at": "nginx.servers[].listen", "damage": "text", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers/0/listen", "value": "unreadable"}]},
	{"at": "nginx.servers[].listen[]", "damage": "as an object", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers/0/listen/0", "value": {"0": "192.0.2.10:80"}}]},
	{"at": "nginx.servers[].listen[]", "damage": "blank", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "add", "path": "/nginx/servers/0/listen/-", "value": ""}]},
	{"at": "nginx.servers[].listen[]", "damage": "in a list", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers/0/listen/0/0", "value": ["192.0.2.10:80"]}]},
	{"at": "nginx.servers[].listen[]", "damage": "number", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "add", "path": "/nginx/servers/0/listen/-", "value": 7}]},
	{"at": "nginx.servers[].listen[]", "damage": "object", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "add", "path": "/nginx/servers/0/listen/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "nginx.servers[].listen[]", "damage": "text", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "add", "path": "/nginx/servers/0/listen/-", "value": "unreadable"}]},
	{"at": "nginx.servers[].listen[][]", "damage": "blank", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "add", "path": "/nginx/servers/0/listen/0/-", "value": ""}]},
	{"at": "nginx.servers[].listen[][]", "damage": "blank rows", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers/0/listen/0/0", "value": ""}]},
	{"at": "nginx.servers[].listen[][]", "damage": "in a list", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers/0/listen/0/0", "value": ["192.0.2.10:80"]}]},
	{"at": "nginx.servers[].listen[][]", "damage": "number", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "add", "path": "/nginx/servers/0/listen/0/-", "value": 7}]},
	{"at": "nginx.servers[].listen[][]", "damage": "object", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "add", "path": "/nginx/servers/0/listen/0/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "nginx.servers[].rewrite", "damage": "as an object", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers", "value": [{"listen": [["192.0.2.10:80"]], "return": null, "rewrite": {"0": ["^", "https://$host$request_uri?", "permanent"]}}]}]},
	{"at": "nginx.servers[].rewrite", "damage": "null", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers/0/rewrite", "value": null}]},
	{"at": "nginx.servers[].rewrite", "damage": "number", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers/0/rewrite", "value": 7}]},
	{"at": "nginx.servers[].rewrite", "damage": "text", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers/0/rewrite", "value": "unreadable"}]},
	{"at": "nginx.servers[].rewrite[]", "damage": "blank", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "add", "path": "/nginx/servers/0/rewrite/-", "value": ""}]},
	{"at": "nginx.servers[].rewrite[]", "damage": "number", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "add", "path": "/nginx/servers/0/rewrite/-", "value": 7}]},
	{"at": "nginx.servers[].rewrite[]", "damage": "object", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "add", "path": "/nginx/servers/0/rewrite/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "nginx.servers[].rewrite[]", "damage": "text", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers", "value": [{"listen": [["192.0.2.10:80"]], "return": null, "rewrite": [["^", "https://$host$request_uri?", "permanent"], "unreadable"]}]}]},
	{"at": "nginx.servers[].rewrite[][]", "damage": "blank", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers", "value": [{"listen": [["192.0.2.10:80"]], "return": null, "rewrite": [["^", "https://$host$request_uri?", "permanent", ""]]}]}]},
	{"at": "nginx.servers[].rewrite[][]", "damage": "in a list", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers", "value": [{"listen": [["192.0.2.10:80"]], "return": null, "rewrite": [[["^"], "https://$host$request_uri?", "permanent"]]}]}]},
	{"at": "nginx.servers[].rewrite[][]", "damage": "in an object", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers", "value": [{"listen": [["192.0.2.10:80"]], "return": null, "rewrite": [[{"name": "^"}, "https://$host$request_uri?", "permanent"]]}]}]},
	{"at": "nginx.servers[].rewrite[][]", "damage": "number", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers", "value": [{"listen": [["192.0.2.10:80"]], "return": null, "rewrite": [["^", "https://$host$request_uri?", "permanent", 7]]}]}]},
	{"at": "nginx.servers[].rewrite[][]", "damage": "object", "rule": "APWS-AT-000850", "finding": "finding_r_apws_at_000850", "patch": [{"op": "replace", "path": "/nginx/servers", "value": [{"listen": [["192.0.2.10:80"]], "return": null, "rewrite": [["^", "https://$host$request_uri?", "permanent", {"name": "zz_unreadable"}]]}]}]},
	{"at": "nginx.upstreams", "damage": "empty object", "rule": "APWS-AT-000270", "finding": "finding_r_apws_at_000270", "patch": [{"op": "remove", "path": "/nginx/upstreams/daphne"}, {"op": "remove", "path": "/nginx/upstreams/uwsgi"}]},
	{"at": "nginx.upstreams.daphne", "damage": "as an object", "rule": "APWS-AT-000270", "finding": "finding_r_apws_at_000270", "patch": [{"op": "replace", "path": "/nginx/upstreams/daphne", "value": {"0": ["unix:/var/run/tower/daphne.sock"]}}]},
	{"at": "nginx.upstreams.uwsgi", "damage": "as an object", "rule": "APWS-AT-000270", "finding": "finding_r_apws_at_000270", "patch": [{"op": "replace", "path": "/nginx/upstreams/uwsgi", "value": {"0": ["unix:/var/run/tower/uwsgi.sock"]}}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		f := data.stig.ansible_automation_controller_ws.core._judged(data.stig.ansible_automation_controller_ws.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_2 if {
	every c in array.slice(_core_cases, 15, 30) {
		f := data.stig.ansible_automation_controller_ws.core._judged(data.stig.ansible_automation_controller_ws.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_3 if {
	every c in array.slice(_core_cases, 30, 45) {
		f := data.stig.ansible_automation_controller_ws.core._judged(data.stig.ansible_automation_controller_ws.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_4 if {
	every c in array.slice(_core_cases, 45, 60) {
		f := data.stig.ansible_automation_controller_ws.core._judged(data.stig.ansible_automation_controller_ws.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_5 if {
	every c in array.slice(_core_cases, 60, 75) {
		f := data.stig.ansible_automation_controller_ws.core._judged(data.stig.ansible_automation_controller_ws.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_6 if {
	every c in array.slice(_core_cases, 75, 90) {
		f := data.stig.ansible_automation_controller_ws.core._judged(data.stig.ansible_automation_controller_ws.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}
