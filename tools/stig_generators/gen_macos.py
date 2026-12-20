#!/usr/bin/env python3
"""Apple macOS 26 (Tahoe) STIG V1R4: every rule, hand-reviewed logic.

    python3 tools/stig_generators/gen_macos.py

Each logic entry was written against that rule's own check text in catalogs/apple_macos_26.json (two-way catalog
gate, see stig_emit.py). DISA's checks are short commands with the expected result stated; each rule reads the
setting or result that command reads, collected with ansible.builtin.command (osascript JXA returning JSON, sshd -G,
ssh -G, launchctl, pwpolicy, stat, mdmclient, sudo -V) or community.general.osx_defaults. Managed preferences are
keyed by preference domain and key and keep their plist type (boolean true is not the integer 1, which is how the
JXA `.js` result DISA compares also differs). The comparison is the one DISA states; the few places where this
module is stricter or reads differently are listed in the rule's expect text and in the generator report.
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from stig_emit import R, attest, emit, na, with_line, U, RM  # noqa: F401
from gen_f5 import allof, anyof, fact, deep, fn_bodies, HELPERS as F5_HELPERS, cat_rules  # noqa: F401

C = cat_rules("apple_macos_26")

# a list entry or an object without one value counts as not collected (as in the other generated modules)
_COLLECTED = r'''_collected(path) if {
	v := object.get(input, path, null)
	v != null
	_entries_filled(v)
	_not_hollow(v)
}

# a non-empty object holds at least one value that is not null
_not_hollow(v) if not is_object(v)

_not_hollow(v) if count(v) == 0

_not_hollow(v) if {
	is_object(v)
	walk(v, [_, x])
	not is_object(x)
	not is_array(x)
	x != null
}

# a list holds no entry without a value: an entry whose every leaf is null (or that is empty) is a slot that was never filled
_entries_filled(v) if not _has_empty_entry(v)

_has_empty_entry(v) if {
	walk(v, [p, x])
	count(p) > 0
	is_number(p[count(p) - 1])
	not _has_leaf(x)
}

_has_leaf(x) if {
	walk(x, [_, y])
	not is_object(y)
	not is_array(y)
	y != null
}
'''
_PLAIN = "_collected(path) if object.get(input, path, null) != null\n"
assert F5_HELPERS.count(_PLAIN) == 1

HELPERS = F5_HELPERS.replace(_PLAIN, _COLLECTED) + r'''
# octal permission string without a leading 0 ("0700" -> "700"); special bits stay ("4700" stays "4700")
_mode(m) := substring(m, 1, 3) if {
	is_string(m)
	count(m) == 4
	startswith(m, "0")
}

_mode(m) := m if {
	is_string(m)
	count(m) == 3
}

# octal mode at most 700: owner any bits, group and other none, no special bits
_mode_le_700(m) if {
	x := _mode(m)
	count(x) == 3
	substring(x, 1, 2) == "00"
	substring(x, 0, 1) in {"0", "1", "2", "3", "4", "5", "6", "7"}
}

# launchd service is neither loaded in the system domain nor marked "=> enabled" in print-disabled
# (DISA: `launchctl print system/<label>` empty AND no '"<label>" => enabled' line)
_svc_off(label) if {
	is_object(input.macos.launchd.print_disabled)
	is_array(input.macos.launchd.system_loaded)
	not label in input.macos.launchd.system_loaded
	not input.macos.launchd.print_disabled[label] == "enabled"
}

# number of audit_control flags tokens (the flags: line, comma-split) matching DISA's grep -Ec pattern
_aflag_count(pattern) := count([t | some t in input.macos.audit_control.flags; regex.match(pattern, t)])

# number of lines of a collected text that match a pattern (grep -c)
_line_count(lines, pattern) := count([l | some l in lines; regex.match(pattern, l)])

# every pwpolicy value collected for an attribute (xmllint prints each match; awk tests each; uniq must leave one word)
_pw(attr) := vals if {
	raw := input.macos.pwpolicy[attr]
	is_array(raw)
	count(raw) > 0
	vals := [_num(v) | some v in raw]
	count(vals) == count(raw)
}

# users DISA's loops cover
# a uid that is not a number is kept (fail closed): only a uid read as 500 or less leaves the user out
_users_uid_gt_500 := [u | some u, o in input.macos.users; not _uid_le_500(o)]

_uid_le_500(o) if {
	n := _num(o.uid)
	is_number(n)
	n <= 500
}

_users_with_login_shell := [u |
	some u, o in input.macos.users
	not startswith(u, "_")
	not contains(u, "root")
	not contains(o.shell, "root")
	not contains(o.shell, "/usr/bin/false")
]
'''

PREFS = "macos.prefs"
LOADED = ["com.apple.timed", "com.apple.auditd"]


def pref(domain, key, val, bad=None, expect=None):
    if bad is None:
        bad = (not val) if isinstance(val, bool) else "__wrong__"
    return fact([f"input.macos.prefs[{json.dumps(domain)}][{json.dumps(key)}] == {json.dumps(val)}"],
                [("macos", "prefs", domain)], {"macos": {"prefs": {domain: {key: val}}}},
                {"macos": {"prefs": {domain: {key: bad}}}},
                expect or f"managed preference {domain} {key} must be {json.dumps(val)}")


def prefs_all(*triples):
    return allof(*[pref(*t) for t in triples],
                 expect="; ".join(f"{d} {k} must be {json.dumps(v)}" for d, k, v in triples))


SKIP = ["AppleID", "Privacy", "iCloudStorage", "Siri", "Biometric", "ScreenTime", "WatchMigration", "Intelligence"]
SA = "com.apple.SetupAssistant.managed"


def skip(item, key="SkipSetupItems"):
    return fact([f'some x in input.macos.prefs["{SA}"].{key}', f'x == "{item}"'], [("macos", "prefs", SA)],
                {"macos": {"prefs": {SA: {"SkipSetupItems": SKIP}}}},
                {"macos": {"prefs": {SA: {"SkipSetupItems": [s for s in SKIP if s != item]}}}},
                f"{SA} {key} must contain \"{item}\"")


PANES = ["com.apple.WalletSettingsExtension", "com.apple.Siri-Settings.extension", "com.apple.BluetoothSettings"]
SP = "com.apple.systempreferences"


def pane(ext):
    return fact([f'is_array(input.macos.prefs["{SP}"].DisabledSystemSettings)',
                 f'count([x | some x in input.macos.prefs["{SP}"].DisabledSystemSettings; contains(x, "{ext}")]) == 1'],
                [("macos", "prefs", SP)], {"macos": {"prefs": {SP: {"DisabledSystemSettings": PANES}}}},
                {"macos": {"prefs": {SP: {"DisabledSystemSettings": [p for p in PANES if p != ext]}}}},
                f"the DisabledSystemSettings payload ({SP}) must list {ext} exactly once")


def sshd(kw, val, bad, expect=None):
    return fact([f'input.macos.sshd_g["{kw}"] == "{val}"'], [("macos", "sshd_g")],
                {"macos": {"sshd_g": {kw: val}}}, {"macos": {"sshd_g": {kw: bad}}},
                expect or f"sshd -G {kw} must be {val}")


def svc_off(label, bad_patch):
    return fact([f'_svc_off("{label}")'], [("macos", "launchd", "print_disabled"), ("macos", "launchd", "system_loaded")],
                {"macos": {"launchd": {"print_disabled": {label: "disabled"}, "system_loaded": LOADED}}},
                bad_patch, f"{label} must not be loaded in the system domain nor marked enabled in "
                           "launchctl print-disabled system")


def svc_disabled(label):
    return fact([f'input.macos.launchd.print_disabled["{label}"] == "disabled"'],
                [("macos", "launchd", "print_disabled")],
                {"macos": {"launchd": {"print_disabled": {label: "disabled"}}}},
                {"macos": {"launchd": {"print_disabled": {label: "enabled"}}}},
                f'launchctl print-disabled system must show "{label}" => disabled')


def aflag(pattern, token, expect):
    return fact([f'_aflag_count(`{pattern}`) == 1'], [("macos", "audit_control", "flags")],
                {"macos": {"audit_control": {"flags": AFLAGS}}},
                {"macos": {"audit_control": {"flags": [t for t in AFLAGS if t != token]}}},
                f"audit_control flags: exactly one token matching {pattern} ({expect})")


AFLAGS = ["lo", "aa", "ad", "-fd", "fm", "-fr", "-fw", "-ex"]


def secinfo(key, val, bad):
    return fact([f"input.macos.security_info.{key} == {json.dumps(val)}"], [("macos", "security_info", key)],
                {"macos": {"security_info": {key: val}}}, {"macos": {"security_info": {key: bad}}},
                f"mdmclient QuerySecurityInfo {key} must be {json.dumps(val)}")


def pw(attr, lines, green, bad, expect):
    return fact([f'vals := _pw("{attr}")'] + lines, [("macos", "pwpolicy", attr)],
                {"macos": {"pwpolicy": {attr: green}}}, {"macos": {"pwpolicy": {attr: bad}}}, expect)


def silicon_na(spec, na_when_silicon):
    """'For Intel-based systems / Apple Silicon-based systems / non-Apple Silicon systems, this is not applicable.'"""
    p = ("macos", "hardware", "apple_silicon")
    on = not na_when_silicon
    spec = with_line(spec, f"input.macos.hardware.apple_silicon == {json.dumps(on)}", [p],
                     {"macos": {"hardware": {"apple_silicon": True}}} if on else {})
    if not on:   # the shared fixture is an Apple silicon Mac; this rule's pass state is an Intel Mac
        spec["pass_patch"] = {"macos": {"hardware": {"apple_silicon": False}}}
    what = "Apple silicon" if na_when_silicon else "Intel (non-Apple silicon)"
    return na(spec, [[f"input.macos.hardware.apple_silicon == {json.dumps(na_when_silicon)}"]], [p],
              {"macos": {"hardware": {"apple_silicon": na_when_silicon}}}, f"not applicable on {what} systems")


def banner_raw(sid):
    chk = C[sid]["check"]
    a = chk.index('"You are accessing')
    b = chk.index('See User Agreement for details."', a) + len('See User Agreement for details.')
    return chk[a + 1:b]


SS, AA, LW, SC = "com.apple.screensaver", "com.apple.applicationaccess", "com.apple.loginwindow", "com.apple.security.smartcard"
FIPS_SSH = {"ciphers": "aes128-gcm@openssh.com",
            "hostbasedacceptedalgorithms": "ecdsa-sha2-nistp256,ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "hostkeyalgorithms": "ecdsa-sha2-nistp256-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,"
                                 "ecdsa-sha2-nistp256,sk-ecdsa-sha2-nistp256@openssh.com",
            "kexalgorithms": "ecdh-sha2-nistp256", "macs": "hmac-sha2-256-etm@openssh.com,hmac-sha2-256",
            "pubkeyacceptedalgorithms": "ecdsa-sha2-nistp256,ecdsa-sha2-nistp256-cert-v01@openssh.com,"
                                        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "casignaturealgorithms": "ecdsa-sha2-nistp256,sk-ecdsa-sha2-nistp256@openssh.com"}
USERS = {"root": {"uid": 0, "shell": "/usr/bin/false", "hint": ""},
         "_spotlight": {"uid": 89, "shell": "/usr/bin/false", "hint": ""},
         "admin1": {"uid": 501, "shell": "/bin/zsh", "hint": ""}}
SSH_USER = dict(FIPS_SSH, serveraliveinterval="900", serveralivecountmax="0")
SSH_G = {"macos": {"users": USERS, "ssh_g_by_user": {"admin1": SSH_USER}}}
AUD = "macos.files"
AFILE = {"path": "/var/audit/20261201000000.20261202000000", "mode": "440", "owner_uid": 0, "group_gid": 0, "acl": False}
ADIR = {"path": "/var/audit", "mode": "700", "owner_uid": 0, "group_gid": 0, "acl": False}
ACTL = {"path": "/etc/security/audit_control", "mode": "440", "owner_uid": 0, "group_gid": 0, "acl": False}


SUDO_V = ["Sudoers policy plugin version 1.9.17", "Log when a command is allowed by sudoers",
          "Authentication timestamp timeout: 0.0 minutes", "Type of authentication timestamp record: tty"]


def files_all(key, lines, bad_entry, expect, green_entry=AFILE):
    """every entry of input.macos.files.<key> (a list; empty passes only when the listing ran)"""
    body = [f"is_array(input.macos.files.{key})", f'_ran("{key}")',
            f"every f in input.macos.files.{key} {{\n\t\t__FN__(f)\n\t}}"]
    s = R([body], [("macos", "files", key), ("collection_status", key)],
          {"macos": {"files": {key: [green_entry]}}, "collection_status": {key: "ok"}},
          {"macos": {"files": {key: [dict(green_entry, **bad_entry)]}}}, expect)
    s["pre"] = fn_bodies([[l.replace("f.", "o.") for l in a] for a in lines] if isinstance(lines[0], list)
                         else [l.replace("f.", "o.") for l in lines])
    s["who"] = f"[f.path | some f in input.macos.files.{key}; not __FN__(f)]"
    return s


def one_file(key, line, green, bad, expect):
    return fact([line.replace("F", f"input.macos.files.{key}")], [("macos", "files", key)],
                {"macos": {"files": {key: green}}}, {"macos": {"files": {key: bad}}}, expect)


def user_ssh(users_expr, kw, val, bad, expect):
    s = R([["_objmap(input.macos.users)", f"every u in {users_expr} {{\n\t\tinput.macos.ssh_g_by_user[u][\"{kw}\"] == \"{val}\"\n\t}}"]],
          [("macos", "users"), ("macos", "ssh_g_by_user")], SSH_G,
          {"macos": {"ssh_g_by_user": {"admin1": {kw: bad}}}}, expect)
    s["who"] = f'[u | some u in {users_expr}; not input.macos.ssh_g_by_user[u]["{kw}"] == "{val}"]'
    return s


MAC = {
    "APPL-26-000001": pref(AA, "allowAutoUnlock", False),
    "APPL-26-000002": pref(SS, "askForPassword", True),
    "APPL-26-000003": fact([f'is_number(input.macos.prefs["{SS}"].askForPasswordDelay)',
                            f'input.macos.prefs["{SS}"].askForPasswordDelay >= 0',
                            f'input.macos.prefs["{SS}"].askForPasswordDelay <= 5'],
                           [("macos", "prefs", SS)], {"macos": {"prefs": {SS: {"askForPasswordDelay": 5}}}},
                           {"macos": {"prefs": {SS: {"askForPasswordDelay": 6}}}},
                           f"{SS} askForPasswordDelay must be a number from 0 to 5 seconds"),
    "APPL-26-000005": pref(SC, "tokenRemovalAction", 1, 0),
    "APPL-26-000007": allof(*[pref("com.apple.dock", f"wvous-{c}-corner", 0, 5) for c in ("bl", "br", "tl", "tr")],
                            expect="com.apple.dock wvous-bl/br/tl/tr-corner must all be 0 in the installed profiles"),
    "APPL-26-000009": fact(["input.macos.loginwindow_adminhostinfo_integer == -1"],
                           [("macos", "loginwindow_adminhostinfo_integer")],
                           {"macos": {"loginwindow_adminhostinfo_integer": -1}},
                           {"macos": {"loginwindow_adminhostinfo_integer": 0}},
                           "NSUserDefaults(com.apple.loginwindow).integerForKey('AdminHostInfo') must return -1"),
    "APPL-26-000012": na(with_line(attest("temporary_accounts_disabled_within_72_hours",
                                          "a directory-service or pwpolicy policy disables each temporary/emergency "
                                          "account no later than creation time + 72 hours"),
                                   "input.site.temporary_or_emergency_accounts_defined == true",
                                   [("site", "temporary_or_emergency_accounts_defined")],
                                   {"site": {"temporary_or_emergency_accounts_defined": True}}),
                         [["input.site.temporary_or_emergency_accounts_defined == false"]],
                         [("site", "temporary_or_emergency_accounts_defined")],
                         {"site": {"temporary_or_emergency_accounts_defined": False}},
                         "no temporary or emergency accounts are defined on the system"),
    "APPL-26-000014": pref("com.apple.timed", "TMAutomaticTimeOnlyEnabled", True),
    "APPL-26-000022": pw("policyAttributeMaximumFailedAuthentications",
                         ["every v in vals {\n\t\tis_number(v)\n\t\tv >= 1\n\t\tv <= 3\n\t}"], [3], [4],
                         "every pwpolicy policyAttributeMaximumFailedAuthentications must be 1-3 (0 = no limit fails)"),
    "APPL-26-000023": fact([f"trim_right(input.macos.files_text.etc_banner, \"\\n\") == {json.dumps(banner_raw('APPL-26-000023'))}"],
                           [("macos", "files_text", "etc_banner")],
                           {"macos": {"files_text": {"etc_banner": banner_raw("APPL-26-000023") + "\n"}}},
                           {"macos": {"files_text": {"etc_banner": "Authorized use only.\n"}}},
                           "/etc/banner must be exactly the Standard Mandatory DoW banner text of this rule"),
    "APPL-26-000024": sshd("banner", "/etc/banner", "none"),
    "APPL-26-000025": fact(["is_array(input.macos.files.policy_banner_paths)",
                            "count(input.macos.files.policy_banner_paths) == 1",
                            f"_ws(input.macos.policy_banner_text) == {json.dumps(' '.join(banner_raw('APPL-26-000025').split()))}"],
                           [("macos", "files", "policy_banner_paths"), ("macos", "policy_banner_text")],
                           {"macos": {"files": {"policy_banner_paths": ["/Library/Security/PolicyBanner.rtf"]},
                                      "policy_banner_text": banner_raw("APPL-26-000025")}},
                           {"macos": {"files": {"policy_banner_paths": ["/Library/Security/PolicyBanner.rtf",
                                                                        "/Library/Security/PolicyBanner.rtfd"]}}},
                           "exactly one /Library/Security/PolicyBanner.rtf* and its text worded exactly as this rule's "
                           "banner (whitespace-normalised)"),
    "APPL-26-000030": files_all("audit_log_files", ["f.acl == false"], {"acl": True, "path": AFILE["path"]},
                                "no audit log file carries an ACL"),
    "APPL-26-000031": one_file("var_audit_dir", "F.acl == false", ADIR, {"acl": True}, "/var/audit carries no ACL"),
    "APPL-26-000033": pref(LW, "DisableFDEAutoLogin", True),
    "APPL-26-000051": sshd("clientaliveinterval", "900", "300"),
    "APPL-26-000052": sshd("clientalivecountmax", "1", "3"),
    "APPL-26-000053": sshd("logingracetime", "30", "120"),
    "APPL-26-000054": fact([f'input.macos.sshd_g["{k}"] == {json.dumps(v)}' for k, v in FIPS_SSH.items()],
                           [("macos", "sshd_g")], {"macos": {"sshd_g": FIPS_SSH}},
                           {"macos": {"sshd_g": {"ciphers": "aes128-gcm@openssh.com,chacha20-poly1305@openssh.com"}}},
                           "sshd -G: Ciphers, HostbasedAcceptedAlgorithms, HostKeyAlgorithms, KexAlgorithms, MACs, "
                           "PubkeyAcceptedAlgorithms and CASignatureAlgorithms each exactly the FIPS list DISA gives"),
    "APPL-26-000057": R([["_objmap(input.macos.users)",
                          f"every u in _users_with_login_shell {{\n\t\tevery k, v in {json.dumps(FIPS_SSH)} {{\n"
                          "\t\t\tinput.macos.ssh_g_by_user[u][k] == v\n\t\t}\n\t}"]],
                        [("macos", "users"), ("macos", "ssh_g_by_user")], SSH_G,
                        {"macos": {"ssh_g_by_user": {"admin1": {"macs": "hmac-sha1"}}}},
                        "ssh -G for every user with a login shell (dscl shell list without _*, root and /usr/bin/false): "
                        "the seven FIPS algorithm lists exactly as DISA gives them"),
    "APPL-26-000060": pw("autoEnableInSeconds", ["every v in vals {\n\t\tis_number(v)\n\t\tv >= 900\n\t}"], [900], [899],
                         "every pwpolicy autoEnableInSeconds must be at least 900 (15 minutes)"),
    "APPL-26-000070": fact([f'is_number(input.macos.prefs["{SS}"].idleTime)', f'input.macos.prefs["{SS}"].idleTime > 0',
                            f'input.macos.prefs["{SS}"].idleTime <= 900'],
                           [("macos", "prefs", SS)], {"macos": {"prefs": {SS: {"idleTime": 900}}}},
                           {"macos": {"prefs": {SS: {"idleTime": 0}}}},
                           f"{SS} idleTime must be 1-900 seconds (0 = screen saver never starts fails)"),
    "APPL-26-000090": R([['input.macos.authorizationdb["system.login.screensaver"].rule == ["authenticate-session-owner"]'],
                         ['r := input.macos.authorizationdb["system.login.screensaver"].rule', "count(r) == 1",
                          '"authenticate-session-owner" in input.macos.authorizationdb[r[0]].rule']],
                        [("macos", "authorizationdb", "system.login.screensaver")],
                        {"macos": {"authorizationdb": {"system.login.screensaver": {"rule": ["authenticate-session-owner"]}}}},
                        {"macos": {"authorizationdb": {"system.login.screensaver": {"rule": ["use-login-window-ui"]}}}},
                        "authorizationdb system.login.screensaver rule must be authenticate-session-owner, or name a "
                        "right whose rule includes authenticate-session-owner"),
    "APPL-26-000100": fact(['contains(input.macos.users.root.shell, "/usr/bin/false")'], [("macos", "users", "root")],
                           {"macos": {"users": USERS}}, {"macos": {"users": {"root": {"shell": "/bin/sh"}}}},
                           "dscl /Users/root UserShell must be /usr/bin/false"),
    "APPL-26-000110": user_ssh("_users_uid_gt_500", "serveraliveinterval", "900", "0",
                               "ssh -G serveraliveinterval must be 900 for every user with UID > 500"),
    "APPL-26-000120": sshd("channeltimeout", "900", "session:*=0",
                           "sshd -G channeltimeout second field must be 900 (DISA: awk '{print $2}')"),
    "APPL-26-000130": sshd("unusedconnectiontimeout", "900", "none"),
    "APPL-26-000140": user_ssh("_users_uid_gt_500", "serveralivecountmax", "0", "3",
                               "ssh -G serveralivecountmax must be 0 for every user with UID > 500"),
    "APPL-26-000160": pref(".GlobalPreferences", "com.apple.autologout.AutoLogOutDelay", 86400, 86401),
    "APPL-26-000170": fact(['_nonempty(input.macos.prefs["com.apple.MCX"].timeServer)',
                            'input.macos.prefs["com.apple.MCX"].timeServer in input.site.authorized_time_servers'],
                           [("macos", "prefs", "com.apple.MCX"), ("site", "authorized_time_servers")],
                           {"macos": {"prefs": {"com.apple.MCX": {"timeServer": "time.example.com"}}},
                            "site": {"authorized_time_servers": ["time.example.com"]}},
                           {"macos": {"prefs": {"com.apple.MCX": {"timeServer": "time.apple.com"}}}},
                           "com.apple.MCX timeServer must be an authoritative DoW time server listed in "
                           "input.site.authorized_time_servers"),
    "APPL-26-000180": fact(['count([l | some l in input.macos.launchd.system_loaded; l == "com.apple.timed"]) == 1'],
                           [("macos", "launchd", "system_loaded")],
                           {"macos": {"launchd": {"system_loaded": LOADED}}},
                           {"macos": {"launchd": {"system_loaded": ["com.apple.auditd"]}}},
                           "com.apple.timed must be loaded in the launchd system domain"),
    "APPL-26-000190": fact(['_line_count(input.macos.sudo_v, `Log when a command is allowed by sudoers`) == 1'],
                           [("macos", "sudo_v")], {"macos": {"sudo_v": SUDO_V}},
                           {"macos": {"sudo_v": [l for l in SUDO_V if "Log when" not in l]}},
                           "sudo -V must report \"Log when a command is allowed by sudoers\""),
    "APPL-26-001001": aflag("ad", "ad", "administrative actions"),
    "APPL-26-001002": aflag("^lo", "lo", "login and logout"),
    "APPL-26-001003": fact(['"com.apple.auditd" in input.macos.launchd.system_loaded',
                            "input.macos.audit_control.exists == true",
                            'contains(input.macos.audit_condition, "AUC_AUDITING")'],
                           [("macos", "launchd", "system_loaded"), ("macos", "audit_control", "exists"),
                            ("macos", "audit_condition")],
                           {"macos": {"launchd": {"system_loaded": LOADED},
                                      "audit_control": {"exists": True}, "audit_condition": "AUC_AUDITING"}},
                           {"macos": {"audit_condition": "AUC_NOAUDIT"}},
                           "com.apple.auditd loaded, /etc/security/audit_control present and audit -c reports AUC_AUDITING"),
    "APPL-26-001012": files_all("audit_log_files", ["f.owner_uid == 0"], {"owner_uid": 501, "path": AFILE["path"]},
                                "every audit log file owned by uid 0 (root)"),
    "APPL-26-001013": one_file("audit_log_dir", "F.owner_uid == 0", ADIR, {"owner_uid": 501},
                               "the audit log folder (audit_control dir:) owned by uid 0"),
    "APPL-26-001014": files_all("audit_log_files", ["f.group_gid == 0"], {"group_gid": 20, "path": AFILE["path"]},
                                "every audit log file group gid 0 (wheel)"),
    "APPL-26-001015": one_file("audit_log_dir", "F.group_gid == 0", ADIR, {"group_gid": 20},
                               "the audit log folder group gid 0 (wheel)"),
    "APPL-26-001016": files_all("audit_log_files", [["contains(f.path, \"current\")"], ["_mode(f.mode) == \"440\""]],
                                {"mode": "640", "path": AFILE["path"]},
                                "every audit log file other than current is mode 440 exactly (DISA's command accepts "
                                "only -r--r-----)"),
    "APPL-26-001017": one_file("audit_log_dir", "_mode_le_700(F.mode)",
                               ADIR, {"mode": "750"}, "the audit log folder mode 700 or less permissive"),
    "APPL-26-001020": aflag(r"\-fd", "-fd", "failed attribute deletions"),
    "APPL-26-001021": aflag("^fm", "fm", "attribute changes"),
    "APPL-26-001022": aflag(r"\-fr", "-fr", "failed reads"),
    "APPL-26-001023": aflag(r"\-fw", "-fw", "failed writes"),
    "APPL-26-001024": aflag(r"\-ex", "-ex", "failed program execution"),
    "APPL-26-001029": fact(['input.macos.audit_control.expire_after == "7d"'], [("macos", "audit_control", "expire_after")],
                           {"macos": {"audit_control": {"expire_after": "7d"}}},
                           {"macos": {"audit_control": {"expire_after": "60d OR 5G"}}},
                           "audit_control expire-after must be exactly 7d"),
    "APPL-26-001030": fact(['input.macos.audit_control.minfree == "25"'], [("macos", "audit_control", "minfree")],
                           {"macos": {"audit_control": {"minfree": "25"}}}, {"macos": {"audit_control": {"minfree": "5"}}},
                           "audit_control minfree must be exactly 25"),
    "APPL-26-001031": fact(['_line_count(input.macos.files_text.audit_warn_lines, `logger -s -p`) == 1'],
                           [("macos", "files_text", "audit_warn_lines")],
                           {"macos": {"files_text": {"audit_warn_lines": ["#!/bin/sh", "logger -s -p security.warning \"audit warning: $@\" > /dev/console"]}}},
                           {"macos": {"files_text": {"audit_warn_lines": ["#!/bin/sh", "logger -p security.warning \"audit warning: $@\""]}}},
                           "/etc/security/audit_warn must contain exactly one line with \"logger -s -p\""),
    "APPL-26-001044": aflag("aa", "aa", "authorization and authentication"),
    "APPL-26-001060": pref(SC, "checkCertificateTrust", 2, 0),
    "APPL-26-001100": sshd("permitrootlogin", "no", "without-password"),
    "APPL-26-001110": one_file("audit_control_file", "F.group_gid == 0", ACTL, {"group_gid": 20},
                               "/etc/security/audit_control group gid 0 (wheel)"),
    "APPL-26-001120": one_file("audit_control_file", "F.owner_uid == 0", ACTL, {"owner_uid": 501},
                               "/etc/security/audit_control owned by uid 0 (root)"),
    "APPL-26-001130": one_file("audit_control_file", "_mode(F.mode) in {\"440\", \"400\"}", ACTL, {"mode": "644"},
                               "/etc/security/audit_control mode 440 or 400 (DISA: -r--[r-]-----)"),
    "APPL-26-001140": one_file("audit_control_file", "F.acl == false", ACTL, {"acl": True},
                               "/etc/security/audit_control carries no ACL"),
    "APPL-26-001150": allof(sshd("passwordauthentication", "no", "yes"), sshd("kbdinteractiveauthentication", "no", "yes"),
                            expect="sshd -G passwordauthentication no and kbdinteractiveauthentication no"),
}


PW_IDS = ["com.apple.policy.legacy.requiresAlpha", "com.apple.policy.legacy.requireAlphanumeric"]
PW_PATTERNS = ["policyAttributePassword matches '.{14,}+'",
               "policyAttributePassword matches '(.*[^a-zA-Z0-9].*){1,}'",
               "policyAttributePassword matches '^(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9]).*$'"]
PAM_LOGIN = ["auth       sufficient     pam_smartcard.so", "auth       optional       pam_krb5.so use_kcminit",
             "auth       required       pam_deny.so"]
LD = "macos.launchd"
BLACKLIST = ["/Applications/FaceTime.app", "/Users/"]
AAN = "com.apple.applicationaccess.new"


def blocked_path(path):
    return fact([f'input.macos.prefs["{AAN}"].familyControlsEnabled == true',
                 f'some p in input.macos.prefs["{AAN}"].pathBlackList', f'p == "{path}"'],
                [("macos", "prefs", AAN)],
                {"macos": {"prefs": {AAN: {"familyControlsEnabled": True, "pathBlackList": BLACKLIST}}}},
                {"macos": {"prefs": {AAN: {"pathBlackList": [p for p in BLACKLIST if p != path]}}}},
                f"{AAN} familyControlsEnabled true and pathBlackList contains {path}")


AUTH_RIGHTS = ["system.preferences", "system.preferences.energysaver", "system.preferences.network",
               "system.preferences.printing", "system.preferences.sharing", "system.preferences.softwareupdate",
               "system.preferences.startupdisk", "system.preferences.timemachine"]
RIGHT = {"shared": False, "group": "admin", "authenticate_user": True, "session_owner": False}

MAC.update({
    "APPL-26-002001": svc_disabled("com.apple.smbd"),
    "APPL-26-002003": fact(['input.macos.nfsd.service == "disabled"', "input.macos.nfsd.running == false"],
                           [("macos", "nfsd", "service"), ("macos", "nfsd", "running")],
                           {"macos": {"nfsd": {"service": "disabled", "running": False}}},
                           {"macos": {"nfsd": {"running": True}}},
                           "nfsd status reports the nfsd service disabled and no nfsd process runs (pgrep)"),
    "APPL-26-002004": pref("com.apple.locationd", "LocationServicesEnabled", False,
                           expect="com.apple.locationd LocationServicesEnabled (read as _locationd) must be false"),
    "APPL-26-002005": pref("com.apple.mDNSResponder", "NoMulticastAdvertisements", True),
    "APPL-26-002006": svc_off("com.apple.uucp", {"macos": {"launchd": {"print_disabled": {"com.apple.uucp": "enabled"}}}}),
    "APPL-26-002007": pref("com.apple.MCX", "forceInternetSharingOff", True),
    "APPL-26-002008": svc_off("org.apache.httpd", {"macos": {"launchd": {"system_loaded": ["com.apple.timed", "org.apache.httpd"]}}}),
    "APPL-26-002009": pref(AA, "allowAirDrop", False),
    "APPL-26-002010": blocked_path("/Applications/FaceTime.app"),
    "APPL-26-002012": pref(AA, "allowCloudCalendar", False),
    "APPL-26-002013": pref(AA, "allowCloudReminders", False),
    "APPL-26-002014": pref(AA, "allowCloudAddressBook", False),
    "APPL-26-002015": pref(AA, "allowCloudMail", False),
    "APPL-26-002016": pref(AA, "allowCloudNotes", False),
    "APPL-26-002017": na(with_line(dict(anyof(pref(AA, "allowCamera", False),
                                              attest("camera_disconnected_covered_or_physically_disabled", ""),
                                              bad={"macos": {"prefs": {AA: {"allowCamera": True}}}},
                                              expect="the camera is disconnected, covered or physically disabled "
                                                     "(input.attest.camera_disconnected_covered_or_physically_disabled), or "
                                                     f"{AA} allowCamera is false"), kind="machine+attestation"),
                                   "input.macos.hardware.camera_present == true", [("macos", "hardware", "camera_present")],
                                   {"macos": {"hardware": {"camera_present": True}}}),
                         [["input.macos.hardware.camera_present == false"]], [("macos", "hardware", "camera_present")],
                         {"macos": {"hardware": {"camera_present": False}}}, "no camera is installed"),
    "APPL-26-002020": pref(AA, "allowAssistant", False),
    "APPL-26-002021": prefs_all(("com.apple.SubmitDiagInfo", "AutoSubmit", False), (AA, "allowDiagnosticSubmission", False)),
    "APPL-26-002022": svc_disabled("com.apple.AEServer"),
    "APPL-26-002023": pref("com.apple.Accessibility", "AXSAudioDonationSiriImprovementEnabled", False),
    "APPL-26-002024": pref("com.apple.assistant.support", "Search Queries Data Sharing Status", 2, 1),
    "APPL-26-002035": skip("AppleID"),
    "APPL-26-002036": skip("Privacy"),
    "APPL-26-002037": dict(anyof(skip("iCloudStorage"), skip("iCloudStorage", "skipSetupItems"),
                                 bad={"macos": {"prefs": {SA: {"SkipSetupItems": [s for s in SKIP if s != "iCloudStorage"]}}}},
                                 expect=f"{SA} SkipSetupItems must contain \"iCloudStorage\" (DISA's command reads the key "
                                        "as skipSetupItems; either spelling is accepted)")),
    "APPL-26-002038": svc_off("com.apple.tftpd", {"macos": {"launchd": {"system_loaded": ["com.apple.timed", "com.apple.tftpd"]}}}),
    "APPL-26-002039": skip("Siri"),
    "APPL-26-002040": pref(AA, "allowCloudKeychainSync", False),
    "APPL-26-002041": pref(AA, "allowCloudDocumentSync", False),
    "APPL-26-002042": pref(AA, "allowCloudBookmarks", False),
    "APPL-26-002043": pref(AA, "allowCloudPhotoLibrary", False),
    "APPL-26-002050": svc_off("com.apple.screensharing", {"macos": {"launchd": {"print_disabled": {"com.apple.screensharing": "enabled"}}}}),
    "APPL-26-002052": pane("com.apple.WalletSettingsExtension"),
    "APPL-26-002053": pane("com.apple.Siri-Settings.extension"),
    "APPL-26-002060": prefs_all(("com.apple.systempolicy.control", "AllowIdentifiedDevelopers", True),
                                ("com.apple.systempolicy.control", "EnableAssessment", True)),
    "APPL-26-002062": pref("com.apple.MCXBluetooth", "DisableBluetooth", True),
    "APPL-26-002063": prefs_all(("com.apple.MCX", "DisableGuestAccount", True), ("com.apple.MCX", "EnableGuestAccount", False)),
    "APPL-26-002064": pref("com.apple.systempolicy.control", "EnableAssessment", True),
    "APPL-26-002066": pref(LW, "com.apple.login.mcx.DisableAutoLoginClient", True),
    "APPL-26-002068": files_all("home_dirs", [["contains(f.path, \"Shared\")"], ["contains(f.path, \"Guest\")"],
                                             ["_mode(f.mode) in {\"700\", \"711\"}"]],
                                {"mode": "755"},
                                "every directory directly under /System/Volumes/Data/Users other than Shared and Guest "
                                "has mode exactly 700 or 711", green_entry={"path": "/System/Volumes/Data/Users/admin1",
                                                                             "mode": "700"}),
    "APPL-26-002069": R([[f"every r in {json.dumps(AUTH_RIGHTS)} {{\n\t\t__FN__(input.macos.authorizationdb[r])\n\t}}"]],
                        [("macos", "authorizationdb")],
                        {"macos": {"authorizationdb": {r: RIGHT for r in AUTH_RIGHTS}}},
                        {"macos": {"authorizationdb": {"system.preferences.sharing": {"group": "everyone"}}}},
                        "authorizationdb rights " + ", ".join(AUTH_RIGHTS) + ": shared false, group admin, "
                        "authenticate-user true, session-owner false"),
    "APPL-26-002080": pref(AA, "allowAirPlayIncomingRequests", False),
    "APPL-26-002090": pref(AA, "allowFingerprintForUnlock", False),
    "APPL-26-002100": prefs_all((AA, "allowMediaSharing", False), (AA, "allowMediaSharingModification", False)),
    "APPL-26-002110": fact(['input.macos.console_user_bluetooth.PrefKeyServicesEnabled in {0, false}'],
                           [("macos", "console_user_bluetooth", "PrefKeyServicesEnabled")],
                           {"macos": {"console_user_bluetooth": {"PrefKeyServicesEnabled": 0}}},
                           {"macos": {"console_user_bluetooth": {"PrefKeyServicesEnabled": 1}}},
                           "defaults -currentHost read com.apple.Bluetooth PrefKeyServicesEnabled (console user) must "
                           "read 0"),
    "APPL-26-002120": pref(AA, "allowAccountModification", False),
    "APPL-26-002140": pref(AA, "allowContentCaching", False),
    "APPL-26-002150": pref(AA, "allowCloudDesktopAndDocuments", False),
    "APPL-26-002160": pref(AA, "allowGameCenter", False),
    "APPL-26-002170": pref(AA, "allowCloudPrivateRelay", False),
    "APPL-26-002180": prefs_all((AA, "allowFindMyDevice", False), (AA, "allowFindMyFriends", False),
                                ("com.apple.icloud.managed", "DisableFMMiCloudSetting", True)),
    "APPL-26-002200": pref(AA, "allowApplePersonalizedAdvertising", False),
    "APPL-26-002210": pref("com.apple.assistant.support", "Siri Data Sharing Opt-In Status", 2, 1),
    "APPL-26-002220": silicon_na(pref(AA, "forceOnDeviceOnlyDictation", True), na_when_silicon=False),
    "APPL-26-002230": silicon_na(pref(AA, "allowDictation", False), na_when_silicon=True),
    "APPL-26-002240": fact(['input.macos.cupsctl._share_printers == "0"'], [("macos", "cupsctl", "_share_printers")],
                           {"macos": {"cupsctl": {"_share_printers": "0"}}}, {"macos": {"cupsctl": {"_share_printers": "1"}}},
                           "cupsctl must report _share_printers=0"),
    "APPL-26-002250": secinfo("RemoteDesktopEnabled", 0, 1),
    "APPL-26-002260": pane("com.apple.BluetoothSettings"),
    "APPL-26-002270": pref(AA, "allowCloudFreeform", False),
    "APPL-26-002271": pref(AA, "allowiPhoneMirroring", False),
    "APPL-26-003001": fact(["_scope(input.site.approved_certificate_authorities)",
                            "is_array(input.macos.system_keychain_cert_labels)",
                            "every ca in input.site.approved_certificate_authorities {\n\t\tca in input.macos.system_keychain_cert_labels\n\t}"],
                           [("macos", "system_keychain_cert_labels"), ("site", "approved_certificate_authorities")],
                           {"macos": {"system_keychain_cert_labels": ["Example Root CA 3", "Example Issuing CA 1"]},
                            "site": {"approved_certificate_authorities": ["Example Root CA 3"]}},
                           {"macos": {"system_keychain_cert_labels": ["com.apple.systemdefault"]}},
                           "the System keychain certificate labels must contain every approved certificate authority in "
                           "input.site.approved_certificate_authorities"),
    "APPL-26-003007": fact(['count([p | some p in input.macos.pwpolicy.policy_identifiers; contains(p, "requireAlphanumeric")]) == 1'],
                           [("macos", "pwpolicy", "policy_identifiers")],
                           {"macos": {"pwpolicy": {"policy_identifiers": PW_IDS}}},
                           {"macos": {"pwpolicy": {"policy_identifiers": ["com.apple.policy.legacy.minChars"]}}},
                           "pwpolicy must carry exactly one policyIdentifier containing requireAlphanumeric"),
    "APPL-26-003008": pw("policyAttributeExpiresEveryNDays", ["every v in vals {\n\t\tis_number(v)\n\t\tv >= 1\n\t\tv <= 180\n\t}"], [180], [181],
                         "every pwpolicy policyAttributeExpiresEveryNDays must be 1-180 (0 = never expires fails)"),
    "APPL-26-003010": fact(['ns := [to_number(m[1]) | some p in input.macos.pwpolicy.password_patterns; '
                            'some m in regex.find_all_string_submatch_n(`policyAttributePassword matches \'\\.\\{([0-9]+),`, p, -1)]',
                            "count(ns) > 0", "max(ns) >= 14"],
                           [("macos", "pwpolicy", "password_patterns")],
                           {"macos": {"pwpolicy": {"password_patterns": PW_PATTERNS}}},
                           {"macos": {"pwpolicy": {"password_patterns": ["policyAttributePassword matches '.{8,}+'"]}}},
                           "the largest minimum length in pwpolicy \"policyAttributePassword matches '.{N,\" must be at "
                           "least 14"),
    "APPL-26-003011": fact(['ns := [to_number(m[1]) | some p in input.macos.pwpolicy.password_patterns; '
                            'some m in regex.find_all_string_submatch_n(`policyAttributePassword matches \'\\(\\.\\*\\[\\^a-zA-Z0-9\\]\\.\\*\\)\\{([0-9]+)`, p, -1)]',
                            "count(ns) > 0", "every n in ns {\n\t\tn >= 1\n\t}"],
                           [("macos", "pwpolicy", "password_patterns")],
                           {"macos": {"pwpolicy": {"password_patterns": PW_PATTERNS}}},
                           {"macos": {"pwpolicy": {"password_patterns": [PW_PATTERNS[0], PW_PATTERNS[2]]}}},
                           "a pwpolicy rule \"policyAttributePassword matches '(.*[^a-zA-Z0-9].*){N\" with N >= 1"),
    "APPL-26-003012": pref(LW, "RetriesUntilHint", 0, 3),
    "APPL-26-003014": R([["_objmap(input.macos.users)", "every u in input.macos.users {\n\t\tnot _nonempty(u.hint)\n\t}"]],
                        [("macos", "users")], {"macos": {"users": USERS}},
                        {"macos": {"users": {"admin1": {"hint": "dog's name"}}}},
                        "no user account carries a password hint (dscl . -list /Users hint)"),
    "APPL-26-003020": pref(SC, "enforceSmartCard", True),
    "APPL-26-003030": pref(SC, "allowSmartCard", True),
    "APPL-26-003050": fact(['_line_count(input.macos.pam.login, `^(auth\\s+sufficient\\s+pam_smartcard.so|auth\\s+required\\s+pam_deny.so)`) == 2'],
                           [("macos", "pam", "login")], {"macos": {"pam": {"login": PAM_LOGIN}}},
                           {"macos": {"pam": {"login": ["auth       optional       pam_krb5.so use_kcminit",
                                                        "auth       required       pam_opendirectory.so"]}}},
                           "/etc/pam.d/login: exactly two lines matching auth sufficient pam_smartcard.so | auth "
                           "required pam_deny.so"),
    "APPL-26-003051": fact(['_line_count(input.macos.pam.su, `^(auth\\s+sufficient\\s+pam_smartcard.so|auth\\s+required\\s+pam_rootok.so)`) == 2'],
                           [("macos", "pam", "su")],
                           {"macos": {"pam": {"su": ["auth       sufficient     pam_smartcard.so", "auth       required       pam_rootok.so"]}}},
                           {"macos": {"pam": {"su": ["auth       sufficient     pam_rootok.so"]}}},
                           "/etc/pam.d/su: exactly two lines matching auth sufficient pam_smartcard.so | auth required "
                           "pam_rootok.so"),
    "APPL-26-003052": fact(['_line_count(input.macos.pam.sudo, `^(auth\\s+sufficient\\s+pam_smartcard.so|auth\\s+required\\s+pam_deny.so)`) == 2'],
                           [("macos", "pam", "sudo")], {"macos": {"pam": {"sudo": PAM_LOGIN}}},
                           {"macos": {"pam": {"sudo": ["auth       sufficient     pam_smartcard.so"]}}},
                           "/etc/pam.d/sudo: exactly two lines matching auth sufficient pam_smartcard.so | auth "
                           "required pam_deny.so"),
    "APPL-26-003060": fact(['some p in input.macos.pwpolicy.password_patterns',
                            "contains(p, \"policyAttributePassword matches '^(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9]).*$'\")"],
                           [("macos", "pwpolicy", "password_patterns")],
                           {"macos": {"pwpolicy": {"password_patterns": PW_PATTERNS}}},
                           {"macos": {"pwpolicy": {"password_patterns": [PW_PATTERNS[0], PW_PATTERNS[1]]}}},
                           "a pwpolicy rule \"policyAttributePassword matches '^(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9]).*$'\""),
    "APPL-26-003070": pw("policyAttributeMinimumLifetimeHours", ["every v in vals {\n\t\tis_number(v)\n\t\tv >= 24\n\t}"], [24], [23],
                         "every pwpolicy policyAttributeMinimumLifetimeHours must be at least 24"),
    "APPL-26-003080": pw("policyAttributeInactiveDays", ["every v in vals {\n\t\tv == 35\n\t}"], [35], [36],
                         "pwpolicy policyAttributeInactiveDays must be exactly 35"),
})


MAC["APPL-26-002069"]["pre"] = fn_bodies(["o.shared == false", 'o.group == "admin"', "o.authenticate_user == true",
                                          "o.session_owner == false"])
MAC["APPL-26-002069"]["who"] = f"[r | some r in {json.dumps(AUTH_RIGHTS)}; not __FN__(input.macos.authorizationdb[r])]"
LOGF = {"path": "/var/log/system.log", "owner": "root", "group": "wheel", "mode": "640"}


def logfiles(key, lines, bad, expect):
    return files_all(key, lines, bad, expect, green_entry=dict(LOGF, path="/var/log/asl" if key == "asl_files" else LOGF["path"]))


MAC.update({
    "APPL-26-004001": logfiles("asl_files", ['f.owner == "root"', 'f.group == "wheel"'], {"group": "admin"},
                               "every file named by a '>' line in /etc/asl.conf and /etc/asl/* is owned root:wheel"),
    "APPL-26-004002": logfiles("asl_files", ['_mode(f.mode) == "640"'], {"mode": "600"},
                               "every ASL file is mode 640 exactly (DISA's command flags any mode other than 640)"),
    "APPL-26-004022": fact(["_line_count(input.macos.sudo_v, `Authentication timestamp timeout: 0\\.0 minutes`) == 1"],
                           [("macos", "sudo_v")], {"macos": {"sudo_v": SUDO_V}},
                           {"macos": {"sudo_v": [l.replace("0.0 minutes", "5.0 minutes") for l in SUDO_V]}},
                           "sudo -V must report \"Authentication timestamp timeout: 0.0 minutes\""),
    "APPL-26-004030": logfiles("newsyslog_files", ['f.owner == "root"', 'f.group == "wheel"'], {"owner": "admin1"},
                               "every file listed in /etc/newsyslog.conf is owned root:wheel"),
    "APPL-26-004040": logfiles("newsyslog_files", ['_mode(f.mode) == "640"'], {"mode": "644"},
                               "every file listed in /etc/newsyslog.conf is mode 640 exactly (DISA's command flags any "
                               "mode other than 640)"),
    "APPL-26-004050": fact(["is_number(input.macos.asl_install_log.config_files)",
                            "input.macos.asl_install_log.config_files <= 1", "input.macos.asl_install_log.all_max == false",
                            "_num(input.macos.asl_install_log.ttl_days) >= 365"],
                           [("macos", "asl_install_log")],
                           {"macos": {"asl_install_log": {"config_files": 1, "all_max": False, "ttl_days": 365}}},
                           {"macos": {"asl_install_log": {"ttl_days": 364}}},
                           "aslmanager -dd for /var/log/install.log: one config file, no all_max setting, TTL at least "
                           "365 days"),
    "APPL-26-004060": fact(['some l in input.macos.sudo_v', 'startswith(l, "Type of authentication timestamp record: ")',
                            'trim_prefix(l, "Type of authentication timestamp record: ") == "tty"'],
                           [("macos", "sudo_v")], {"macos": {"sudo_v": SUDO_V}},
                           {"macos": {"sudo_v": [l.replace("record: tty", "record: ppid") for l in SUDO_V]}},
                           "sudo -V \"Type of authentication timestamp record\" must be tty"),
    "APPL-26-005001": fact(['contains(input.macos.csrutil_status, "System Integrity Protection status: enabled.")'],
                           [("macos", "csrutil_status")],
                           {"macos": {"csrutil_status": "System Integrity Protection status: enabled."}},
                           {"macos": {"csrutil_status": "System Integrity Protection status: disabled."}},
                           "csrutil status must report \"System Integrity Protection status: enabled.\""),
    "APPL-26-005020": allof(pref("com.apple.MCX", "dontAllowFDEDisable", True),
                            fact(['contains(input.macos.fdesetup_status, "FileVault is On.")'], [("macos", "fdesetup_status")],
                                 {"macos": {"fdesetup_status": "FileVault is On."}},
                                 {"macos": {"fdesetup_status": "FileVault is Off."}}, ""),
                            expect="com.apple.MCX dontAllowFDEDisable true and fdesetup status \"FileVault is On.\""),
    "APPL-26-005050": pref("com.apple.security.firewall", "EnableFirewall", True),
    "APPL-26-005052": pref(LW, "SHOWFULLNAME", True),
    "APPL-26-005054": skip("Biometric"),
    "APPL-26-005055": skip("ScreenTime"),
    "APPL-26-005056": skip("WatchMigration"),
    "APPL-26-005058": pref(AA, "allowActivityContinuation", False),
    "APPL-26-005060": pref(AA, "allowPasswordProximityRequests", False),
    "APPL-26-005061": pref(AA, "allowEraseContentAndSettings", False),
    "APPL-26-005070": secinfo("AuthenticatedRootVolumeEnabled", 1, 0),
    "APPL-26-005080": blocked_path("/Users/"),
    "APPL-26-005090": fact([f'is_object(input.macos.prefs["{AA}"])',
                            # DISA's script passes on anything but false (JavaScript ==); a profile key is a boolean, so
                            # only true or unset passes here, and a value of another type is Open
                            f'object.get(input.macos.prefs["{AA}"], "allowUSBRestrictedMode", null) in {{null, true}}'],
                           [("macos", "prefs", AA)], {"macos": {"prefs": {AA: {"allowUSBRestrictedMode": True}}}},
                           {"macos": {"prefs": {AA: {"allowUSBRestrictedMode": False}}}},
                           f"{AA} allowUSBRestrictedMode must be true or unset (DISA's script passes when it is true or "
                           "unset; the domain must have been read; any other type is Open)"),
    "APPL-26-005100": secinfo("SecureBootLevel", "full", "medium"),
    "APPL-26-005110": fact(['contains(input.macos.mdm_enrollment, "Yes (User Approved)")'], [("macos", "mdm_enrollment")],
                           {"macos": {"mdm_enrollment": "Yes (User Approved)"}}, {"macos": {"mdm_enrollment": "No"}},
                           "profiles status -type enrollment: MDM enrollment \"Yes (User Approved)\""),
    "APPL-26-005120": silicon_na(secinfo("IsRecoveryLockEnabled", 1, 0), na_when_silicon=False),
    "APPL-26-005130": pref("com.apple.SoftwareUpdate", "ConfigDataInstall", True),
    "APPL-26-005140": pref(AA, "allowGenmoji", False),
    "APPL-26-005150": pref(AA, "allowImagePlayground", False),
    "APPL-26-005160": pref(AA, "allowWritingTools", False),
    "APPL-26-005170": skip("Intelligence"),
    "APPL-26-999999": fact(['d := split(trim_space(input.macos.softwareupdate_last_full_successful_date), " ")[0]',
                            # DISA's `date -j -f %Y-%m-%d` keeps the current time of day, so the test is whole days:
                            # an update on day 30 before collection passes, day 31 fails
                            'last_day := floor(time.parse_ns("2006-01-02", d) / (86400 * 1000000000))',
                            "now_day := floor(_num(input.collected_at_epoch) / 86400)",
                            "now_day - last_day <= 30"],
                           [("macos", "softwareupdate_last_full_successful_date"), ("collected_at_epoch",)],
                           {"macos": {"softwareupdate_last_full_successful_date": "2026-11-20 08:15:02 +0000"},
                            "collected_at_epoch": 1796428800},
                           {"macos": {"softwareupdate_last_full_successful_date": "2026-09-01 08:15:02 +0000"}},
                           "com.apple.SoftwareUpdate LastFullSuccessfulDate must be within 30 days of collection"),
    "APPL-26-006000": fact(["v := input.macos.product_version", "_nonempty(v)",
                            "some s in input.site.supported_macos_versions", "_nonempty(s)", "_ver_in(v, s)"],
                           [("macos", "product_version"), ("site", "supported_macos_versions")],
                           {"macos": {"product_version": "26.1"}, "site": {"supported_macos_versions": ["26"]}},
                           {"macos": {"product_version": "13.7.8"}},
                           "sw_vers ProductVersion must be in the declared list of vendor-supported releases "
                           "input.site.supported_macos_versions"),
})



# one fail test per FIPS list (000054, 000057) and boundary cases for the numbers
MAC["APPL-26-000054"]["bads"] = [{"macos": {"sshd_g": {k: v + ",hmac-sha1"}}} for k, v in FIPS_SSH.items()]
MAC["APPL-26-000057"]["bads"] = [{"macos": {"ssh_g_by_user": {"admin1": {k: v + ",hmac-sha1"}}}} for k, v in FIPS_SSH.items()]


def _pw_bounds(attr, lo, hi):
    from gen_f5 import bounds
    return bounds(lambda v: {"macos": {"pwpolicy": {attr: [v]}}}, lo, hi)


def _pref_bounds(dom, key, lo, hi):
    from gen_f5 import bounds
    return bounds(lambda v: {"macos": {"prefs": {dom: {key: v}}}}, lo, hi)


MAC["APPL-26-000022"]["cases"] = _pw_bounds("policyAttributeMaximumFailedAuthentications", 1, 3)
MAC["APPL-26-000060"]["cases"] = _pw_bounds("autoEnableInSeconds", 900, None)
MAC["APPL-26-003008"]["cases"] = _pw_bounds("policyAttributeExpiresEveryNDays", 1, 180)
MAC["APPL-26-003070"]["cases"] = _pw_bounds("policyAttributeMinimumLifetimeHours", 24, None)
MAC["APPL-26-003080"]["cases"] = _pw_bounds("policyAttributeInactiveDays", 35, 35)
MAC["APPL-26-000003"]["cases"] = _pref_bounds(SS, "askForPasswordDelay", 0, 5)
MAC["APPL-26-000070"]["cases"] = _pref_bounds(SS, "idleTime", 1, 900)
MAC["APPL-26-000160"]["cases"] = _pref_bounds(".GlobalPreferences", "com.apple.autologout.AutoLogOutDelay", 86400, 86400)
MAC["APPL-26-004050"]["cases"] = [({"macos": {"asl_install_log": {"ttl_days": 365}}}, "Not_a_Finding"),
                                  ({"macos": {"asl_install_log": {"ttl_days": 364}}}, "Open"),
                                  ({"macos": {"asl_install_log": {"config_files": 2}}}, "Open"),
                                  ({"macos": {"asl_install_log": {"all_max": True}}}, "Open")]
MAC["APPL-26-999999"]["cases"] = [({"macos": {"softwareupdate_last_full_successful_date": "2026-11-05 00:00:00 +0000"}},
                                   "Not_a_Finding"),
                                  ({"macos": {"softwareupdate_last_full_successful_date": "2026-11-04 23:59:59 +0000"}},
                                   "Open"),
                                  # collected at 10:00 on 2026-12-05: day 30 (2026-11-05) still passes, day 31 fails
                                  ({"macos": {"softwareupdate_last_full_successful_date": "2026-11-05 00:00:00 +0000"},
                                    "collected_at_epoch": 1796428800 + 36000}, "Not_a_Finding"),
                                  ({"macos": {"softwareupdate_last_full_successful_date": "2026-11-04 08:15:02 +0000"},
                                    "collected_at_epoch": 1796428800 + 36000}, "Open")]

CONTRACT = """
One evaluation per Mac. Collected with ansible.builtin.command / ansible.builtin.shell (macOS has no fact module for
these) or community.general.osx_defaults; DISA's command for each rule names the source.
  macos.prefs[<domain>][<key>]         managed preference as NSUserDefaults(<domain>).objectForKey(<key>) returns it,
                                       plist-typed (osascript -l JavaScript ... JSON.stringify); the domain object is
                                       present (possibly {}) when it was read; com.apple.locationd read as _locationd
  macos.loginwindow_adminhostinfo_integer  integerForKey('AdminHostInfo') of com.apple.loginwindow
  macos.sshd_g {keyword: value}        `sshd -G`, lowercase keyword -> rest of the line
  macos.users {name: {uid, shell, hint}}       dscl . -list /Users UniqueID / UserShell / hint
  macos.ssh_g_by_user {user: {keyword: value}} `sudo -u <user> ssh -G .` for the users DISA's loops cover
  macos.pwpolicy {<attribute>: [values]}       pwpolicy -getaccountpolicies: every integer following the key
                                       (policyAttributeMaximumFailedAuthentications, autoEnableInSeconds,
                                       policyAttributeExpiresEveryNDays, policyAttributeMinimumLifetimeHours,
                                       policyAttributeInactiveDays), policy_identifiers [], password_patterns [] (the
                                       policyContent strings)
  macos.audit_control {exists, flags [tokens of the flags: line], expire_after, minfree}  /etc/security/audit_control
  macos.audit_condition                `audit -c`
  macos.files.{audit_log_files, home_dirs, asl_files, newsyslog_files} [{path, mode (octal string), owner, group,
                                       owner_uid, group_gid, acl}]  ls -len / stat -f; collection_status.<key> == "ok"
  macos.files.{audit_log_dir, var_audit_dir, audit_control_file} {path, mode, owner_uid, group_gid, acl}
  macos.files.policy_banner_paths []; macos.policy_banner_text (textutil -convert txt of PolicyBanner.rtf)
  macos.files_text.{etc_banner, audit_warn_lines []}
  macos.launchd {print_disabled {label: "enabled"|"disabled"}, system_loaded [labels]}  launchctl print-disabled
                                       system / launchctl print system
  macos.nfsd {service, running}; macos.cupsctl {_share_printers}; macos.console_user_bluetooth.PrefKeyServicesEnabled
  macos.authorizationdb {right: {rule [], shared, group, authenticate_user, session_owner}}  security authorizationdb read
  macos.sudo_v [lines]                 sudo -V
  macos.pam.{login, su, sudo} [lines]  /etc/pam.d/*
  macos.security_info {RemoteDesktopEnabled, AuthenticatedRootVolumeEnabled, SecureBootLevel, IsRecoveryLockEnabled}
                                       /usr/libexec/mdmclient QuerySecurityInfo
  macos.asl_install_log {config_files, all_max, ttl_days}   aslmanager -dd for /var/log/install.log
  macos.csrutil_status; macos.fdesetup_status; macos.mdm_enrollment; macos.system_keychain_cert_labels [];
  macos.softwareupdate_last_full_successful_date; macos.product_version (sw_vers); collected_at_epoch
  macos.hardware {apple_silicon, camera_present}   sysctl hw.optional.arm64 / system_profiler (N/A clauses)
  site.{authorized_time_servers, approved_certificate_authorities, supported_macos_versions,
       temporary_or_emergency_accounts_defined}   declared site knowledge, Open when absent
  attest.<key>                         named attestations (see each rule)
"""

PROBES = [
    ("APPL-26-000002", U({"macos": {"prefs": {SS: {"askForPassword": 1}}}}), "Open"),        # integer is not boolean true
    ("APPL-26-000003", U({"macos": {"prefs": {SS: {"askForPasswordDelay": 0}}}}), "Not_a_Finding"),
    ("APPL-26-000003", U({"macos": {"prefs": {SS: {"askForPasswordDelay": "5"}}}}), "Open"),
    ("APPL-26-000022", U({"macos": {"pwpolicy": {"policyAttributeMaximumFailedAuthentications": [3, 5]}}}), "Open"),
    ("APPL-26-000022", U({"macos": {"pwpolicy": {"policyAttributeMaximumFailedAuthentications": [0]}}}), "Open"),
    ("APPL-26-000022", U({"macos": {"pwpolicy": {"policyAttributeMaximumFailedAuthentications": []}}}), "Open"),
    ("APPL-26-003008", U({"macos": {"pwpolicy": {"policyAttributeExpiresEveryNDays": [0]}}}), "Open"),
    ("APPL-26-001001", U({"macos": {"audit_control": {"flags": AFLAGS + ["-ad"]}}}), "Open"),   # grep -c must be 1
    ("APPL-26-001016", U({"macos": {"files": {"audit_log_files": [AFILE, dict(AFILE, path="/var/audit/current", mode="640")]}}}),
     "Not_a_Finding"),
    ("APPL-26-001016", U({"macos": {"files": {"audit_log_files": [dict(AFILE, mode="400")]}}}), "Open"),
    ("APPL-26-001012", RM(["collection_status/audit_log_files"]), "Open"),
    ("APPL-26-002068", U({"macos": {"files": {"home_dirs": [{"path": "/System/Volumes/Data/Users/Shared", "mode": "777"}]}}}),
     "Not_a_Finding"),
    ("APPL-26-002068", U({"macos": {"files": {"home_dirs": [{"path": "/System/Volumes/Data/Users/admin1", "mode": "4700"}]}}}),
     "Open"),
    ("APPL-26-002006", RM(["macos/launchd/print_disabled/com.apple.uucp"]), "Not_a_Finding"),   # absent = not enabled
    ("APPL-26-002001", RM(["macos/launchd/print_disabled/com.apple.smbd"]), "Open"),            # must say disabled
    ("APPL-26-005090", RM(["macos/prefs/com.apple.applicationaccess/allowUSBRestrictedMode"]), "Not_a_Finding"),
    ("APPL-26-005090", RM(["macos/prefs/com.apple.applicationaccess"]), "Open"),
    ("APPL-26-005090", U({"macos": {"prefs": {"com.apple.applicationaccess": {"allowUSBRestrictedMode": "false"}}}}), "Open"),
    ("APPL-26-005090", U({"macos": {"prefs": {"com.apple.applicationaccess": {"allowUSBRestrictedMode": 0}}}}), "Open"),
    ("APPL-26-005090", U({"macos": {"prefs": {"com.apple.applicationaccess": {"allowUSBRestrictedMode": None}}}}), "Not_a_Finding"),
    ("APPL-26-000110", U({"macos": {"users": {"admin2": {"uid": 502, "shell": "/bin/zsh", "hint": ""}}}}), "Open"),
    # a uid that is not a number keeps the user in the loops DISA covers (fail closed)
    ("APPL-26-000110", U({"macos": {"users": {"admin2": {"uid": "abc", "shell": "/bin/zsh", "hint": ""}}}}), "Open"),
    ("APPL-26-000110", U({"macos": {"users": {"admin2": {"uid": None, "shell": "/bin/zsh", "hint": ""}}}}), "Open"),
    ("APPL-26-000057", U({"macos": {"users": {"svc": {"uid": 400, "shell": "/bin/bash", "hint": ""}}}}), "Open"),
    ("APPL-26-000110", U({"macos": {"users": {"svc": {"uid": 400, "shell": "/bin/bash", "hint": ""}}}}), "Not_a_Finding"),
    ("APPL-26-002037", U({"macos": {"prefs": {SA: {"skipSetupItems": ["iCloudStorage"],
                                                   "SkipSetupItems": [s for s in SKIP if s != "iCloudStorage"]}}}}),
     "Not_a_Finding"),
    ("APPL-26-002230", U({"macos": {"hardware": {"apple_silicon": False}, "prefs": {AA: {"allowDictation": True}}}}), "Open"),
    ("APPL-26-002220", U({"macos": {"hardware": {"apple_silicon": "true"}}}), "Open"),
    ("APPL-26-002017", U({"attest": {"camera_disconnected_covered_or_physically_disabled": True},
                          "macos": {"prefs": {AA: {"allowCamera": True}}}}), "Not_a_Finding"),
    ("APPL-26-999999", U({"macos": {"softwareupdate_last_full_successful_date": "not a date"}}), "Open"),
    ("APPL-26-000023", U({"macos": {"files_text": {"etc_banner": " ".join(banner_raw("APPL-26-000023").split())}}}), "Open"),
]

PLATFORMS = {"apple_macos_26": {"pkg": "apple_macos_26", "platform": "Apple macOS 26 (Tahoe)", "rules": MAC}}

if __name__ == "__main__":
    for key in (sys.argv[1:] or list(PLATFORMS)):
        cfg = dict(PLATFORMS[key], domains="[endpoint]", generator="gen_macos.py", contract=CONTRACT, helpers=HELPERS,
                   partial={"macos": {"product_version": "26.1"}}, probes=PROBES)
        emit(key, cfg)
