"""Reviewed logic table for `gen_rhel9.py almalinux_9` (DISA STIG for Cloud Linux AlmaLinux OS 9, V1R8; catalog cl_almalinux_os_9).

Built 2026-12-05 rule by rule against the AlmaLinux OS 9 V1R8 check text (tools/stig_generators/catalogs/
cl_almalinux_os_9.json). `T.reuse(alma_id, src_id)` only where the AlmaLinux check is the same check as the reviewed
RHEL 9 (or Oracle Linux 9) rule: same setting, same file or command, same expected value and comparison. Where a
clause differs the patch is recorded next to the call. Every other covered rule is written here with `T.R` from the
AlmaLinux check text. AlmaLinux-specific differences written here: TuxCare ESU repository, TuxCare FIPS packages,
AlmaLinux and TuxCare signing keys, /etc/almalinux-release, `sshd -T` (effective) values, `sysctl` runtime plus the
last value systemd-sysctl --cat-config prints, every active firewalld zone, blacklist-only filesystem modules.

Coverage: the catalog rules whose check is the same as a reviewed RHEL 9 / OL 9 rule, plus every `high` rule.
The remainder is tracked follow-up (the aggregator's "Implemented" note), not silent absence.
See linux_stig_table.py for T.reuse / T.R.
"""
import copy, json, re

import ol9_rules
import rhel9_rules
from linux_stig_table import Table

T = Table(sources=(rhel9_rules, ol9_rules))
SRC = T.src


def A(n):
    return f"ALMA-09-{n}"


def R9(n):
    return f"RHEL-09-{n}"


# ── same check as the reviewed RHEL 9 rule (OS name, "sudo" and quoting aside) ──────────────────────────────────────
SAME = """
001120 271065  001450 271075  001890 412035  002880 652030  003210 255070  003320 255065  003540 255075
003870 671020  004750 411040  004970 654215  005080 654225  005190 654230  005300 654235  005410 654240
005960 654245  006070 654220  006400 212020  006620 211045  006730 211050  006840 432010  006950 211055
007280 654010  007500 411075  007610 411080  007830 611030  007940 611035  008050 412045  008160 411090
008270 411105  008380 431020  008710 211020  009260 215095  009370 255135  009480 255140  010250 232195
010360 232190  010470 232010  010580 232215  010690 232210  010800 232015  010910 232205  011020 232200
011130 232020  011350 213100  011460 213090  011570 213085  011790 232235  011900 232230  012230 271105
012450 232250  012560 232255  012670 232105  012780 232100  012890 232060  013000 232095  013110 232090
013220 232055  013330 212025  013440 212030  013550 212015  013660 232125  013770 232120  013880 232070
013990 232115  014100 232110  014210 232065  014320 211030  014430 271115  014540 411020  014650 411065
014760 411070  014870 231055  014980 231010  015090 411060  015200 411055  015310 232050  015420 271040
015640 412050  015750 611025  015860 611155  015970 232145  016080 232140  016190 232080  016300 232135
016410 232130  016520 232075  016630 232165  016740 232160  016850 232085  016960 232155  017070 232150
017180 232270  017290 432030  017400 432020  017510 411025  017620 412065  017950 411095  018060 651030
018170 651020  018720 251015  018940 253060  019050 253055  019270 252045  019490 252050  019710 251040
020040 252075  020150 252070  020480 255105  020590 255110  020920 255120  021030 255125  021910 271090
022020 232260  022130 232045  022240 215080  022350 213115  022680 231085  022790 231080  022900 231090
023120 231065  023230 231070  023450 231075  023670 252035  023780 231200  023890 411100  024000 214030
024110 212040  024440 431030  024550 211035  024660 215090  024990 411035  025100 231015  025320 231025
025430 231020  025540 231035  025650 212035  025760 652060  025870 652025  025980 231050  026090 231045
026200 231105  026310 231095  026420 231100  026530 231110  026640 231115  026750 231120  026860 231125
026970 231130  027080 231135  027190 231160  027300 231165  027410 231170  027520 231145  027630 231150
027740 231155  027850 231140  027960 231175  028070 231180  028180 231185  028290 433015  028400 433010
028730 215050  028950 215020  029500 215045  029610 213045  029720 291035  029830 213050  030050 213060
030270 213065  030600 215025  030930 215055  031040 215070  031370 291010  031700 251010  031920 432025
032030 611085  032140 611145  032250 432015  032470 432035  032910 411110  033020 411030  033130 411045
033350 611185  033460 611180  033570 611175  033680 611170  033790 611165  034010 215075  034890 271020
035000 271025  035210 291015  035220 291020  035440 291030  035660 411050  035770 611065  036100 611060
036210 611110  036320 611100  036540 611090  036650 611070  036760 611130  036870 611125  036980 611120
037090 611115  037420 611140  037640 671015  037970 411015  038080 411010  038190 611080  038300 611075
038850 611190  038960 631015  039510 252065  039620 652015  041490 211040  041600 231190  042040 431025
042260 232245  042370 251030  042700 255020  042920 255010  043250 291040  043910 232175  044020 232185
044130 232180  044240 232030  044350 232170  044460 232025  044680 212050  044790 212045  045120 214035
045230 431015  045450 651015  045670 653075  046000 654185  046880 653100  047100 653010  047540 654255
047650 654180  047760 654030  047870 654210  047980 212055  048090 654070  048200 654035  048310 654085
048420 654045  048530 654015  048640 654020  048750 654090  048860 654095  048970 654065  049080 654250
049190 654100  049300 654105  049410 654110  049520 654120  049630 654125  049740 654130  049850 654145
049960 654150  050070 654050  050180 654040  050290 654055  050400 654060  050510 654135  050620 654140
050730 654155  050840 654115  050950 654160  051060 654165  051170 654170  051280 654175  051285 654176
051390 654025  051830 653120  051940 231030  052050 653030  052160 653130  052270 653060  052380 653065
052600 652040  052710 652045  052820 652050  052930 652010  053040 652055  053150 652020  053260 653045
053370 653050  053480 653035  053590 653040  053810 653070  054690 653095  054910 653015  055130 252015
055240 252010  055350 252020  056230 232225  056340 232220  056560 232035  056780 654270  056890 651025
057110 654275  006845 215101  039290 672020  039840 215100  040060 215105  043140 672050  003980 672055
"""
_t = SAME.split()
for a, s in zip(_t[0::2], _t[1::2]):
    T.reuse(A(a), R9(s))

# AlmaLinux prints no Not Applicable note on these (RHEL 9 has: kernel dumps disabled per the core_pattern rule; a
# cloud provider's single DNS address; an approved alternate MFA method): the clause is dropped
NO_NA = """011350 213100  011460 213090  011570 213085  023670 252035  038850 611190"""
_t = NO_NA.split()
for a, s_ in zip(_t[0::2], _t[1::2]):
    del T.RULES[A(a)]
    # the RHEL 9 pass fixture set kernel.core_pattern away from |/bin/false only to stay clear of that clause
    g = {k: v for k, v in SRC[R9(s_)]["green"].items() if k != "kernel_params"} or SRC[R9(s_)]["green"]
    T.reuse(A(a), R9(s_), na=[], na_expect="", na_cases=[], green_na=None, green=g)

# DoD root CA (039070): AlmaLinux prints "OU = DoW" in its example, but the DoD root certificates themselves carry
# OU=DoD (the example's own CN is "DOD Root CA 3"); the reviewed RHEL 9 logic reads the certificate as issued.
T.reuse(A("039070"), R9("631010"), na=[], na_expect="", na_cases=[])   # no alternate-MFA note in AlmaLinux

# same check as the reviewed Oracle Linux 9 rule (OL 9's check text matches AlmaLinux's)
for a, s in [("002000", "OL09-00-002160"), ("004420", "OL09-00-000070"), ("021690", "OL09-00-002426"),
             ("045340", "OL09-00-000300")]:
    T.reuse(A(a), s)
T.RULES[A("002000")]["comment"] = ("input.dconf_db.removal_action: the values of the uncommented removal-action= lines found "
                                   "by grep -R removal-action= /etc/dconf/db/*")
T.RULES[A("004420")]["comment"] = "output of fips-mode-setup --check"


def no_attest(cases):
    return [c for c in cases if "attest" not in c]


# ── same check, one clause different (recorded per rule) ───────────────────────────────────────────────────────────
# maxlogins: AlmaLinux has no "documented with the ISSO" clause: only the configured value decides
s = SRC[R9("412040")]
T.reuse(A("001010"), R9("412040"), attest_alts=[], pass_cases=no_attest(s["pass_cases"]),
        expect="every uncommented maxlogins item in /etc/security/limits.conf and limits.d/*.conf must be 10 or less "
               "(at least one item; missing, commented out or greater than 10 is a finding)")
# SSH client ciphers: AlmaLinux lists the same four ciphers in another order; the rule compares them as a set
# ("any ciphers other than"), so the order does not decide
T.reuse(A("002990"), R9("255064"),
        expect="Ciphers in /etc/crypto-policies/back-ends/openssh.config must list only "
               "aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr (missing or commented out is a finding)")
# emergency / rescue: AlmaLinux greps the unit file in /usr/lib/systemd/system only (no drop-in clause)
for a, src, unit in [("006180", "611195", "emergency"), ("006510", "611200", "rescue")]:
    s = SRC[R9(src)]
    T.reuse(A(a), R9(src),
            ev=[("sulogin_lines", f"{unit}.service", "unit_file")],
            alts=[[l.replace('some where in {"unit_file", "drop_ins"}', 'where := "unit_file"') for l in s["alts"][0]]],
            pass_cases=[],
            bad=s["bad"] + [{"sulogin_lines": {f"{unit}.service": {
                "unit_file": [], "drop_ins": [f"ExecStart=-/usr/lib/systemd/systemd-sulogin-shell {unit}"]}}}],
            expect=f"/usr/lib/systemd/system/{unit}.service must carry ExecStart=-/usr/lib/systemd/systemd-sulogin-shell {unit} (uncommented)",
            comment=f"lines returned by grep -E 'ExecStart.*sulogin' /usr/lib/systemd/system/{unit}.service (unit_file); "
                    f"AlmaLinux reads that file only")
# GRUB 2 password: AlmaLinux reads /boot/grub2/user.cfg only
T.reuse(A("006290"), R9("212010"),
        expect="GRUB2_PASSWORD in /boot/grub2/user.cfg must begin with grub.pbkdf2.sha512",
        comment="the GRUB2_PASSWORD value from /boot/grub2/user.cfg (null if absent or commented)")
# fail_interval: no centralized-account-management Not Applicable note in AlmaLinux
T.reuse(A("007720"), R9("411085"), na=[], na_expect="", na_cases=[])
# core limits: the Not Applicable clause names the AlmaLinux core_pattern rule
T.reuse(A("011240"), R9("213095"),
        na_expect="kernel dumps are disabled in accordance with ALMA-09-011680 (kernel.core_pattern is |/bin/false)")
# NetworkManager DNS mode: AlmaLinux accepts "none" or "default" only (RHEL 9 also systemd-resolved)
s = SRC[R9("252040")]
T.reuse(A("023560"), R9("252040"),
        alts=[['_str(["networkmanager", "main", "dns"]) in {"default", "none"}']],
        bad=s["bad"] + [{"networkmanager": {"main": {"dns": "systemd-resolved"}}}],
        pass_cases=[{"networkmanager": {"main": {"dns": "default"}}},
                    {"networkmanager": {"main": {"dns": "dnsmasq"}}, "attest": {"alma_09_023560_other_resolver_approved": True}}],
        expect="the dns key in the [main] section of NetworkManager --print-config must be none or default, or a DNS resolver "
               "other than NetworkManager must be documented and approved by the ISSO (input.attest.alma_09_023560_other_resolver_approved)")
# libuser crypt_style: AlmaLinux has no "libuser not installed" clause: the setting must exist (written below)
# pam_unix sha512 in password-auth: AlmaLinux has no included / substacked PAM file clause
s = SRC[R9("671025")]
T.reuse(A("037530"), R9("671025"), attest_alts=[], pass_cases=no_attest(s["pass_cases"]),
        expect="a password line for pam_unix.so in /etc/pam.d/password-auth must carry sha512 (uncommented)")
# cached authenticators: AlmaLinux adds "smart card authentication not used is Not Applicable"
T.reuse(A("038630"), R9("631020"), na=[['_attested("alma_09_038630_no_smart_card_auth")']],
        na_expect="smart card authentication is not used on the system",
        na_cases=[{"sssd": {"cache_credentials_values": ["true"], "offline_credentials_expiration": "7"},
                   "attest": {"alma_09_038630_no_smart_card_auth": True}}])
# StopIdleSessionSec: the Not Applicable clause reads ClientAliveInterval from sshd -T (ALMA-09-040170 reads it there)
T.reuse(A("040500"), R9("412080"),
        na=[['_attested("alma_09_040500_cloud_hosted")', 'v := _alma_sshd("clientaliveinterval")',
             "regex.match(`^[0-9]+$`, v)", "to_number(v) >= 1", "to_number(v) <= 600"]],
        na_expect="cloud-hosted system with ClientAliveInterval configured (ALMA-09-040170, sshd -T)",
        na_cases=[{"logind_conf": {"StopIdleSessionSec": None}, "sshd_runtime": {"clientaliveinterval": "600"},
                   "attest": {"alma_09_040500_cloud_hosted": True}}])
# Postfix root alias: AlmaLinux adds "postfix not installed or not used to send email remotely is Not Applicable"
T.reuse(A("053920"), R9("653125"),
        na=[["input.packages.postfix == false"], ['_attested("alma_09_053920_postfix_not_used_remotely")']],
        na_expect="postfix is not installed, or not used to send email remotely",
        na_cases=[{"postfix": {"root_alias": None}, "packages": {"postfix": False}}])
# disk_error_action / disk_full_action: AlmaLinux has no "ask the SA" clause
for a, src in [("054030", "653020"), ("054140", "653025")]:
    s = SRC[R9(src)]
    T.reuse(A(a), R9(src), attest_alts=[], pass_cases=no_attest(s["pass_cases"]),
            expect=s["expect"].split(", or the SA")[0] + " (commented out or missing is a finding)")
# EPEL: same check; the fixture is AlmaLinux's own repository list (shared with ALMA-09-004310)
ALMA_REPOS = [{"id": "appstream", "name": "AlmaLinux 9 - AppStream"}, {"id": "baseos", "name": "AlmaLinux 9 - BaseOS"},
              {"id": "tuxcare-esu", "name": "TuxCare Enterprise Support for AlmaLinux 9.2 - ESU"}]
T.reuse(A("030820"), R9("215035"), green={"dnf_repolist": ALMA_REPOS})

# dnf gpgcheck / localpkg_gpgcheck / every repository gpgcheck: AlmaLinux accepts only "1", as Oracle Linux 9 does
# (RHEL 9 also accepts true / yes); the gpgcheck and localpkg_gpgcheck clauses ask the SA, the repository one does not
T.reuse(A("009590"), "OL09-00-000497",
        comment="gpgcheck in /etc/dnf/dnf.conf (grep gpgcheck /etc/dnf/dnf.conf); only \"1\" passes; the SA clause is an attestation")
T.reuse(A("009810"), "OL09-00-000496",
        comment="localpkg_gpgcheck in /etc/dnf/dnf.conf; only \"1\" passes; the ask-the-SA clause is an attestation")
ALMA_YUM = [{"name": "baseos", "gpgcheck": "1", "repo_gpgcheck": "1"},
            {"name": "tuxcare-esu", "gpgcheck": 1, "repo_gpgcheck": "1"}]
T.reuse(A("010030"), "OL09-00-000498", green={"yum_repos": ALMA_YUM},
        bad=[{"yum_repos": [{"name": "baseos", "gpgcheck": "1"}, {"name": "tuxcare-esu", "gpgcheck": "0"}]},
             {"yum_repos": [{"name": "baseos", "gpgcheck": "true"}]}, {"yum_repos": [{"name": "baseos"}]}, {"yum_repos": []}],
        comment="input.yum_repos[{name, gpgcheck}] from /etc/yum.repos.d/*.repo; only \"1\" passes, no SA clause")


# ── sshd: AlmaLinux reads the effective value `sshd -T` prints ───────────────────────────────────────────────────────
SSHD_HELPER = r'''
# input.sshd_runtime[<keyword lower-case>]: the value `sshd -T` prints for the keyword (the effective setting)
_alma_sshd(k) := lower(trim_space(v)) if {
	v := input.sshd_runtime[k]
	is_string(v)
}'''
T.helpers("ssh_config", SSHD_HELPER)
T.helpers("account_auth", SSHD_HELPER)

SSHD_FIX = "Set the keyword in /etc/ssh/sshd_config.d/ (a file read before 50-redhat.conf) and restart sshd"


def sshd(a, kw, name, want, bads, finding, attest=None, na=None, extra_pass=()):
    lk = kw.lower()
    kwargs = {}
    if attest:
        kwargs["attest_alts"] = [[f'_attested("{attest}")']]
        kwargs["pass_cases"] = [{"sshd_runtime": {lk: bads[0]}, "attest": {attest: True}}]
    if na:
        kwargs["na"] = [[f'_attested("{na[0]}")']]
        kwargs["na_expect"] = na[1]
        kwargs["na_cases"] = [{"sshd_runtime": {lk: None}, "attest": {na[0]: True}}]
    if extra_pass:
        kwargs["pass_cases"] = kwargs.get("pass_cases", []) + [{"sshd_runtime": {lk: p}} for p in extra_pass]
    T.R("ssh_config", A(a), name, [("sshd_runtime", lk)], [[f'_alma_sshd("{lk}") == "{want}"']],
        {"sshd_runtime": {lk: want}}, [{"sshd_runtime": {lk: b}} for b in bads],
        f"sshd -T must print {lk} {want} ({finding})"
        + (f", unless documented with the ISSO (input.attest.{attest})" if attest else ""),
        SSHD_FIX + f": {kw} {want}",
        comment=f"input.sshd_runtime.{lk}: sshd -T | grep {lk}", **kwargs)


sshd("002770", "LogLevel", "alma_sshd_loglevel_verbose", "verbose", ["info", "debug"], "any other value is a finding")
sshd("020810", "HostbasedAuthentication", "alma_sshd_no_hostbased", "no", ["yes"], "any other value is a finding")
sshd("021140", "IgnoreUserKnownHosts", "alma_sshd_ignore_user_known_hosts", "yes", ["no"], "no is a finding")
sshd("021250", "PrintLastLog", "alma_sshd_print_last_log", "yes", ["no"], "no is a finding")
sshd("021360", "IgnoreRhosts", "alma_sshd_ignore_rhosts", "yes", ["no"], "no is a finding")
sshd("021470", "X11Forwarding", "alma_sshd_no_x11_forwarding", "no", ["yes"], "yes is a finding",
     attest="alma_09_021470_x11_documented")
sshd("021580", "X11UseLocalhost", "alma_sshd_x11_use_localhost", "yes", ["no"], "no is a finding")
sshd("024770", "StrictModes", "alma_sshd_strict_modes", "yes", ["no"], "no or no output is a finding")
sshd("033240", "PubkeyAuthentication", "alma_sshd_pubkey_auth", "yes", ["no"], "no or missing is a finding",
     na=("alma_09_033240_alternate_mfa", "the SA demonstrated an approved alternate multifactor authentication method"))
sshd("034120", "PermitEmptyPasswords", "alma_sshd_no_empty_passwords", "no", ["yes"], "yes or missing is a finding")
sshd("040390", "UsePAM", "alma_sshd_use_pam", "yes", ["no"], "no or missing is a finding")
sshd("043030", "PermitUserEnvironment", "alma_sshd_no_user_environment", "no", ["yes"], "yes or no output is a finding")

# PermitRootLogin: the finding is "yes" or "without-password" (sshd -T prints prohibit-password as without-password)
T.R("ssh_config", A("034780"), "alma_sshd_no_root_login", [("sshd_runtime", "permitrootlogin")],
    [['v := _alma_sshd("permitrootlogin")', 'v != ""', 'not v in {"yes", "without-password", "prohibit-password"}']],
    {"sshd_runtime": {"permitrootlogin": "no"}},
    [{"sshd_runtime": {"permitrootlogin": "yes"}}, {"sshd_runtime": {"permitrootlogin": "without-password"}},
     {"sshd_runtime": {"permitrootlogin": "prohibit-password"}}, {"sshd_runtime": {"permitrootlogin": ""}}],
    "sshd -T must not print permitrootlogin yes or without-password (prohibit-password)",
    SSHD_FIX + ": PermitRootLogin no",
    comment="input.sshd_runtime.permitrootlogin: sshd -T | grep -i permitrootlogin; the check names only yes and "
            "without-password as findings, so forced-commands-only is not one",
    pass_cases=[{"sshd_runtime": {"permitrootlogin": "forced-commands-only"}}])

# RekeyLimit: a maximum data amount and a maximum time must both be defined (sshd -T prints "<bytes> <seconds>",
# "0 0" when neither is set)
T.R("ssh_config", A("003650"), "alma_sshd_rekey_limit", [("sshd_runtime", "rekeylimit")],
    [['parts := split(_alma_sshd("rekeylimit"), " ")', "count(parts) == 2",
      "regex.match(`^[0-9]+$`, parts[0])", "regex.match(`^[0-9]+$`, parts[1])",
      "to_number(parts[0]) > 0", "to_number(parts[1]) > 0"]],
    {"sshd_runtime": {"rekeylimit": "1073741824 3600"}},
    [{"sshd_runtime": {"rekeylimit": "0 0"}}, {"sshd_runtime": {"rekeylimit": "1073741824 0"}},
     {"sshd_runtime": {"rekeylimit": "1073741824"}}, {"sshd_runtime": {"rekeylimit": "default none"}}],
    "sshd -T must print rekeylimit with a maximum data amount and a maximum time, both above 0",
    SSHD_FIX + ": RekeyLimit 1G 1h",
    comment="input.sshd_runtime.rekeylimit: sshd -T | grep rekeylimit (\"<bytes> <seconds>\")")

# ClientAliveInterval 600 or less and ClientAliveCountMax 1. 0 disables the keepalive (no termination at all), so
# it does not count as "600 or less" here (ambiguity recorded in the report)
T.R("ssh_config", A("040170"), "alma_sshd_client_alive",
    [("sshd_runtime", "clientaliveinterval"), ("sshd_runtime", "clientalivecountmax")],
    [['i := _alma_sshd("clientaliveinterval")', "regex.match(`^[0-9]+$`, i)", "to_number(i) >= 1", "to_number(i) <= 600",
      '_alma_sshd("clientalivecountmax") == "1"']],
    {"sshd_runtime": {"clientaliveinterval": "600", "clientalivecountmax": "1"}},
    [{"sshd_runtime": {"clientaliveinterval": "601"}}, {"sshd_runtime": {"clientaliveinterval": "0"}},
     {"sshd_runtime": {"clientaliveinterval": "-1"}}, {"sshd_runtime": {"clientaliveinterval": "10m"}},
     {"sshd_runtime": {"clientalivecountmax": "0"}}, {"sshd_runtime": {"clientalivecountmax": "3"}}],
    "sshd -T must print clientaliveinterval 1 to 600 and clientalivecountmax 1",
    SSHD_FIX + ": ClientAliveInterval 600 and ClientAliveCountMax 1",
    comment="input.sshd_runtime.clientaliveinterval / clientalivecountmax: sshd -T | grep clientalive",
    pass_cases=[{"sshd_runtime": {"clientaliveinterval": "300"}}])

# systemwide crypto policy for sshd: the Include lines sshd reads, and 50-redhat.conf present (003100: grep Include on
# the files; 003430: the same Include lines, listed through sshd -dd)
for a, name in [("003100", "alma_sshd_crypto_policy_included"), ("003430", "alma_sshd_crypto_policy_in_effect")]:
    T.R("ssh_config", A(a), name, [("sshd_include_lines",), ("sshd_redhat_conf", "exists")],
        [["ls := input.sshd_include_lines", "is_array(ls)",
          'some m in ls\nm.file == "/etc/ssh/sshd_config"\ntrim_space(m.value) == "/etc/ssh/sshd_config.d/*.conf"',
          'some n in ls\ntrim_space(n.value) == "/etc/crypto-policies/back-ends/opensshserver.config"',
          "input.sshd_redhat_conf.exists == true"]],
        {"sshd_include_lines": [{"file": "/etc/ssh/sshd_config", "value": "/etc/ssh/sshd_config.d/*.conf"},
                                {"file": "/etc/ssh/sshd_config.d/50-redhat.conf",
                                 "value": "/etc/crypto-policies/back-ends/opensshserver.config"}],
         "sshd_redhat_conf": {"exists": True}},
        [{"sshd_include_lines": [{"file": "/etc/ssh/sshd_config", "value": "/etc/ssh/sshd_config.d/*.conf"}]},
         {"sshd_include_lines": [{"file": "/etc/ssh/sshd_config.d/50-redhat.conf",
                                  "value": "/etc/crypto-policies/back-ends/opensshserver.config"}]},
         {"sshd_include_lines": []}, {"sshd_redhat_conf": {"exists": False}}],
        "/etc/ssh/sshd_config must Include /etc/ssh/sshd_config.d/*.conf, the files sshd reads must Include "
        "/etc/crypto-policies/back-ends/opensshserver.config, and /etc/ssh/sshd_config.d/50-redhat.conf must exist",
        "Restore Include /etc/ssh/sshd_config.d/*.conf in /etc/ssh/sshd_config and reinstall openssh-server to restore 50-redhat.conf",
        comment="input.sshd_include_lines[{file, value}]: uncommented Include lines of /etc/ssh/sshd_config and "
                "/etc/ssh/sshd_config.d/* (grep -iH '^\\s*include'); input.sshd_redhat_conf.exists: the drop-in is present")


# ── kernel parameters: the runtime value (sysctl) and the value systemd-sysctl applies at boot ──────────────────────
# AlmaLinux checks both: `sysctl <key>` and `/usr/lib/systemd/systemd-sysctl --cat-config | egrep -v '^(#|;)' |
# grep -F <key> | tail -1`. input.sysctl_config[<key>] is the list of uncommented values in --cat-config order; the
# last one is the one applied. kernel.kexec_load_disabled's check has no `tail -1`: every value returned must be 1.
SYSCTL_HELPER = r'''
# the last uncommented value systemd-sysctl --cat-config prints for a key (the one applied at boot)
_alma_sysctl_last(key) := sprintf("%v", [vals[count(vals) - 1]]) if {
	vals := input.sysctl_config[key]
	is_array(vals)
	count(vals) > 0
}

# every uncommented value systemd-sysctl --cat-config prints for a key
_alma_sysctl_all(key, want) if {
	vals := input.sysctl_config[key]
	is_array(vals)
	count(vals) > 0
	every v in vals {
		sprintf("%v", [v]) == want
	}
}'''
for sec in ("configuration_management", "software_integrity", "network"):
    T.helpers(sec, SYSCTL_HELPER)


def sysctl(sec, a, key, name, want, every=False, attest=None, na=None, wants=None):
    wset = wants or [want]
    rt = (f'_str(["kernel_params", "{key}"]) == "{want}"' if not wants
          else f'_str(["kernel_params", "{key}"]) in {{' + ", ".join(f'"{w}"' for w in wants) + "}")
    cf = (f'_alma_sysctl_all("{key}", "{want}")' if every
          else (f'_alma_sysctl_last("{key}") == "{want}"' if not wants
                else f'_alma_sysctl_last("{key}") in {{' + ", ".join(f'"{w}"' for w in wants) + "}"))
    bad_v = {"1": "0", "2": "1", "0": "1", "|/bin/false": "core"}[want]
    bads = [{"kernel_params": {key: bad_v}}, {"sysctl_config": {key: []}}, {"sysctl_config": {key: [want, bad_v]}}]
    if every:
        bads.append({"sysctl_config": {key: [bad_v, want]}})
    kw = {}
    if attest:
        kw["attest_alts"] = [[f'_attested("{attest[0]}")']]
        kw["pass_cases"] = [{"kernel_params": {key: bad_v}, "attest": {attest[0]: True}}]
    if na:
        kw["na"] = [[f'_attested("{na[0]}")']]
        kw["na_expect"] = na[1]
        kw["na_cases"] = [{"kernel_params": {key: None}, "attest": {na[0]: True}}]
    if wants:
        kw["pass_cases"] = [{"kernel_params": {key: w}, "sysctl_config": {key: [w]}} for w in wants[1:]]
        bads = [{"kernel_params": {key: "0"}}, {"sysctl_config": {key: []}}, {"sysctl_config": {key: [want, "0"]}}]
    shown = " or ".join(wset)
    T.R(sec, A(a), name, [("kernel_params", key), ("sysctl_config", key)], [[rt, cf]],
        {"kernel_params": {key: want}, "sysctl_config": {key: [want]}}, bads,
        f"{key} must be {shown} at runtime (sysctl) and in "
        + ("every value systemd-sysctl --cat-config applies" if every else "the last value systemd-sysctl --cat-config applies")
        + (f", or {attest[1]} (input.attest.{attest[0]})" if attest else ""),
        f"Set {key} = {wset[0]} in a file under /etc/sysctl.d/ and run sysctl --system",
        comment=f"input.kernel_params[\"{key}\"]: sysctl {key}; input.sysctl_config[\"{key}\"]: its uncommented values "
                f"from /usr/lib/systemd/systemd-sysctl --cat-config, in order", **kw)


sysctl("configuration_management", "007060", "fs.protected_hardlinks", "alma_protected_hardlinks", "1")
sysctl("configuration_management", "007170", "fs.protected_symlinks", "alma_protected_symlinks", "1")
sysctl("software_integrity", "010140", "kernel.kexec_load_disabled", "alma_kexec_load_disabled", "1", every=True)
sysctl("configuration_management", "011680", "kernel.core_pattern", "alma_core_pattern_disabled", "|/bin/false",
       attest=("alma_09_011680_core_dumps_documented", "the need for core dumps must be documented with the ISSO as an operational requirement"))
sysctl("configuration_management", "021800", "net.core.bpf_jit_harden", "alma_bpf_jit_harden", "2")
sysctl("configuration_management", "023010", "user.max_user_namespaces", "alma_user_namespaces_disabled", "0",
       na=("alma_09_023010_containers_in_use", "containers are in use on the system"))
sysctl("configuration_management", "040720", "kernel.unprivileged_bpf_disabled", "alma_unprivileged_bpf_disabled", "1")
sysctl("configuration_management", "040830", "kernel.kptr_restrict", "alma_kptr_restrict", "1")
sysctl("configuration_management", "040940", "kernel.yama.ptrace_scope", "alma_ptrace_scope", "1", wants=["1", "2", "3"])
sysctl("configuration_management", "041050", "kernel.dmesg_restrict", "alma_dmesg_restrict", "1")
sysctl("configuration_management", "041160", "kernel.perf_event_paranoid", "alma_perf_event_paranoid", "2")
sysctl("network", "042480", "net.ipv4.tcp_syncookies", "alma_tcp_syncookies", "1")
sysctl("configuration_management", "044900", "kernel.randomize_va_space", "alma_randomize_va_space", "2")


# ── firewalld: every active zone's runtime and permanent target must be DROP ────────────────────────────────────────
T.R("network", A("018830"), "alma_firewalld_zones_drop", [("firewalld", "active_zone_targets")],
    [["zs := input.firewalld.active_zone_targets", "is_array(zs)", "count(zs) > 0",
      'every z in zs {\n\tz.target_runtime == "DROP"\n\tz.target_permanent == "DROP"\n}']],
    {"firewalld": {"active_zone_targets": [{"zone": "public", "target_runtime": "DROP", "target_permanent": "DROP"}]}},
    [{"firewalld": {"active_zone_targets": []}},
     {"firewalld": {"active_zone_targets": [{"zone": "public", "target_runtime": "DROP", "target_permanent": "default"}]}},
     {"firewalld": {"active_zone_targets": [{"zone": "public", "target_runtime": "DROP", "target_permanent": "DROP"},
                                            {"zone": "trusted", "target_runtime": "ACCEPT", "target_permanent": "ACCEPT"}]}},
     {"firewalld": {"active_zone_targets": [{"zone": "public", "target_runtime": "DROP"}]}}],
    "at least one firewalld zone must be active, and the runtime and permanent targets of every active zone must be DROP",
    "Set the target of each active zone to DROP: firewall-cmd --permanent --zone=<zone> --set-target=DROP; firewall-cmd --reload",
    comment="input.firewalld.active_zone_targets[{zone, target_runtime, target_permanent}]: for each zone of "
            "firewall-cmd --get-active-zones, firewall-cmd --info-zone=<zone> and the same with --permanent (target line)")

# ── packages that must not be installed (dnf list --installed / rpm -qa) ─────────────────────────────────────────────
def absent(a, pkgs, name, attest=None, comment=""):
    cond = [f'input.packages["{p}"] == false' for p in pkgs]
    kw = {}
    if attest:
        kw["attest_alts"] = [[f'_attested("{attest}")']]
        kw["pass_cases"] = [{"packages": {pkgs[0]: True}, "attest": {attest: True}}]
    T.R("services", A(a), name, [("packages", p) for p in pkgs], [cond],
        {"packages": {p: False for p in pkgs}}, [{"packages": {p: True}} for p in pkgs],
        " and ".join(f"the {p} package" for p in pkgs) + " must not be installed"
        + (f", unless its use is documented with the ISSO as an operational requirement (input.attest.{attest})" if attest else ""),
        "Remove the package: dnf remove " + " ".join(pkgs),
        comment=comment or "input.packages[<name>]: installed (dnf list --installed <name>)", **kw)


absent("028840", ["quagga"], "alma_quagga_absent", attest="alma_09_028840_quagga_documented")
absent("029170", ["tftp"], "alma_tftp_client_absent")
absent("029390", ["cups"], "alma_cups_absent")
absent("030710", ["rsh"], "alma_rsh_absent")
absent("031150", ["ypserv"], "alma_ypserv_absent")
absent("031260", ["avahi"], "alma_avahi_absent")
absent("037750", ["vsftpd", "ftp"], "alma_ftp_packages_absent",
       comment="rpm -qa | grep ftp: the check names the vsftpd server and the ftp client packages")
absent("037860", ["telnet-server", "telnet"], "alma_telnet_packages_absent",
       comment="rpm -qa | grep telnet: the check names the telnet-server server and the telnet client packages")

# autofs: not installed is Not Applicable; installed is a finding unless documented with the ISSO
T.R("services", A("035550"), "alma_autofs_documented", [("packages", "autofs")],
    [["input.packages.autofs == true", '_attested("alma_09_035550_autofs_documented")']],
    {"packages": {"autofs": True}, "attest": {"alma_09_035550_autofs_documented": True}},
    [{"attest": {"alma_09_035550_autofs_documented": False}}],
    "autofs is installed: its use must be documented as an operational requirement with the ISSO "
    "(input.attest.alma_09_035550_autofs_documented)",
    "Remove autofs (dnf remove autofs) or document the operational requirement with the ISSO",
    comment="input.packages.autofs (dnf list --installed autofs); not installed is Not Applicable",
    na=[["input.packages.autofs == false"]], na_expect="the autofs package is not installed",
    na_cases=[{"packages": {"autofs": False}}], green_na={"packages": {"autofs": False}})

# ── filesystem modules: AlmaLinux checks only the blacklist line (grep <mod> ... -> "blacklist <mod>") ──────────────
for a, mod in [("029940", "cramfs"), ("030160", "squashfs"), ("030380", "udf")]:
    att = f"alma_09_{a}_{mod}_documented"
    T.R("configuration_management", A(a), f"alma_{mod}_blacklisted", [("modprobe", mod, "blacklisted")],
        [[f'input.modprobe["{mod}"].blacklisted == true']],
        {"modprobe": {mod: {"install": "/bin/false", "blacklisted": True}}},
        [{"modprobe": {mod: {"blacklisted": False}}}],
        f"/etc/modprobe.conf or /etc/modprobe.d/* must carry an uncommented 'blacklist {mod}', or its use must be "
        f"documented with the ISSO as an operational requirement (input.attest.{att})",
        f"Add 'blacklist {mod}' (and 'install {mod} /bin/false') to /etc/modprobe.d/{mod}.conf",
        comment=f"input.modprobe[\"{mod}\"].blacklisted: an uncommented blacklist {mod} line (grep {mod} /etc/modprobe.conf /etc/modprobe.d/*)",
        attest_alts=[[f'_attested("{att}")']],
        pass_cases=[{"modprobe": {mod: {"blacklisted": False}}, "attest": {att: True}}])

# ── chrony: AlmaLinux reads the configuration chronyd parses (chronyd -p) ───────────────────────────────────────────
for a, opt, name, what in [("028510", "cmdport", "alma_chrony_cmdport_disabled", "remote management of chronyd"),
                           ("028620", "port", "alma_chrony_server_disabled", "chronyd acting as a server")]:
    T.R("services", A(a), name, [("chronyd_effective", opt)], [[f'_str(["chronyd_effective", "{opt}"]) == "0"']],
        {"chronyd_effective": {opt: "0"}}, [{"chronyd_effective": {opt: "323"}}, {"chronyd_effective": {opt: ""}}],
        f"chronyd -p must print {opt} 0 (disables {what}); not set or missing is a finding",
        f"Add '{opt} 0' to /etc/chrony.conf and restart chronyd",
        comment=f"input.chronyd_effective.{opt}: chronyd -p | grep -w {opt} (null when not printed)",
        pass_cases=[{"chronyd_effective": {opt: 0}}])

# ── libuser: crypt_style = sha512 in the [defaults] section (no "libuser not installed" clause) ──────────────────────
T.R("account_auth", A("037310"), "alma_libuser_crypt_sha512", [("libuser_conf", "defaults", "crypt_style")],
    [['_str(["libuser_conf", "defaults", "crypt_style"]) == "sha512"']],
    {"libuser_conf": {"defaults": {"crypt_style": "sha512"}}},
    [{"libuser_conf": {"defaults": {"crypt_style": "md5"}}}, {"libuser_conf": {"defaults": {"crypt_style": "des"}}}],
    "crypt_style in the [defaults] section of /etc/libuser.conf must be sha512 (missing, commented out or outside "
    "[defaults] is a finding)",
    "Set crypt_style = sha512 in the [defaults] section of /etc/libuser.conf",
    comment="input.libuser_conf.defaults.crypt_style: uncommented crypt_style of the [defaults] section of /etc/libuser.conf")


# ── AlmaLinux / TuxCare software sources and packages ────────────────────────────────────────────────────────────────
T.R("software_integrity", A("004310"), "alma_tuxcare_esu_repo", [("dnf_repolist",)],
    [["repos := input.dnf_repolist", "is_array(repos)", 'some r in repos\nr.id == "tuxcare-esu"']],
    {"dnf_repolist": ALMA_REPOS},
    [{"dnf_repolist": ALMA_REPOS[:2]}, {"dnf_repolist": []},
     {"dnf_repolist": ALMA_REPOS[:2] + [{"id": "tuxcare-base", "name": "TuxCare Enterprise Support for AlmaLinux 9.2 - Base"}]}],
    "dnf repolist (the enabled repositories) must include the tuxcare-esu repository",
    "Enable the TuxCare ESU repositories (install the TuxCare ESU release package as TuxCare documents) and verify dnf repolist",
    comment="input.dnf_repolist[{id, name}]: dnf repolist (enabled repositories only)")

FIPS_PKG = r'''
# a package `rpm -qa` lists from the TuxCare FIPS set (gnutls, nettle, nss, openssl, libgcrypt, kernel) that is not
# a TuxCare build
_alma_non_tuxcare_fips(p) if {
	is_string(p)
	regex.match(`^(gnutls|nettle|nss|openssl|libgcrypt|kernel)-[0-9]+`, p)
	not contains(p, "tuxcare")
}'''
T.helpers("pki_crypto", FIPS_PKG)
RPM_QA = ["gnutls-3.7.6-23.el9_2.tuxcare.3.x86_64", "nettle-3.8-3.el9_0.tuxcare.1.x86_64",
          "nss-3.90.0-6.el9_2.tuxcare.1.x86_64", "nss-tools-3.90.0-6.el9_2.tuxcare.1.x86_64",
          "openssl-3.0.7-17.el9_2.tuxcare.1.x86_64", "libgcrypt-1.10.0-10.el9_2.tuxcare.1.x86_64",
          "kernel-5.14.0-284.11.1.el9_2.tuxcare.1.x86_64", "bash-5.1.8-6.el9_1.x86_64", "openssl-libs-3.0.7-17.el9_2.x86_64"]
T.R("pki_crypto", A("004320"), "alma_tuxcare_fips_packages", [("rpm_qa",)],
    [["pkgs := input.rpm_qa", "is_array(pkgs)", "count(pkgs) > 0",
      "count([p | some p in pkgs; _alma_non_tuxcare_fips(p)]) == 0"]],
    {"rpm_qa": RPM_QA},
    [{"rpm_qa": RPM_QA + ["openssl-3.0.7-17.el9_2.x86_64"]}, {"rpm_qa": RPM_QA + ["kernel-5.14.0-284.11.1.el9_2.x86_64"]},
     {"rpm_qa": []}],
    "rpm -qa | grep -E '^(gnutls|nettle|nss|openssl|libgcrypt|kernel)-[0-9]+' | grep -v tuxcare must return nothing "
    "(every such package is the TuxCare FIPS build)",
    "Install the TuxCare FIPS packages in place of the default gnutls, nettle, nss, openssl, libgcrypt and kernel packages",
    comment="input.rpm_qa: the package list `rpm -qa` prints (name-version-release.arch); openssl-libs and nss-tools "
            "do not match the check's pattern (a digit must follow the name)")

T.R("pki_crypto", A("019600"), "alma_tuxcare_nss_tools", [("rpm_qa",)],
    [["pkgs := input.rpm_qa", "is_array(pkgs)",
      'some p in pkgs\nis_string(p)\nregex.match(`^nss-tools-[0-9]`, p)\ncontains(p, "tuxcare")']],
    {"rpm_qa": RPM_QA},
    [{"rpm_qa": [p for p in RPM_QA if not p.startswith("nss-tools")]},
     {"rpm_qa": [p for p in RPM_QA if not p.startswith("nss-tools")] + ["nss-tools-3.90.0-6.el9_2.x86_64"]}],
    "the TuxCare build of the nss-tools package must be installed (dnf list --installed nss-tools shows a .tuxcare release)",
    "Install the TuxCare FIPS-validated nss-tools package",
    comment="input.rpm_qa: the package list `rpm -qa` prints; the check reads the nss-tools release (dnf list --installed nss-tools)")

KEYS = r'''
# a repository's own repo_gpgcheck: unset (the collector sends null, and the global value applies) or one of dnf's
# spellings of yes. Anything else ("0", "no", "off", "False", false, an unreadable value) turns the check off or is no
# evidence that it is on; a row without the key was not read for it, which is not the same as unset
_repo_gpgcheck_on(r) if r.repo_gpgcheck == null

_repo_gpgcheck_on(r) if lower(_str_val(r.repo_gpgcheck)) in {"1", "yes", "true", "on"}

_repo_gpgcheck_on(r) if r.repo_gpgcheck == true

# a fingerprint as gpg prints it, spaces removed, upper case
_alma_fpr(s) := upper(replace(s, " ", "")) if is_string(s)

# the AlmaLinux OS 9 and TuxCare signing keys as the check prints them
alma_key_fingerprints := {
	"RPM-GPG-KEY-AlmaLinux-9": "BF18AC2876178908D6E71267D36CB86CB86B3716",
	"RPM-GPG-KEY-TuxCare": "FAD7859081D0738B7A828496D07BF2A08D50EB66",
}

alma_key_summaries := {
	"AlmaLinux OS 9 <packager@almalinux.org> public key",
	"TuxCare (Software Signing Key) <packager@tuxcare.com> public key",
}

_alma_key_installed(summary) if {
	some s in input.rpm_gpg_pubkeys
	is_string(s)
	trim_space(s) == summary
}

_alma_key_file_ok(file) if {
	fps := input.rpm_gpg_key_files[file].fingerprints
	is_array(fps)
	alma_key_fingerprints[file] in {f | some x in fps; f := _alma_fpr(x)}
}'''
T.helpers("software_integrity", KEYS)
KEY_GREEN = {"rpm_gpg_pubkeys": ["TuxCare (Software Signing Key) <packager@tuxcare.com> public key",
                                 "AlmaLinux OS 9 <packager@almalinux.org> public key"],
             "rpm_gpg_key_files": {"RPM-GPG-KEY-AlmaLinux-9": {"fingerprints": ["BF18 AC28 7617 8908 D6E7  1267 D36C B86C B86B 3716"]},
                                   "RPM-GPG-KEY-TuxCare": {"fingerprints": ["FAD7 8590 81D0 738B 7A82  8496 D07B F2A0 8D50 EB66"]}}}
T.R("software_integrity", A("009700"), "alma_vendor_gpg_keys",
    [("rpm_gpg_pubkeys",), ("rpm_gpg_key_files", "RPM-GPG-KEY-AlmaLinux-9", "fingerprints"),
     ("rpm_gpg_key_files", "RPM-GPG-KEY-TuxCare", "fingerprints")],
    [["every s in alma_key_summaries {\n\t_alma_key_installed(s)\n}",
      "every f, _ in alma_key_fingerprints {\n\t_alma_key_file_ok(f)\n}"]],
    KEY_GREEN,
    [{"rpm_gpg_pubkeys": ["AlmaLinux OS 9 <packager@almalinux.org> public key"]},
     {"rpm_gpg_pubkeys": ["TuxCare (Software Signing Key) <packager@tuxcare.com> public key"]},
     {"rpm_gpg_key_files": {"RPM-GPG-KEY-AlmaLinux-9": {"fingerprints": ["0000 AC28 7617 8908 D6E7  1267 D36C B86C B86B 3716"]}}},
     {"rpm_gpg_key_files": {"RPM-GPG-KEY-TuxCare": {"fingerprints": []}}}],
    "the AlmaLinux OS 9 and TuxCare signing keys must be installed (rpm -q gpg-pubkey summaries), and "
    "/etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-9 and RPM-GPG-KEY-TuxCare must exist and carry fingerprints "
    "BF18AC2876178908D6E71267D36CB86CB86B3716 and FAD7859081D0738B7A828496D07BF2A08D50EB66",
    "Install the AlmaLinux and TuxCare signing keys (rpm --import of the vendor key files) after verifying their fingerprints",
    comment="input.rpm_gpg_pubkeys: rpm -q --queryformat \"%{SUMMARY}\\n\" gpg-pubkey; input.rpm_gpg_key_files[<file>]."
            "fingerprints: gpg -q --with-fingerprint /etc/pki/rpm-gpg/<file> (a missing key file is not collected)")

T.R("software_integrity", A("009920"), "alma_repo_gpgcheck", [("dnf_config", "repo_gpgcheck"), ("yum_repos",)],
    [['_str(["dnf_config", "repo_gpgcheck"]) == "1"', "repos := input.yum_repos", "is_array(repos)",
      'count([r | some r in repos; not _repo_gpgcheck_on(r)]) == 0']],
    {"dnf_config": {"repo_gpgcheck": "1"}, "yum_repos": ALMA_YUM},
    [{"dnf_config": {"repo_gpgcheck": "0"}}, {"dnf_config": {"repo_gpgcheck": "True"}},
     {"yum_repos": [{"name": "baseos", "gpgcheck": "1", "repo_gpgcheck": "1"}, {"name": "tuxcare-esu", "gpgcheck": 1, "repo_gpgcheck": 0}]},
     {"yum_repos": [{"name": "baseos", "gpgcheck": "1", "repo_gpgcheck": "no"}]},
     {"yum_repos": [{"name": "baseos", "gpgcheck": "1", "repo_gpgcheck": "False"}]},
     {"yum_repos": [{"name": "baseos", "gpgcheck": "1", "repo_gpgcheck": False}]}],
    "repo_gpgcheck in /etc/dnf/dnf.conf must be 1, and no repository in /etc/yum.repos.d/*.repo may set repo_gpgcheck=0 "
    "unless the ISSO has a documented requirement (input.attest.alma_09_009920_repo_exception_documented)",
    "Set repo_gpgcheck=1 in the [main] section of /etc/dnf/dnf.conf and remove repo_gpgcheck=0 from /etc/yum.repos.d/*.repo",
    comment="input.dnf_config.repo_gpgcheck (global, null when missing or commented); input.yum_repos[{name, repo_gpgcheck}]",
    attest_alts=[['_str(["dnf_config", "repo_gpgcheck"]) == "1"', "is_array(input.yum_repos)",
                  '_attested("alma_09_009920_repo_exception_documented")']],
    pass_cases=[{"yum_repos": [{"name": "local", "gpgcheck": "1", "repo_gpgcheck": "0"}],
                 "attest": {"alma_09_009920_repo_exception_documented": True}},
                {"yum_repos": [{"name": "baseos", "gpgcheck": "1"}]}])

T.R("software_integrity", A("024330"), "alma_security_updates_installed", [("dnf_security_updates",)],
    [["u := input.dnf_security_updates", "is_array(u)", "count(u) == 0"]],
    {"dnf_security_updates": []},
    [{"dnf_security_updates": ["CLSA-2024:1708029809 Important/Sec. gnutls-3.7.6-21.el9_2.tuxcare.els1.x86_64"]}],
    "dnf updateinfo list updates security must list no security update that is not installed",
    "Install the available security updates: dnf upgrade --security",
    comment="input.dnf_security_updates: the advisory lines dnf updateinfo list updates security prints")

T.R("configuration_management", A("045125"), "alma_supported_release", [("os_release", "almalinux_release")],
    [['s := _str(["os_release", "almalinux_release"])', "regex.match(`^AlmaLinux release 9\\.[0-9]+`, s)",
      '_attested("alma_09_045125_release_supported")']],
    {"os_release": {"almalinux_release": "AlmaLinux release 9.6 (Sage Margay)"}, "attest": {"alma_09_045125_release_supported": True}},
    [{"attest": {"alma_09_045125_release_supported": False}}, {"os_release": {"almalinux_release": "AlmaLinux release 8.10 (Cerulean Leopard)"}}],
    "/etc/almalinux-release must name an AlmaLinux 9 release and the SA must attest that this release is vendor "
    "supported (input.attest.alma_09_045125_release_supported)",
    "Upgrade to a supported AlmaLinux OS 9 release",
    comment="input.os_release.almalinux_release: cat /etc/almalinux-release; vendor support is a lifecycle fact the "
            "facts cannot decide, so the release is attested", kind="machine+attestation")


# ── one AlmaLinux check that is two reviewed RHEL 9 checks together ──────────────────────────────────────────────────
def both(sec, a, s1, s2, name, expect, fix, comment):
    x, y = SRC[R9(s1)], SRC[R9(s2)]
    green = copy.deepcopy(x["green"])
    for k, v in y["green"].items():
        if isinstance(v, dict) and isinstance(green.get(k), dict):
            green[k].update(v)
        else:
            green[k] = v
    ev = list(dict.fromkeys(list(x["ev"]) + list(y["ev"])))
    T.R(sec, A(a), name, ev, [x["alts"][0] + y["alts"][0]], green, x["bad"] + y["bad"], expect, fix, comment=comment)


# rounds: "a matching line ... in both files, rounds 100000 or more" (RHEL 9 checks each file in its own rule)
both("account_auth", "037200", "611050", "611055", "alma_pam_unix_rounds",
     "the pam_unix.so password lines of /etc/pam.d/password-auth and /etc/pam.d/system-auth must both set rounds to 100000 or greater",
     "Set rounds=100000 on the pam_unix.so password line of /etc/pam.d/password-auth and /etc/pam.d/system-auth",
     "input.pam_d[\"password-auth\"] / [\"system-auth\"]: the uncommented lines of each file (grep rounds)")
# module syscalls: delete_module, init_module and finit_module, b32 and b64, in one check
both("audit_logging", "046660", "654080", "654075", "alma_audit_module_syscalls",
     "init_module, finit_module and delete_module must be audited for both b32 and b64",
     "Add -a always,exit -F arch=b32|b64 -S init_module,finit_module and -S delete_module rules with -F auid>=1000 -F auid!=unset -k module_chng",
     "audit rules as loaded (auditctl -l)")

# ── audit rules the reviewed RHEL 9 table has no rule for (same helper as its execution / watch rules) ──────────────
AUD = SRC[R9("654185")]["green"]


def audited(a, path, perm, name, what, rule):
    perms = json.dumps(list(perm))
    T.R("audit_logging", A(a), name, [("audit_rules",)],
        [["is_array(input.audit_rules)", f'_path_audited("{path}", {perms})']],
        {"audit_rules": AUD["audit_rules"]},
        [{"audit_rules": []}, {"audit_rules": [f"-w {path} -p r -k k"]},
         {"audit_rules": [f"-a always,exit -S all -F path={path}.bak -F perm={perm} -F key=k"]}],
        f"a loaded audit rule must audit {what} (perm {perm}) of {path}",
        f"Add '{rule}' to a file under /etc/audit/rules.d/ and run augenrules --load",
        comment="audit rules as loaded (auditctl -l)",
        pass_cases=[{"audit_rules": [rule]}])


# poweroff / reboot: the same auditctl -l check as the reviewed RHEL 9 rules
T.reuse(A("046220"), R9("654190"))
T.reuse(A("046330"), R9("654195"))
# shutdown: AlmaLinux reads the loaded rules (auditctl -l); RHEL 9's check reads /etc/audit/rules.d/, so it is written here
for a, cmd in [("046440", "shutdown")]:
    audited(a, f"/usr/sbin/{cmd}", "x", f"alma_audit_{cmd}", "execution",
            f"-a always,exit -S all -F path=/usr/sbin/{cmd} -F perm=x -F auid>=1000 -F auid!=unset -F key=privileged-{cmd}")
audited("046770", "/var/log/tallylog", "wa", "alma_audit_tallylog", "write and attribute change",
        "-w /var/log/tallylog -p wa -k logins")

# cron: watches on /etc/cron.d and /var/spool/cron (RHEL 9 audits execve by crond_t instead: a different check)
T.R("audit_logging", A("048865"), "alma_audit_cron_dirs", [("audit_rules",)],
    [["is_array(input.audit_rules)", '_path_audited("/etc/cron.d", ["w", "a"])', '_path_audited("/var/spool/cron", ["w", "a"])']],
    {"audit_rules": AUD["audit_rules"]},
    [{"audit_rules": ["-w /etc/cron.d -p wa -k cronjobs"]}, {"audit_rules": ["-w /var/spool/cron -p wa -k cronjobs"]},
     {"audit_rules": ["-w /etc/cron.d -p r -k cronjobs", "-w /var/spool/cron -p wa -k cronjobs"]}],
    "loaded audit rules must watch /etc/cron.d and /var/spool/cron for write and attribute change (perm wa)",
    "Add '-w /etc/cron.d -p wa -k cronjobs' and '-w /var/spool/cron -p wa -k cronjobs' under /etc/audit/rules.d/ and run augenrules --load",
    comment="audit rules as loaded (auditctl -l)")

# audisp syslog plugin and num_logs (auditd.conf)
T.R("audit_logging", A("052490"), "alma_audisp_syslog_active", [("audit_plugins", "syslog", "active")],
    [['_kw(["audit_plugins", "syslog", "active"]) == "yes"']],
    {"audit_plugins": {"syslog": {"active": "yes"}}},
    [{"audit_plugins": {"syslog": {"active": "no"}}}, {"audit_plugins": {"syslog": {"active": ""}}}],
    "active in /etc/audit/plugins.d/syslog.conf must be yes (uncommented)",
    "Set active = yes in /etc/audit/plugins.d/syslog.conf and restart auditd",
    comment="input.audit_plugins.syslog.active: the uncommented active value of /etc/audit/plugins.d/syslog.conf (null when missing)")

T.R("audit_logging", A("054580"), "alma_audit_num_logs", [("auditd_config", "num_logs")],
    [['n := _num(["auditd_config", "num_logs"])', "n >= 2", "n <= 99"]],
    {"auditd_config": {"num_logs": 5}},
    [{"auditd_config": {"num_logs": 1}}, {"auditd_config": {"num_logs": 100}}, {"auditd_config": {"num_logs": 0}}],
    "num_logs in /etc/audit/auditd.conf must be between 2 and 99",
    "Set num_logs = 5 (2 to 99) in /etc/audit/auditd.conf and restart auditd",
    comment="input.auditd_config.num_logs: the uncommented num_logs value of /etc/audit/auditd.conf, a whole JSON number")

# ── audit rules AlmaLinux reads from /etc/audit/audit.rules (grep on the file), not from auditctl -l ─────────────────
# Verified 2026-12-05 against both check texts: RHEL 9 reads the loaded rules for these, AlmaLinux greps the file
# augenrules writes. input.audit_rules_file holds the uncommented lines of /etc/audit/audit.rules (the fact the
# reused -f / --loginuid-immutable / -e 2 rules already read).
AUDIT_FILE_HELPER = r'''
# an always,exit rule among `lines` with -F path=<path>, a perm= holding every letter of `perms` and no narrowing field
# (the form `grep -w path=<path>` returns; a -w watch is not returned by that grep)
_alma_path_rule_in(lines, path, perms) if {
	some line in lines
	is_string(line)
	toks := _tokens(replace(line, "\t", " "))
	_exit_rule(toks)
	fs := _fields(toks)
	concat("=", ["path", path]) in fs
	some f in fs
	startswith(f, "perm=")
	p := substring(f, 5, -1)
	every c in perms {
		contains(p, c)
	}
	every g in fs {
		_path_field_ok(g, path)
	}
}

# _syscalls_audited over a given list of rule lines (/etc/audit/audit.rules rather than the loaded rules)
_alma_syscalls_audited_in(lines, arch, needed, required) if {
	a := concat("=", ["arch", arch])
	allowed := {f | some req in required; some f in req}
	every s in needed {
		some line in lines
		is_string(line)
		toks := _tokens(replace(line, "\t", " "))
		_exit_rule(toks)
		a in toks
		s in _syscalls(toks)
		fs := _fields(toks)
		every req in required {
			some f in fs
			f in req
		}
		every f in fs {
			_field_ok(f, allowed)
		}
	}
}'''
T.helpers("audit_logging", AUDIT_FILE_HELPER)

_AUID = "-F auid>=1000 -F auid!=unset"
FILE_LINES = []   # the audit.rules lines the converted rules need (the green fixture)


def audit_file(a, path, perms, key, watch=True, exec_only=False):
    """The AlmaLinux rule greps /etc/audit/audit.rules for `path`: re-point the spec at input.audit_rules_file."""
    sid = A(a)
    perm = "".join(perms)
    pj = json.dumps(list(perms))
    if exec_only:
        alt = f'_alma_path_rule_in(input.audit_rules_file, "{path}", {pj})'
    else:
        alt = f'_path_audited_in(input.audit_rules_file, "{path}", {pj})'
    good = f"-w {path} -p {perm} -k {key}" if watch else f"-a always,exit -S all -F path={path} -F perm={perm} {_AUID} -k {key}"
    FILE_LINES.append(good)
    bad = [{"audit_rules_file": []}, {"audit_rules_file": [f"-w {path} -p r -k {key}"]},
           {"audit_rules_file": [f"-a always,exit -S all -F path={path} -F perm={perm} {_AUID} -F uid=0 -k {key}"]}]
    passes = []
    if exec_only:
        bad.append({"audit_rules_file": [f"-w {path} -p {perm} -k {key}"]})
    elif not watch:
        passes.append({"audit_rules_file": [f"-w {path} -p {perm} -k {key}"]})
    else:
        passes.append({"audit_rules_file": [f"-a always,exit -F arch=b64 -F path={path} -F perm={perm} {_AUID} -k {key}"]})
    s = T.RULES[sid]
    s.update(ev=[("audit_rules_file",)], alts=[["is_array(input.audit_rules_file)", alt]], bad=bad, pass_cases=passes,
             green={"audit_rules_file": []},
             expect=f"/etc/audit/audit.rules must carry an uncommented rule auditing {path} with perm {perm}"
                    + (" (-a always,exit -F path= form)" if exec_only else ""),
             fix=f"Add '{good}' to a file in /etc/audit/rules.d/ and regenerate the rules (augenrules --load)",
             comment=f"input.audit_rules_file: the uncommented lines of /etc/audit/audit.rules (the check: grep {path} "
                     "/etc/audit/audit.rules)")


for a, path in [("004970", "/etc/sudoers"), ("005080", "/etc/group"), ("005190", "/etc/gshadow"),
                ("005300", "/etc/security/opasswd"), ("005410", "/etc/passwd"), ("005960", "/etc/shadow"),
                ("006070", "/etc/sudoers.d/")]:
    audit_file(a, path, ["w", "a"], "identity")
for a, path in [("047540", "/var/log/lastlog"), ("049080", "/var/log/faillock"), ("046770", "/var/log/tallylog")]:
    audit_file(a, path, ["w", "a"], "logins")
for a, path, key in [("048200", "/usr/bin/chacl", "perm_mod"), ("048310", "/usr/bin/chage", "privileged-chage"),
                     ("048420", "/usr/bin/chcon", "perm_mod"), ("051060", "/usr/sbin/unix_update", "privileged-unix-update")]:
    audit_file(a, path, ["x"], key, watch=False)
# su / sudo: `grep -w path=/usr/bin/su` returns only the -F path= form
for a, path, key in [("049850", "/usr/bin/su", "privileged-priv_change"), ("049960", "/usr/bin/sudo", "priv_cmd")]:
    audit_file(a, path, ["x"], key, watch=False, exec_only=True)

# open / truncate / creat: the four always,exit rules (b32 / b64, EPERM / EACCES) in /etc/audit/audit.rules
_OPEN = ["open", "creat", "truncate", "ftruncate", "openat", "open_by_handle_at"]
_OPEN_SET = "{" + ", ".join(f'"{x}"' for x in sorted(_OPEN)) + "}"
_REQ = '[{"exit=-EXIT"}, {"auid>=1000"}, {"auid!=-1", "auid!=4294967295", "auid!=unset"}]'


def _open_line(arch, ex):
    return f"-a always,exit -F arch={arch} -S {','.join(_OPEN)} -F exit=-{ex} {_AUID} -k perm_access"


_OPEN_LINES = [_open_line(ar, ex) for ar in ("b32", "b64") for ex in ("EPERM", "EACCES")]
FILE_LINES.extend(_OPEN_LINES)
T.RULES[A("048090")].update(
    ev=[("audit_rules_file",)], green={"audit_rules_file": []},
    alts=[["is_array(input.audit_rules_file)"]
          + [f'_alma_syscalls_audited_in(input.audit_rules_file, "{ar}", {_OPEN_SET}, {_REQ.replace("EXIT", ex)})'
             for ar in ("b32", "b64") for ex in ("EPERM", "EACCES")]],
    bad=[{"audit_rules_file": []}, {"audit_rules_file": _OPEN_LINES[:3]},
         {"audit_rules_file": [l.replace("openat,", "") for l in _OPEN_LINES]},
         {"audit_rules_file": [l.replace(" -k perm_access", " -F uid=0 -k perm_access") for l in _OPEN_LINES]}],
    pass_cases=[],
    expect="/etc/audit/audit.rules must carry b32 and b64 always,exit rules for open, creat, truncate, ftruncate, openat "
           "and open_by_handle_at with exit=-EPERM and with exit=-EACCES (auid>=1000, auid!=unset)",
    fix="Add the four rules to a file in /etc/audit/rules.d/ and regenerate the rules (augenrules --load): "
        + _open_line("b64", "EPERM") + " (and b32, and exit=-EACCES)",
    comment="input.audit_rules_file: the uncommented lines of /etc/audit/audit.rules (grep -E 'open|truncate|creat')")

# one audit.rules fixture for every rule reading input.audit_rules_file: the control lines, the rules, -e 2 last
FILE_GREEN = ["-D", "-b 8192", "-f 2", "--loginuid-immutable"] + FILE_LINES + ["-e 2"]
for _spec in T.RULES.values():
    if "audit_rules_file" in _spec["green"]:
        _spec["green"] = dict(_spec["green"], audit_rules_file=FILE_GREEN)

# umount2: AlmaLinux "If both the b32 and b64 audit rules are not defined ..." needs both arches (RHEL 9: any line)
_u = T.RULES[A("047870")]
_u["alts"] = [_u["alts"][0] + _u["alts"][1][1:]]
_u["bad"] = _u["bad"] + [{"audit_rules": [f"-a always,exit -F arch=b64 -S umount2 {_AUID} -F key=perm_mod"]},
                         {"audit_rules": [f"-a always,exit -F arch=b32 -S umount2 {_AUID} -F key=perm_mod"]}]
_u["pass_cases"] = [{"audit_rules": [f"-a always,exit -F arch={ar} -S umount2 {_AUID} -F key=perm_mod" for ar in ("b32", "b64")]}]
_u["expect"] = "the umount2 system call must be audited by loaded always,exit rules for both b32 and b64 (auid>=1000, auid!=unset)"

# ── pwquality: AlmaLinux adds "is not set ... or if conflicting results are returned, this is a finding" ─────────────
# input.pwquality_values[<key>]: every uncommented value `grep -r <key> /etc/security/pwquality.conf*` returns, in
# file order. The rule passes only on one agreed whole number within the bound (RHEL 9 reads one effective value).
PWQ_HELPER = r'''
# the single value every uncommented <key> line of /etc/security/pwquality.conf* sets (undefined when none is set,
# one is not a whole number, or the lines conflict)
_alma_pwq(key) := n if {
	vals := input.pwquality_values[key]
	is_array(vals)
	count(vals) > 0
	every v in vals {
		regex.match(`^\s*-?[0-9]+\s*$`, sprintf("%v", [v]))
	}
	ns := {to_number(trim_space(sprintf("%v", [v]))) | some v in vals}
	count(ns) == 1
	some n in ns
}'''
T.helpers("account_auth", PWQ_HELPER)
for a, key, good, cmp, low, what in [
        ("035770", "lcredit", -1, "n <= 0", 1, "set and not positive"), ("036210", "ucredit", -1, "n <= 0", 1, "set and not positive"),
        ("036320", "ocredit", -1, "n <= 0", 1, "set and not positive"), ("036650", "dcredit", -1, "n <= 0", 1, "set and not positive"),
        ("036540", "minlen", 15, "n >= 15", 14, "15 or greater"), ("037090", "difok", 8, "n >= 8", 7, "8 or greater")]:
    T.RULES[A(a)].update(
        ev=[("pwquality_values", key)], alts=[[f'n := _alma_pwq("{key}")', cmp]],
        green={"pwquality_values": {key: [str(good)]}},
        bad=[{"pwquality_values": {key: [str(low)]}}, {"pwquality_values": {key: []}},
             {"pwquality_values": {key: [str(good), str(low)]}}, {"pwquality_values": {key: ["x"]}}],
        pass_cases=[{"pwquality_values": {key: [good, str(good)]}}],
        expect=f"every uncommented {key} line of /etc/security/pwquality.conf* must set the same value, {what} "
               "(not set, commented out or conflicting values are a finding)",
        comment=f"input.pwquality_values.{key}: every uncommented value grep -r {key} /etc/security/pwquality.conf* returns",
        fix=f"Set {key} = {good} in exactly one file under /etc/security/pwquality.conf.d/ and remove other {key} lines",
        num_items=[])

# clean_requirements_on_remove: AlmaLinux reads `dnf config-manager --dump` (dnf's effective value, defaults included)
# and accepts only 1 (RHEL 9 reads dnf.conf and accepts 1, true or yes)
T.RULES[A("045120")].update(
    ev=[("dnf_dump", "clean_requirements_on_remove")],
    alts=[['_str_val(input.dnf_dump.clean_requirements_on_remove) == "1"']],
    green={"dnf_dump": {"clean_requirements_on_remove": "1"}},
    bad=[{"dnf_dump": {"clean_requirements_on_remove": "0"}}, {"dnf_dump": {"clean_requirements_on_remove": "True"}},
         {"dnf_dump": {"clean_requirements_on_remove": True}}],
    pass_cases=[{"dnf_dump": {"clean_requirements_on_remove": 1}}],
    expect="dnf config-manager --dump must print clean_requirements_on_remove = 1",
    comment="input.dnf_dump.clean_requirements_on_remove: the value dnf config-manager --dump prints",
    fix="Set clean_requirements_on_remove=1 in /etc/dnf/dnf.conf")

# coredump Storage / ProcessSizeMax and CtrlAltDelBurstAction: AlmaLinux reads `systemd-analyze cat-config <conf>`
# (the main file and every drop-in), RHEL 9 one file. No `tail -1`: every uncommented value printed must match.
CAT_HELPER = r'''
# every uncommented value of `key` that systemd-analyze cat-config <conf> prints equals `want` (at least one)
_alma_catconfig_all(conf, key, want) if {
	vals := input.systemd_cat_config[conf][key]
	is_array(vals)
	count(vals) > 0
	every v in vals {
		is_string(v)
		trim_space(v) == want
	}
}'''
T.helpers("configuration_management", CAT_HELPER)
for a, conf, key, want, other in [("011460", "systemd/coredump.conf", "Storage", "none", "external"),
                                  ("011570", "systemd/coredump.conf", "ProcessSizeMax", "0", "2G"),
                                  ("006620", "systemd/system.conf", "CtrlAltDelBurstAction", "none", "reboot-force")]:
    s = T.RULES[A(a)]
    s.update(ev=[("systemd_cat_config", conf, key)], alts=[[f'_alma_catconfig_all("{conf}", "{key}", "{want}")']],
             green={"systemd_cat_config": {conf: {key: [want]}}},
             bad=[{"systemd_cat_config": {conf: {key: [other]}}}, {"systemd_cat_config": {conf: {key: []}}},
                  {"systemd_cat_config": {conf: {key: [want, other]}}}],
             pass_cases=[{"systemd_cat_config": {conf: {key: [other]}}, **({"attest": p["attest"]} if "attest" in p else {})}
                         for p in s["pass_cases"] if "attest" in p],
             expect=s["expect"].split(" in /etc/systemd/")[0].split(" must be")[0]
             + f" must be {want} in every uncommented line systemd-analyze cat-config {conf} prints"
             + (", or " + s["expect"].split(", or ", 1)[1] if ", or " in s["expect"] else ""),
             comment=f"input.systemd_cat_config[\"{conf}\"].{key}: every uncommented value systemd-analyze cat-config "
                     f"{conf} prints, in print order")
# the green fixture of these rules has no other systemd_cat_config key: give them one shared fixture
_CAT = {"systemd/coredump.conf": {"Storage": ["none"], "ProcessSizeMax": ["0"]},
        "systemd/system.conf": {"CtrlAltDelBurstAction": ["none"]}}
for a in ("011460", "011570", "006620"):
    T.RULES[A(a)]["green"] = {"systemd_cat_config": copy.deepcopy(_CAT)}

# sudoers: AlmaLinux adds "including their NOPASSWD equivalents"
_s = T.RULES[A("017290")]
_s["alts"] = [["_p4_sudoers_collected",
               "count(_p4_sudoers_matching(`^\\s*ALL\\s+ALL\\s*=\\s*\\(\\s*ALL\\s*(:\\s*ALL\\s*)?\\)\\s*(NOPASSWD\\s*:\\s*)?ALL\\s*$`)) == 0"]]
_base = _s["bad"][0]["sudoers"]["lines"][:-1]
_s["bad"] = _s["bad"] + [{"sudoers": {"lines": _base + [{"file": "/etc/sudoers.d/all", "line": "ALL ALL=(ALL) NOPASSWD: ALL"}]}},
                         {"sudoers": {"lines": _base + [{"file": "/etc/sudoers", "line": "ALL ALL=(ALL:ALL) NOPASSWD:ALL"}]}}]
_s["expect"] = ("/etc/sudoers and /etc/sudoers.d/* must not carry ALL ALL=(ALL) ALL or ALL ALL=(ALL:ALL) ALL, "
                "or their NOPASSWD equivalents")

# USBGuard rules: AlmaLinux says a virtual machine with no USB peripherals "is not a finding" (RHEL 9: Not Applicable)
_s = T.RULES[A("035440")]
_vm = _s["na"][0]
_s.update(attest_alts=_s["attest_alts"] + [_vm], na=[], na_expect="", na_cases=[],
          pass_cases=_s["pass_cases"] + [{"usbguard_rules": None, "virtual_machine": True, "usb_peripherals": []}])
_s["expect"] += "; not a finding on a virtual machine with no virtual or physical USB peripherals attached"

# rsyslog: AlmaLinux greps only the legacy directives ($ActionSendStreamDriverMode, $DefaultNetstreamDriver,
# $ActionSendStreamDriverAuthMode, @@); RainerScript forms are not what the check reads (the SA clause, where the
# check has one, still covers them)
_RS = ["auth.*;authpriv.*;daemon.* /var/log/secure", "cron.* /var/log/cron"]
_OMFWD = ('action(type="omfwd" target="logserver.example.com" port="6514" protocol="tcp" StreamDriver="gtls" '
          'StreamDriverMode="1" StreamDriverAuthMode="x509/name")')


def rs(*lines):
    return {"rsyslog": {"config_lines": _RS + list(lines)}}


for a, name, want, other in [("052710", "ActionSendStreamDriverMode", "1", "0"),
                             ("052820", "DefaultNetstreamDriver", "gtls", "ptcp"),
                             ("052600", "ActionSendStreamDriverAuthMode", "x509/name", "anon")]:
    s = T.RULES[A(a)]
    att = [p for p in s["pass_cases"] if "attest" in p][:1]
    s.update(alts=[["_p4_rsyslog_collected", f"vals := _p4_rsyslog_values(`(?i)^\\s*\\${name.lower()}\\s+(\\S+)`, 1)",
                    "count(vals) > 0", f'every v in vals {{\n\tv == "{want}"\n}}']],
             bad=[rs(), rs(f"${name} {other}"), rs(f"${name} {want}", f"${name} {other}"), rs(_OMFWD)],
             pass_cases=att + [rs(f"${name.replace('Netstream', 'NetStream')} {want.upper() if want != '1' else want}")],
             expect=f"the uncommented ${name} lines of /etc/rsyslog.conf and /etc/rsyslog.d/*.conf must set {want} "
                    "(missing or commented out is a finding)" + (", or " + s["expect"].rsplit(", or ", 1)[1] if s["attest_alts"] else ""),
             comment=f"input.rsyslog.config_lines (uncommented lines of /etc/rsyslog.conf and /etc/rsyslog.d/*.conf): "
                     f"the ${name} lines (grep -i '${name}')")
_s = T.RULES[A("053040")]
_s.update(alts=[_s["alts"][0]], bad=[rs(), rs("*.* @logserver.example.com:514"), rs(_OMFWD)],
          pass_cases=[p for p in _s["pass_cases"] if "attest" in p][:1] + [rs("*.* @@logserver.example.com:6514")],
          expect="an uncommented rsyslog line in /etc/rsyslog.conf or /etc/rsyslog.d/*.conf must forward over TCP (@@host), or "
                 + _s["expect"].rsplit(", or ", 1)[1])

# AIDE audit tools: AlmaLinux requires each tool's line to include sha512
_s = T.RULES[A("056890")]
_s["alts"] = [[l.replace("_p4_aide_selects(l, t)", '_p4_aide_selects(l, t)\n\t_p4_aide_uses(l, "sha512")') for l in _s["alts"][0]]]
_lines = _s["green"]["aide"]["audit_tool_lines"]
_s["bad"] = _s["bad"] + [{"aide": {"audit_tool_lines": _lines[:-1] + [_lines[-1].replace("+sha512", "")]}}]
_s["expect"] = _s["expect"].replace("a selection line for each of", "a selection line including sha512 for each of")

# fact descriptions follow AlmaLinux's own commands
T.RULES[A("021030")].update(expect="every /etc/ssh/ssh_host*key.pub file must have mode 0644 or less permissive",
                            comment='stat -c "%#a %n" /etc/ssh/ssh_host*key.pub: input.file_permissions.ssh_public_host_keys [{path, mode}]',
                            fix="chmod 0644 /etc/ssh/ssh_host*key.pub and restart sshd")
T.RULES[A("020920")].update(expect="every /etc/ssh/ssh_host*key file must have mode 0600 or less permissive",
                            comment='stat -c "%#a %n" /etc/ssh/ssh_host*key: input.file_permissions.ssh_private_host_keys [{path, mode}]',
                            fix="chmod 0600 /etc/ssh/ssh_host*key and restart sshd")
T.RULES[A("039070")]["comment"] = ("certificates in /etc/sssd/pki/sssd_auth_ca_db.pem, or in the pam_cert_db_path file when "
                                   "sssd.conf or /etc/sssd/conf.d/*.conf sets one: issuer / subject RDNs and validity dates")

# the shared audit fixture (the reviewed RHEL 9 rule set) plus the loaded rules the AlmaLinux-only checks read
AUD_EXTRA = ["-a always,exit -S all -F path=/usr/sbin/shutdown -F perm=x -F auid>=1000 -F auid!=unset -F key=privileged-shutdown",
             "-w /var/log/tallylog -p wa -k logins", "-w /etc/cron.d -p wa -k cronjobs", "-w /var/spool/cron -p wa -k cronjobs"]
for _spec in T.RULES.values():
    if _spec["sec"] == "audit_logging" and _spec["green"].get("audit_rules") == AUD["audit_rules"]:
        _spec["green"] = dict(_spec["green"], audit_rules=AUD["audit_rules"] + AUD_EXTRA)

# a reused spec that names another reviewed rule (a Not Applicable clause "in accordance with RHEL-09-...") names the
# AlmaLinux rule for the same check
ID_MAP = {spec["reused_from"]: sid for sid, spec in T.RULES.items() if spec.get("reused_from")}
ID_MAP.update({R9("213040"): A("011680"), R9("671010"): A("004420"), R9("255100"): A("040170")})


def _map_ids(o):
    if isinstance(o, str):
        for a9, al in ID_MAP.items():
            o = o.replace(a9, al)
        return o
    if isinstance(o, list):
        return [_map_ids(x) for x in o]
    return o


for _spec in T.RULES.values():
    for _k in ("expect", "na_expect", "comment", "fix"):
        _spec[_k] = _map_ids(_spec[_k])

# placeholder host names: example.com, not the .mil names the reused fixtures carry (no rule logic reads the suffix;
# checked over every alts / na / attest_alts clause and the pooled helpers)
_MIL = [(re.compile(r"\b(\d)\.us\.pool\.ntp\.mil\b"), r"\1.ntp.example.com"), (re.compile(r"\bexample\.mil\b"), "example.com"),
        (re.compile(r"\bsysname\.mil\b"), "sysname.example.com")]


def _no_mil(o):
    if isinstance(o, str):
        for rx, rep in _MIL:
            o = rx.sub(rep, o)
        return o
    if isinstance(o, list):
        return [_no_mil(x) for x in o]
    if isinstance(o, tuple):
        return tuple(_no_mil(x) for x in o)
    if isinstance(o, dict):
        return {k: _no_mil(v) for k, v in o.items()}
    return o


for _spec in T.RULES.values():
    for _k in ("green", "bad", "pass_cases", "na_cases", "green_na", "fix", "expect", "comment"):
        if _k in _spec:
            _spec[_k] = _no_mil(_spec[_k])

# numeric guards (scripts/check_numeric_guards.py, #300): a value read through _num / _gs_uint / _p4_percent is a
# number already (each ends in is_number or to_number), but the lint reads one rule body at a time, so the body states
# it: `is_number(n)` after the binding. Applied here, to the AlmaLinux table only; the RHEL 9 output carries the same
# guards, added to its emitted modules by #361 (the shared specs num_rule, the _gs_uint rules of rhel9_rules_part3 and
# the _p4_percent rule of rhel9_rules_part4 emit the unguarded shape).
_NUM_BIND = re.compile(r"^(\w+) := (?:_num|_gs_uint|_p4_percent)\(")


def _guard_alt(alt):
    out = list(alt)
    for i in range(len(out) - 1, -1, -1):
        m = _NUM_BIND.match(out[i])
        if not m:
            continue
        v = m[1]
        cmp_ = re.compile(rf"(?m)^\s*{re.escape(v)}\s*(?:>=|<=|>|<)\s*-?\d")
        if any(cmp_.search(l) for l in out[i + 1:]) and not any(f"is_number({v})" in l for l in out):
            out.insert(i + 1, f"is_number({v})")
    return out


for _spec in T.RULES.values():
    for _k in ("alts", "attest_alts", "na"):
        _spec[_k] = [_guard_alt(a) for a in _spec[_k]]

RULES, SECTION_HELPERS = T.finish()
OWN_HELPERS = T.extra

# the pooled helpers that compare a parameter: _whole_number(x) already holds, the guard is restated for the lint
_HELPER_GUARDS = [("_p4_int_at_most(v, max) if {\n\t_whole_number(v)\n", "\tis_number(v)\n"),
                  ("_system_group(e) if {\n\t_whole_number(e.gid)\n", "\tis_number(e.gid)\n"),
                  ("_maxpoll_ok(p) if {\n\t_whole_number(p)\n", "\tis_number(p)\n")]
for _old, _add in _HELPER_GUARDS:
    _hits = [s for s, t in SECTION_HELPERS.items() if _old in t]
    assert _hits, f"helper shape not found: {_old!r}"
    for _s in _hits:
        assert SECTION_HELPERS[_s].count(_old) == 1, f"{_s}: {_old!r} not exactly once"
        SECTION_HELPERS[_s] = SECTION_HELPERS[_s].replace(_old, _old + _add)
