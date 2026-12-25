#!/usr/bin/env python3
"""Generate Linux-family STIG modules (Ubuntu 22.04, Amazon Linux 2023, SLES 15).

Unlike the Windows registry family, Linux check-content is prose-heavy, so
rule logic is hand-authored here as compact Rego expressions per stig_id;
the generator stamps verified vuln_id/severity/title from the current
XCCDF catalogs (tools/stig_generators/parse_xccdf.py; LIBRARY / VERIFIED below
name the compilation and the date) and emits modules, orchestrator, alias and
green-fixture tests, each with its METADATA block (custom.coverage is added by
`make coverage`).
A rule listed here but missing from the catalog aborts generation — IDs
can never drift silently.

Shared input contract (documented in each module header):
  input.packages                  : list of installed package names
  input.sshd_config.<Directive>   : effective sshd value (string/number)
  input.ssh_client_config.Ciphers / .MACs
  input.sysctl["key"]             : number
  input.services[name].active|enabled|masked : bool
  input.fips.enabled              : bool
  input.crypto_policy.policy      : e.g. "FIPS"
  input.crypto_policy.overridden  : bool
  input.grub.password_required    : bool
  input.pam.nullok_present        : bool   (any nullok in pam auth stack)
  input.passwd.blank_password_accounts : list
  input.gdm.automatic_login_enabled    : bool
  input.systemd.ctrl_alt_del_masked    : bool
  input.systemd.ctrl_alt_del_burst_disabled : bool
  input.forbidden_files.shosts_present / .shosts_equiv_present : bool
  input.os.vendor_supported       : bool
  input.storage.persistent_partitions_encrypted : bool
  input.repos.gpgcheck / .localpkg_gpgcheck / .all_repos_gpgcheck : bool
  input.sudo.only_required_members : bool (attestation)
  input.sssd.pki_mapping_configured : bool
  input.x11.forwarding_disabled — via sshd_config X11Forwarding
  input.crypto_policy_state.hash  : list (CURRENT.pol hash line); .min_rsa_size : number
  input.firewall.ppsm_clsa_matched : bool (attestation: firewall-cmd --list-all matches the PPSM CLSA)
  input.services[name].use_documented : bool (attestation: an active kdump-tools is documented with the ISSO)
Package names are compared without a ":<arch>" suffix.
"""
import json, os, re, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from evidence_guard import guard as guard_evidence  # noqa: E402

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "benchmarks", "stig")
CATS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "catalogs")

LIBRARY = "October 2026 SRG-STIG library"
VERIFIED = "2026-11-10"
SEV = {"high": "CAT I", "medium": "CAT II", "low": "CAT III"}

FIPS_SSH_CIPHERS = "aes256-ctr,aes192-ctr,aes128-ctr"
FIPS_SSH_MACS = "hmac-sha2-512,hmac-sha2-256"

# semantic logic → (rego body lines builder, fixture contribution)
def pkg_absent(p, *also):
    # an absence is only shown by an inventory that was collected: a list of package names, never empty on a host.
    # A name is compared without its ":<arch>" suffix (dpkg -l prints telnetd:amd64); `also` names other packages
    # that provide the same server (Ubuntu: inetutils-telnetd, telnetd-ssl provide a telnet server too).
    names = ", ".join(f'"{n}"' for n in (p,) + also)
    return (['is_array(input.packages)', 'count(input.packages) > 0', 'every n in input.packages { is_string(n) }',
             f'every n in input.packages {{ not split(trim_space(n), ":")[0] in {{{names}}} }}'], {})
def pkg_present(p):
    return ([f'"{p}" in input.packages'], ("packages", p))
def sshd(k, v):
    vv = f'"{v}"' if isinstance(v, str) else v
    return ([f'input.sshd_config.{k} == {vv}'], ("sshd_config", k, v))
def sshd_contains_only_fips(k, fixval):
    return ([f'input.sshd_config.{k} == "{fixval}"'], ("sshd_config", k, fixval))
def boolfact(path, val=True):
    parts = path.split(".")
    expr = "input." + ".".join(parts)
    return ([f"{expr} == {str(val).lower()}"], ("BOOL", path, val))
def svc_active(name):
    return ([f'input.services["{name}"].active == true'], ("services", name, {"active": True}))
def svc_masked(name):
    return ([f'input.services["{name}"].masked == true'], ("services", name, {"masked": True}))
def sysctl(k, n):
    return ([f'input.sysctl["{k}"] == {n}'], ("sysctl", k, n))
def empty_list(path):
    return ([f"count(input.{path}) == 0"], ("EMPTYLIST", path))
def crypto_policy_fips():
    return (['input.crypto_policy.policy == "FIPS"'], ("BOOL2", "crypto_policy.policy", "FIPS"))
def sshd_max(k, n):
    return ([f'is_number(input.sshd_config.{k})', f'input.sshd_config.{k} <= {n}', f'input.sshd_config.{k} > 0'], ("sshd_config", k, n))
def cp_ossh(field, val):
    return ([f'input.crypto_policy.{field} == "{val}"'], ("BOOL2", f"crypto_policy.{field}", val))
def crypto_policy_fips_full():
    # update-crypto-policies --show is FIPS, CURRENT.pol hash lists the eight FIPS 140-3 hashes and nothing with
    # SHA1/MD5 or a digest below 224 bits, min_rsa_size >= 2048 (AZLX-23-001270, SLES-15-010045 check text)
    return (['input.crypto_policy.policy == "FIPS"',
             'is_array(input.crypto_policy_state.hash)',
             'every h in _fips_policy_hashes { h in input.crypto_policy_state.hash }',
             'every h in input.crypto_policy_state.hash { _hash_ok(h) }',
             'is_number(input.crypto_policy_state.min_rsa_size)',
             'input.crypto_policy_state.min_rsa_size >= 2048'],
            ("MULTI", [("BOOL2", "crypto_policy.policy", "FIPS"),
                       ("BOOL2", "crypto_policy_state.hash", ["SHA2-256", "SHA2-384", "SHA2-512", "SHA2-224",
                                                              "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-256"]),
                       ("BOOL2", "crypto_policy_state.min_rsa_size", 2048)]))
def sshd_eq_num(k, n):
    return ([f'is_number(input.sshd_config.{k})', f'input.sshd_config.{k} == {n}'], ("sshd_config", k, n))
def sshd_list_subset(k, allowed):
    # "contain only" / "any ... other than": every listed value is one of DISA's, at least one listed
    return ([f'is_string(input.sshd_config.{k})',
             f'vals := [trim_space(v) | some v in split(input.sshd_config.{k}, ",")]',
             'count(vals) > 0',
             f'every v in vals {{ v in {{{", ".join(chr(34)+a+chr(34) for a in allowed.split(","))}}} }}'],
            ("sshd_config", k, allowed))
def sshd_rekeylimit():
    # a maximum data amount AND a maximum time (sshd_config(5): RekeyLimit <size>[K|M|G] <time>)
    return (['is_string(input.sshd_config.RekeyLimit)',
             # both non-zero: a 0 time turns time-based rekeying off; the check names no upper bound (1G 1h is its example)
             r'regex.match(`^\s*[1-9][0-9]*[KMGkmg]?\s+[1-9][0-9]*[sSmMhHdDwW]?\s*$`, input.sshd_config.RekeyLimit)'],
            ("sshd_config", "RekeyLimit", "1G 1h"))
def svc_enabled_active(name):
    return ([f'input.services["{name}"].enabled == true', f'input.services["{name}"].active == true'],
            ("services", name, {"enabled": True, "active": True}))
def kdump_disabled(name):
    # not a finding unless the service is active and its use is undocumented (check text): not installed
    # (inventory collected, package absent), or inactive, or the documented-use attestation
    return ([[ 'is_array(input.packages)', 'count(input.packages) > 0', 'every n in input.packages { is_string(n) }',
               f'not "{name}" in input.packages'],
             [f'input.services["{name}"].active == false'],
             [f'input.services["{name}"].use_documented == true']],
            ("MULTI", [("packages", name), ("services", name, {"masked": True, "active": False})]))
def firewalld_ppsm():
    return (['input.services["firewalld"].enabled == true', 'input.services["firewalld"].active == true',
             'input.firewall.ppsm_clsa_matched == true'],
            ("MULTI", [("services", "firewalld", {"enabled": True, "active": True}),
                       ("BOOL", "firewall.ppsm_clsa_matched", True)]))
def crypto_not_overridden():
    return (["input.crypto_policy.overridden == false"], ("BOOL", "crypto_policy.overridden", False))

PLATFORMS = {
  "ubuntu_22_04": {
    "pkg": "ubuntu_22_04", "platform": "Canonical Ubuntu 22.04 LTS", "domains": "[linux, ubuntu]",
    "rules": {
      "UBTU-22-211000": boolfact("os.vendor_supported"),
      "UBTU-22-211015": boolfact("systemd.ctrl_alt_del_masked"),
      "UBTU-22-212010": boolfact("grub.password_required"),
      "UBTU-22-215030": pkg_absent("rsh-server"),
      "UBTU-22-215035": pkg_absent("telnetd", "inetutils-telnetd", "telnetd-ssl"),
      "UBTU-22-255010": pkg_present("openssh-server"),
      "UBTU-22-255015": svc_enabled_active("ssh"),
      "UBTU-22-255025": (['input.sshd_config.PermitEmptyPasswords == "no"',
                          'input.sshd_config.PermitUserEnvironment == "no"'],
                         ("sshd_config2", {"PermitEmptyPasswords": "no", "PermitUserEnvironment": "no"})),
      "UBTU-22-255040": sshd("X11Forwarding", "no"),
      "UBTU-22-271030": boolfact("gdm.ctrl_alt_del_disabled"),
      "UBTU-22-432015": boolfact("sudo.only_required_members"),
      "UBTU-22-611060": boolfact("pam.nullok_present", False),
      "UBTU-22-611065": empty_list("passwd.blank_password_accounts"),
      "UBTU-22-612040": boolfact("sssd.pki_mapping_configured"),
      "UBTU-22-671010": boolfact("fips.enabled"),
      # High-value CAT II config checks (values verified against check text)
      "UBTU-22-213010": sysctl("kernel.dmesg_restrict", 1),
      "UBTU-22-213015": kdump_disabled("kdump-tools"),
      "UBTU-22-255030": sshd("ClientAliveCountMax", 1),
      "UBTU-22-255035": sshd_max("ClientAliveInterval", 600),
      "UBTU-22-255045": sshd("X11UseLocalhost", "yes"),
      "UBTU-22-255050": sshd_list_subset("Ciphers", "aes256-ctr,aes256-gcm@openssh.com,aes128-ctr,aes128-gcm@openssh.com"),
      "UBTU-22-255055": sshd("MACs", "hmac-sha2-512,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-256-etm@openssh.com"),
    },
  },
  "amazon_linux_2023": {
    "pkg": "amazon_linux_2023", "platform": "Amazon Linux 2023", "domains": "[linux, amazon-linux]",
    "rules": {
      "AZLX-23-000050": boolfact("fips.enabled"),
      "AZLX-23-000100": boolfact("storage.persistent_partitions_encrypted"),
      "AZLX-23-000115": boolfact("repos.localpkg_gpgcheck"),
      "AZLX-23-000120": boolfact("repos.gpgcheck"),
      "AZLX-23-000125": boolfact("repos.all_repos_gpgcheck"),
      "AZLX-23-000130": boolfact("os.vendor_supported"),
      "AZLX-23-000300": pkg_absent("vsftpd"),
      "AZLX-23-001180": pkg_present("openssh-server"),
      "AZLX-23-001185": svc_active("sshd"),
      "AZLX-23-001195": pkg_present("crypto-policies"),
      "AZLX-23-001205": cp_ossh("opensshserver_ciphers", "aes256-gcm@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr"),
      "AZLX-23-001210": cp_ossh("opensshserver_macs", "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512"),
      "AZLX-23-001225": sshd_rekeylimit(),
      "AZLX-23-001255": sshd("UsePAM", "yes"),
      "AZLX-23-001270": crypto_policy_fips_full(),
      "AZLX-23-001285": crypto_not_overridden(),
      "AZLX-23-002450": boolfact("selinux.enforcing"),
      "AZLX-23-001206": cp_ossh("openssh_client_ciphers", "aes256-gcm@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr"),
      "AZLX-23-001211": cp_ossh("openssh_client_macs", "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512"),
      # CAT II derivable set (IDs from catalog lookup)
      "AZLX-23-001240": sshd("PermitRootLogin", "no"),
      "AZLX-23-001235": sshd("PermitEmptyPasswords", "no"),
      "AZLX-23-000225": sysctl("kernel.randomize_va_space", 2),
      "AZLX-23-000200": sysctl("kernel.dmesg_restrict", 1),
    },
  },
  "sles_15": {
    "pkg": "sles_15", "platform": "SUSE Linux Enterprise Server 15", "domains": "[linux, sles]",
    "rules": {
      "SLES-15-010000": boolfact("os.vendor_supported"),
      "SLES-15-010030": pkg_absent("vsftpd"),
      "SLES-15-010035": pkg_present("crypto-policies"),
      "SLES-15-010045": crypto_policy_fips_full(),
      "SLES-15-010046": crypto_not_overridden(),
      "SLES-15-010160": cp_ossh("opensshserver_ciphers", "aes256-gcm@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr"),
      "SLES-15-010180": pkg_absent("telnet-server"),
      "SLES-15-010190": boolfact("grub.password_required"),
      "SLES-15-010200": boolfact("grub.uefi_password_required"),
      "SLES-15-010270": cp_ossh("opensshserver_macs", "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512"),
      "SLES-15-010330": boolfact("storage.persistent_partitions_encrypted"),
      "SLES-15-010430": boolfact("repos.gpgcheck"),
      "SLES-15-010450": boolfact("sudo.nopasswd_or_noauthenticate_present", False),
      "SLES-15-010510": boolfact("fips.enabled"),
      "SLES-15-010530": svc_active("sshd"),
      "SLES-15-020100": boolfact("accounts.root_only_uid0"),
      "SLES-15-020181": empty_list("passwd.blank_password_accounts"),
      "SLES-15-020300": boolfact("pam.nullok_present", False),
      "SLES-15-040020": boolfact("forbidden_files.shosts_present", False),
      "SLES-15-040030": boolfact("forbidden_files.shosts_equiv_present", False),
      "SLES-15-040060": boolfact("systemd.ctrl_alt_del_masked"),
      "SLES-15-040061": boolfact("gdm.ctrl_alt_del_disabled"),
      "SLES-15-040062": boolfact("systemd.ctrl_alt_del_burst_disabled"),
      "SLES-15-040430": boolfact("gdm.automatic_login_enabled", False),
      "SLES-15-040440": (['input.sshd_config.PermitEmptyPasswords == "no"',
                          'input.sshd_config.PermitUserEnvironment == "no"'],
                         ("sshd_config2", {"PermitEmptyPasswords": "no", "PermitUserEnvironment": "no"})),
      # CAT II derivable set
      "SLES-15-010220": firewalld_ppsm(),
      "SLES-15-010280": sshd_eq_num("ClientAliveInterval", 600),
      "SLES-15-020040": sshd("PermitRootLogin", "no"),
      "SLES-15-040290": sshd("X11Forwarding", "no"),
    },
  },
}

# Ubuntu 24.04 LTS V1R7: the 22.04 logic table re-keyed by DISA rule title (reviewed 2026-11-10 against both
# check texts; 16 titles identical after the version is normalised, 6 differ only in quoting or wording).
# Only the sshd Ciphers and MACs values differ between the two STIGs and are set below.
UBTU_22_TO_24 = {
    "UBTU-22-211000": "UBTU-24-700400", "UBTU-22-211015": "UBTU-24-300026", "UBTU-22-212010": "UBTU-24-102000",
    "UBTU-22-213010": "UBTU-24-600140", "UBTU-22-213015": "UBTU-24-600070", "UBTU-22-215030": "UBTU-24-100040",
    "UBTU-22-215035": "UBTU-24-100030", "UBTU-22-255010": "UBTU-24-100800", "UBTU-22-255015": "UBTU-24-100810",
    "UBTU-22-255025": "UBTU-24-300031", "UBTU-22-255030": "UBTU-24-600000", "UBTU-22-255035": "UBTU-24-600010",
    "UBTU-22-255040": "UBTU-24-300022", "UBTU-22-255045": "UBTU-24-300023", "UBTU-22-255050": "UBTU-24-100820",
    "UBTU-22-255055": "UBTU-24-100830", "UBTU-22-271030": "UBTU-24-300025", "UBTU-22-432015": "UBTU-24-600130",
    "UBTU-22-611060": "UBTU-24-300028", "UBTU-22-611065": "UBTU-24-300027", "UBTU-22-612040": "UBTU-24-400370",
    "UBTU-22-671010": "UBTU-24-600030",
}
PLATFORMS["ubuntu_24_04"] = {
    "pkg": "ubuntu_24_04", "platform": "Canonical Ubuntu 24.04 LTS", "domains": "[linux, ubuntu]",
    "rules": {new: PLATFORMS["ubuntu_22_04"]["rules"][old] for old, new in UBTU_22_TO_24.items()},
}
PLATFORMS["ubuntu_24_04"]["rules"]["UBTU-24-100820"] = sshd_list_subset("Ciphers", "aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr")
# UBTU-24-100810: "If ssh.service is not active or loaded, this is a finding" (22.04 asks enabled and active)
PLATFORMS["ubuntu_24_04"]["rules"]["UBTU-24-100810"] = svc_active("ssh")
PLATFORMS["ubuntu_24_04"]["rules"]["UBTU-24-100830"] = sshd("MACs", "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256")


def rego_ident(stig_id):
    return "r_" + re.sub(r"[^a-z0-9]+", "_", stig_id.lower()).strip("_")

def esc(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')

def set_deep(fx, dotted, val):
    parts = dotted.split(".")
    d = fx
    for p in parts[:-1]:
        d = d.setdefault(p, {})
    d[parts[-1]] = val

def build_fixture(entries):
    fx = {}
    for e in entries:
        if not e: continue
        kind = e[0]
        if kind == "packages":
            fx.setdefault("packages", [])
            if e[1] not in fx["packages"]: fx["packages"].append(e[1])
        elif kind == "sshd_config":
            fx.setdefault("sshd_config", {})[e[1]] = e[2]
        elif kind == "sshd_config2":
            fx.setdefault("sshd_config", {}).update(e[1])
        elif kind == "services":
            fx.setdefault("services", {}).setdefault(e[1], {}).update(e[2])
        elif kind == "sysctl":
            fx.setdefault("sysctl", {})[e[1]] = e[2]
        elif kind == "BOOL":
            set_deep(fx, e[1], e[2])
        elif kind == "BOOL2":
            set_deep(fx, e[1], e[2])
        elif kind == "MULTI":
            fx2 = build_fixture(e[1])
            for k2, v2 in fx2.items():
                if isinstance(v2, dict) and isinstance(fx.get(k2), dict):
                    for k3, v3 in v2.items():
                        if isinstance(v3, dict) and isinstance(fx[k2].get(k3), dict): fx[k2][k3].update(v3)
                        else: fx[k2][k3] = v3
                elif isinstance(v2, list) and isinstance(fx.get(k2), list):
                    fx[k2] += [x for x in v2 if x not in fx[k2]]
                else: fx[k2] = v2
        elif kind == "EMPTYLIST":
            set_deep(fx, e[1], [])
    return fx



ALIAS_TMPL = """# Framework-key entrypoint alias with the fail-closed gate (pattern from
# stig_kubernetes_main.rego / rego PR #52 lineage): an empty input must
# report fully non-compliant with an explicit finding, never a pass.

# METADATA
# title: "{title}"
# custom:
#   class: security
#   framework: stig_{pkg}
#   source: disa
#   domains: {domains}
package stig.{pkg}.main

import data.stig.{pkg}
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {{
\t"rule_title": "FAIL-CLOSED: no facts supplied for stig.{pkg} — the assessment could not be evaluated. This is NOT a passing result; check that fact collection ran and produced input.",
\t"severity": "CAT I",
\t"status": "Open",
}}

_upstream := {pkg}.compliance_report

_total_controls := _upstream.total_controls

_upstream_open := [f | some f in _upstream.open_findings]

_open_findings := array.concat(_upstream_open, [_no_facts_finding]) if not _facts_supplied

_open_findings := _upstream_open if _facts_supplied

_failed := _total_controls if not _facts_supplied

_failed := count(_upstream_open) if _facts_supplied

_passed := 0 if not _facts_supplied

_passed := max([0, _total_controls - _failed]) if _facts_supplied

default _percentage := 0

# 100 only when every control passed: round() would report e.g. 392 of 393 controls (99.75 %) as 100
# next to compliant == false, so a partial pass is at most 99.
_percentage := 100 if {{
\tis_number(_total_controls)
\t_total_controls > 0
\t_passed == _total_controls
}}

_percentage := min([round((_passed * 100) / _total_controls), 99]) if {{
\tis_number(_total_controls)
\t_total_controls > 0
\t_passed < _total_controls
}}

default _compliant := false

_compliant if {{
\t_facts_supplied
\tcount(_open_findings) == 0
\t_upstream.compliant == true
}}

compliance_report := object.union(_upstream, {{
\t"compliant": _compliant,
\t"passed_controls": _passed,
\t"failed_controls": _failed,
\t"compliance_percentage": _percentage,
\t"open_findings": _open_findings,
\t"violations": _open_findings,
\t"violation_count": count(_open_findings),
\t"facts_supplied": _facts_supplied,
}})

compliant := _compliant

violations := _open_findings
"""

def metadata(title, pkg, domains):
    return ["# METADATA", f'# title: "{esc(title)}"', "# custom:", "#   class: security",
            f"#   framework: stig_{pkg}", "#   source: disa", f"#   domains: {domains}"]


def write_alias(outdir, key, pkg, title, domains):
    open(os.path.join(outdir, f"stig_{key}_main.rego"), "w").write(
        ALIAS_TMPL.format(pkg=pkg, title=esc(title), domains=domains))

def main():
    for key, cfg in PLATFORMS.items():
        cat = json.load(open(f"{CATS}/{key}.json"))
        bykey = {r["stig_id"]: r for r in cat["rules"]}
        missing = [sid for sid in cfg["rules"] if sid not in bykey]
        if missing:
            raise SystemExit(f"{key}: rule IDs not in current XCCDF catalog: {missing}")
        bench, ver = cat["benchmark"], cat["version"]
        release = f"Release: {cat['release']} Benchmark Date: {cat['release_date']}"
        outdir = os.path.join(REPO, key)
        os.makedirs(os.path.join(outdir, "tests"), exist_ok=True)
        title = f"DISA STIG — {bench}"
        lines = metadata(title, cfg["pkg"], cfg["domains"]) + [f"package stig.{cfg['pkg']}.core", "",
                 f"# DISA STIG — {bench}",
                 f"# {ver} | {release}",
                 f"# {len(cfg['rules'])} rules (all CAT I + selected CAT II). Rule IDs, severities and",
                 f"# titles verified against the {LIBRARY} XCCDF on {VERIFIED}.",
                 "# Input contract: see gen_linux.py header / tests fixture.",
                 "", "import rego.v1", ""]
        if any("_hash_ok" in b for v in cfg["rules"].values() for bd in (v[0] if isinstance(v[0][0], list) else [v[0]]) for b in bd):
            lines += ["# the eight FIPS 140-3 hashes CURRENT.pol must list (crypto-policy check text)",
                      '_fips_policy_hashes := {"SHA2-256", "SHA2-384", "SHA2-512", "SHA2-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-256"}', "",
                      "# a hash the check accepts: a string with no SHA1 or MD5 and no digest size below 224",
                      "_hash_ok(h) if {", "\tis_string(h)", '\tnot contains(upper(h), "SHA1")', '\tnot contains(upper(h), "MD5")',
                      "\tnot _short_digest(h)", "}", "",
                      "_short_digest(h) if {", "\tm := regex.find_all_string_submatch_n(`-([0-9]+)$`, h, 1)",
                      "\tto_number(m[0][1]) < 224", "}", ""]
        finds, fixture_entries = [], []
        cat1 = 0
        for sid in sorted(cfg["rules"]):
            body, fx = cfg["rules"][sid]
            r = dict(bykey[sid], severity=SEV[bykey[sid]["severity"]])
            if r["severity"] == "CAT I": cat1 += 1
            ident = rego_ident(sid)
            lines.append(f"# {sid} | {r['vuln_id']} | {r['severity']}")
            lines.append(f"default {ident} := false")
            bodies = body if body and isinstance(body[0], list) else [body]   # a list of bodies: any one passes
            for bd in bodies:
                lines.append(ident + " if {")
                for b in bd:
                    lines.append("\t" + b)
                lines.append("}")
                lines.append("")
            title = esc(" ".join(r["title"].split())[:220])
            lines += [f"finding_{ident} := {{",
                      f'\t"vuln_id": "{r["vuln_id"]}",',
                      f'\t"stig_id": "{sid}",',
                      f'\t"severity": "{r["severity"]}",',
                      f'\t"rule_title": "{title}",',
                      f'\t"status": status_{ident},',
                      "}",
                      f'status_{ident} := "Not_a_Finding" if {ident}',
                      f'status_{ident} := "Open" if not {ident}', ""]
            finds.append(f"finding_{ident}")
            fixture_entries.append(fx)
        lines.append("findings := [")
        lines += [f"\t{f}," for f in finds]
        lines += ["]", "", "default compliant := false", "",
                  'compliant if count([f | some f in findings; f.status == "Open"]) == 0']
        open(os.path.join(outdir, "core.rego"), "w").write("\n".join(lines) + "\n")

        # orchestrator
        total = len(cat["rules"])
        o = metadata(f"{title} — Master Aggregator", cfg["pkg"], cfg["domains"]) + [f"package stig.{cfg['pkg']}", "",
             f"# DISA STIG — {bench} — Master Aggregator",
             f"# {ver} | {release}",
             f"# Coverage: {len(cfg['rules'])} of {total} rules ({cat1} CAT I of "
             f"{sum(1 for r in cat['rules'] if r['severity']=='high')}); remainder is follow-up work.",
             f"# Rule IDs verified against the {LIBRARY} on {VERIFIED}.",
             "", "import rego.v1", "",
             f"import data.stig.{cfg['pkg']}.core", "",
             "all_findings := core.findings", "",
             'open_findings := [f | some f in all_findings; f.status == "Open"]',
             'cat_i_open := [f | some f in open_findings; f.severity == "CAT I"]', "",
             "default overall_compliant := false",
             "overall_compliant if count(cat_i_open) == 0",
             "default fully_compliant := false",
             "fully_compliant if count(open_findings) == 0", "",
             "stig_assessment := {",
             '\t"metadata": {',
             f'\t\t"stig_title": "{esc(bench)}",',
             f'\t\t"version": "{ver}",',
             f'\t\t"release": "{esc(release)}",',
             f'\t\t"platform": "{esc(cfg["platform"])}",',
             '\t\t"assessed_host": object.get(input, ["system_info", "hostname"], "unknown"),',
             "\t},",
             '\t"summary": {',
             '\t\t"total_findings": count(all_findings),',
             '\t\t"open": count(open_findings),',
             '\t\t"not_a_finding": count(all_findings) - count(open_findings),',
             '\t\t"cat_i_open": count(cat_i_open),',
             '\t\t"overall_compliant": overall_compliant,',
             '\t\t"fully_compliant": fully_compliant,',
             "\t},",
             '\t"findings": all_findings,',
             "}", "",
             "# Uniform library entrypoint contract (consumed by the .main alias's",
             "# fail-closed gate): total_controls + open_findings are required.",
             "compliance_report := {",
             "\t# every rule's DISA status (Not_a_Finding, Open, Not_Applicable, Not_Reviewed), for rollups such as",
             "\t# crosswalk.correlation; violations stay the open findings",
             '\t"rule_results": [{"rule": f.stig_id, "status": f.status} | some f in all_findings],',
             '\t"total_controls": count(all_findings),',
             '\t"open_findings": open_findings,',
             '\t"passed_controls": count(all_findings) - count(open_findings),',
             '\t"failed_controls": count(open_findings),',
             "\t# the rules this module assesses against the rules the STIG release holds; compliant needs both equal",
             '\t"assessed_controls": count(all_findings),',
             '\t"standard_total": standard_total,',
             '\t"compliant": whole_standard_compliant,',
             "}", "",
             f"# {ver} holds {total} rules ({sum(1 for r in cat['rules'] if r['severity']=='high')} CAT I); the rules not in core.rego are not assessed",
             f"standard_total := {total}", "",
             "# true only when every rule of the release is assessed and none is open: a pass on a subset is not a",
             "# STIG pass (partial coverage is reported through assessed_controls and standard_total)",
             "default whole_standard_compliant := false", "",
             "whole_standard_compliant if {",
             "\tfully_compliant",
             "\tcount(all_findings) == standard_total",
             "}"]
        open(os.path.join(outdir, f"stig_{key}_complete.rego"), "w").write("\n".join(o) + "\n")

        fixture = build_fixture(fixture_entries)
        fxs = json.dumps(fixture, indent=1).replace("\n", "\n\t")
        t = [f"package stig.{cfg['pkg']}_test", "", "import rego.v1",
             f"import data.stig.{cfg['pkg']}", "",
             "test_report_wellformed_on_empty_input if {",
             f"\treport := {cfg['pkg']}.stig_assessment with input as {{}}",
             "\tis_object(report)",
             "\treport.summary.total_findings > 0",
             "\treport.summary.open == report.summary.total_findings",
             "}", "",
             f"green_fixture := {fxs}", "",
             "test_fully_compliant_on_green_fixture if {",
             f"\treport := {cfg['pkg']}.stig_assessment with input as green_fixture",
             "\treport.summary.fully_compliant == true",
             "\treport.summary.cat_i_open == 0",
             "}"]
        open(os.path.join(outdir, "tests", f"test_stig_{key}.rego"), "w").write("\n".join(t) + "\n")
        write_alias(outdir, key, cfg["pkg"], f"{title} — framework-key entrypoint alias (fail-closed)", cfg["domains"])
        subprocess.run(["opa", "fmt", "-w", outdir], check=True)
        guard_evidence(outdir)
        print(f"{key}: {len(cfg['rules'])} rules ({cat1} CAT I) of {total} total")

if __name__ == "__main__":
    main()
