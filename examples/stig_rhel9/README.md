# A sample RHEL 9 server, assessed against the DISA STIG

`facts.json` is the input for one fictional RHEL 9 server in the shape the DISA STIG for Red Hat Enterprise Linux 9 (V2R10) modules in this library read: audit rules, crypto policy, sshd, PAM, sysctl, packages, services, file permissions, GNOME settings and the attestations for the rules that ask the system administrator a question. Nothing in it comes from a real machine. It starts from the fixture the library's own tests use to pass every rule, with six ordinary gaps added.

## Run it

From the repository root:

```bash
opa eval -d benchmarks/stig/rhel_9 -i examples/stig_rhel9/facts.json -f pretty 'data.stig.rhel_9.main.compliance_report'
```

## What the output means

- `compliant` is `false`: at least one rule is open.
- `total_controls` is 445, every rule in the V2R10 STIG.
- `failed_controls` is 6 and `passed_controls` is 439.
- `rule_results` has one row per rule with the status a STIG checklist uses: 435 `Not_a_Finding`, 6 `Open` and 4 `Not_Applicable` (a rule whose own check text says it does not apply to this host).
- `open_findings` (also returned as `violations`) has one object per open rule: `stig_id`, `vuln_id`, `severity` (CAT I, II or III), `rule_title`, `detail` (what was wrong), `fix_text` and `check_type` (`machine`, or `machine+attestation` when part of the check is a question for the administrator).

To see only the open rules:

```bash
opa eval -d benchmarks/stig/rhel_9 -i examples/stig_rhel9/facts.json -f json 'data.stig.rhel_9.main.compliance_report' \
  | jq -r '.result[0].expressions[0].value.open_findings[] | "\(.severity)  \(.stig_id)  \(.detail)"'
```

## What is wrong with this host

| Rule | Severity | Gap in `facts.json` |
|---|---|---|
| RHEL-09-431010 | CAT I | SELinux is running in permissive mode (`selinux.getenforce`) |
| RHEL-09-671010 | CAT I | FIPS mode is off (`fips.fips_enabled` is `"0"`) |
| RHEL-09-211015 | CAT II | the administrator has not attested that patching is current (`attest.rhel_09_211015_patching_current`) |
| RHEL-09-215025 | CAT II | `nfs-utils` is installed (`packages`) |
| RHEL-09-291020 | CAT II | USBGuard is not running (`services.usbguard`) |
| RHEL-09-412065 | CAT II | `UMASK` in `/etc/login.defs` is 022 (`login_defs.UMASK`) |

Fix one in the file and run the command again: set `selinux.getenforce` to `"Enforcing"` and `failed_controls` drops to 5. Delete a key, for example `fips`, and the rule does not pass: it stays `Open` with `evidence missing — fips.fips_enabled not collected`, because a fact that was not collected is not a fact that passed.

## Where facts come from

Ansible fact gathering produces this document: the collectors in [Ansible Automated Compliance](https://github.com/Ansible-Automated-Compliance/aac) scan the host and write the JSON, and this library evaluates it. Every fact path the rules read, with its type and a passing example, is listed in [`benchmarks/stig/LINUX_COLLECTOR_CONTRACT.md`](../../benchmarks/stig/LINUX_COLLECTOR_CONTRACT.md). Numbers are JSON numbers, never text: `"3"` where a number is expected is reported as invalid evidence.

## Keeping it true

`bash examples/stig_rhel9/check.sh` evaluates the file and fails if the result is no longer the one described here (445 rules, these 6 open, no evidence missing).
