# The Golden Benchmark

**Version:** v1.1
**Date:** 2026-12-29
**Authors:** Tim Coulter (Red Hat) with Claude (Anthropic)

The golden benchmark is a set of executable checks organised by security control. A benchmark from one publisher answers
"does this host match the document?". The golden benchmark answers "does this host do what the control asks, at the
strictest value either benchmark sets, and where did we choose otherwise?".

It lives in [`golden/`](../golden/README.md). The platforms are RHEL 9 and Windows Server 2022, on the same ten controls.
Windows Server 2022 has [a limit of its own](#windows-server-2022): the library does not hold most of its STIG values.

## Why it exists

The purpose of a benchmark is to increase security. Two things limit a published one:

- **It comes from one publisher.** DISA and CIS cover the same controls with different values and different gaps. An
  organisation that follows one misses what only the other asks for.
- **It moves on its publisher's schedule.** When an area comes under attack, the next release may be months away.

The [compliance spine](SPINE.md) is the shared set of NIST SP 800-53 controls behind the standards in this library.
Building on it gives a baseline from both benchmarks, and a place to add a check for an attacked area without waiting.

## How a value is chosen

Each check compares what the STIG and CIS modules of this library enforce, and takes the stricter value as its default.
Four examples for RHEL 9:

| Setting | STIG | CIS | Golden default |
|---|---|---|---|
| Failed logons before an account locks | 3 | 5 | 3 |
| Shortest password | 15 | 14 | 15 |
| Longest run of one character | 3, and 0 accepted | 3 | 1 to 3 |
| Calls audited when a file is deleted or renamed | with `rmdir` | with `renameat2` | both |

[`golden/parameters/rhel_9/data.json`](../golden/parameters/rhel_9/data.json) records every value, the rule ids it comes
from, which one won and why. Tests hold it to that: a host that passes the golden benchmark at its defaults also passes
every STIG rule and every automated CIS recommendation the checks cite. The tests use one host per input shape, and send
the publisher's module the same setting in its own encoding where it reads another.

In one place the two cannot both be met. The STIG requires the system crypto policy to be exactly `FIPS`; CIS 1.6.7
requires the `PQ` subpolicy where the host has it. The golden default follows the STIG and does not claim CIS 1.6.7.

## Windows Server 2022

The golden checks read the facts the library's STIG and CIS modules read: registry values, the `secedit` export and the
`auditpol` settings. Four things differ from RHEL 9.

- **Most STIG values are missing, so most defaults are the CIS value.** The library's STIG module holds 103 registry rules
  of the 277 in the release. It has none of the 3 on AC-7, none on AC-12, 1 of the 49 on AU-12 and 3 of the 18 on IA-5. Those rules are listed in `NOT_COVERED`, and
  [the parameters](../golden/parameters/windows_server_2022/data.json) they may concern carry the note "source not in
  library". Until the values are added, a golden default there **may be looser than the STIG**. An organisation that
  must meet the STIG sets its values as overrides.
- **The server role must be known.** It comes from `system_info.domain_role` or `cis_profile.role`. A check for domain
  controllers or member servers has no answer without it, or when the two disagree. A standalone server is judged as a
  member server.
- **Six values are not in the CIS collector list.** Only the STIG module reads them: WDigest credential caching (CM-7.02),
  the program inventory (CM-7.06), private key protection (IA-5.10), SMB signing on request for client and server
  (SC-8.06 and SC-8.08) and FIPS mode (SC-13.01). When a registry document lacks one, the check reports
  `evidence_missing`. Collect them beside the values in the CIS module's `collector_manifest.json`.
- **Both CIS levels are checked.** `cis_profile.level` does not narrow the golden benchmark. Six functions a server's role
  may need, such as the print spooler and IPv6, are names in the parameter `unused_functions`: take out what the host is for.

Where the library holds both values they agree, except in these places. The golden check takes the stricter:

| Setting | STIG | CIS | Golden default |
|---|---|---|---|
| Text of the logon notice | the approved text | any text | the approved text |
| SmartScreen | on | on, and blocking | on, and blocking |
| Unencrypted passwords for news feeds | off or not set | off | off |
| SMB version 1 | off, unless the feature is removed | off | off |
| SmartScreen on a classified system | not required | required | required |
| Listing of local users on a standalone server | not required | off | off |

## Adopting it

The input examples in steps 1 and 3 are for RHEL 9; loading and overriding work the same way on every platform.

1. **Collect facts as you do now.** The modules read the facts the STIG and CIS RHEL 9 modules read, in either shape, so
   a host is assessed once and reported three ways. Three names hold different things in the two shapes, and the golden
   modules read both: `wireless_interfaces`, `pam.password_auth` and `crypto_policy`. The last one needs a choice. As an
   object with the text of `CURRENT.pol`, and the policy's name in `initial_setup.crypto_policy`, it answers every golden
   and CIS check, and the STIG module cannot decide RHEL-09-215105 from the same document. As the name alone it answers
   the STIG module, and SC-13.05 and SC-13.06 stay without evidence.
2. **Load the parameters beside the policies** ([`golden/README.md`](../golden/README.md)). Without them, every check
   that uses one is reported as not decided. Nothing passes by default.
3. **Set the parameters that are yours.** The first is `banner_text`: the STIG's notice speaks for the United States
   Government, and any other organisation must replace it.
4. **Remove what a host's role needs.** `disabled_kernel_modules`, `absent_packages` and `unused_services` are lists. A
   container host takes `overlay` out, a web server takes `httpd` out.

```json
{
  "parameters": {
    "banner_text": "Authorised use only. Activity is recorded.",
    "password_min_length": 16,
    "shell_timeout": 900
  }
}
```

An override is applied, and the report says what it did:

| Field | Meaning |
|---|---|
| `baseline` | `golden` when every check ran at the golden default or stricter, `tailored` otherwise |
| `parameters` | for each parameter: the golden default, the value in force, and how they compare |
| `parameter_exceptions` | every override that is looser, that replaces a text, that could not be used, or whose name is unknown |

Above, 16 characters is stricter and is not an exception. 900 seconds is looser than the default of 600: the host is
judged at 900, and the exception is listed. Whether it is acceptable is the organisation's decision, and
[`governance/exceptions`](../governance/exceptions) is where the library records one.

A STIG rule may be met by a written explanation (`input.attest`). A golden check may not: it is decided from collected
facts. Record the explanation as an exception.

## Going beyond both benchmarks

A check may have no STIG or CIS source. It is marked `origin: aac`, and gives its reason and the MITRE ATT&CK techniques
it addresses. There is one today: AC-17.16 requires sshd to refuse passwords. A stolen or sprayed password is enough to
log on over SSH, and account lockout does nothing against a password that is already known.

## How it relates to the rest of the library

| | What it answers |
|---|---|
| [`benchmarks/stig`](../benchmarks/stig), [`benchmarks/cis`](../benchmarks/cis) | Does the host match the publisher's document? Use these for a STIG or CIS result. |
| [`crosswalk`](../crosswalk/README.md) | What do STIG results mean for each 800-53 control and the frameworks above it? |
| [`policy_documents`](../policy_documents/README.md) | What should the written policy say? |
| `golden` | Does the host do what the control asks, at the strictest value, with our own changes visible? |

## What it does not claim

- **It is not a publisher's benchmark.** DISA, CIS and NIST have not reviewed it. A pass is not a STIG or a CIS result,
  and the tests that compare them cover the rules the checks cite, not the whole of either document.
- **It does not show that an 800-53 control is met.** `control_summary` says whether the golden checks of a control
  passed on this host. A control also takes policy, process and people.
- **The CIS assignments are this library's own judgement.** CIS publishes a mapping under a licence that does not allow
  it to be shipped here. The tables in [`golden/editorial/`](../golden/editorial/) were made
  recommendation by recommendation, are marked editorial, and are not derived from that mapping.
- **It sees what the facts show.** On RHEL 9 the STIG-shape facts say less in three places, and a check there passes on what was
  sent: whether a kernel module that is blocked is still loaded (CM-7), a separate `root_unlock_time` (AC-7.02), and
  signature algorithms in the crypto policy (SC-13.03). The CIS-shape facts show all three.
- **It covers the controls listed in [`golden/README.md`](../golden/README.md) and no others.** The STIG rules of those
  controls that no check covers are named, with the reason, in `golden/index.json`.
