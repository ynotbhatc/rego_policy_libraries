# The Golden Benchmark

**Version:** v1.0
**Date:** 2026-12-29
**Authors:** Tim Coulter (Red Hat) with Claude (Anthropic)

The golden benchmark is a set of executable checks organised by security control. A benchmark from one publisher answers
"does this host match the document?". The golden benchmark answers "does this host do what the control asks, at the
strictest value either benchmark sets, and where did we choose otherwise?".

It lives in [`golden/`](../golden/README.md). The first platform is RHEL 9.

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

## Adopting it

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
  it to be shipped here. [`golden/editorial/rhel_9/data.json`](../golden/editorial/rhel_9/data.json) was made
  recommendation by recommendation, is marked editorial, and is not derived from that mapping.
- **It sees what the facts show.** The STIG-shape facts say less in three places, and a check there passes on what was
  sent: whether a kernel module that is blocked is still loaded (CM-7), a separate `root_unlock_time` (AC-7.02), and
  signature algorithms in the crypto policy (SC-13.03). The CIS-shape facts show all three.
- **It covers the controls listed in [`golden/README.md`](../golden/README.md) and no others.** The STIG rules of those
  controls that no check covers are named, with the reason, in `golden/index.json`.
