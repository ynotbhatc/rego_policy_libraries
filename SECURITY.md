# Security policy

This library is compliance policy that other systems rely on for a verdict. A defect that makes a policy pass
when it should not is treated as a security issue, not only as a bug.

## What to report privately

- **A policy that fails open.** A module that reports `compliant: true`, or a control that reports a pass, on
  evidence that is missing, null, wrongly typed or only partly collected.
- **A check weaker than its source.** A threshold, list or condition that accepts a value the cited benchmark or
  regulation does not accept, where a system could be reported compliant because of it.
- **A gate that can be bypassed.** An input to a policy under [`enforcement/`](enforcement/) that is allowed and
  should be denied.
- **Integrity of what is published.** Anything that would let the OPA bundle on `ghcr.io`, a release asset or a
  generated export differ from the tagged source.

## What is an ordinary issue

A check that is stricter than its source, a wrong citation, a missing control, a wording error or a false finding.
Open a normal [issue](https://github.com/ynotbhatc/rego_policy_libraries/issues) or a pull request for these.

## How to report

1. Use GitHub's private vulnerability reporting: the **Security** tab of this repository, then
   **Report a vulnerability**.
2. If that form is not available to you, open an issue that says only that you have a security report and asks
   for a private contact. Do not put the detail in the issue.

Please include the module path, the release or commit, the smallest input that shows the problem and the result
you expected. An `opa eval` command that reproduces it is the most useful form.

## What happens next

- The report is acknowledged within five working days.
- A confirmed defect is fixed on `main` with a regression test, and the same defect is searched for across the
  rest of the library, since a mistake in one module is often repeated in its siblings.
- The fix is described in [CHANGELOG.md](CHANGELOG.md), marked as stricter where a system that passed before can
  now fail, and credited to the reporter unless they ask otherwise.

## Supported versions

Fixes land on `main` and in the next release. The latest release and `main` are supported; earlier releases are
not patched. Consumers that pin a commit or a tag should read the changelog entries marked *stricter* or
*breaking* before moving the pin.

## How the library is checked

The reviews the library has been through, what each found, and the gates every change must pass are listed in
[docs/ASSURANCE.md](docs/ASSURANCE.md).
