# Policy template

Every policy in [`policies/`](policies/) follows this structure. It is the usual shape of a written policy, so an
auditor or a new employee finds each part where they expect it. Copy this file when you add a policy to this set;
copy a finished policy when you adopt one (see the [README](README.md)).

The rules below are checked by `python3 scripts/gen_policy_traceability.py --check`. Where a rule says "checked",
the script fails the build when it is broken.

## File layout

```
policy_documents/policies/<kebab-name>.md
```

The file starts with YAML front matter, then the body. The front matter is the machine-readable twin of the body.

```yaml
---
id: POL-XX                      # one id per policy
title: Example Policy
version: "1.0"                  # X.Y; bump on every revision and add a row to the revision history
status: published               # published, or planned (a planned policy has no file; it is only listed in the README)
owner_role: Information Security Manager
approver_role: Chief Information Officer
effective_date: "[date of approval]"
families: [XX]                  # NIST SP 800-53 Rev. 5 family codes this policy covers
review_cycle_months: 12
scope: One line for the README table.
statements:                     # mirrors the numbered statements of the body, in the same order
  - {id: XXP-01, spine: [XX-1], parameters: []}
  - {id: XXP-02, spine: [XX-2, XX-3], parameters: [example limit]}
---
```

`spine` holds base-control ids of the NIST SP 800-53 Rev. 5 spine, exactly as they appear in
`converters/exports/crosswalk_csv/dist/spine_800_53.csv` (enhancements are cited through their base control).
A family that no Low, Moderate or High baseline selects (PM, PT) has no control in the spine: its statements name the
nearest spine control they carry out, and the policy states by hand which controls of the family it covers and on
what basis. The PT policy also records them per statement under `privacy_controls`, which the script does not read.
`parameters` lists the bracketed parameters that the statement's text uses. Checked: every id exists in the spine
file, and the list equals the parameters found in the statement.

## Body

The headings, in this order. Use the same wording so the documents read as one set.

1. `# <Title>`, then the **document control** block. The generator writes the block from the front matter (title,
   policy id, version, status, owner, approver, effective date, review cycle, families). Do not type it.
2. `## 1. Purpose`: why the policy exists, in two or three sentences.
3. `## 2. Scope`: who and what it covers (people, systems, data) and what it leaves out.
4. `## 3. Roles and responsibilities`: one bullet per role, naming what the role does under this policy.
5. `## 4. Policy statements`: the requirements. Grouped under `### 4.1`, `### 4.2` and so on, then two closing
   subsections described below.
6. `## 5. Exceptions`: how a waiver is requested, who approves it, how long it lasts, and where it is recorded.
7. `## 6. Compliance and enforcement`: how compliance is measured, what happens on a breach.
8. `## 7. Related documents`
9. `## 8. Definitions`
10. `## 9. Revision history`: a table of version, date and change.
11. `## Appendix A. Traceability (generated)`: written by the generator between two marker comments. Do not type it.

### Writing the statements

- One numbered requirement per line, starting with the statement id in bold, then a space, then the text:
  `**XXP-01** The system owner shall ...`. The id is the family's policy prefix and a two-digit number. Checked:
  the ids equal the front matter, in order, and each statement says "shall".
- Plain, direct English. Short sentences. Name the role that is responsible where it matters.
- Do not copy wording from NIST, ISO, CIS, SANS, PCI or any other publisher. Cite the control id in the front matter
  and say the requirement in this library's own words.
- A value the organisation chooses is written as a bracketed parameter with a recommended value:
  `[session lock: 10 minutes]`. The name is lower case. Do not use square brackets for anything else in a statement.
  Links in statements are written `[text](url)`, which is not read as a parameter.

### `### Parameters`

A table that lists every bracketed parameter, with three columns:

| Parameter | Recommended value | Source |
|---|---|---|
| session lock | 10 minutes | `benchmarks/stig/rhel_9/configuration_management.rego` (RHEL-09-271065) |
| review frequency | 12 months | convention, no library check |

The recommended value is the same text as in the statement. The source is either a library module the value agrees
with, named in backticks with the rule or control id, or the exact words "convention, no library check". When two
benchmarks in the library disagree, the stricter value is recommended and the row says so. Checked: every
parameter has a row with the same value, every row is used, and every cited file exists.

### `### Controls not addressed by this policy`

Every control of the policy's family that the NIST SP 800-53 Moderate baseline selects must be referenced by at
least one statement. A control that the policy does not carry out is listed here with the reason, one bullet each,
the control id first:

```
- AC-21: addressed by the Information Sharing section of the Information Security Policy.
```

Leave the heading out when nothing is listed. Checked: a Moderate-baseline control of the family is either
referenced or listed.

### `## 5. Exceptions`

Every policy states the same four things, in its own words: who may request an exception and how; who approves it
(the approver named for the policy, or a role it delegates to); how long it lasts (a fixed end date, never open
ended); where it is recorded and who reviews open exceptions. The umbrella Information Security Policy holds the
organisation-wide process; a topic policy points to it and adds only what is specific.

## Generated parts

`make policy-documents` rewrites, in every policy, the document control block and the traceability appendix, and the
status table of the [README](README.md) and [`index.json`](index.json). `make check-generated` runs the same script
with `--check` and fails when any of them is stale. `make policy-documents-docx` converts the policies to Word files
under `dist/policy_documents/` for organisations that circulate policies as documents; nothing in `dist/` is
committed.
