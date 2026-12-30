# The golden module contract

What a module must have, and how to add a control or a platform. `scripts/gen_golden_index.py --check` (part of
`make check-generated`) enforces the parts marked **checked**.

## A module

File `golden/<platform>/<control>.rego`, package `golden.<platform>.<control>` (`ac_7`), with a METADATA block
(`class: security`, `framework: golden_<platform>`, `source: aac`). **checked**

It states five things and carries the shared blocks:

1. **`CONTROL`**: the 800-53 base control, `"AC-7"`. **checked**
2. **`CHECKS`**: a table, id to row. Ids are `<control>.<two digits>`. A row is flat, because the library counts each row
   as one check:

   | Field | Meaning |
   |---|---|
   | `title` | what is true when the check passes, in our own words. No CIS text |
   | `requirement` | what is required. `{name}` prints the value in force of a parameter |
   | `stig` | the STIG rule ids. Each must map to this control on the spine. **checked** |
   | `cis` | the CIS recommendation ids. Automated ones only, assigned to this control in `editorial/`. **checked** |
   | `origin` | `benchmark`, or `aac` for a check no benchmark states |
   | `parameters` | the parameters the check reads. **checked** both ways |
   | `facts` | the input paths, for the "not collected" message |

3. **`NOT_COVERED`**: the STIG rules the spine puts on this control that no check cites, each with a reason. A rule that
   is neither cited nor listed fails the build, so a gap cannot be silent. **checked**
4. **`not_applicable`**: the set of check ids that do not apply to this host. It needs positive evidence (the package is
   reported absent), never a missing fact.
5. **`readings`**: what the facts say. A reading is `_reading(check, source, state, observed)`:

   | State | When |
   |---|---|
   | `met` | the fact was read and satisfies the check |
   | `unmet` | the fact was read and does not |
   | `unset` | the file was read and does not set the option |
   | `invalid` | the fact was sent and cannot be read, or cannot decide the check |

The module never works out a status. The core block does, from the readings: any `unmet` fails; else any `invalid` leaves
the check without evidence; else one `met` passes; else `unset` fails; no reading at all is `evidence_missing`. So a
missing fact cannot pass, and two sources that disagree cannot pass.

## Shared blocks

The product loads one file at a time, so a module cannot call a function of another package. The common code is therefore
copied into each module between markers, from `golden/blocks/`:

```rego
# BEGIN golden block: core
# END golden block: core
```

`core` is required. `conf` reads configuration text, `pam` PAM stacks, `sshd` sshd settings (needs `conf`), `host`
packages, units and GNOME settings (needs `core` only). `windows` reads the registry, `secedit` and `auditpol` facts
(needs `core` only), and the installed features: there a row names what it reads (`registry`, `user_registry`, `policy`,
`right`, `audit`, `feature`, `fact`, `role`, `function`), and the block gives the readings. `make golden` fills the markers in. Edit the template, not the copy. **checked**

## Input

- Read the facts the platform's STIG and CIS modules read, in their shape. Add no fact of your own.
- Where the two read one setting from two shapes, give a reading for each. When one shape shows only part of what the
  check asks (`systemctl is-active` says nothing about the next boot), it may fail the check and may not pass it. Where they read two different facts (the
  crypto-policy back-end and the running sshd), write two checks.
- On Windows a registry key is evidence of its own. The collector sends `{}` for every key it looked up that holds none of
  the values, or that the host does not have. A key that is not in the facts was not read, and every check that reads it,
  in `registry` or in a user profile, is `evidence_missing`. `{}` answers: a required value is not set and fails, and a
  value that must be absent passes.
- Every hive in `registry_users` is judged as a user profile, whatever the form of its SID, except `.DEFAULT`, the service
  accounts (`S-1-5-18`, `S-1-5-19`, `S-1-5-20`), the virtual accounts (`S-1-5-80-…`, `S-1-5-82-…`) and the `*_Classes` hives.
- List every path in the module's header.
- `not is_string(row.x)` is undefined, not true, when `x` is missing, and the row drops out. Use `_get(row, "x")`.

## Parameters

A value the two benchmarks state differently, or that an organisation may have to change, is a parameter in
`parameters/<platform>/data.json`:

| Field | Meaning |
|---|---|
| `controls` | the controls whose checks use it. **checked** |
| `kind` | how values compare (below) |
| `default` | the golden default. At least as strict as both recorded values, or the entry has a `deviation`. **checked** |
| `floor` | for a number: the lowest value that still does something (0 failed logons is no lock) |
| `closed` | for a list whose entries each have a check of their own: a name outside the golden list is refused |
| `stig`, `cis` | `{ids, value}` as the library's module enforces it; `value` is null when it states none. `note` then says why: the publisher states none, or its rule cannot be cited here. If the library does not hold the publisher's value, `note` says "source not in library", and the default may be looser than that value |
| `stricter`, `why` | which one wins, and the reason |

| Kind | Passes when | An override is stricter when |
|---|---|---|
| `at_most` | floor ≤ fact ≤ value | it is lower |
| `at_least` | fact ≥ value | it is higher |
| `zero_or_at_least` | fact is 0, or ≥ a value that is not 0 | it is 0, or higher |
| `allowed` | every value of the fact is on the list | it is a subset |
| `required` | the fact holds every value (or none, for a deny list) | it is a superset |
| `text` | the module compares it | never: a different text is reported as replaced |

`input.parameters.<name>` replaces the default. An override that is looser is applied and listed in
`parameter_exceptions`; one that is not a usable value is not applied, and listed; a name no parameter has is listed. The
modules do not decide whether an exception is acceptable.

## Checks beyond the benchmarks

`origin: "aac"` is for a control area under attack that no benchmark covers yet. The row cites no STIG or CIS id, and
adds `rationale` (why, and why the benchmarks do not cover it) and `attack` (ATT&CK techniques that
`crosswalk/attack_800_53` lists for this control). **checked** Use a fact the collectors already send.

## Tests

- `tests/test_fixtures.rego` holds two hosts that pass every check, one per input shape. Extend both. On
  Windows they are a member server in the CIS shape and a domain controller in the STIG shape.
- `tests/test_<control>.rego` holds cases: damage one fact, name the check that must answer and how. A case also fails
  when any other check changes. Every check needs a failing case; a test compares the two lists.
- `tests/golden/` proves "the stricter wins" against the STIG and CIS modules themselves: a host that passes golden
  passes every rule and recommendation the checks cite, and each module accepts the value recorded for it and refuses the
  next looser one. Add new numbers to its tables; a test fails when one is missing.

## Adding a control

1. List the platform's STIG rules on the control (`crosswalk/stig_800_53/data.json`) and the CIS recommendations that
   check the same settings. Read both modules; take every value from the code.
2. Add the parameters and the CIS assignments. Where a STIG rule checks the same setting, the recommendation follows the
   control of that rule. If that is another control, the check belongs there.
3. Copy the nearest module, write the table and the readings, and add the control to the roll-up.
4. Extend the two hosts, write the cases, and run `make golden`, then the commands below.

## Adding a platform

Create `parameters/<platform>/data.json`, `editorial/<platform>/data.json` (it names both benchmarks, the STIG framework
key and rule prefix, and where the CIS module is), the roll-up and the entry point. Then add the platform to
`scripts/backfill_metadata.py`, `golden_<platform>` to `standards.yaml`, and a file to `tests/golden/`.

```bash
make golden && python3 scripts/gen_golden_index.py --self-test
opa check --strict golden:golden
python3 scripts/test_module.py golden/<platform>
python3 scripts/check_bad_input_fails.py --only golden.<platform>.<control> --verbose
```
