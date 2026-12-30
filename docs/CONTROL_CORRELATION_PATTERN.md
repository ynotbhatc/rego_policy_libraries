# The Control-Correlation Pattern

**Version:** v1.0
**Date:** 2026-09-03
**Authors:** Tim Coulter (Red Hat) with Claude (Anthropic)
**Status:** Pattern documented; spine + framework-inheritance overlay shipped (`crosswalk/`)

> A pattern found should be expressed and documented, so we can align to it.
> This is that write-up: what the overlap between standards actually is, why
> it is a liability today, and the join that turns it into leverage.

## 1. The question

Once the STIG library reached 15 platforms beside the CIS benchmarks and the
regulatory frameworks, the load-bearing question became: **how much do these
standards overlap, and do they follow a consistent pattern across platforms —
or different ones?** The answer decides whether the library is N independent
silos or one system with N views.

## 2. What was measured

Two objective sources, no estimation:

- **CCIs** (Control Correlation Identifiers) embedded in every DISA STIG
  rule's XCCDF (`<ident system="…/cci">`), from the **July 2026 SRG-STIG
  Library Compilation**.
- **The DISA CCI List** (2025-01-23 when this was measured; the map is now joined with the list of 2026-12-14), which maps each CCI to a **NIST SP
  800-53** control.

Joining them gives, for every STIG rule across 15 platforms:
`stig_id → {CCI…} → {800-53 control…}`. CIS control coverage was swept by
benchmark section for the consistency comparison.

## 3. Finding 1 — the overlap is large, and it radiates from the OS

### Within a standard, across operating systems: near-total

STIG Linux family (RHEL 9, Ubuntu 22.04, SLES 15, Amazon Linux 2023), by
shared CCIs:

| Measure | Value |
|---|---|
| CCIs shared by **all four** OSes | 107 of 173 (61% of the union) |
| CCIs **unique to a single OS** | RHEL 9: 1 · Ubuntu: 1 · SLES: 4 · AL2023: 4 |

These are not four standards. They are **one requirement set re-instantiated
four times**, differing almost entirely in the *check command*, not the
*control*. CIS shows the same shape across its OS benchmarks (RHEL 9, RHEL 8,
Ubuntu, Rocky, Amazon Linux each land ~190–220 controls with a large shared
core).

### Across platform families: a gradient anchored on the OS

STIG cross-family CCI overlap (% of the smaller set shared):

| | Linux | Windows | Container | Database | Network |
|---|---|---|---|---|---|
| **Linux** | — | **91%** | 81% | 77% | 70% |
| **Windows** | 91% | — | 50% | 53% | 59% |
| **Container** | 81% | 50% | — | 65% | 43% |
| **Database** | 77% | 53% | 65% | — | 29% |
| **Network** | 70% | 59% | 29% | — | — |

Linux and Windows are 91% the same controls. Specialized platforms overlap
the OS spine heavily but each other lightly (network↔database: 29%).

### The whole corpus collapses onto a small control spine

**2,767 STIG rules across 15 platforms map onto just 65 distinct NIST 800-53
controls** — an average of **~43 rules per control**. Those 65 controls span
11 families (SC 16, AC 13, AU 10, IA 8, then CM/SI/MA/CA/RA/SA/CP). And there
is a **universal spine of 14 controls** present in ≥13 of the 15 platforms:

> AC-2, AC-3, AC-6, AC-17, AU-3, AU-4, AU-8, AU-9, AU-12, CM-5, CM-6, CM-7,
> IA-5, SC-28

account management, access enforcement, least privilege, remote access,
audit generation/capacity/timestamps/protection, config-change restriction,
least functionality, authenticator management, encryption at rest. **Every
platform re-expresses these same fourteen ideas.**

## 4. Finding 2 — the patterns are *inconsistent*, and that is the problem

The overlap above is invisible in the library as authored, because the
standards do not share a structure:

1. **Three unrelated ID schemes** — STIG `AZLX-23-000050` (SRG-derived), CIS
   `4.1.1.1` (benchmark section), NIST `AC-17` (control family). Nothing links
   them on the surface.
2. **Different wording for identical controls** — a CIS recommendation about
   remote root shell access, versus "must not permit direct logons to the root account
   using remote access via SSH" (STIG). Text matching across the two returns
   near-zero; only a semantic or CCI join finds the equivalence.
3. **The cross-mappings were not preserved.** Standards *carry* the join key
   upstream (STIG XCCDF has a CCI on every rule) but the authored policy
   modules dropped it — so the same control was evaluated multiple times under
   multiple IDs with **no way to reconcile the results**.

The consequence: a Linux host was assessed for "encryption at rest" (SC-28) by
the STIG module, the CIS module, and nominally by a framework module — three
findings, one requirement, no join. Overlap without a join key is pure cost.

## 5. The pattern, stated

> **Standards are surface syntax over a shared control substrate. The
> substrate is NIST SP 800-53. Every standard should be joined to it, so a
> control is assessed once and reported against every standard that inherits
> it.**

The join key already exists for STIGs (CCI→800-53). CIS publishes a mapping to
CIS Controls v8.1, which maps to 800-53. Regulatory frameworks (PCI, ISO, NERC
CIP, HIPAA) publish 800-53 crosswalks. **800-53 is the natural spine** because
every other standard already defines its relationship to it.

## 6. The implementation (shipped)

`crosswalk/` in this library:

- **`crosswalk/stig_800_53/data.json`** — the measured `stig_id → [800-53]`
  map (3,807 rules), with provenance.
- **`rule_results` on every STIG report** — each `stig/<platform>` `compliance_report` lists every rule's DISA
  status (`Not_a_Finding`, `Open`, `Not_Applicable`, `Not_Reviewed`), passes included; `violations` stay the
  open findings.
- **`crosswalk/correlation.rego`** (`package crosswalk.correlation`) — the "assess once, report many" engine.
  Input: `input.reports` (one or more STIG `compliance_report`s) and/or `input.findings` (`stig_id` + `status`
  rows). Output `control_status[<800-53>]`, per control, over every supplied rule the map ties to it:

  | Status | When |
  |---|---|
  | `gap` | any mapped rule is Open (an unknown status counts as Open; a report with `facts_supplied: false` is all Open) |
  | `not_reviewed` | none Open, at least one Not_Reviewed |
  | `satisfied` | every mapped rule Not_a_Finding or Not_Applicable, at least one Not_a_Finding |
  | `not_applicable` | every mapped rule Not_Applicable |
  | absent | no supplied rule maps to it: not assessed, never passed |

  `summary` adds counts, the satisfied and gap lists, and `rules_unmapped` (supplied rules the map does not
  cover). Before 2026-11-19 a Not_Reviewed rule left its control `satisfied`; it no longer does.
- **Map coverage today:** every current STIG platform's rules are in the map except Windows Server 2016 and 2019,
  which DISA retired from the SRG-STIG Library in July 2026 (their XCCDF is no longer in the compilation); their
  rules arrive as `rules_unmapped`. RHEL 10 V1R3 and Ubuntu 24.04 V1R7 were joined from the October 2026
  compilation on 2026-11-19.

Downstream, any framework that declares its 800-53 inheritance reads
`control_status` and reports its own posture from one assessment — the input
to the portal's technical-debt heat map and the audit-evidence story (one
finding, the list of frameworks it discharges).

## 7. Validating future patterns — how new standards align

This is the reusable part. When a new standard enters the library:

1. **Find its 800-53 relationship** (published crosswalk, CCI, or authored
   mapping) — do not invent a fourth ID island.
2. **Add its `<id> → 800-53` map** beside `stig_800_53/`, same shape.
3. **The overlap becomes measurable immediately** — run the same CCI/control
   set-analysis to see what the new standard shares with the spine and what is
   genuinely new. A standard that adds *zero* new 800-53 controls is a
   re-wording (report it via the existing spine, do not re-author checks); a
   standard that adds new controls tells you exactly where new assessment
   logic is actually needed.
4. **Consistency check**: a new OS benchmark that does not overlap the
   14-control spine by the expected ~90% is a signal — either the benchmark is
   unusual, or the mapping is wrong. The spine is now a validation oracle.

The measurement scripts live with `tools/stig_generators/` (CCI extraction +
crosswalk step); regenerate on each quarterly DISA release and re-diff against
this document's figures.

## 8. Figures to re-verify on regeneration

| Figure | Value (July 2026 library) |
|---|---|
| STIG platforms crosswalked | 15 |
| STIG rules mapped | 2,767 |
| Distinct 800-53 controls | 65 |
| 800-53 families touched | 11 |
| Universal spine (≥13/15 platforms) | 14 controls |
| Linux OS-family shared CCIs | 107 of 173 (61%) |
| Linux↔Windows control overlap | 91% |

Numbers drift with each quarterly release; the *pattern* does not.


## 9. The framework-inheritance layer (shipped)

The spine answers "which 800-53 controls did this assessment satisfy." The
overlay (`crosswalk/framework_overlay.rego` + `crosswalk/framework_maps/`)
answers the next question: **which frameworks does that discharge.** Given one
platform's findings it emits, per framework, `satisfied / gaps / not_covered`.

Since 2026-11-22 a framework module can also read the spine itself. NIST SP 800-53
(`frameworks/federal/nist/sp_800_53`) takes each control's technical verdict from
`crosswalk.correlation.control_evidence` when its input carries benchmark results: a
gap fails the control, a satisfied verdict is recorded without changing the status,
and nothing is passed on benchmark evidence alone. The frameworks in
`framework_maps` follow through `framework_overlay.control_evidence`: FedRAMP Rev 5
(`frameworks/federal/fedramp`) is the first, through identity maps generated from the
FedRAMP OSCAL baseline profiles. The input shape, the combination rule and the loading
notes are in `crosswalk/README.md`.

**Sourcing discipline (this is the part that keeps it accurate):** every
framework map carries a `source` and a `status`. Only `status:"authoritative"`
maps — those citing a fetchable NIST/standards-body source — are scored.
`status:"pending"` maps are listed under `frameworks_pending` and never scored.
No mapping is invented; where an authoritative source does not exist, the entry
says so.

State at 2026-11-24 (seeded 2026-09-03 from an authoritative-source audit; the three NIST-published maps were
generated on 2026-11-24 by `scripts/gen_nist_framework_maps.py`, which records each source's URL, sha256 and
publication date in the map's `meta`):

| Framework map | Status | Source |
|---|---|---|
| NIST 800-53B Low / Moderate / High baselines | **authoritative** | NIST OSCAL content (`usnistgov/oscal-content`, Rev 5.2.0) |
| FedRAMP Rev 5 Low / Moderate / High / LI-SaaS | **authoritative** | FedRAMP OSCAL baseline profiles (`scripts/gen_fedramp_framework_maps.py`) |
| NIST 800-171 r3 → 800-53 | **authoritative** (97 requirements, 157 pairs) | NIST CPRT JSON export of SP 800-171 Rev 3: each requirement's source controls |
| NIST CSF 2.0 → 800-53 | **authoritative** (106 Subcategories, 736 pairs) | NIST OLIR informative reference 186, CSF 2.0 → SP 800-53 Rev 5.2.0 (posted 2025-11-17) |
| ISO/IEC 27001:2022 ↔ 800-53 | **authoritative** (91 Annex A controls + 30 clauses, 643 pairs) | NIST OLIR informative reference 155; the catalog names NIST as developer and the file matches the hash it records. NIST's table runs 800-53 → ISO and is inverted; ISO identifiers only |
| PCI DSS v4 → 800-53 | pending | no source whose licence allows it: PCI SSC publishes no PCI → 800-53 mapping, and the one PCI DSS 4.0.1 → CSF 2.0 reference in OLIR (id 183) is from an independent submitter |
| CIS Controls v8.1 → 800-53 | pending (local build) | CIS workbook is CC BY-NC-ND 4.0, so it is not vendored in this Apache-2.0 repository; the generator builds the map from a workbook the user downloads (`--cis-file`) |

The CSF, 171 and ISO maps send one framework id to several 800-53 controls and enhancements; what that means for
"satisfied" is in `crosswalk/README.md` ("Reading a non-identity map"). The CSF 2.0 and SP 800-171 modules do not
read them yet.

**First grounded result:** a STIG assessment addresses **54 of the 177 base
controls in the 800-53 Moderate baseline** (Low: 36/131, High: 59/188) — an
accurate, single-assessment FedRAMP coverage-and-gap statement, at base-control
granularity. The `not_covered` list is the exact set of baseline controls a
STIG does not speak to — the work a STIG alone cannot close.

This is the "assess once, report against many" loop closed for the frameworks
whose 800-53 relationship is authoritatively published, with the rest queued
and sourced rather than faked.
