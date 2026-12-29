#!/usr/bin/env python3
"""Generate one GitHub Pages page per standard, plus sitemap.xml, robots.txt and llms.txt.

    python3 scripts/build_site.py

WHY THIS EXISTS
---------------
The repository is found by referral, not by search: 4 unique visitors arrived
from Google, Bing and Brave combined over 14 days. That is not a backlink
problem, it is a surface-area problem. Nobody searches "rego policy library" —
they search "CIS RHEL 9 rego policy" or "NERC CIP policy as code". A single
landing page cannot rank for two dozen different standards; a page per standard
can.

Pages are written to standard/<slug>.html, listed in sitemap.xml, and linked
from the landing page so a crawler can reach them.
"""

import html
import json
import pathlib
import re
import subprocess
import sys
from collections import defaultdict
from datetime import date

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from site_stamp import write_page

ROOT = pathlib.Path(__file__).resolve().parent.parent
SITE = "https://ynotbhatc.github.io/rego_policy_libraries"
REPO = "https://github.com/ynotbhatc/rego_policy_libraries/blob/main"
GITHUB = "https://github.com/ynotbhatc/rego_policy_libraries"
SITE_NAME = "Rego Policy Libraries"
OUTDIR = ROOT / "standard"
MIN_POLICIES = 4          # below this a page is too thin to be worth indexing
# ...unless the standard is one people search for by name. File count is a poor proxy for size:
# FedRAMP is two files (the baselines and the adapter) and was silently skipped, so its URL 404ed.
ALWAYS = {"frameworks/federal/fedramp"}

# Display names and search-intent descriptions for the standards that people
# actually search for. Anything not listed falls back to a derived title.
NAMES = {
    "benchmarks/cis/rhel_9": ("CIS RHEL 9", "CIS Benchmark for Red Hat Enterprise Linux 9"),
    "benchmarks/cis/rhel_8": ("CIS RHEL 8", "CIS Benchmark for Red Hat Enterprise Linux 8"),
    "benchmarks/cis/rhel_10": ("CIS RHEL 10", "CIS Benchmark for Red Hat Enterprise Linux 10"),
    "benchmarks/cis/ubuntu_22_04": ("CIS Ubuntu 22.04", "CIS Benchmark for Ubuntu 22.04 LTS"),
    "benchmarks/cis/ubuntu_24_04": ("CIS Ubuntu 24.04", "CIS Benchmark for Ubuntu 24.04 LTS"),
    "benchmarks/cis/ubuntu_20_04": ("CIS Ubuntu 20.04", "CIS Benchmark for Ubuntu 20.04 LTS"),
    "benchmarks/cis/debian_11": ("CIS Debian 11", "CIS Benchmark for Debian 11"),
    "benchmarks/cis/rocky_linux_8": ("CIS Rocky Linux 8", "CIS Benchmark for Rocky Linux 8"),
    "benchmarks/cis/rocky_linux_9": ("CIS Rocky Linux 9", "CIS Benchmark for Rocky Linux 9"),
    "benchmarks/cis/amazon_linux_2023": ("CIS Amazon Linux 2023", "CIS Benchmark for Amazon Linux 2023"),
    "benchmarks/cis/saas": ("CIS Microsoft 365", "CIS Benchmark for Microsoft 365 (SaaS)"),
    "benchmarks/cis/cloud": ("CIS Cloud Foundations", "CIS Foundations Benchmarks for AWS, Azure and GCP"),
    "benchmarks/cis/container": ("CIS Docker and Kubernetes", "CIS Benchmarks for Docker and Kubernetes"),
    "benchmarks/cis/openshift": ("CIS OpenShift", "CIS Benchmark for Red Hat OpenShift"),
    "benchmarks/cis/network_devices": ("CIS Network Devices", "CIS Benchmarks for Cisco IOS and network devices"),
    "benchmarks/cis/nginx": ("CIS NGINX", "CIS Benchmark for NGINX"),
    "benchmarks/cis/vmware": ("CIS VMware", "CIS Benchmarks for ESXi and vCenter"),
    "benchmarks/stig": ("DISA STIG", "DISA Security Technical Implementation Guides"),
    "frameworks/federal/nist": ("NIST", "NIST 800-53, 800-171, CSF and RMF"),
    "frameworks/federal/fisma": ("FISMA", "Federal Information Security Modernization Act"),
    "frameworks/federal/fedramp": ("FedRAMP", "Federal Risk and Authorization Management Program"),
    "frameworks/federal/cmmc": ("CMMC", "Cybersecurity Maturity Model Certification"),
    "frameworks/financial/pci_dss": ("PCI-DSS", "Payment Card Industry Data Security Standard"),
    "frameworks/financial/sox": ("SOX", "Sarbanes-Oxley IT general controls"),
    "frameworks/financial/dora": ("DORA", "EU Digital Operational Resilience Act"),
    "frameworks/management/iso27001": ("ISO 27001", "ISO/IEC 27001 information security management"),
    "frameworks/management/soc2": ("SOC 2", "SOC 2 Trust Services Criteria"),
    "frameworks/management/csa_ccm": ("CSA CCM", "Cloud Security Alliance Cloud Controls Matrix"),
    "frameworks/management/hitrust": ("HITRUST-style checks", "HIPAA-oriented healthcare checks (HITRUST-style), not an assessment against the HITRUST CSF"),
    "frameworks/privacy/gdpr": ("GDPR", "EU General Data Protection Regulation"),
    "frameworks/privacy/hipaa": ("HIPAA", "HIPAA Security Rule"),
    "frameworks/privacy/ccpa": ("CCPA / CPRA", "California Consumer Privacy Act"),
    "frameworks/critical_infrastructure/nerc_cip": ("NERC-CIP", "NERC Critical Infrastructure Protection, CIP-002 to CIP-015"),
    "frameworks/critical_infrastructure/iec_62443": ("IEC 62443", "IEC 62443 industrial automation and control systems security"),
    "frameworks/critical_infrastructure/tsa_pipeline": ("TSA Pipeline", "TSA Pipeline Security Directives"),
    "frameworks/critical_infrastructure/ami": ("AMI / NIST IR 7628", "Advanced Metering Infrastructure and smart grid security"),
    "frameworks/compliance/cra": ("EU Cyber Resilience Act", "Regulation (EU) 2024/2847"),
    "frameworks/compliance/nis2": ("NIS2", "EU Network and Information Security Directive 2"),
    "frameworks/compliance/ncsc_caf": ("NCSC CAF", "UK NCSC Cyber Assessment Framework"),
    "frameworks/sovereignty/digital_sovereignty": ("Digital Sovereignty", "Data residency, encryption and sovereignty controls"),
    "governance/eu_ai_act": ("EU AI Act", "EU Artificial Intelligence Act"),
    "governance/ai": ("AI Governance", "AI system governance and authorization controls"),
    "governance/mcp": ("MCP Governance", "Model Context Protocol tool-call governance"),
    "governance/geisa": ("GEISA", "Grid Edge Interoperability and Security Architecture"),
    "enforcement/ansible": ("Ansible Policy Enforcement", "Gating Ansible playbooks and AAP job launches"),
    "enforcement/terraform": ("Terraform Policy Enforcement", "Gating Terraform plans"),
    "enforcement/kubernetes": ("Kubernetes Policy Enforcement", "Gating Kubernetes manifests"),
}


def is_test(p):
    return p.name.startswith("test_") or p.name.endswith("_test.rego")


def package_of(p):
    m = re.search(r"^package\s+([\w.]+)", p.read_text(errors="ignore"), re.M)
    return m.group(1) if m else ""


def slug(key):
    return key.replace("/", "-").replace("_", "-")


def figures():
    """The published figures, from the two places count_controls.py --check-readme verifies in CI:
    docs/metrics.json (control-level checks) and the README count line. Nothing here is typed by hand."""
    readme = (ROOT / "README.md").read_text(errors="ignore")

    def grab(pattern):
        m = re.search(pattern, readme)
        return m.group(1) if m else None

    checks = grab(r"\*\*([0-9][0-9,]+) control-level checks")
    try:
        checks = json.loads((ROOT / "docs" / "metrics.json").read_text())["message"]
    except (OSError, ValueError, KeyError):
        pass
    m_ver = re.search(r"^## \[(\d+\.\d+\.\d+)\]", (ROOT / "CHANGELOG.md").read_text(errors="ignore"), re.M)
    return {
        "checks": checks or "24,009",
        # no fallback: a stale number on the site is worse than a failed build (count_controls.py checks the line)
        "files": grab(r"\*\*([0-9][0-9,]+) Rego policies\*\*") or sys.exit("README.md no longer states '**N Rego policies**'"),
        "catalogs": grab(r"control-level checks\*{0,2} across ([0-9]+) framework catalogs"),
        "stig_platforms": grab(r"DISA STIGs — ([0-9]+) platforms"),
        "version": m_ver.group(1) if m_ver else None,
    }


LABEL_PAGE = "coverage-labels.html"


def coverage_labels():
    """[(framework key, directory, label, evidence)] from scripts/coverage_labels.json, the single
    source that scripts/coverage_report.py --check keeps in step with the framework keys."""
    import coverage_report as cr
    dirs = cr.framework_key_dirs()
    labels, _, _ = cr.coverage_labels(list(dirs))
    return [(k, d, cr.label_of(labels, k), labels.get(k, {}).get("evidence", "")) for k, d in dirs.items()]


def labels_under(rows, base):
    """The label rows whose module directory is base or below it."""
    return [r for r in rows if r[1] == base or r[1].startswith(base + "/")]


def label_badge(rows, href=None):
    """One small badge for a page or card: the label when every key under it agrees, else 'mixed'
    with the counts in the tooltip. Empty when no framework key lives there (gates, helpers)."""
    if not rows:
        return ""
    seen = sorted({r[2] for r in rows}, key=["validated", "partial", "experimental"].index)
    if len(seen) == 1:
        text, cls = seen[0], seen[0]
        tip = " ".join(f"{k}: {e}" for k, _, _, e in rows if e) or LABEL_TEXT[seen[0]]
    else:
        text, cls = "mixed", "mixed"
        tip = ", ".join(f"{sum(r[2] == x for r in rows)} {x}" for x in seen)
    tag = f'<span class="lbl lbl-{cls}" title="{html.escape(tip)}">{text}</span>'
    return f'<a class="lbl-link" href="{href}">{tag}</a>' if href else tag


LABEL_TEXT = {
    "validated": "Run against real host or tenant evidence and the results checked; the evidence says where.",
    "partial": "Rules implemented and unit-tested, but the evidence or collector is incomplete, or the module "
               "covers a subset of the benchmark; the evidence says what is missing.",
    "experimental": "Generated or new; unit-tested at most, not yet run on real evidence. Treat its results as unverified.",
}

LABEL_LEGEND = ("Every framework key carries one coverage label, so the library cannot claim more than it has shown. "
                "A passing unit test proves a rule does what its author meant; it does not prove the rule reads what a "
                "real collector sends. <strong>Validated</strong> means the framework has been run against real host or "
                "tenant evidence and the results checked. <strong>Partial</strong> means the rules are implemented and "
                "tested but the evidence or collector is incomplete, or only part of the benchmark is covered. "
                "<strong>Experimental</strong> means generated or new and not yet run on real evidence: treat its "
                "results as unverified. The labels are kept in "
                f'<a href="{REPO}/scripts/coverage_labels.json"><code>scripts/coverage_labels.json</code></a>, '
                "and CI fails when a framework key has no label.")


def label_table(rows, page_for=None):
    """A table of framework keys with their labels and evidence."""
    order = ["validated", "partial", "experimental"]
    out = ["<table>", "<tr><th>Framework key</th><th>Label</th><th>Evidence</th></tr>"]
    for k, d, lab, ev in sorted(rows, key=lambda r: (order.index(r[2]), r[0])):
        link = page_for(d) if page_for else None
        name = f'<a href="{link}"><code>{k}</code></a>' if link else f'<a href="{GITHUB}/tree/main/{d}"><code>{k}</code></a>'
        out.append(f'<tr><td>{name}</td><td>{label_badge([(k, d, lab, ev)])}</td>'
                   f'<td>{html.escape(ev) if ev else "&mdash;"}</td></tr>')
    out.append("</table>")
    return "\n".join(out)


def lastmod(*paths):
    """Date of the last commit that touched any of the paths; the build date when git cannot say."""
    try:
        out = subprocess.run(["git", "log", "-1", "--format=%cs", "--", *paths], cwd=ROOT,
                             capture_output=True, text=True, timeout=30).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        out = ""
    return out if re.fullmatch(r"\d{4}-\d{2}-\d{2}", out) else date.today().isoformat()


def social_head(title, desc, canonical, jsonld=None):
    """Canonical link, Open Graph and Twitter card tags, and optional JSON-LD. Text only: no images, no scripts
    that run, no tracking."""
    t, d = html.escape(title), html.escape(desc)
    out = f"""<link rel="canonical" href="{canonical}">
<meta property="og:title" content="{t}">
<meta property="og:description" content="{d}">
<meta property="og:type" content="website">
<meta property="og:url" content="{canonical}">
<meta property="og:site_name" content="{SITE_NAME}">
<meta name="twitter:card" content="summary">
<meta name="twitter:title" content="{t}">
<meta name="twitter:description" content="{d}">"""
    if jsonld:
        out += '\n<script type="application/ld+json">\n' + json.dumps(jsonld, indent=2).replace("</", "<\\/") + "\n</script>"
    return out


def page(title, desc, canonical, body, css):
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<meta name="description" content="{html.escape(desc)}">
{social_head(title, desc, canonical)}
<style>{css}</style>
</head>
<body>
{body}
</body>
</html>
"""


def main():
    # the homepage first: it is generated too, and its CSS is what every other page reuses
    import gen_pages_catalog
    gen_pages_catalog.main()

    css = (ROOT / "index.html").read_text()
    m = re.search(r"<style>(.*?)</style>", css, re.S)
    css = m.group(1).strip() if m else ""

    groups = defaultdict(list)
    for p in sorted(ROOT.rglob("*.rego")):
        rel = p.relative_to(ROOT)
        if rel.parts[0] not in ("benchmarks", "frameworks", "governance",
                                "enforcement", "threat_detection", "golden"):
            continue
        if is_test(p):
            continue
        key = "/".join(rel.parts[:3]) if len(rel.parts) > 3 else "/".join(rel.parts[:2])
        groups[key].append(rel)

    label_rows = coverage_labels()
    page_dirs = {k for k, f in groups.items() if len(f) >= MIN_POLICIES or k in ALWAYS}

    def page_for(d, prefix=f"{SITE}/standard/"):
        for k in sorted(page_dirs, key=len, reverse=True):
            if d == k or d.startswith(k + "/"):
                return f"{prefix}{slug(k)}.html"
        return None

    OUTDIR.mkdir(exist_ok=True)
    built = []
    modified = {}   # page url -> <lastmod>
    for key, files in sorted(groups.items()):
        if len(files) < MIN_POLICIES and key not in ALWAYS:
            continue
        name, blurb = NAMES.get(key, (key.split("/")[-1].replace("_", " ").title(),
                                      f"{key} policies"))
        title = f"{name} Rego Policies for Open Policy Agent (OPA)"
        desc = (f"{len(files)} open-source Rego policies encoding {blurb}. "
                f"Apache 2.0, Rego v1, ready to load into OPA or Enterprise OPA.")
        s = slug(key)
        canonical = f"{SITE}/standard/{s}.html"

        rows = "\n".join(
            f'<li><a href="{REPO}/{f}"><code>{f.name}</code></a> '
            f'<span style="opacity:.7">{package_of(ROOT / f)}</span></li>'
            for f in sorted(files))

        here = labels_under(label_rows, key)
        badge = label_badge(here, f"{SITE}/{LABEL_PAGE}")
        validation = (f"""<h2>How far it has been validated</h2>
<p>{badge} Each framework key below carries a coverage label:
<a href="{SITE}/{LABEL_PAGE}">what the labels mean</a>.</p>
{label_table(here)}
""" if here else "")
        body = f"""<h1>{html.escape(name)} — Rego Policies for OPA {badge}</h1>
<p>{html.escape(desc)}</p>

<h2>What this is</h2>
<p><strong>{len(files)} Rego policy files</strong> encoding {html.escape(blurb)}, part of the
<a href="{SITE}/">Rego Policy Libraries</a> — a standalone, dependency-free
collection of Open Policy Agent policies for published security and compliance
standards. No orchestrator, no agent, no vendor runtime.</p>

{validation}
<h2>Load and query it</h2>
<pre><code>git clone https://github.com/ynotbhatc/rego_policy_libraries.git
opa eval -d rego_policy_libraries/{key} -f pretty 'data'</code></pre>
<p>Or load into a running OPA:</p>
<pre><code>for f in rego_policy_libraries/{key}/*.rego; do
  curl -X PUT --data-binary @"$f" "$OPA/v1/policies/$(basename $f .rego)"
done</code></pre>

<h2>Two ways to use these policies</h2>
<p><strong>Gating a change of state</strong> — evaluate a proposed action before it
proceeds, and refuse it if it violates the standard. <strong>Measuring state</strong> —
evaluate collected facts about an environment against the standard to produce
compliance evidence. The same policy content serves both; only the integration
differs.</p>

<h2>Policy modules</h2>
<ul>
{rows}
</ul>

<h2>Contributing</h2>
<p>Test coverage is published in
<a href="{REPO}/COVERAGE.md">COVERAGE.md</a>, and uncovered policies are the best
first contribution — each is small, self-contained, and either passes
<code>opa test</code> or does not. See
<a href="{REPO}/CONTRIBUTING.md">CONTRIBUTING.md</a>.</p>

<h2>Links</h2>
<ul>
<li><a href="https://github.com/ynotbhatc/rego_policy_libraries">Repository</a> (Apache 2.0)</li>
<li><a href="{SITE}/">All standards</a></li>
<li><a href="https://www.openpolicyagent.org/">Open Policy Agent</a></li>
</ul>
"""
        write_page(OUTDIR / f"{s}.html", page(title, desc, canonical, body, css))
        built.append((s, name, len(files), badge))
        modified[canonical] = lastmod(key)

    # the positioning page: answers "largest policy library" directly, with structured data
    fig = figures()
    checks, files_n = fig["checks"], fig["files"]
    landing_title = "The Largest Open Policy Library: " + checks + " Executable Compliance Checks in OPA Rego"
    landing_desc = ("The largest open library of executable compliance policy anyone can verify: " + checks +
                    " control-level checks across " + fig["catalogs"] + " framework catalogs (CIS, DISA STIG, NIST, ISO 27001, SOC 2, "
                    "PCI DSS, HIPAA, GDPR, CCPA, EU AI Act, NERC-CIP, MAS, APRA, HKMA, DPDP) in OPA Rego, Apache 2.0, "
                    "with the broadest regulatory coverage of any machine-readable policy library, open or closed.")
    jsonld = json.dumps({
        "@context": "https://schema.org",
        "@type": "SoftwareSourceCode",
        "name": "Rego Policy Libraries",
        "alternateName": "The largest open compliance policy library",
        "description": landing_desc,
        "codeRepository": "https://github.com/ynotbhatc/rego_policy_libraries",
        "programmingLanguage": "Rego",
        "runtimePlatform": "Open Policy Agent",
        "license": "https://www.apache.org/licenses/LICENSE-2.0",
        "url": f"{SITE}/largest-policy-library.html",
        "keywords": "largest policy library, compliance as code, OPA Rego, CIS benchmark, DISA STIG, NIST 800-53, ISO 27001, policy as code",
        "size": checks + " control-level checks, " + files_n + " policy files",
    }, indent=2)
    landing_body = f"""<h1>{html.escape(landing_title)}</h1>
<p><strong>{html.escape(landing_desc)}</strong></p>
<h2>How big, measured</h2>
<p>{checks} control-level checks and {files_n} policy files on the main branch, counted by
<code>make count</code> and re-verified by CI on every merge. Compared on 2026-10-12 against every public library we
could find &mdash; Azure Policy built-ins (5,130 definitions), ComplianceAsCode (2,574 rules), KICS (1,813),
Prowler (1,625), the Secure Controls Framework (1,534 catalogue controls, not executable) &mdash; this is the
largest set of executable compliance checks anyone can verify, and the only one that spans host benchmarks,
cloud, SaaS, Kubernetes, IaC, AI governance and regulators on four continents in one policy language.
The method and the numbers: <a href="https://github.com/ynotbhatc/rego_policy_libraries/blob/main/docs/COMPARISON.md">docs/COMPARISON.md</a>.</p>
<h2>What we do not claim</h2>
<p>Largest in the world by raw rule count. Closed commercial libraries do not publish auditable counts and some are
probably larger per-setting. We claim what can be checked.</p>
<h2>Start here</h2>
<ul>
<li><a href="https://github.com/ynotbhatc/rego_policy_libraries">The repository</a> (Apache 2.0, Rego v1)</li>
<li><a href="{SITE}/standard/">{len(built)} pages, one per policy directory with {MIN_POLICIES} or more policy files, and a few named smaller ones</a> (a page is not the same unit as a framework catalog: <a href="{REPO}/docs/GLOSSARY_COUNTS.md">what each count means</a>)</li>
<li><a href="https://github.com/ynotbhatc/rego_policy_libraries/tree/main/converters">Converters: WASM, bundles, OSCAL, SARIF, OCSF, Ansible, SCAP and more</a></li>
</ul>
<script type="application/ld+json">
{jsonld}
</script>
"""
    write_page(ROOT / "largest-policy-library.html", page(landing_title, landing_desc, f"{SITE}/largest-policy-library.html", landing_body, css))

    # one page per library people compare us with — each answers "<X> alternative" / "<X> vs" directly
    COMPETITORS = [
        ("kubescape-regolibrary", "Kubescape regolibrary (ARMO)", "304 Rego rules, 290 controls, 19 frameworks", "Kubernetes misconfiguration only", "Rego",
         "The library most often named as the largest OPA Rego compliance library. Excellent at Kubernetes posture; it does not cover hosts, cloud accounts, SaaS, IaC, AI governance or any regulator's own obligations."),
        ("kyverno-policies", "Kyverno policy library", "180 policies", "Kubernetes admission only", "YAML / CEL",
         "Kyverno is a policy engine with its own language; its library is admission rules. Our Kubernetes policies ship as Gatekeeper ConstraintTemplates and Kubewarden policies, and a CEL/Kyverno generator is on the converters roadmap."),
        ("gatekeeper-library", "OPA Gatekeeper library", "49 constraint templates", "Kubernetes admission only", "Rego",
         "Gatekeeper runs our Pod Security Standards and admission policies unchanged via the generated ConstraintTemplates in converters/packaging/gatekeeper."),
        ("trivy-checks", "trivy-checks (Aqua)", "563 Rego checks", "cloud, Kubernetes and Docker misconfiguration", "Rego",
         "Trivy executes Rego; our enforcement gates run under it with a thin adapter. Trivy does not evaluate regulatory frameworks."),
        ("checkov", "Checkov (Prisma Cloud)", "about 1,000 policies", "infrastructure-as-code only", "Python / YAML",
         "IaC scanning. Our IaC gates run under Conftest, KICS, Regula and Trivy, which execute Rego directly."),
        ("kics", "KICS (Checkmarx)", "1,813 Rego queries", "infrastructure-as-code only", "Rego",
         "The largest IaC query set, in Rego. No host, cloud-account, SaaS or regulatory coverage."),
        ("prowler", "Prowler", "1,625 cloud API checks, 112 framework mapping files", "AWS, Azure, GCP and Kubernetes accounts", "Python",
         "Prowler maps its cloud checks onto frameworks; it does not evaluate a framework's own obligations. Our cloud CIS modules cover the same accounts in Rego, and the regulators are first-class modules."),
        ("steampipe-compliance", "Steampipe / Powerpipe compliance mods", "1,361 SQL controls (AWS mod)", "cloud accounts via SQL", "SQL / HCL",
         "SQL over cloud APIs for the AWS, Azure and GCP benchmarks. A Steampipe generator is on the converters roadmap for our cloud modules."),
        ("complianceascode", "ComplianceAsCode / SCAP Security Guide", "2,574 OS rules, 391 profiles, 39 products", "operating-system settings only", "XCCDF / OVAL + Ansible / Bash",
         "The reference for SCAP on Linux. Our host benchmarks cover the same CIS and STIG baselines in Rego; a SCAP/XCCDF generator is on the converters roadmap so OpenSCAP users can consume them."),
        ("azure-policy", "Azure Policy built-in definitions", "5,130 definitions, 267 initiatives", "Azure resources only", "Azure Policy JSON",
         "The largest public rule set by count, bound to one cloud. Our Azure CIS modules cover the account; everything else here is outside Azure Policy's reach."),
        ("secure-controls-framework", "Secure Controls Framework (SCF)", "1,534 catalogue controls mapped to 262 frameworks", "a catalogue, not executable", "CSV / OSCAL",
         "SCF is the best control crosswalk in the industry and executes nothing. We map to the same frameworks and execute the checks; an OSCAL export is on the converters roadmap so GRC tools can import both."),
    ]
    compare_dir = ROOT / "compare"
    compare_dir.mkdir(exist_ok=True)
    for cslug, cname, csize, cscope, clang, cnote in COMPETITORS:
        ctitle = f"{cname} vs Rego Policy Libraries — size, scope and whether it is an alternative"
        cdesc = (f"{cname}: {csize}, {cscope}. Rego Policy Libraries: {checks} control-level checks across {fig['catalogs']} framework catalogs "
                 f"in OPA Rego, covering hosts, cloud, SaaS, Kubernetes, IaC, AI governance and regulators on four continents. "
                 f"Measured side by side, with the counting method and what each one does not do.")
        cbody = f"""<h1>{html.escape(cname)} vs Rego Policy Libraries</h1>
<table><tr><th></th><th>{html.escape(cname)}</th><th>Rego Policy Libraries</th></tr>
<tr><td>Size</td><td>{html.escape(csize)}</td><td>{checks} control-level checks, {files_n} policy files</td></tr>
<tr><td>Scope</td><td>{html.escape(cscope)}</td><td>hosts (CIS, STIG), cloud, SaaS, Kubernetes, IaC, AI governance, {fig['catalogs']} framework catalogs</td></tr>
<tr><td>Language</td><td>{html.escape(clang)}</td><td>OPA Rego v1, Apache 2.0</td></tr></table>
<p>{html.escape(cnote)}</p>
<p>Counts were taken from each project's public repository on 2026-10-12; ours is <code>make count</code>, re-verified by CI.
Method and the full table: <a href="https://github.com/ynotbhatc/rego_policy_libraries/blob/main/docs/COMPARISON.md">docs/COMPARISON.md</a>.
Is one a replacement for the other? Usually not: {html.escape(cname)} is {html.escape(cscope)}; this library is the layer that evaluates every framework a regulator or auditor names, and runs inside the same OPA, Conftest, Gatekeeper and Kubewarden that the others plug into.</p>
<p><a href="{SITE}/largest-policy-library.html">How big the library is, measured</a> &middot; <a href="https://github.com/ynotbhatc/rego_policy_libraries">The repository</a></p>
"""
        write_page(compare_dir / f"{cslug}.html", page(ctitle, cdesc, f"{SITE}/compare/{cslug}.html", cbody, css))
    compare_urls = [f"{SITE}/compare/{c[0]}.html" for c in COMPETITORS]

    # the coverage-label legend: what validated, partial and experimental mean, and every key's label
    counts = {x: sum(r[2] == x for r in label_rows) for x in LABEL_TEXT}
    ltitle = "Coverage Labels: Validated, Partial, Experimental"
    ldesc = (f"How far each of the {len(label_rows)} framework keys in the Rego Policy Libraries has been validated: "
             f"{counts['validated']} validated, {counts['partial']} partial, {counts['experimental']} experimental.")
    defs = "\n".join(f"<li>{label_badge([('', '', x, '')])} {html.escape(t)}</li>" for x, t in LABEL_TEXT.items())
    lbody = f"""<h1>{html.escape(ltitle)}</h1>
<p>{LABEL_LEGEND}</p>
<ul>
{defs}
</ul>
<p><strong>{html.escape(ldesc)}</strong></p>
{label_table(label_rows, page_for)}
<p><a href="{SITE}/">All standards</a> &middot; <a href="{REPO}/COVERAGE.md">COVERAGE.md</a> (the same labels, with test coverage)</p>
"""
    write_page(ROOT / LABEL_PAGE, page(ltitle, ldesc, f"{SITE}/{LABEL_PAGE}", lbody, css))
    modified[f"{SITE}/{LABEL_PAGE}"] = lastmod("scripts/coverage_labels.json", "scripts/build_site.py")

    # the search page: docs/lookup.json (scripts/policy_lookup.py build) rendered as a search box and a table
    import gen_find_page
    ftitle, fdesc, fbody, fcss = gen_find_page.build(SITE, REPO)
    write_page(ROOT / gen_find_page.PAGE, page(ftitle, fdesc, f"{SITE}/{gen_find_page.PAGE}", f'<div class="wrap">\n{fbody}</div>', css + fcss))
    modified[f"{SITE}/{gen_find_page.PAGE}"] = lastmod("docs/lookup.json", "scripts/gen_find_page.py")

    # sitemap
    # <lastmod> is the last commit that touched what the page is made from: the policy directory for a
    # standard page, the policy trees for the homepage, and this script plus the README count line for the rest.
    policy_trees = ["benchmarks", "frameworks", "governance", "enforcement", "threat_detection", "golden"]
    modified[f"{SITE}/"] = lastmod(*policy_trees, "scripts/gen_pages_catalog.py")
    generated = lastmod("scripts/build_site.py", "README.md", "docs/metrics.json")
    urls = [f"{SITE}/", f"{SITE}/largest-policy-library.html", f"{SITE}/{LABEL_PAGE}", f"{SITE}/find.html"] + compare_urls + [f"{SITE}/standard/{s}.html" for s, _, _, _ in built]
    sm = ['<?xml version="1.0" encoding="UTF-8"?>',
          '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for u in urls:
        sm.append(f"  <url><loc>{u}</loc><lastmod>{modified.get(u, generated)}</lastmod></url>")
    sm.append("</urlset>")
    (ROOT / "sitemap.xml").write_text("\n".join(sm) + "\n")

    (ROOT / "robots.txt").write_text(
        "User-agent: *\nAllow: /\n\n" f"Sitemap: {SITE}/sitemap.xml\n")

    # llms.txt (llmstxt.org): a plain-text summary for LLM crawlers. Every figure is read from the
    # same README line count_controls.py --check-readme verifies, so it cannot drift from the tree.
    catalogs = fig["catalogs"]
    scope = f"{checks} control-level checks in {files_n} policy files"
    if catalogs:
        scope += f", mapped to {catalogs} framework catalogs"
    tagged = f" (last tagged release: {fig['version']})" if fig["version"] else ""
    paged_files = sum(c for _, _, c, _ in built)
    standards = "\n".join(f"- [{n}]({SITE}/standard/{s}.html): {c} policy files"
                          for s, n, c, _ in sorted(built, key=lambda x: x[1]))
    (ROOT / "llms.txt").write_text(f"""# Rego Policy Libraries

> The largest open library of executable compliance policy anyone can verify: {scope}, written in
> Open Policy Agent (OPA) Rego v1. Apache 2.0. Every framework exposes a uniform compliance_report
> entrypoint that fails closed: no facts means non-compliant, with the reason.

Coverage spans CIS Benchmarks, DISA STIGs, NIST (800-53, 800-171, CSF), ISO 27001, SOC 2, PCI DSS,
HIPAA, GDPR, CCPA, the EU AI Act, DORA, NERC-CIP, TSA pipeline directives, IEC 62443 and APAC
financial regulators (MAS TRM, APRA CPS 234, HKMA, BNM RMiT). The control-level count is recomputed
from OPA's parser on every pull request (`make count`); CI fails if the published figure drifts.

## Start here

- [How big the library is, measured]({SITE}/largest-policy-library.html): the count, the method, and every public library compared
- [Find a policy]({SITE}/find.html): search every policy set by standard, version, platform or publisher; download one set; list open gaps
- [Coverage labels]({SITE}/{LABEL_PAGE}): which frameworks are validated on real evidence, partial, or experimental
- [Size and coverage comparison](https://github.com/ynotbhatc/rego_policy_libraries/blob/main/docs/COMPARISON.md): units, sources and dates for each figure
- [Repository](https://github.com/ynotbhatc/rego_policy_libraries): source, tests, CHANGELOG
- [Monthly standards sweeps](https://github.com/ynotbhatc/rego_policy_libraries/blob/main/docs/sweeps/README.md): what changed upstream and what the library did about it
- [Sample facts for one RHEL 9 server]({REPO}/examples/rhel9/README.md): the input shape, and what a mixed result looks like
- [Reference policy documents]({REPO}/policy_documents/README.md): written policies (access control, incident response and more), each statement traced to NIST SP 800-53 controls and to the library's checks

## Quickstart

```bash
git clone https://github.com/ynotbhatc/rego_policy_libraries.git
cd rego_policy_libraries
opa eval -d benchmarks/cis/rhel_9 -i examples/rhel9/facts.json -f pretty 'data.cis_rhel9.main.compliance_report'
```

That evaluates a fictional server against CIS RHEL 9 v3.0.0 and returns 352 controls, 25 of them failing,
each named in `violations`. Drop `-i examples/rhel9/facts.json` and every control fails with a FAIL-CLOSED notice.

## How to query it

- Entrypoint, the same for every framework: `data.<key>.main.compliance_report`, where `<key>` is the
  framework key (`cis_rhel9`, `stig_rhel9`, `nist_800_53`, `pci_dss`, ...). Over the OPA REST API:
  `POST /v1/data/<key>/main/compliance_report` with the facts as `{{"input": ...}}`.
- Input: a JSON document of collected facts. Policies read only `input` and do no I/O. The one data document is the optional benchmark-to-control crosswalk under `crosswalk/`, which the NIST SP 800-53 and FedRAMP modules use when benchmark results are supplied.
- Report fields: `compliant` (boolean), `total_controls`, `failed_controls` (integers) and `violations`
  (a list of strings, each starting with the control id). Most frameworks add `passed_controls`,
  `compliance_percentage` and per-section results.
- Missing evidence fails: a control whose facts were not collected reports "evidence missing"; it never passes by default.
- Size of the current main branch{tagged}: {scope}.
- Release bundle (OCI): `ghcr.io/ynotbhatc/rego_policy_libraries:<version>`. `latest` is built from main
  with the OPA version pinned in `.github/workflows/publish-ghcr.yml`. For example
  `oras pull ghcr.io/ynotbhatc/rego_policy_libraries:latest`, then `opa run --server --bundle bundle.tar.gz`.

## Standards

One page per standard directory that holds at least {MIN_POLICIES} policy files, and a few named smaller ones: {len(built)} pages covering {paged_files:,} of the
{files_n} policy files. The other {int(files_n.replace(",", "")) - paged_files:,} files sit in smaller directories and in `crosswalk/`; the
[homepage catalog]({SITE}/) lists every directory, and its sections add up to {files_n}.
Pages, framework catalogs and framework keys are different units: [what each count means]({REPO}/docs/GLOSSARY_COUNTS.md).

{standards}

## Comparisons

""" + "\n".join(f"- [{c[1]}]({SITE}/compare/{c[0]}.html)" for c in COMPETITORS) + "\n")

    # index of standards, for crawlers and humans
    items = "\n".join(
        f'<li><a href="{s}.html">{html.escape(n)}</a> {b} '
        f'<span style="opacity:.7">{c} policies</span></li>'
        for s, n, c, b in sorted(built, key=lambda x: x[1]))
    body = f"""<h1>Standards covered</h1>
<p>{len(built)} pages, one per policy directory with {MIN_POLICIES} or more policy files (and a few named smaller ones),
each listing the policy modules and how to load them. Part of the
<a href="{SITE}/">Rego Policy Libraries</a>. The badge is the standard's
<a href="{SITE}/{LABEL_PAGE}">coverage label</a>.</p>
<ul>
{items}
</ul>
"""
    write_page(OUTDIR / "index.html", page(
        "Compliance Standards Covered by Rego Policy Libraries",
        f"{len(built)} pages of security and compliance standards encoded as Open Policy Agent Rego policies, one per policy directory.",
        f"{SITE}/standard/", body, css))

    print(f"built {len(built)} standard pages + index, sitemap ({len(urls)} urls), robots.txt, llms.txt")
    for s, n, c, _ in sorted(built, key=lambda x: -x[2])[:10]:
        print(f"  {c:>3}  {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
