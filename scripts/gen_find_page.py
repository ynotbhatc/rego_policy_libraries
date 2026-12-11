#!/usr/bin/env python3
"""The search page of the published site (find.html), built from docs/lookup.json.

Called by scripts/build_site.py, which supplies the shared CSS and page shell. The page carries the index inline,
so it works from a file or offline and fetches nothing. Search follows scripts/policy_lookup.py: every word must
match; a word of one or two characters (a version digit) must be a whole token, a longer one may be part of one.
"""
from __future__ import annotations

import html
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = "find.html"
GAP_LABEL = {
    "version-not-stated": "version of the standard not stated",
    "no-main-entrypoint": "no <key>.main entrypoint",
    "evidence-incomplete": "evidence or collector incomplete",
    "not-run-on-real-evidence": "not yet run on real evidence",
    "no-sample": "no worked sample input",
}

CSS = """
.find-bar{display:flex;flex-wrap:wrap;gap:.5rem;margin:1rem 0}
.find-bar input[type=search]{flex:1 1 20rem;padding:12px 14px;font-size:1.05em;border:1.5px solid var(--line);border-radius:9px;background:var(--page);color:var(--ink)}
.find-bar select{padding:.6rem;border:1.5px solid var(--line);border-radius:9px;background:var(--page);color:var(--ink)}
.find-count{margin:.25rem 0 1rem;color:var(--muted)}
.wrap a{color:var(--accent)}
table.find{width:100%;border-collapse:collapse;font-size:.95rem}
table.find th,table.find td{text-align:left;padding:.5rem .6rem;border-bottom:1px solid var(--line);vertical-align:top}
table.find th{background:var(--card);color:var(--ink);position:sticky;top:0}
table.find tr.row{cursor:pointer}
table.find tr.row:hover,table.find tr.detail td{background:var(--card)}
table.find small{color:var(--muted)}
table.find code{font-size:.85rem;word-break:break-all}
.cmd{display:flex;gap:.5rem;align-items:flex-start;margin:.3rem 0}
.cmd code{flex:1;background:var(--page);border:1px solid var(--line);padding:.4rem .5rem;border-radius:4px}
.cmd button{padding:.3rem .6rem;border:1px solid var(--line);border-radius:4px;background:var(--page);color:var(--ink);cursor:pointer}
.gap{display:inline-block;margin:.1rem .3rem .1rem 0;padding:.05rem .5rem;border-radius:10px;border:1px solid var(--line);font-size:.8rem}
.find-empty{display:none;padding:1rem;background:var(--card);border-radius:6px}
"""

JS = r"""
(function () {
  var DATA = JSON.parse(document.getElementById('lookup-data').textContent);
  var REPO = DATA.repo, GAPS = DATA.gaps, rows = DATA.rows;
  var q = document.getElementById('fq'), lab = document.getElementById('flabel'), pub = document.getElementById('fpub'),
      gap = document.getElementById('fgap'), body = document.getElementById('fbody'), count = document.getElementById('fcount'),
      empty = document.getElementById('fempty');
  function esc(s) { return String(s).replace(/[&<>"]/g, function (c) { return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;'}[c]; }); }
  rows.forEach(function (r) {
    r.toks = (r.k + ' ' + r.t + ' ' + r.d.join(' ') + ' ' + r.dirs + ' ' + r.s + ' ' + r.vs + ' ' + r.p).toLowerCase().match(/[a-z0-9]+/g) || [];
  });
  var pubs = {};
  rows.forEach(function (r) { pubs[r.p] = 1; });
  Object.keys(pubs).sort(function (a, b) { return a.toLowerCase() < b.toLowerCase() ? -1 : 1; }).forEach(function (p) {
    var o = document.createElement('option'); o.value = p; o.textContent = p; pub.appendChild(o);
  });
  Object.keys(GAPS).forEach(function (g) {
    var o = document.createElement('option'); o.value = g; o.textContent = GAPS[g]; gap.appendChild(o);
  });
  function hit(word, toks) {
    if (word.length < 3) { return toks.indexOf(word) !== -1; }
    for (var i = 0; i < toks.length; i++) { if (toks[i].indexOf(word) !== -1) { return true; } }
    return false;
  }
  function cmd(text) {
    return '<div class="cmd"><code>' + esc(text) + '</code><button type="button" data-copy="' + esc(text) + '">Copy</button></div>';
  }
  function detail(r) {
    var h = '<p><strong>Entrypoint' + (r.e.length === 1 ? '' : 's') + ':</strong> ' +
      (r.e.length ? r.e.map(function (e) { return '<code>' + esc(e) + '</code>'; }).join('<br>') : 'none named <code>&lt;key&gt;.main</code>') + '</p>';
    h += '<p><strong>Download only this set</strong> (one file, Python 3.9 or later; the set carries everything it reads):</p>';
    h += cmd('curl -fsSLO https://raw.githubusercontent.com/' + REPO + '/main/scripts/policy_lookup.py');
    h += cmd('python3 policy_lookup.py get ' + r.k + ' --ref main --out ./policies');
    if (r.e.length) { h += '<p><strong>Evaluate:</strong></p>' + cmd("opa eval -d ./policies --ignore tests -i facts.json -f pretty '" + r.e[0] + "'"); }
    h += '<p><strong>Files:</strong> ' + r.paths.map(function (p) {
      return '<a href="https://github.com/' + REPO + '/tree/main/' + esc(p) + '"><code>' + esc(p) + '</code></a>';
    }).join(', ') + (r.x ? ' &middot; <a href="https://github.com/' + REPO + '/tree/main/' + esc(r.x) + '">worked sample</a>' : '') + '</p>';
    if (r.g.length) { h += '<p><strong>Open gaps:</strong> ' + r.g.map(function (g) { return '<span class="gap">' + esc(GAPS[g]) + '</span>'; }).join('') + '</p>'; }
    return h;
  }
  function render() {
    var words = (q.value.toLowerCase().match(/[a-z0-9]+/g) || []), shown = 0, out = [];
    rows.forEach(function (r, i) {
      if (lab.value && r.l !== lab.value) { return; }
      if (pub.value && r.p !== pub.value) { return; }
      if (gap.value && r.g.indexOf(gap.value) === -1) { return; }
      for (var w = 0; w < words.length; w++) { if (!hit(words[w], r.toks)) { return; } }
      shown++;
      out.push('<tr class="row" data-i="' + i + '"><td>' + esc(r.s).replace(/; /g, '<br>') + (r.t ? '<br><small>' + esc(r.t) + '</small>' : '') + '</td><td>' + esc(r.v || '—') + '</td><td>' + esc(r.p) +
        '</td><td><code>' + esc(r.k) + '</code></td><td>' + (r.l ? '<span class="lbl lbl-' + esc(r.l) + '">' + esc(r.l) + '</span>' : '—') + '</td></tr>');
    });
    body.innerHTML = out.join('');
    count.textContent = shown + ' of ' + rows.length + ' policy sets' + (shown ? '. Select a row for its entrypoint and download command.' : '');
    empty.style.display = shown ? 'none' : 'block';
    var p = new URLSearchParams();
    if (q.value.trim()) { p.set('q', q.value.trim()); }
    if (lab.value) { p.set('label', lab.value); }
    if (pub.value) { p.set('publisher', pub.value); }
    if (gap.value) { p.set('gap', gap.value); }
    var s = p.toString();
    history.replaceState(null, '', s ? '?' + s : location.pathname);
  }
  body.addEventListener('click', function (ev) {
    var b = ev.target.closest('button[data-copy]');
    if (b) {
      if (navigator.clipboard) { navigator.clipboard.writeText(b.getAttribute('data-copy')); b.textContent = 'Copied'; }
      return;
    }
    if (ev.target.closest('a') || ev.target.closest('tr.detail')) { return; }
    var tr = ev.target.closest('tr.row');
    if (!tr) { return; }
    var next = tr.nextElementSibling;
    if (next && next.className === 'detail') { next.remove(); return; }
    var d = document.createElement('tr');
    d.className = 'detail';
    d.innerHTML = '<td colspan="5">' + detail(rows[+tr.getAttribute('data-i')]) + '</td>';
    tr.after(d);
  });
  var init = new URLSearchParams(location.search);
  q.value = init.get('q') || '';
  lab.value = init.get('label') || '';
  pub.value = init.get('publisher') || '';
  gap.value = init.get('gap') || '';
  [q, lab, pub, gap].forEach(function (el) { el.addEventListener('input', render); });
  render();
  // find.html?key=<key> opens that set's detail: a link to one policy set
  var key = init.get('key');
  if (key) {
    rows.forEach(function (r, i) {
      var tr = r.k === key && body.querySelector('tr.row[data-i="' + i + '"]');
      if (tr) { tr.click(); tr.scrollIntoView(); }
    });
  }
})();
"""


def data(doc: dict) -> dict:
    rows = []
    for r in doc["rows"]:
        stds = r["standards"]
        internal = r["internal"] or not stds
        gaps = list(r["gaps"]) + ([] if internal or r["example"] else ["no-sample"])
        rows.append({
            "k": r["key"], "t": r.get("title", ""),
            "s": "AAC policy (no upstream standard)" if internal else "; ".join(
                s["standard"] + (f" ({s['version']})" if len(stds) > 1 else "") for s in stds),
            "v": "" if internal else (stds[0]["version"] if len(stds) == 1 else f"{len(stds)} documents"),
            "vs": "" if internal else " ".join(s["version"] for s in stds),
            "p": "AAC" if internal else " + ".join(dict.fromkeys(s["publisher"] for s in stds)),
            "d": r["domains"], "dirs": " ".join(r["directories"]), "l": r["label"] or "", "e": r["entrypoints"],
            "paths": r["paths"], "x": r["example"] or "", "g": gaps,
        })
    rows.sort(key=lambda x: (x["s"].lower(), x["k"]))
    return {"repo": doc["repository"], "version": doc["library_version"], "gaps": GAP_LABEL, "rows": rows}


def build(site: str, repo_url: str) -> tuple[str, str, str, str]:
    """(title, description, body, extra css) for find.html."""
    doc = json.loads((ROOT / "docs" / "lookup.json").read_text())
    d = data(doc)
    n = len(d["rows"])
    title = "Find a Rego Policy by Standard or Version"
    desc = (f"Search the {n} policy sets of the Rego Policy Libraries by standard, version, platform or publisher, "
            "download one set on its own, and see which gaps are open.")
    blob = json.dumps(d, separators=(",", ":")).replace("</", "<\\/")
    body = f"""<h1>{html.escape(title)}</h1>
<p>{n} policy sets at library version {html.escape(str(d["version"]))}. Type a standard, a version, a platform or a publisher; every word must match. Select a result for its entrypoint and the command that downloads only that set.</p>
<div class="find-bar">
  <input id="fq" type="search" placeholder="e.g. rhel 9, stig V2R10, pci, kubernetes, iso 27001" autocomplete="off" autofocus aria-label="Search policy sets">
  <select id="fpub" aria-label="Publisher"><option value="">Any publisher</option></select>
  <select id="flabel" aria-label="Coverage label"><option value="">Any label</option><option>validated</option><option>partial</option><option>experimental</option></select>
  <select id="fgap" aria-label="Open gap"><option value="">Any state</option></select>
</div>
<p class="find-count" id="fcount"></p>
<div class="find-empty" id="fempty">Nothing in the library matches. The ranked backlog of standards not yet covered is the <a href="{repo_url}/docs/FRAMEWORK_ROADMAP.md">roadmap</a>; ask for one with a <a href="https://github.com/{html.escape(d["repo"])}/issues/new?template=framework_request.yml">framework request</a>.</div>
<table class="find">
<thead><tr><th>Standard</th><th>Version</th><th>Publisher</th><th>Key</th><th><a href="{site}/coverage-labels.html">Label</a></th></tr></thead>
<tbody id="fbody"></tbody>
</table>
<noscript><p>This search needs JavaScript. The same index is a plain page: <a href="{repo_url}/docs/LOOKUP.md">docs/LOOKUP.md</a>.</p></noscript>
<p>Use the last menu to list the open gaps: sets not yet run on real evidence, with incomplete evidence, with no worked sample, with no stated version or with no <code>&lt;key&gt;.main</code> entrypoint. The same search runs from a terminal with <a href="{repo_url}/scripts/policy_lookup.py"><code>scripts/policy_lookup.py</code></a>.</p>
<p><a href="{site}/">All standards</a> &middot; <a href="{repo_url}/docs/LOOKUP.md">the index as a page</a> &middot; <a href="https://github.com/{html.escape(d["repo"])}/releases">whole-library downloads</a></p>
<script type="application/json" id="lookup-data">{blob}</script>
<script>{JS}</script>
"""
    return title, desc, body, CSS
