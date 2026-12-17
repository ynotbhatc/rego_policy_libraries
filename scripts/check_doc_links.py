#!/usr/bin/env python3
"""Fail when a relative link in a tracked Markdown file points at a path that does not exist.

    python3 scripts/check_doc_links.py            # check, exit 1 on a broken link
    python3 scripts/check_doc_links.py --list     # print every broken link, exit 0

Checked: inline links and images `[text](target)` and reference definitions `[id]: target` in every tracked
`*.md` file. A target is resolved against the file that holds it (or the repository root when it starts
with `/`); the part after `#` and any `?query` is dropped, and a `#heading` inside the same file is checked
against that file's headings. Not checked: `http(s):`, `mailto:` and other schemes (no network in CI), and
anything inside a fenced code block or inline code.
"""
import re
import subprocess
import sys
import unicodedata
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
# a link title may be in double quotes, single quotes or parentheses
INLINE = re.compile(r"!?\[(?:[^\]\[]|\[[^\]]*\])*\]\(\s*<?([^)\s>]+)>?(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?\s*\)")
# a reference definition; `[^1]: text` is a footnote, not a link target
REFDEF = re.compile(r"^\s{0,3}\[(?!\^)[^\]]+\]:\s*<?(\S+?)>?(?:\s|$)")
FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")
# an inline code span opens and closes with backtick runs of the same length (`a`, ``a ` b``)
CODE = re.compile(r"(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.*?)\s*#*\s*$")


def slug(text):
    """GitHub's heading anchor: lower case, punctuation dropped, spaces to hyphens."""
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    # emphasis markers go, literal underscores stay: `compliance_report` and snake_case words keep theirs
    text = re.sub(r"(?<![A-Za-z0-9])_+([^_]+?)_+(?![A-Za-z0-9])", r"\1", text)
    text = re.sub(r"[`*]", "", text).strip().lower()
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch in "-_ " or cat[0] in "LN":
            out.append("-" if ch == " " else ch)
    return "".join(out)


def anchors(lines):
    seen, result = {}, set()
    for line in lines:
        m = HEADING.match(line)
        if not m:
            continue
        s = slug(m.group(1))
        n = seen.get(s, 0)
        seen[s] = n + 1
        result.add(s if n == 0 else f"{s}-{n}")
    return result


def prose_lines(text, keep_code=False):
    """(line number, line) outside fenced code blocks; inline code removed unless keep_code."""
    fence = None  # (delimiter character, run length) of the fence that is open
    for i, line in enumerate(text.splitlines(), 1):
        m = FENCE.match(line)
        if fence is None:
            if m:
                fence = (m.group(1)[0], len(m.group(1)))
                continue
            yield i, (line if keep_code else CODE.sub("", line))
        elif m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1] and not m.group(2).strip():
            # a fence closes with the same character, at least as long as the opening run, and no info string
            fence = None


def main():
    files = subprocess.run(["git", "ls-files", "-z", "*.md"], cwd=ROOT, capture_output=True, check=True).stdout
    broken, checked = [], 0
    for rel in sorted(f for f in files.decode().split("\0") if f):
        path = ROOT / rel
        text = path.read_text(encoding="utf-8", errors="replace")
        own = None
        for lineno, line in prose_lines(text):
            targets = [m.group(1) for m in INLINE.finditer(line)]
            m = REFDEF.match(line)
            if m:
                targets.append(m.group(1))
            for target in targets:
                if SCHEME.match(target) or target.startswith("//"):
                    continue
                checked += 1
                file_part, _, frag = target.partition("#")
                file_part = unquote(file_part.split("?")[0])
                if not file_part:
                    if own is None:
                        own = anchors(l for _, l in prose_lines(text, keep_code=True))
                    if frag and unquote(frag).lower() not in own:
                        broken.append(f"{rel}:{lineno}: no heading #{frag} in this file")
                    continue
                dest = (ROOT / file_part.lstrip("/")) if file_part.startswith("/") else (path.parent / file_part)
                if not dest.exists():
                    broken.append(f"{rel}:{lineno}: {target} does not exist")
    for b in broken:
        print(b)
    print(f"doc links: {checked} relative links checked, {len(broken)} broken")
    return 0 if (not broken or "--list" in sys.argv) else 1


if __name__ == "__main__":
    sys.exit(main())
