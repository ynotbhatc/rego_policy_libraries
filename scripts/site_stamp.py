"""The "Last updated" stamp of the published site (used by build_site.py and gen_pages_catalog.py).

GitHub Pages serves the committed files and CI rebuilds them and fails on any difference, so the stamp cannot be
"today" on every run. The rule: a page whose content is the same as the committed one keeps its date; a page whose
content changed gets the date of the build that changed it. Nothing types the date by hand.
"""
import datetime
import pathlib
import re

STAMP = re.compile(r'<p class="updated"[^>]*>Last updated: (\d{4}-\d{2}-\d{2})</p>\n')


def stamped(new, old, today):
    """`new` with the stamp before </body>, dated as in `old` when nothing but the date would differ."""
    def with_date(day):
        line = f'<p class="updated" style="text-align:center;opacity:.7;font-size:.85em">Last updated: {day}</p>\n'
        head, sep, tail = new.rpartition("</body>")
        if not sep:
            raise ValueError("page has no </body>: cannot stamp it")
        return head + line + sep + tail

    m = STAMP.search(old or "")
    if m and with_date(m.group(1)) == old:
        return old
    return with_date(today)


def write_page(path, text):
    path = pathlib.Path(path)
    old = path.read_text(encoding="utf-8") if path.exists() else None
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    path.write_text(stamped(text, old, today), encoding="utf-8")
