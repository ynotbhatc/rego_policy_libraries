"""What Juniper's YANG models say about the paths the Juniper STIG modules read.

    python3 tools/stig_generators/juniper_yang.py <dir with junos/, junos-ex/ and junos-es/ holding the conf *.yang files>

Writes scripts/tests/juniper_yang_kinds.txt, the extracted table scripts/tests/test_juniper_shapes.py compares with
_read_shapes: one line per model and path with its node kind. The models are not kept here: they are
https://github.com/Juniper/yang, release 23.1/23.1R1 (Apache License 2.0). Run it again when a module reads a new path.

Kinds: container; list:<key>; values (leaf-list); empty; enum; number (an integer type, alone or in a union); text. A
path with "*" (any key) has the kinds of every child, joined with "|". A path that no model has is not listed; the test holds
the reason why a rule reads it. Paths under routing-instances/instance/0 are listed only where they differ from the top.
"""
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
OUT = os.path.join(HERE, "..", "..", "scripts", "tests", "juniper_yang_kinds.txt")
RI = "routing-instances/instance/0/"
MODELS = {"junos": ("juniper_router_ndm", "juniper_router_rtr"),
          "junos-ex": ("juniper_ex_switches_l2s", "juniper_ex_switches_ndm", "juniper_ex_switches_rtr"),
          "junos-es": ("juniper_srx_sg_ndm", "juniper_srx_sg_alg", "juniper_srx_sg_vpn", "juniper_srx_sg_idps")}
TOKEN = re.compile(r'\s+|//[^\n]*|/\*.*?\*/|"((?:[^"\\]|\\.)*)"|\'([^\']*)\'|([{};])|([^\s{};"\']+)', re.S)


def parse(text):
    """a YANG file as nested (keyword, argument, children)"""
    stack, words = [("root", "", [])], []
    for m in TOKEN.finditer(text):
        dq, sq, mark, word = m.groups()
        if mark is None:
            words += [w for w in (dq, sq, word) if w is not None]
            continue
        if mark != "}" and words:
            node = (words[0], " ".join(w for w in words[1:] if w != "+"), [])
            stack[-1][2].append(node)
            if mark == "{":
                stack.append(node)
        if mark == "}":
            stack.pop()
        words = []
    return stack[0]


class Model:
    def __init__(self, folder):
        self.groupings, self.tops = {}, []
        files = glob.glob(os.path.join(folder, "**", "*.yang"), recursive=True)
        if not files:
            raise SystemExit(f"no YANG files under {folder}")
        for path in sorted(files):
            with open(path) as f:
                tree = parse(f.read())
            self.collect(tree)
            self.find_tops(tree)

    def collect(self, node):
        for c in node[2]:
            if c[0] == "grouping":
                self.groupings.setdefault(c[1], c)
            if c[0] != "leaf":
                self.collect(c)

    def find_tops(self, node):
        for c in node[2]:
            if c[0] in ("container", "augment") and c[1].split(":")[-1] == "configuration":
                self.tops.append(c)
            elif c[0] in ("module", "submodule"):
                self.find_tops(c)

    def children(self, node, depth=0):
        for c in node[2]:
            if c[0] == "uses" and depth < 30:
                g = self.groupings.get(c[1].split(":")[-1])
                if g:
                    yield from self.children(g, depth + 1)
            elif c[0] in ("choice", "case"):
                yield from self.children(c, depth)
            elif c[0] in ("container", "list", "leaf", "leaf-list"):
                yield c

    def nodes(self, steps):
        level = self.tops
        for step in steps:
            if step == "0":
                continue
            if step.startswith("*"):
                level = [c for n in level for c in self.children(n)
                         if c[1] not in step.split("!")[1:] and not c[1].startswith("apply-")]
            else:
                level = [c for n in level for c in self.children(n) if c[1] == step]
        return level


def types(node):
    out = set()
    for c in node[2]:
        if c[0] == "type":
            out |= types(c) if c[1] == "union" else {c[1].split(":")[-1]}
    return out


def kind(node):
    if node[0] == "leaf":
        t = types(node)
        if t == {"empty"}:
            return "empty"
        if t == {"enumeration"}:
            return "enum"
        return "number" if any(re.fullmatch(r"u?int\d+", x) for x in t) else "text"
    if node[0] == "list":
        return "list:" + ",".join(k for c in node[2] if c[0] == "key" for k in c[1].split())
    return {"leaf-list": "values"}.get(node[0], node[0])


def read_paths(key):
    import gen_juniper_shapes as shapes
    with open(os.path.join(HERE, "..", "..", "benchmarks", "stig", key, "core.rego")) as f:
        return ["/".join(str(s) for s in p) for p in shapes.derive(f.read())]


def main(root):
    found = {}                                           # (kind, path) -> models
    for name, keys in MODELS.items():
        model = Model(os.path.join(root, name))
        table = {p: "|".join(sorted({kind(n) for n in model.nodes(p.split("/"))}))
                 for p in sorted({p for k in keys for p in read_paths(k) if not p.endswith("/0")})}
        for path, k in table.items():
            if k and not (path.startswith(RI) and table.get(path[len(RI):]) == k):
                found.setdefault((path, k), []).append(name)
    with open(OUT, "w") as f:
        f.write("# Node kinds of the paths the Juniper STIG modules read, extracted by tools/stig_generators/juniper_yang.py from\n"
                "# https://github.com/Juniper/yang 23.1/23.1R1 (junos, junos-ex, junos-es; Apache License 2.0).\n"
                "# <models> <kind> <path>; a path that is in no model is not listed.\n"
                + "".join(f"{','.join(m)} {k} {p}\n" for (p, k), m in sorted(found.items())))
    print(len(found), "paths")


if __name__ == "__main__":
    main(sys.argv[1])
