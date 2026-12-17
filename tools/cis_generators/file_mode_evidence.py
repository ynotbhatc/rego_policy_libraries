"""File-mode evidence for the CIS Linux generators (gen_rhel_9.py, gen_ubuntu_26_04.py, gen_suse_16.py and the
generators built on them).

A file mode is read from a string of octal digits only ("0644", "644", "600"); see octal() / mode_readable() in each
generator's HELPERS. A mode that was sent as anything else (a JSON number, a boolean, a list, text that is not octal
digits) cannot be read: the control does not pass, and instead of the plain "not met" finding it reports

    <id>: evidence invalid — <fact> cannot be read as a file mode (got <type> <value>): send a string of octal
    digits such as "0644"; a JSON number is not read as octal

evidence(rid, k, passes, helper_text) writes the x_<id> rules that produce those findings. Nothing is declared per
control: the mode facts of a control are found in its own pass rule, by following every mode_within(...) call and
every helper rule that reaches one back to the input path or the list the value comes from. A call that cannot be
followed aborts the run, so a control cannot read a file mode without also getting the finding.
"""
import json
import re

TAIL = ('cannot be read as a file mode (got %s %s): send a string of octal digits such as \\"0644\\"; '
        "a JSON number is not read as octal")
HEAD = re.compile(r"^([a-z_][A-Za-z0-9_]*)(\(([^)]*)\))?")
IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
SKIP = ("default ", "import ", "package ")


def rule_blocks(text):
    """[(name, [params] or None, text)] for every rule of a Rego text; a rule starts at column 0."""
    out, cur = [], None
    for line in text.split("\n"):
        if line.startswith("#"):  # a comment may name a helper without calling it
            continue
        m = HEAD.match(line)
        if m and not line.startswith(SKIP):
            params = None if m.group(2) is None else [p.strip() for p in m.group(3).split(",")]
            cur = [m.group(1), params, ""]
            out.append(cur)
        if cur is not None:
            cur[2] += line + "\n"
    return [tuple(b) for b in out]


def call_args(text, start):
    """the arguments of the call whose '(' is at text[start], split at top-level commas"""
    args, depth, cur, quote, i = [], 0, "", None, start + 1
    while i < len(text):
        c = text[i]
        if quote:
            cur += c
            if c == "\\" and quote == '"':
                cur += text[i + 1]
                i += 1
            elif c == quote:
                quote = None
        elif c in '"`':
            quote = c
            cur += c
        elif c in "([{":
            depth += 1
            cur += c
        elif c in ")]}":
            if depth == 0:
                return args + [cur.strip()]
            depth -= 1
            cur += c
        elif c == "," and depth == 0:
            args.append(cur.strip())
            cur = ""
        else:
            cur += c
        i += 1
    raise SystemExit(f"file_mode_evidence: unbalanced call in {text[start - 30:start + 60]!r}")


def calls(text, name):
    """(arguments, position) of every call of `name` in text"""
    return [(call_args(text, m.end() - 1), m.start())
            for m in re.finditer(r"(?<![A-Za-z0-9_.])%s\(" % re.escape(name), text)]


def accessor(base, key):
    """base[key] written as base.key when key is a plain quoted name"""
    try:
        name = json.loads(key)
    except ValueError:
        name = None
    return f"{base}.{name}" if isinstance(name, str) and re.fullmatch(IDENT, name) else f"{base}[{key}]"


def mode_exprs(text, table):
    """(expression, position) of everything in text whose value is read as a file mode, in order of use"""
    out = [(a[0], pos) for a, pos in calls(text, "mode_within")]
    for name, entries in table.items():
        for a, pos in calls(text, name):
            for i, how, arg in entries:
                out.append((a[i] + arg if how == "attr" else accessor(a[i], a[arg]), pos))
    return sorted(out, key=lambda x: x[1])


def helper_table(text):
    """helper rule -> [(parameter index, "attr", ".mode") | (parameter index, "key", index of the key parameter)]:
    the ways a helper reads a file mode out of its arguments. A helper that reads one from anything but its own
    parameters is not followed (the run aborts when a control calls it)."""
    blocks = [b for b in rule_blocks(text) if b[0] != "mode_within"]
    table, unfollowed, changed = {}, set(), True
    while changed:
        changed = False
        for name, params, body in blocks:
            inner = body.split("\n", 1)[1] if "\n" in body else ""
            head = body.split("\n", 1)[0]
            for src in ([head[head.find(" if ") :]] if " if " in head else []) + [inner]:
                for e, _ in mode_exprs(src, table):
                    root = re.match(IDENT, e).group(0)
                    if params is None or root not in params:
                        if name not in unfollowed:
                            unfollowed.add(name)
                            changed = True
                        continue
                    rest = e[len(root):]
                    key = re.fullmatch(r"\[(%s)\]" % IDENT, rest)
                    ent = ((params.index(root), "key", params.index(key.group(1))) if key and key.group(1) in params
                           else (params.index(root), "attr", rest))
                    if ent not in table.setdefault(name, []):
                        table[name].append(ent)
                        changed = True
    return table, unfollowed


def binding(var, text, upto):
    """the list `var` ranges over where it is used at text[upto]: the nearest `every var in LIST {` or
    `some var in LIST` before it"""
    found = None
    for m in re.finditer(r"\b(every|some)\s+%s\s+in\s+" % re.escape(var), text[:upto]):
        if text[:m.start()].rstrip().endswith("|"):  # the generator of a comprehension, not a binding of the body
            continue
        rest = text[m.end():]
        end = rest.find(" {") if m.group(1) == "every" else len(rest.split("\n", 1)[0])
        if end > 0:
            found = rest[:end].strip()
    return found


def label(expr, lst, field):
    """the name of a fact in a finding: its input path; for a list, the list's path with [] for the item"""
    if lst is None:
        return expr[len("input."):]
    var, rest = re.match(r"(%s)(.*)" % IDENT, expr).groups()
    if re.fullmatch(r"input(\.%s)+" % IDENT, lst):
        return f"{lst[len('input.'):]}[]{rest}"
    m = re.search(r'object\.get\(input, (\[[^\]]*\]), \[\]\); %s\.file == ("[^"]*")\]' % var, lst)
    if m:  # one named entry of a list (critical_files.analysis)
        return f"{'.'.join(json.loads(m.group(1)))}[{json.loads(m.group(2))}]{rest}"
    m = re.search(r"object\.get\(input, (\[[^\]]*\]), \[\]\)", lst)
    if m:
        return f"{'.'.join(json.loads(m.group(1)))}[]{rest}"
    raise SystemExit(f"file_mode_evidence: no name for the list {lst!r} (field {field})")


def facts(rid, passes, helper_text, field):
    """[(expression, list or None)] in order of first use, for every file mode the pass rule of rid reads"""
    table, unfollowed = helper_table(helper_text)
    out = []
    for alt in passes:
        text = "\n".join(alt)
        hit = sorted(n for n in unfollowed if re.search(r"(?<![A-Za-z0-9_.])%s\b" % re.escape(n), text))
        if hit:
            raise SystemExit(f"file_mode_evidence: {rid} calls {hit}, which reads a file mode this generator cannot "
                             "follow to an input path")
        for e, pos in mode_exprs(text, table):
            root = re.match(IDENT, e).group(0)
            lst = None
            if root != "input":
                lst = binding(root, text, pos)
                if lst is None:
                    raise SystemExit(f"file_mode_evidence: {rid} reads the file mode {e}, and {root} is not bound by "
                                     "`every ... in` or `some ... in` in the same pass alternative")
            elif not re.fullmatch(r"input(\.%s)+" % IDENT, e):
                raise SystemExit(f"file_mode_evidence: {rid} reads the file mode {e}: not a plain input path")
            if (e, lst) not in out:
                out.append((e, lst))
    return out


def evidence(rid, k, passes, helper_text, field):
    """x_<id> rules: one "evidence invalid" finding per file mode the control reads that was sent and is not a
    string of octal digits. Empty when the control reads no file mode. The rules fire only when the control does
    not pass, so a mode on a path the decision did not need never turns a pass into a finding."""
    found = facts(rid, passes, helper_text, field)
    if not found:
        return []
    out = ["# sent, and not a file mode this check can read: the finding names the fact and replaces the plain one"]
    for e, lst in found:
        var = re.match(IDENT, e).group(0)
        out += [f"x_{k} contains msg if {{", f"\te_{k}", f"\tnot p_{k}"]
        if lst is not None:
            out += [f"\tsome {var} in {lst}"]
        out += [f"\tv := {e}", "\tv != null", "\tnot mode_readable(v)",
                f'\tmsg := sprintf("{rid}: evidence invalid — {label(e, lst, field)} {TAIL}", '
                "[type_name(v), json.marshal(v)])",
                "}", ""]
    return out
