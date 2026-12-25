"""What the rules of a generated Juniper core module can READ, derived from the module itself.

    shapes = derive(core_text)        # {path pattern: (kinds, row keys)}

The readability gate of every Juniper module (_config_readable, gen_juniper_lib.HELPERS) states which container kinds are
readable at every configuration path its rules read; anything else there leaves every rule Open. That table is not
kept by hand: this file parses the module with `opa parse`, starts at `findings`, and follows input.config through every
rule and helper (an abstract interpreter: path literals and constants flow through the calls, so a helper is seen with
the paths it is really given). For each path it records, per reader, the kinds the reader handles:

  one clause of a reader      every use in it must hold              (intersection)
  the clauses of one reader   any of them may read the value         (union)
  several readers of a path   each must be able to read the value    (intersection)

A value that a reader returns or hands on is the next reader's to judge, narrowed by the is_object / is_array /
is_string / ... tests made on the way. A test for presence only (`_get(u, ["family", "inet6"])`) reads any kind.

Generation ABORTS (Unclassified) on a builtin, an expression or a key that is not classified here, on a changed
definition of a primitive (PRIMITIVES), and on a path whose readers have no kind in common.

Kinds: object; list; flag ([null], Junos' valueless statement, readable wherever an object is); string (not empty);
number; true. Null, false, "" and a list inside a list are never readable at a path a rule reads.
Path patterns: object keys, ROW (0) for any element of a list and "*" for any key of an object. A reader that walks the tree
(a leading "**", "at any depth") has no path to list: it must itself give a result for every kind, which is checked here.
"""
import hashlib
import itertools
import json
import os
import re
import subprocess
import tempfile

OPA = os.environ.get("OPA", "opa")
ROW, ANYKEY, DEEP = 0, "*", "**"
ALL = frozenset({"object", "list", "flag", "string", "number", "true"})
OBJ, LST, STR, NUM = (frozenset({k}) for k in ("object", "list", "string", "number"))
HANDED_ON = frozenset({"handed on"})
CONTAINER = frozenset({"object", "flag"})
SCALAR = STR | NUM
ROW_KEYS = ("name", "list_name", "address")      # the identifiers Junos gives the rows of a list (JSON mapping, Juniper)

TYPE_TESTS = {"is_object": CONTAINER, "is_array": LST, "is_string": STR, "is_number": NUM, "is_boolean": frozenset({"true"})}
NARROWS = {"is_object": OBJ, "is_array": LST | {"flag"}, "is_string": STR, "is_number": NUM, "is_boolean": frozenset({"true"})}
# builtins that consume a scalar (or a collection of scalars) and give an opaque value
TEXT = {"startswith", "endswith", "contains", "regex.match", "regex.replace", "regex.find_all_string_submatch_n", "lower",
        "replace", "split", "concat", "substring", "time.parse_ns", "net.cidr_contains", "net.cidr_intersects", "glob.match"}
NUMERIC = {"gt", "gte", "lt", "lte", "plus", "mul", "numbers.range"}

# the readers the interpreter knows by name; their definitions must be exactly these
PRIMITIVES = {
    "_get": '''_get(obj, path) := v if {
	v := object.get(obj, path, null)
	v != null
	not _all_inactive(v)
	every i in numbers.range(0, count(path) - 1) {
		not _inactive_step(obj, array.slice(path, 0, i), path[i])
	}
}''',
    "_inactive_step": '''_inactive_step(obj, parent, key) if object.get(obj, array.concat(parent, [concat("", ["@", key]), "inactive"]), false) == true

_inactive_step(obj, parent, key) if object.get(obj, array.concat(parent, [key, "@", "inactive"]), false) == true''',
    "_entry_inactive": '''_entry_inactive(e) if object.get(e, ["@", "inactive"], false) == true''',
    "_active_keys": '''_active_keys(o) := {k |
	some k in object.keys(o)
	not startswith(k, "@")
	not startswith(k, "inactive:")
	not _inactive_step(o, [], k)
	not _all_inactive(o[k])
}''',
    "_all_inactive": '''_all_inactive(v) if {
	is_array(v)
	count(v) > 0
	every e in v {
		is_object(e)
		_entry_inactive(e)
	}
}''',
    "_has_statement": '''_has_statement(o) if {
	some k in _active_keys(o)
	not o[k] in [null, false, "", []]
}''',
    "_rt_inactive_item": '''_rt_inactive_item(x) if {
	is_object(x)
	_entry_inactive(x)
}''',
    "_collected": '''_collected(path) if object.get(input, path, null) != null''',
}
GATE = {"_config_readable", "_unreadable_paths", "_hidden_in_groups"}   # they judge the document, not a setting


WHOLE_TREE = {"_full", "_na_evidence"}                  # the tree is whole: no reads of the rule that asks

# Readers whose own negations and defaults do not count against a rule: an absent list is [] and grows with the configuration, a
# statement without a value stays one. Trusted as they are written: a change of their text stops generation.
TRUSTED = {"_raw_list": "eee2dfc8aa519c19", "_entries_in": "5e6de07ec7b4960b", "_entries": "9f010f415cdf9182", "_strs_in": "9b218b0473d947ea", "_strs": "f3dfd36b50d9138b",
           "_flagval": "940843835c1c2905"}


def definition(text, name):
    """digest of every clause of a helper, without layout"""
    parts = re.findall(rf"^{name}\(.*?(?=\n\n|\Z)", text, re.M | re.S)
    return hashlib.sha256(re.sub(r"\s+", " ", " ".join(parts)).encode()).hexdigest()[:16]


def outside(av):
    """nothing in av comes from the configuration"""
    return all(a[0] == "L" or a == OUTSIDE or (a[0] == "S" and outside(a[1])) or (a[0] == "A" and all(outside(x) for x in a[1]))
               or (a[0] == "O" and all(outside(x) for _, x in a[1])) for a in av)


def single(av):
    """every value of av is one value, not a collection or a count"""
    return all(a[0] in "LKC" or (a[0] == "T" and a != COUNT) or (a[0] == "A" and all(single(x) for x in a[1])) for a in av)


class Unclassified(SystemExit):
    pass


T = ("T",)                                       # a value that is not configuration (text built from it, a declaration)
KEY = ("K", ())                                  # any key of a configuration object, ("K", ("percent",)): but those
OUTSIDE = ("T", "outside")                       # a value of the input outside the configuration
COUNT = ("T", "count")                           # a count(...)
TOP = frozenset({T})


def C(path, kinds=ALL):
    """the configuration value at path; kinds: what the type tests made so far leave it to be"""
    return ("C", path, kinds)


def lit(t):
    """a constant; its type is kept, since 1 == True in Python"""
    return ("L", None if t["type"] == "null" else t["value"], t["type"])


def parse(text):
    with tempfile.TemporaryDirectory() as d:
        f = os.path.join(d, "core.rego")
        with open(f, "w") as out:
            out.write(text)
        r = subprocess.run([OPA, "parse", "--format", "json", f], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"gen_juniper_shapes: the module does not parse: {r.stderr}{r.stdout[:2000]}")
    return json.loads(r.stdout)


class Analysis:
    def __init__(self, text):
        self.rules = {}
        squeeze = lambda s: re.sub(r"\s+", " ", s)
        for name, want in PRIMITIVES.items():
            if not re.search(rf"\b{name}\(", text):
                continue
            if squeeze(want) not in squeeze(text) or len(re.findall(rf"^{name}\(", text, re.M)) != len(re.findall(rf"^{name}\(", want, re.M)):
                raise Unclassified(f"gen_juniper_shapes: the primitive reader {name} changed; classify it again")
        for name, want in TRUSTED.items():
            if re.search(rf"\b{name}\(", text) and definition(text, name) != want:
                raise Unclassified(f"gen_juniper_shapes: the reader {name} changed ({definition(text, name)}); judge it again")
        for r in parse(text)["rules"]:
            self.rules.setdefault(r["head"]["name"], []).append(r)
        self.memo, self.stack, self.narrow, self.settled, self.keys = {}, [], {}, {}, {}   
        # stack: (rule name, {path: kinds needed so far in this clause}, paths read, why it is not proven monotone)

    # ── uses ─────────────────────────────────────────────────────────────────────────────────────
    def fail(self, what):
        raise Unclassified(f"gen_juniper_shapes: cannot classify {what} (in {' > '.join(s[0] for s in self.stack[-6:])})")

    def use(self, av, kinds, step=False):
        """the clause needs each configuration value of av to be one of kinds (None: it only has to be there). A value that
        an earlier test keeps from getting here is judged by that test, not by this use. step: the value is only passed
        on the way to one below it"""
        for a in av:
            if a[0] == "C" and a[1]:
                if not step:
                    self.stack[-1][2].add(a[1])
                k = None if kinds is None else (kinds - {"flag"} if a[1][-1] == ROW else kinds) | (ALL - a[2])
                self.need({a[1]: k})

    def deep(self, av):
        """every configuration value inside av"""
        for a in av:
            if a[0] == "C":
                yield a
            for x in [a[1]] if a[0] == "S" else a[1] if a[0] == "A" else [x for _, x in a[1]] if a[0] == "O" else []:
                yield from self.deep(x)

    def need(self, needs):
        """one clause: every use must hold"""
        clause = self.stack[-1][1]
        for path, k in needs.items():
            have = clause.get(path)
            clause[path] = have if k is None else (k if have is None else have & k)

    def doubt(self, why):
        """the rule may turn false when the configuration gains a statement: it is not proven monotone"""
        self.stack[-1][3].add(why)

    def unless_outside(self, why, look, operands=()):
        """look() is something more configuration can turn false, unless nothing in it comes from the configuration"""
        self.stack.append((self.stack[-1][0], {}, set(), set()))
        value = look()
        _, needs, reads, doubts = self.stack.pop()
        self.need(needs)
        self.stack[-1][2].update(reads)
        if reads or doubts or not all(outside(av) for av in operands):
            self.doubt(why)
        return value

    def operands(self, t, env):
        """the values bound to the variables of a term"""
        if isinstance(t, dict):
            if t.get("type") == "var":
                return [env[t["value"]]] if t["value"] in env else []
            return [x for v in t.values() for x in self.operands(v, env)]
        return [x for v in t for x in self.operands(v, env)] if isinstance(t, list) else []

    def rebase(self, av):
        """drop the values that the type tests made so far rule out"""
        out = set()
        for a in av:
            if a[0] == "S":
                out.add(("S", self.rebase(a[1])))
            elif a[0] == "A":
                out.add(("A", tuple(self.rebase(x) for x in a[1])))
            elif a[0] == "O":
                out.add(("O", tuple((k, self.rebase(x)) for k, x in a[1])))
            elif a[0] != "C" or a[2]:
                out.add(a)
        return frozenset(out)

    # ── reading ──────────────────────────────────────────────────────────────────────────────────
    def member(self, av, key):
        """av[key]: key is a literal, KEY (a key of a configuration object) or T"""
        out = set()
        for a in av:
            if a[0] == "C":
                if isinstance(key, int):
                    self.doubt("a position in a list")
                    self.use([a], LST, step=True)
                    out.add(C(a[1] + (ROW,)))
                elif key[0] == "T":
                    self.fail(f"a computed key under {show(a[1])}")
                elif "object" in a[2]:
                    self.use([a], CONTAINER, step=True)
                    path = a[1] + (any_key(key) if isinstance(key, tuple) else key,)
                    out.add(C(path, ALL - self.settled.get(path, frozenset())))
            elif a[0] == "O":
                for k, v in a[1]:
                    if isinstance(key, tuple) or k == key or k is None:
                        out |= v
            elif a[0] == "A":
                if isinstance(key, int):
                    out |= a[1][key] if key < len(a[1]) else set()
                else:
                    for v in a[1]:
                        out |= v
            elif a[0] == "S":
                if isinstance(key, int):
                    self.doubt("a position in a list")
                out |= a[1]
            elif a[0] in "TKL":
                out.add(a if a == OUTSIDE else T)
        return frozenset(out)

    def follow(self, av, path):
        """object.get(av, path): path is an abstract array of keys (or one key)"""
        outs = set()
        for p in path:
            if p[0] == "A":
                for keys in itertools.product(*p[1]):
                    cur = av
                    for k in keys:
                        cur = self.member(cur, self.key(k))
                    outs |= cur
            elif p[0] in "LKT":
                outs |= self.member(av, self.key(p))
            elif any(a[0] == "C" for a in av):
                self.fail("a path that is not an array of known keys")
            else:
                outs.add(T)
        return frozenset(outs)

    @staticmethod
    def key(k):
        return k[1] if k[0] == "L" else k

    def keyed(self, av):
        for a in av:
            if a[0] == "C" and {"object", "list"} <= a[2]:
                self.fail(f"`some k, v in` over {show(a[1])}, an object or a list: test it with is_object or is_array first")

    def elements(self, av):
        """(keys, values) of iterating av"""
        ks, vs = set(), set()
        for a in av:
            if a[0] == "C":
                if a[2] <= CONTAINER and "object" in a[2]:
                    self.fail(f"the keys of {show(a[1])} taken one by one: use _active_keys, which leaves out attributes and "
                              "deactivated statements and has their values checked")
                else:
                    self.use([a], LST)
                    if "list" in a[2]:
                        ks.add(T)
                        vs.add(C(a[1] + (ROW,)))
            elif a[0] == "S":
                ks.add(T)
                vs |= a[1]
            elif a[0] == "A":
                for i, v in enumerate(a[1]):
                    ks.add(("L", i, "number"))
                    vs |= v
            elif a[0] == "O":
                for k, v in a[1]:
                    ks.add(T if k is None else ("L", k, "string"))
                    vs |= v
            elif a[0] in "TK":
                ks.add(a if a == OUTSIDE else T)
                vs.add(a if a == OUTSIDE else T)
        return frozenset(ks), frozenset(vs)

    def compare(self, x, y):
        for a, b in ((x, y), (y, x)):
            cs = [c for c in a if c[0] == "C"]
            if not cs:
                continue
            kinds, weak = set(), False
            for o in b:
                if o[0] == "L":
                    if o[1] is None or o[1] is False:
                        weak = True
                    else:
                        kinds |= {"true"} if o[1] is True else (STR if isinstance(o[1], str) else NUM)
                elif o == ("A", (frozenset({("L", None, "null")}),)):
                    kinds.add("flag")
                elif o == ("O", ()):
                    kinds.add("object")
                elif o[0] in "TKC":
                    kinds |= SCALAR
                else:
                    self.fail(f"a comparison of {show(cs[0][1])} with {o[0]}")
            if weak and not kinds:
                self.use(cs, None)
            elif kinds:
                self.use(cs, frozenset(kinds))

    # ── terms ────────────────────────────────────────────────────────────────────────────────────
    def term(self, t, env):
        ty, v = t["type"], t["value"]
        if ty in ("string", "number", "boolean", "null"):
            return frozenset({lit(t)})
        if ty == "var":
            return self.var(v, env)
        if ty == "array":
            return frozenset({("A", tuple(self.term(x, env) for x in v))})
        if ty == "set":
            return frozenset({("S", frozenset().union(*[self.term(x, env) for x in v]) if v else frozenset())})
        if ty == "object":
            return frozenset({("O", tuple((self.literal(k), self.term(x, env)) for k, x in v))})
        if ty in ("arraycomprehension", "setcomprehension"):
            env = self.body(v["body"], dict(env))
            return frozenset({("S", self.term(v["term"], env))})
        if ty == "ref":
            return self.ref(v, env)
        if ty == "call":
            return self.call(v[0], v[1:], env)
        self.fail(f"a term of type {ty}")

    @staticmethod
    def literal(k):
        return k["value"] if k["type"] in ("string", "number") else None

    def var(self, name, env):
        if name in env:
            return env[name]
        if name in self.rules:
            return self.rule(name)
        self.fail(f"the variable {name}")

    def ref(self, parts, env):
        head = parts[0]
        if head["type"] == "var" and head["value"] == "input":
            if len(parts) > 1 and parts[1]["value"] == "config":
                cur, rest = frozenset({C((), CONTAINER)}), parts[2:]
            else:
                for p in parts[1:]:
                    if p["type"] != "string":
                        self.bind_index(p, frozenset({OUTSIDE}), env)
                return frozenset({OUTSIDE})
        elif head["type"] == "var" and head["value"] == "data":
            self.fail("a data reference")
        else:
            cur, rest = self.term(head, env), parts[1:]
        for p in rest:
            if p["type"] == "var" and p["value"] not in env and p["value"] not in self.rules:
                ks, cur = self.elements(cur)
                self.bind_index(p, ks, env)
                continue
            k = self.term(p, env)
            if any(a[0] == "C" for a in cur):
                out = set()
                for x in k:
                    out |= self.member(cur, self.key(x) if x[0] in "LKT" else T)
                cur = frozenset(out)
            else:                                        # a lookup in a table of the module (a map or a set)
                self.use(k, SCALAR)
                lits = [x[1] for x in k if x[0] == "L"]
                out = set()
                for x in (lits if len(lits) == len(k) and lits else [T]):
                    out |= self.member(cur, x)
                cur = frozenset(out)
        return cur

    def bind_index(self, p, ks, env):
        if p["type"] == "var" and p["value"] not in env:
            env[p["value"]] = ks

    def call(self, op, args, env):
        name = ".".join(str(x["value"]) for x in op["value"])
        if name == "walk":
            pat = args[1]["value"]
            av = self.term(args[0], env)
            for a in av:
                if a[0] != "C" or a[1]:
                    self.fail("a walk below the root of the configuration")
            self.bind(pat[0], TOP, env)
            self.bind(pat[1], frozenset({C((DEEP,))}), env)
            return TOP
        avs = [self.term(a, env) for a in args]
        if name.startswith("_"):
            return self.user(name, avs)
        if name in TYPE_TESTS:
            self.use(avs[0], TYPE_TESTS[name])
        elif name == "object.get":
            if not outside(avs[0]) and any(a != ("O", ()) and a != ("A", ()) for a in avs[2]):
                self.doubt("a default")
            return self.follow(avs[0], avs[1]) | avs[2]
        elif name == "object.keys":
            return frozenset({("S", self.elements(self.narrowed(avs[0], OBJ))[0])})
        elif name == "sprintf":
            for x in avs[1]:
                for y in (x[1] if x[0] == "A" else self.fail("sprintf without a literal list of values")):
                    self.use(y, SCALAR)
                    if not single(y) and not outside(y):
                        self.doubt("the text of a collection")
        elif name in ("equal", "neq"):
            self.compare(*avs)
            if not all(single(a) or outside(a) for a in avs):
                self.doubt("a collection or a count compared")
        elif name == "internal.member_2":
            if not single(avs[0]) and not outside(avs[0]):
                self.doubt("a collection looked up")
            self.compare(avs[0], self.elements(avs[1])[1])
        elif name in NUMERIC:
            for a in avs:
                self.use(a, NUM)
            if any(COUNT in a for a in avs):
                if name == "plus":
                    return frozenset({COUNT})
                if not (name in ("gt", "gte") and outside(avs[1])):
                    self.doubt("a count that may be too high")
        elif name == "to_number":
            self.use(avs[0], SCALAR)
        elif name == "count":
            for a in avs[0]:
                if a[0] == "C":
                    self.use([a], CONTAINER if a[2] <= CONTAINER else LST)
            return frozenset({COUNT})
        elif name in ("min", "sort"):
            vs = self.elements(avs[0])[1]
            if not outside(avs[0]):
                self.doubt("an extreme or an order")
            return vs if name == "min" else frozenset({("S", vs)})
        elif name == "array.concat":
            if all(len(a) == 1 and next(iter(a))[0] == "A" for a in avs):
                return frozenset({("A", next(iter(avs[0]))[1] + next(iter(avs[1]))[1])})
            return frozenset({("S", self.elements(avs[0])[1] | self.elements(avs[1])[1])})
        elif name == "or":
            return frozenset({("S", self.elements(avs[0])[1] | self.elements(avs[1])[1])})
        elif name == "minus":
            if not outside(avs[1]):
                self.doubt("a difference")
            if any(a[0] in "SA" for a in avs[0]):
                return frozenset({("S", self.elements(avs[0])[1])})
            for a in avs:
                self.use(a, NUM)
        elif name == "concat" and all(a[0] == "L" for a in avs[0]) and all(
                a[0] == "A" and all(x[0] == "L" for part in a[1] for x in part) for a in avs[1]):
            return frozenset(("L", sep[1].join(x[1] for x in parts), "string")
                             for sep in avs[0] for a in avs[1] for parts in itertools.product(*a[1]))
        elif name in TEXT:
            if not all(single(a) or outside(a) for a in avs):
                self.doubt("the text of a collection")
            for a in avs:
                for x in a:
                    self.use([x] if x[0] == "C" else (self.elements([x])[1] if x[0] in "SA" else []), STR)
        else:
            self.fail(f"the builtin {name}")
        return TOP

    @staticmethod
    def narrowed(av, kinds):
        return frozenset(("C", a[1], a[2] & kinds) if a[0] == "C" else a for a in av)

    # ── rules ────────────────────────────────────────────────────────────────────────────────────
    def user(self, name, avs):
        if name == "_get":
            return self.follow(avs[0], avs[1])
        if name in ("_active_keys", "_has_statement"):
            self.use(avs[0], CONTAINER)
            if name == "_has_statement":
                return TOP
            keys = set()
            for a in avs[0]:
                if a[0] == "C":                          # each key counts as a statement, so each value must be there
                    self.need({a[1] + (ANYKEY,): None})
                    self.stack[-1][2].add(a[1] + (ANYKEY,))
                    keys.add(KEY)
                elif a[0] == "O":
                    keys |= self.elements([a])[0]
                else:
                    keys.add(T)
            return frozenset({("S", frozenset(keys))})
        if name in PRIMITIVES or name in GATE:
            return TOP
        return self.rule(name, tuple(self.rebase(a) for a in avs))

    def rule(self, name, args=None):
        if name in GATE:
            return TOP
        if name not in self.rules:
            self.fail(f"the rule {name}")
        if (name, args) not in self.memo:
            self.memo[name, args] = self.evaluate(name, args)
        value, needs, reads, doubts = self.memo[name, args]
        if self.stack:
            self.need(needs)
            if name not in WHOLE_TREE:
                self.stack[-1][2].update(reads)
                if name not in TRUSTED:
                    self.stack[-1][3].update(doubts)
        return value

    def evaluate(self, name, args):
        """(the value of the rule, {path: the kinds the rule reads there}); the clauses are alternatives"""
        out, partial, needs, outer, outer_keys, self.keys = set(), False, {}, self.narrow, self.keys, {}
        settled, reads, doubts = self.settled, set(), set()
        for r in self.rules[name]:
            self.settled = settled
            while r:
                h, env, given = r["head"], {}, set()
                self.narrow = self.guards(r["body"])
                self.stack.append((name, {}, reads, doubts))
                if args is None or all([self.param(p, a, env) for p, a in zip(h["args"], args)]):
                    env = self.body(r["body"], env)
                    if "key" in h:
                        partial = True
                        out |= self.term(h["key"], env)
                    elif "value" in h:
                        v = self.term(h["value"], env)
                        out |= v
                        given = {a[1] for a in self.deep(v)}
                    clause = self.stack[-1][1]
                    clause.update({p: HANDED_ON for p in given if p and clause.get(p) is None})   # the caller judges the value
                    for path, k in clause.items():
                        have = needs.get(path)
                        needs[path] = have if k is None else (k if have is None else have | k)
                    self.settle(r["body"], env)
                self.stack.pop()
                r = r.get("else")
        self.narrow, self.settled, self.keys = outer, settled, outer_keys
        needs = {p: None if k == HANDED_ON else k and k - HANDED_ON | (ALL if k >= HANDED_ON else frozenset())
                 for p, k in needs.items()}
        res = self.rebase(out)
        if (reads or not all(outside(a) for a in args or ())) and any(
                "else" in r or (r.get("default") and r["head"]["value"].get("value") is not False) for r in self.rules[name]):
            doubts.add("an else or a default")
        return (frozenset({("S", res)}) if partial else res), needs, reads, doubts

    def settle(self, body, env):
        """a body that is only `v := <read>` and one type test on v: its `else` meets the other kinds only"""
        tests = self.guards(body)
        if len(body) == 2 and len(tests) == 1:
            (name, kinds), = tests.items()
            for a in env.get(name, ()):
                if a[0] == "C":
                    self.settled = {**self.settled, a[1]: self.settled.get(a[1], frozenset()) | kinds}

    def param(self, p, a, env):
        if p["type"] == "var":
            self.set(p["value"], a, env)
            return True
        if p["type"] in ("string", "number", "boolean", "null"):
            self.compare(a, frozenset({lit(p)}))
            return any(x[0] != "L" or x == lit(p) for x in a)
        self.fail(f"a parameter of type {p['type']}")

    # type tests narrow the variable they are made on, for the whole body
    @staticmethod
    def guards(body):
        out = {}
        for e in body:
            t = e["terms"]
            if isinstance(t, list) and t[0]["type"] == "ref" and len(t) == 2 and t[1]["type"] == "var":
                fn = t[0]["value"][0]["value"]
                if fn in NARROWS:
                    k = ALL - NARROWS[fn] if e.get("negated") else NARROWS[fn]
                    out[t[1]["value"]] = out.get(t[1]["value"], ALL) & k
        return out

    @staticmethod
    def key_sets(body):
        """{k: what is left of any key} for every `k in {"a", "b"}` and `k != "a"` of the body"""
        out = {}
        for e in body:
            t = e["terms"]
            if (isinstance(t, list) and not e.get("negated") and len(t) == 3 and t[1]["type"] == "var" and t[2]["type"] in ("set", "array")
                    and t[0]["value"][-1]["value"] == "member_2" and all(x["type"] == "string" for x in t[2]["value"])):
                out[t[1]["value"]] = frozenset(lit(x) for x in t[2]["value"])
            elif (isinstance(t, list) and not e.get("negated") and len(t) == 3 and t[1]["type"] == "var" and t[2]["type"] == "string"
                    and t[0]["value"][0]["value"] == "neq"):
                out[t[1]["value"]] = frozenset({("K", (t[2]["value"],))})
        return out

    def set(self, name, av, env):
        """bind a variable; the value before the type tests of the body is kept for the tests themselves"""
        if name in self.keys and KEY in av:
            av = av - {KEY} | self.keys[name]
        env[name] = self.narrowed(av, self.narrow[name]) if name in self.narrow else av
        env[name, "untested"] = av

    def bind(self, pat, av, env):
        if pat["type"] == "var":
            if pat["value"] in env:
                self.compare(env[pat["value"]], av)
            self.set(pat["value"], av, env)
        elif pat["type"] == "array":
            for i, p in enumerate(pat["value"]):
                self.bind(p, self.member(av, i), env)
        elif pat["type"] in ("string", "number"):
            self.compare(av, self.term(pat, env))
        else:
            self.fail(f"a pattern of type {pat['type']}")

    def body(self, exprs, env):
        outer = self.narrow
        mine = self.guards(exprs)
        self.narrow = {**outer, **{k: v & outer.get(k, ALL) for k, v in mine.items()}}
        for k in mine:                                   # a test made in this body on a variable of an outer one
            if k in env:
                self.set(k, env.get((k, "untested"), env[k]), env)
        outer_keys, self.keys = self.keys, {**self.keys, **self.key_sets(exprs)}
        for k in self.key_sets(exprs):                   # the same for a test on a key
            if k in env:
                self.set(k, env[k], env)
        for e in exprs:
            if "with" in e:
                self.fail("a with modifier")
            t = e["terms"]
            if isinstance(t, list):
                name = ".".join(str(x["value"]) for x in t[0]["value"])
                if name == "assign":
                    self.bind(t[1], self.term(t[2], env), env)
                elif name in TYPE_TESTS:
                    if e.get("negated"):
                        self.unless_outside("a negation", lambda: None, self.operands(t[1], env))
                    av = env.get((t[1]["value"], "untested")) if t[1]["type"] == "var" else None
                    self.use(self.term(t[1], env) if av is None else av,
                             ALL - NARROWS[name] if e.get("negated") else TYPE_TESTS[name])
                elif e.get("negated"):
                    self.unless_outside("a negation", lambda: self.use(self.call(t[0], t[1:], env), None), self.operands(t[1:], env))
                else:
                    self.use(self.call(t[0], t[1:], env), None)
            elif "symbols" in t:
                for s in t["symbols"]:
                    if s["type"] == "var":
                        continue
                    op, *a = s["value"]
                    coll = self.term(a[-1], env)
                    ks, vs = self.elements(coll)
                    if len(a) == 3:
                        self.keyed(coll)
                        self.bind(a[0], ks, env)
                    self.bind(a[-2], vs, env)
            elif "domain" in t:
                coll = self.unless_outside("every", lambda: self.term(t["domain"], env))
                if not outside(coll):
                    self.doubt("every")
                if t["key"] and not t["key"]["value"].startswith("$"):
                    self.keyed(coll)
                ks, vs = self.elements(coll)
                inner = dict(env)
                for p, v in ((t["key"], ks), (t["value"], vs)):
                    if p:
                        inner.pop(p["value"], None)
                        inner[p["value"]] = v
                self.body(t["body"], inner)
            elif e.get("negated"):
                self.unless_outside("a negation", lambda: self.use(self.term(t, env), None), self.operands(t, env))
            else:
                self.use(self.term(t, env), None)
        self.narrow, self.keys = outer, outer_keys
        return env

    # ── result ───────────────────────────────────────────────────────────────────────────────────
    @staticmethod
    def identifier(path, needs):
        return path[-1] in ROW_KEYS and path in needs and bool((needs[path] or ALL) & SCALAR) and path + (ROW,) not in needs

    def shapes(self):
        self.rule("findings")
        out, needs = {}, self.memo["findings", None][1]
        for path in sorted(needs, key=lambda p: [str(x) for x in p]):
            kinds = ALL if needs[path] is None else needs[path]
            if needs[path] is None:                      # read for its presence only: any value ({} too, but no empty list)
                kinds = ALL | {"empty object"}
            else:
                kinds = kinds | {f"empty {k}" for k in ("object", "list") if k in kinds}
            if path[-1] == ROW:
                kinds = kinds - {"flag", "list", "true", "empty object", "empty list"}
            elif "list" in kinds and path + (ROW,) not in needs:   # entries that are only counted: each must say something
                out[path + (ROW,)] = (sorted(OBJ | SCALAR), [])
            if not kinds:
                who = sorted({f"{n}: {'/'.join(sorted(v[1][path]))}" for (n, _), v in self.memo.items()
                              if v[1].get(path) not in (None, ALL) and v[1][path]})
                raise Unclassified(f"gen_juniper_shapes: the readers of {show(path)} have no kind in common:\n  " + "\n  ".join(who))
            if self.identifier(path, needs):
                kinds = kinds & SCALAR                   # an identifier
            # an entry of a list, or one value that the reader takes as an object too: it is found by its identifier
            # (beside a plain value "address" is an ordinary leaf: transport-address {"address": ...} or {"router-id": ...})
            row = path[-1] == ROW or path + (ROW,) in needs
            rows = [k for k in (ROW_KEYS if row else ROW_KEYS[:2] if kinds & SCALAR else ()) if self.identifier(path + (k,), needs)]
            if rows:
                kinds = kinds - {"flag", "empty object"}
            if path[0] == DEEP:                          # no table covers "any depth": the reader must judge every kind itself
                lacks = (OBJ | SCALAR if path[-1] == ROW else ALL - {"flag"}) - kinds
                if path != (DEEP,) and path[-1] not in ROW_KEYS and lacks:
                    raise Unclassified(f"gen_juniper_shapes: the reader of {show(path)} passes over {sorted(lacks)}")
                continue
            out[path] = (sorted(kinds), rows)
            if path[-1] == ROW and "object" in kinds and path + ("name",) not in needs:
                out[path + ("name",)] = (sorted(SCALAR), [])   # no rule reads it, but it says which entry was read
        return out


def any_key(key):
    """the step for "any key", ("K", ("percent",)) -> "*!percent" """
    return ANYKEY + "".join("!" + x for x in key[1])


def wild(step):
    return isinstance(step, str) and step != DEEP and step.startswith(ANYKEY)


def show(path):
    return ".".join("[]" if s == ROW else s for s in path)


def rule_reads(core_text, names):
    """{rule: (paths it reads, why it is not proven monotone)} for rules of a module. A monotone rule cannot turn false when
    the configuration gains a statement, so what is missing from the tree cannot help it. Proven: only positive reads,
    through every helper, parameter and comprehension; no negation, `every`, else or default, no count that may be too
    high, no comparison, difference, order or text of a collection, no position in a list. A value that is there keeps
    (the configuration wins over a group). Whatever is not recognised as harmless is a reason"""
    a, out = Analysis(core_text), {}
    for name in names:
        a.rule(name)
        _, _, reads, doubts = a.memo[name, None]
        paths = set()
        for p in reads:
            steps = []
            for x in p:
                if x == DEEP or wild(x):
                    break
                steps.append(str(x))
            while sum(x != "0" for x in steps) > GROUP_DEPTH:
                steps.pop()
            paths.add("/".join(steps))
        # a path covers the ones below it
        out[name] = (sorted(p for p in paths if not any(p != q and (q == "" or p.startswith(q + "/")) for q in paths)), sorted(doubts))
    return out


GROUP_DEPTH = 5                                          # the paths compared with what a group says end after this many keys


def derive(core_text):
    shapes = Analysis(core_text).shapes()
    m = re.search(r"^package stig\.(\w+)\.core$", core_text, re.M)
    return bound_by_model(shapes, m.group(1)) if m else shapes


# The readers say what they CAN read; a presence test reads any kind. What Junos can WRITE at a path is narrower: the
# node kind in Juniper's YANG model (scripts/tests/juniper_yang_kinds.txt, tools/stig_generators/juniper_yang.py) in
# its two documented forms, `display json` and the simplified object form (true or {} for a statement without a value,
# one value for a list of one). Anything else at the path is not a configuration the rules can judge, so the gate
# refuses it: {"0": null} is not a statement without a value, [null] is not a list of values.
YANG_TABLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "scripts", "tests", "juniper_yang_kinds.txt")
RI = "routing-instances/instance/0/"
FLAGS = frozenset({"flag", "true", "empty object"})
WRITTEN = {                                              # YANG node kind -> the kinds Junos writes for it
    "empty": FLAGS,                                      # a leaf of type empty: [null], or true / {} (simplified)
    "values": frozenset({"list", "empty list", "string", "number"}),    # a leaf-list; one value for a list of one (_strs_in)
    "list": frozenset({"list", "empty list", "object", "string", "number"}),    # a list; one entry, or its name, for a list of one
}
ROW_WRITTEN = {"values": SCALAR}
PRESENCE = {"list", "string", "number"}                  # kinds that only a test for presence leaves together                         # an entry of a leaf-list is a value, never an object


def model_kinds(key):
    """{path: YANG node kinds} of the model of a module, or {} for a module no model covers"""
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import juniper_yang
    names = [m for m, keys in juniper_yang.MODELS.items() if key in keys]
    table = {}
    if names and os.path.exists(YANG_TABLE):
        with open(YANG_TABLE) as f:
            for line in f:
                if not line.startswith("#"):
                    models, kind, path = line.rstrip("\n").split(" ", 2)
                    if names[0] in models.split(","):
                        table[path] = {k.partition(":")[0] for k in kind.split("|")}
    return table


def bound_by_model(shapes, key):
    table = model_kinds(key)
    if not table:
        return shapes
    look = lambda p: table.get(p) or (table.get(p[len(RI):]) if p.startswith(RI) else None)   # noqa: E731
    out = {}
    for path, (kinds, rows) in shapes.items():
        text = "/".join(str(s) for s in path)
        if path[-1] == ROW:
            nodes, written = look("/".join(str(s) for s in path[:-1])), ROW_WRITTEN
        else:
            nodes, written = look(text), WRITTEN
        if nodes and nodes <= {"container", "empty"} and "container" in nodes and PRESENCE <= set(kinds):
            # a container its readers only test for presence: what Junos writes for a container, never a text, a number or a
            # list (a container with a scalar form that a reader names, filter input <name>, keeps it)
            nodes, written = {"container"}, {"container": FLAGS | OBJ}
        if nodes and all(n in written for n in nodes):
            allowed = frozenset().union(*(written[n] for n in nodes))
            narrowed = sorted(set(kinds) & allowed)
            if not narrowed:
                raise Unclassified(f"gen_juniper_shapes: no kind the rules read at {text} is one Junos writes there ({sorted(nodes)})")
            kinds = narrowed
        out[path] = (kinds, rows)
    return out


MARK = "# __READ_SHAPES__"


def emit(shapes):
    """the Rego tables of the gate"""
    text = lambda p: json.dumps("/".join(str(s) for s in p))
    out = ["# derived from the rules of this module: path -> the kinds of value its readers handle", "_read_shapes := {"]
    array = lambda k: k.replace("list", "array")         # the gate compares with type_name()
    out += [f"\t{text(p)}: {{{', '.join(json.dumps(array(k)) for k in kinds)}}}," for p, (kinds, _) in shapes.items()]
    out += ["}", "", "# entries that the rules find by an identifier: path -> the keys that can carry it", "_entry_identifiers := {"]
    out += [f"\t{text(p)}: {json.dumps(rows)}," for p, (_, rows) in shapes.items() if rows]
    parents = {}
    for p in shapes:
        for i, s in enumerate(p):
            if wild(s):
                parents.setdefault(p[:i], {})[s] = s.split("!")[1:]
    out += ["}", "", "# objects the rules read under every key: pattern -> {step: the keys it leaves out}", "_any_key_steps := {"]
    out += [f"\t{text(p)}: {json.dumps(steps)}," for p, steps in sorted(parents.items(), key=str)]
    depth = max((len(p) for p in shapes), default=1)
    out += ["}", ""]
    for n in range(2, depth + 1):
        out += [f"_level_{n} := _below(_level_{n - 1})", ""]
    out += ["_read_values := [x | some level in [" + ", ".join(f"_level_{n}" for n in range(1, depth + 1)) + "]; some x in level]"]
    return "\n".join(out)


if __name__ == "__main__":
    import sys
    a = Analysis(open(sys.argv[1]).read())
    for p, (k, r) in a.shapes().items():
        print(show(p), "/".join(k), r or "")
