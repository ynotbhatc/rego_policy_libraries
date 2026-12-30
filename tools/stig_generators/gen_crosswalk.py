#!/usr/bin/env python3
"""Merge STIG rule -> NIST SP 800-53 (Rev 5) entries into crosswalk/stig_800_53/data.json.

    python3 tools/stig_generators/gen_crosswalk.py <path/to/U_CCI_List.xml> <catalog key> ...

Join: stig_id -> CCI (XCCDF <ident>, carried in the catalog) -> 800-53 Rev 5 index (U_CCI_List.xml), control
id normalised to family-number (enhancements fold into their base control, as the existing map does).
Existing entries for other platforms are kept; entries for the given catalogs' prefixes are replaced, except
entries a benchmark joined with --add owns (meta.benchmarks[*].ids), which this mode never changes or removes.
"""
import datetime, hashlib, json, os, re, sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
CATS = os.path.join(HERE, "catalogs")
DATA = os.path.join(HERE, "..", "..", "crosswalk", "stig_800_53", "data.json")
NS = {"c": "http://iase.disa.mil/cci"}
# DISA's public download of the CCI list; the U_CCI_List.xml inside it is what this script reads
CCI_URL = "https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/CCI_List.zip"
# provenance appended to meta.source when a platform is (re)joined from a newer compilation
SOURCE_NOTES = {
    "oracle_linux_9": "Oracle platforms from the October 2026 compilation",
    "kubernetes": "Kubernetes V2R6 and RGS RKE2 V2R7 from DISA's standalone STIG zips (2026-10-21)",
    "rke2": "Kubernetes V2R6 and RGS RKE2 V2R7 from DISA's standalone STIG zips (2026-10-21)",
    "rhel_10": "RHEL 10 V1R3 and Ubuntu 24.04 V1R7 from the October 2026 compilation (2026-11-19)",
    "ubuntu_24_04": "RHEL 10 V1R3 and Ubuntu 24.04 V1R7 from the October 2026 compilation (2026-11-19)",
    "rhel_8": "RHEL 8 V2R9 from DISA's standalone STIG zip (2026-11-21)",
    "ubuntu_20_04": "Ubuntu 20.04 V2R4 (sunset release) from DISA's standalone STIG zip (2026-11-21)",
}
_REJOINED = ("Amazon Linux 2023, OpenShift 4, SLES 15, Ubuntu 22.04, vSphere 8, Windows 11 and Server 2025 "
             "re-joined from the October 2026 compilation (2026-12-30)")
SOURCE_NOTES.update(dict.fromkeys(("amazon_linux_2023", "openshift_4", "sles_15", "ubuntu_22_04", "vmware_vsphere_8",
                                   "windows_11", "windows_server_2025"), _REJOINED))


def cci_map(path):
    root = ET.parse(path).getroot()
    out = {}
    for it in root.findall(".//c:cci_item", NS):
        refs = [r.get("index") for r in it.findall("c:references/c:reference", NS) if r.get("version") == "5"]
        ctls = sorted({m.group(1) for idx in refs for m in [re.match(r"([A-Z]{2}-\d+)", idx or "")] if m})
        out[it.get("id")] = ctls
    ver = root.find("c:metadata/c:version", NS)
    return out, (ver.text if ver is not None else "")


def pin(data, path, ver):
    """Record which CCI list the map was joined from: its own date, where DISA serves it and the sha256 of the XML
    read. A join of one platform stamps the whole file, so after a new list, re-join every platform with it."""
    meta = data["meta"]
    meta["cci_list"] = ver
    meta["cci_list_url"] = CCI_URL
    with open(path, "rb") as f:
        meta["cci_list_sha256"] = hashlib.sha256(f.read()).hexdigest()
    meta["source"] = re.sub(r"CCI List \d{4}-\d{2}-\d{2}", f"CCI List {ver}", meta.get("source", ""))


def joined(data, framework, cat):
    """Record the release whose CCIs were read for this framework key. Only a join writes it (--retire reads no CCIs),
    and scripts/check_spine_releases.py compares it with the release the module implements."""
    data["meta"].setdefault("joined_from", {})[framework] = {"version": cat["version"],
                                                            "release_date": cat["release_date"]}


def platform_key(platforms, benchmark, prefixes):
    """meta.platforms key of this STIG: the one it already has, else the id prefix its rules share ("WN11")."""
    for k, v in platforms.items():
        if v.startswith(benchmark + " V"):
            return k
    return os.path.commonprefix(prefixes).rstrip("-.")


def carriers(bench, k, exclude=None):
    """The --add benchmarks, other than `exclude`, that carry rule id k under the map's own entry: they wrote no
    entry and no override for it, so the map entry is the only thing that maps their rule."""
    return sorted(fw for fw, b in bench.items() if fw != exclude and k in b.get("shared", []))


def release(data, k, new, exclude=None):
    """The map entry for k is about to be changed to `new`, or dropped (new is None), by a STIG that is not the
    only one carrying it. The other carriers keep the controls they joined with:
      dropped -> the first carrier becomes the owner and the entry stays. Returns True (keep the entry).
      changed -> each carrier gets overrides[<carrier>][k] = the old controls. Returns False.
    Without this, re-joining one STIG silently unmapped or re-mapped another STIG's rule."""
    bench = data["meta"].setdefault("benchmarks", {})
    heirs = carriers(bench, k, exclude)
    if not heirs or new == data["map"][k]:
        return False
    if new is None:
        heir = bench[heirs[0]]
        heir["shared"].remove(k)
        heir["ids"] = sorted(heir.get("ids", []) + [k])
        return True
    over = data.setdefault("overrides", {})
    for fw in heirs:
        over.setdefault(fw, {})[k] = data["map"][k]
        bench[fw]["shared"].remove(k)
        bench[fw]["overrides"] = len(over[fw])
    return False


def main(cci_path, keys):
    ccis, cci_ver = cci_map(cci_path)
    data = json.load(open(DATA))
    for key in keys:
        cat = json.load(open(os.path.join(CATS, f"{key}.json")))
        # family prefix = the stig_id minus its number ("CNTR-K8", "CNTR-R2", "OL09"): CNTR-K8, CNTR-R2 and
        # CNTR-OS share the first segment, so splitting on the first "-" would wipe the other platforms.
        prefixes = sorted({r["stig_id"].rsplit("-", 1)[0] for r in cat["rules"]})
        prefix = prefixes[0]
        fresh = {}
        for r in cat["rules"]:
            ctls = sorted({c for cci in r["ccis"] for c in ccis.get(cci, [])})
            if ctls:
                fresh[r["stig_id"]] = ctls
        n = len(fresh)
        # replace this platform's entries in place (keeps the file's order, so a re-join diffs only real changes).
        # A prefix is not a platform: DISA reuses one across the STIGs of a product family (CISC-ND, CISC-RT), so
        # an entry with this catalog's prefix may belong to a benchmark joined with --add. Those are left alone,
        # and an entry another benchmark shares is released to it before it is changed or dropped.
        owner = {k: fw for fw, b in data["meta"].get("benchmarks", {}).items() for k in b.get("ids", [])}
        clash = sorted(k for k in fresh if k in owner and data["map"].get(k) != fresh[k])
        if clash:
            raise SystemExit(
                f"{key}: {len(clash)} rule id(s) are owned by a benchmark joined with --add and have other controls "
                f"there ({', '.join(f'{k} [{owner[k]}]' for k in clash[:5])}{' ...' if len(clash) > 5 else ''}). "
                f"Join this catalog with --add {key}=<framework key>, so its controls go to overrides.")
        merged = {}
        for k, v in list(data["map"].items()):
            if k in owner:
                merged[k] = v
                fresh.pop(k, None)   # same controls (a clash stopped the run above): the owner's entry serves both
            elif k.rsplit("-", 1)[0] not in prefixes:
                merged[k] = v
            elif k in fresh:
                release(data, k, fresh[k])
                merged[k] = fresh.pop(k)
            elif release(data, k, None):
                merged[k] = v
        merged.update(fresh)
        data["map"] = merged
        print(f"{key}: {n} of {len(cat['rules'])} rules mapped ({prefix}), {cat['benchmark'][:50]} {cat['version']}")
        platforms = data["meta"].setdefault("platforms", {})
        name = platform_key(platforms, cat["benchmark"], prefixes)
        platforms[name] = f"{cat['benchmark']} {cat['version']} ({cat['release_date']})"
        joined(data, f"stig_{key}", cat)
    data["meta"]["rule_count"] = len(data["map"])
    pin(data, cci_path, cci_ver)
    data["meta"]["generated"] = datetime.date.today().isoformat()
    for k in keys:
        note = SOURCE_NOTES.get(k)
        if note and note not in data["meta"]["source"]:
            data["meta"]["source"] += "; " + note
    data["meta"]["note"] = "Regenerate with tools/stig_generators/parse_xccdf.py + gen_crosswalk.py (per platform) from the current SRG-STIG Library compilation."
    open(DATA, "w").write(json.dumps(data, indent=0) + "\n")   # the file's existing layout: one key per line, no indent


def add(cci_path, pairs):
    """Join catalogs whose rule ids do not share one prefix, or may collide with another STIG's ids.

        python3 tools/stig_generators/gen_crosswalk.py --add <U_CCI_List.xml> <catalog key>=<framework key> ...

    DISA reuses rule ids across STIGs of one family (CISC-ND-000210 is in both the IOS XE Router NDM and the
    NX-OS Switch NDM STIG, with different CCIs; AD.0017 is in both Active Directory STIGs). `map` is keyed by rule
    id alone, so for each rule of each catalog:
      id not in map                      -> added to map, recorded in meta.benchmarks[<framework key>].ids
      id in map with the same controls   -> recorded in meta.benchmarks[<framework key>].shared: this STIG relies
                                            on an entry it does not own
      id in map with other controls      -> written to overrides[<framework key>][id]; map keeps its entry
    crosswalk.correlation reads overrides for a report that names its benchmark. Entries this STIG wrote on an
    earlier run (its ids) and that it no longer carries are removed, and ones whose controls changed are
    rewritten, unless another benchmark shares the entry: that benchmark then takes the entry over (removal) or
    gets the old controls as an override (change). See release().
    """
    ccis, cci_ver = cci_map(cci_path)
    data = json.load(open(DATA))
    over = data.setdefault("overrides", {})
    bench = data["meta"].setdefault("benchmarks", {})
    for pair in pairs:
        key, fw = pair.split("=", 1)
        cat = json.load(open(os.path.join(CATS, f"{key}.json")))
        fresh = {r["stig_id"]: sorted({c for cci in r["ccis"] for c in ccis.get(cci, [])}) for r in cat["rules"]}
        fresh = {k: v for k, v in fresh.items() if v}
        owned = set(bench.get(fw, {}).get("ids", []))
        for k in sorted(owned - set(fresh)):
            if k in data["map"] and not release(data, k, None, exclude=fw):
                data["map"].pop(k)
        mine, shared, ov = [], [], {}
        for k, v in fresh.items():
            if k not in data["map"]:
                data["map"][k] = v
                mine.append(k)
            elif k in owned:
                release(data, k, v, exclude=fw)
                data["map"][k] = v
                mine.append(k)
            elif data["map"][k] != v:
                ov[k] = v
            else:
                shared.append(k)
        if ov:
            over[fw] = ov
        else:
            over.pop(fw, None)
        bench[fw] = {"title": f"{cat['benchmark']} {cat['version']} ({cat['release_date']})",
                     "rules": len(cat["rules"]), "mapped": len(fresh), "overrides": len(ov), "ids": sorted(mine),
                     "shared": sorted(shared)}
        joined(data, fw, cat)
        print(f"{fw}: {len(fresh)} of {len(cat['rules'])} rules mapped, {len(mine)} in map, "
              f"{len(shared)} shared with another STIG, {len(ov)} overrides")
    data["meta"]["rule_count"] = len(data["map"])
    pin(data, cci_path, cci_ver)
    data["meta"]["generated"] = datetime.date.today().isoformat()
    open(DATA, "w").write(json.dumps(data, indent=0) + "\n")


def retire(pairs):
    """Drop the entries of a platform that its current release no longer holds, and record the release.

        python3 tools/stig_generators/gen_crosswalk.py --retire <catalog key>=<rule id prefix> ...

    For a platform whose rules were joined from an earlier release and whose controls have not changed: it needs no CCI
    list, so the map keeps the list named in meta.cci_list. A rule the map lacks stops the run: join the catalog instead.
    It does not update meta.joined_from: the kept entries still come from the CCIs of the earlier release, so
    scripts/check_spine_releases.py goes on reporting the platform until it is joined.
    """
    data = json.load(open(DATA))
    for pair in pairs:
        key, prefix = pair.split("=", 1)
        cat = json.load(open(os.path.join(CATS, f"{key}.json")))
        ids = {r["stig_id"] for r in cat["rules"]}
        new = sorted(ids - set(data["map"]))
        if new:
            raise SystemExit(f"{key}: not on the spine yet: {new[:5]}; join the catalog with the CCI list")
        gone = sorted(k for k in data["map"] if k.startswith(prefix + "-") and k not in ids and not release(data, k, None))
        for k in gone:
            data["map"].pop(k)
        data["meta"].setdefault("platforms", {})[prefix] = f"{cat['benchmark']} {cat['version']} ({cat['release_date']})"
        print(f"{key}: {len(ids)} rules on the spine, {len(gone)} retired: {', '.join(gone)}")
    data["meta"]["rule_count"] = len(data["map"])
    data["meta"]["generated"] = datetime.date.today().isoformat()
    open(DATA, "w").write(json.dumps(data, indent=0) + "\n")


if __name__ == "__main__":
    if sys.argv[1] == "--retire":
        retire(sys.argv[2:])
        sys.exit()
    if sys.argv[1] == "--add":
        add(sys.argv[2], sys.argv[3:])
    else:
        main(sys.argv[1], sys.argv[2:])
