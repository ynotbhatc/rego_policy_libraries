#!/usr/bin/env python3
"""DISA STIG for Cloud Linux AlmaLinux OS 9 (V1R8): the nine section modules of benchmarks/stig/almalinux_9 and
their per-rule tests, from the reviewed table almalinux9_rules.py, through gen_rhel9.py's machinery.

    python3 tools/stig_generators/gen_almalinux9.py        # needs opa on PATH (the output is opa fmt'ed)

gen_rhel9.py selects a platform from its PLATFORMS table and reads catalogs/<platform>.json, the platform key doubling
as the output directory. AlmaLinux's catalog key (cl_almalinux_os_9, from parse_xccdf.py) differs from its directory
(almalinux_9), so this wrapper registers the platform and points the catalog read at a temporary directory holding a
link named almalinux_9.json. If gen_rhel9.py gains a `catalog` key in PLATFORMS (read as cfg.get("catalog", plat)),
this file reduces to the registration.
"""
import os, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import gen_rhel9  # noqa: E402

PLAT = "almalinux_9"
CATALOG = "cl_almalinux_os_9"

gen_rhel9.PLATFORMS[PLAT] = dict(table="almalinux9_rules", green="test_almalinux9_green.rego", green_pkg="green_test",
                                 forbid=("rhel_09", "RHEL-09", "RHEL 9", "Red Hat", "ol09", "OL09", "OL 9", "Oracle"))


def main():
    src = os.path.join(gen_rhel9.CATS, f"{CATALOG}.json")
    if not os.path.exists(src):
        raise SystemExit(f"catalog missing: {src} (parse_xccdf.py {CATALOG}=<AlmaLinux 9 Manual-xccdf.xml>)")
    with tempfile.TemporaryDirectory() as d:
        os.symlink(os.path.abspath(src), os.path.join(d, f"{PLAT}.json"))
        cats = gen_rhel9.CATS
        gen_rhel9.CATS = d
        try:
            gen_rhel9.generate(PLAT)
        finally:
            gen_rhel9.CATS = cats
    # complete_note names gen_rhel9.py <platform>; this platform is regenerated through this wrapper
    path = os.path.join(gen_rhel9.STIG, PLAT, f"stig_{PLAT}_complete.rego")
    text = open(path).read().replace(f"(tools/stig_generators/gen_rhel9.py {PLAT})", "(tools/stig_generators/gen_almalinux9.py)")
    open(path, "w").write(text)


if __name__ == "__main__":
    main()
