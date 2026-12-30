#!/usr/bin/env python3
"""The 800-53 spine is joined from the STIG release each module implements.

    python3 scripts/check_spine_releases.py          (make check-spine-releases)

standards.yaml holds the release each stig_* module implements (make check-standards ties it to the module text).
crosswalk/stig_800_53/data.json holds, in meta.joined_from, the release whose CCIs were read for each of them
(tools/stig_generators/gen_crosswalk.py writes it on a join). A module that moves to a new release without a re-join
leaves its new rules off the spine and its changed rules on old controls; this check fails on it.
"""
import json
import os
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# modules with no STIG rule on the spine. Joining one means removing it from this list.
NOT_ON_SPINE = {"stig_windows_server_2016", "stig_windows_server_2019"}


def problems(standards, joined, not_on_spine=frozenset(NOT_ON_SPINE)):
    """standards: framework key -> module release; joined: framework key -> release the spine was joined from."""
    out = []
    for key, version in sorted(standards.items()):
        if key in not_on_spine:
            if key in joined:
                out.append(f"{key}: joined now; remove it from NOT_ON_SPINE")
        elif key not in joined:
            out.append(f"{key}: no release recorded in meta.joined_from; join it with gen_crosswalk.py")
        elif joined[key] != version:
            out.append(f"{key}: module implements {version}, spine joined from {joined[key]}")
    out += [f"{key}: on the spine but not in standards.yaml" for key in sorted(set(joined) - set(standards))]
    return out


def main():
    with open(os.path.join(ROOT, "standards.yaml")) as f:
        frameworks = yaml.safe_load(f)["frameworks"]
    standards = {k: v["standards"][0]["version"] for k, v in frameworks.items() if k.startswith("stig_")}
    with open(os.path.join(ROOT, "crosswalk", "stig_800_53", "data.json")) as f:
        joined = {k: v["version"] for k, v in json.load(f)["meta"].get("joined_from", {}).items()}
    found = problems(standards, joined)
    for line in found:
        print(line)
    if found:
        sys.exit(f"spine releases: {len(found)} problem(s); re-join with tools/stig_generators/gen_crosswalk.py")
    print(f"spine releases current: {len(joined)} STIGs joined from the release their module implements; "
          f"not on the spine: {', '.join(sorted(NOT_ON_SPINE))}")


if __name__ == "__main__":
    main()
