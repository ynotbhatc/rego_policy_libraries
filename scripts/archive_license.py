#!/usr/bin/env python3
"""Put the repository's LICENSE and NOTICE at the root of a .tar.gz the library distributes, or check them.

    python3 scripts/archive_license.py bundle.tar.gz [more.tar.gz ...]   # add (idempotent)
    python3 scripts/archive_license.py --check bundle.tar.gz [...]       # exit 1 unless both are present and
                                                                         # byte-identical to the repository's

Every copy of the library that leaves the repository (the OPA bundle on GHCR, the WebAssembly bundles and the
converter archives attached to a release) carries the same Apache-2.0 LICENSE and NOTICE as the source
(Apache-2.0 section 4). OPA ignores files in a bundle that are not policy, data, a manifest or a signature, so
the two files do not change what a bundle evaluates; scripts/check_bundle.py loads the bundle after they are added.
"""
import gzip
import io
import pathlib
import sys
import tarfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
NAMES = ("LICENSE", "NOTICE")


def _base(name):
    """the member's path without tar's leading "./" or opa's leading "/" (".NOTICE" stays ".NOTICE")"""
    while name.startswith("./") or name.startswith("/"):
        name = name[2:] if name.startswith("./") else name[1:]
    return name


def add(archive: pathlib.Path) -> None:
    with tarfile.open(archive, "r:gz") as src:
        members = [(m, src.extractfile(m).read() if m.isfile() else None) for m in src.getmembers()]
    # opa build writes member names with a leading "/"; keep the archive's own style for the two new members.
    prefix = "/" if any(m.name.startswith("/") for m, _ in members) else ""
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as dst:
        for m, data in members:
            if _base(m.name) in NAMES:
                continue
            dst.addfile(m, io.BytesIO(data) if data is not None else None)
        for name in NAMES:
            data = (ROOT / name).read_bytes()
            info = tarfile.TarInfo(prefix + name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            dst.addfile(info, io.BytesIO(data))
    archive.write_bytes(buf.getvalue())


def problems(archive: pathlib.Path) -> list:
    errs = []
    with tarfile.open(archive, "r:gz") as tar:
        found = {_base(m.name): tar.extractfile(m).read() for m in tar.getmembers() if m.isfile() and _base(m.name) in NAMES}
    for name in NAMES:
        if name not in found:
            errs.append(f"{archive.name}: no {name} at the archive root")
        elif found[name] != (ROOT / name).read_bytes():
            errs.append(f"{archive.name}: {name} differs from the repository's {name}")
    return errs


def main() -> int:
    args = sys.argv[1:]
    check = "--check" in args
    archives = [pathlib.Path(a) for a in args if a != "--check"]
    if not archives:
        print(__doc__)
        return 2
    errs = []
    for a in archives:
        if not check:
            add(a)
        errs += problems(a)
    for e in errs:
        print("ERROR:", e)
    if not errs:
        print(f"LICENSE and NOTICE {'present in' if check else 'added to'} {len(archives)} archive(s)")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
