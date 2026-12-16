#!/usr/bin/env python3
"""Bump the fork version by one minor step and sync every version string.

Version scheme: ``<major>.<minor>`` in the top-level ``VERSION`` file
(seeded at 1.4, upstream's latest release tag, so the first automated
update bumps to 1.5, then 1.6, ...).  Every automated update that
produces a release bumps the minor number exactly once.  The same
version is written to:

  * ``VERSION``                                   ``1.1``
  * ``EfiGuardPkg.dec``   PACKAGE_VERSION         ``1.01``  (EDK2 style)
  * ``EfiGuardPkg.dsc``   PLATFORM_VERSION        ``1.01``
  * ``EfiGuardDxe/EfiGuardDxe.inf`` VERSION_STRING ``1.1``
  * ``Application/Loader/Loader.inf`` VERSION_STRING ``1.1``
  * ``Application/EfiDSEFix/src/resource.rc`` FILEVERSION / PRODUCTVERSION
    and the matching string values                ``1,1,0,0`` / ``1.1.0.0``

Usage:
    python scripts/bump_version.py            # bump and sync
    python scripts/bump_version.py --sync     # sync current VERSION, no bump
    python scripts/bump_version.py --check    # print current, change nothing

When run under GitHub Actions the new version is also written to
``$GITHUB_OUTPUT`` as ``version=<major>.<minor>``.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION_FILE = ROOT / "VERSION"

# (relative path, regex with one capture group for the version, formatter)
SYNC_TARGETS = [
    ("EfiGuardPkg.dec",
     re.compile(r"(PACKAGE_VERSION\s*=\s*)[0-9]+(?:\.[0-9]+)?"),
     lambda major, minor: f"{major}.{minor:02d}"),
    ("EfiGuardPkg.dsc",
     re.compile(r"(PLATFORM_VERSION\s*=\s*)[0-9]+(?:\.[0-9]+)?"),
     lambda major, minor: f"{major}.{minor:02d}"),
    ("EfiGuardDxe/EfiGuardDxe.inf",
     re.compile(r"(VERSION_STRING\s*=\s*)[0-9]+(?:\.[0-9]+)?"),
     lambda major, minor: f"{major}.{minor}"),
    ("Application/Loader/Loader.inf",
     re.compile(r"(VERSION_STRING\s*=\s*)[0-9]+(?:\.[0-9]+)?"),
     lambda major, minor: f"{major}.{minor}"),
]

RESOURCE_RC = "Application/EfiDSEFix/src/resource.rc"


def read_version() -> tuple[int, int]:
    if VERSION_FILE.exists():
        text = VERSION_FILE.read_text(encoding="utf-8").strip()
        match = re.fullmatch(r"(\d+)\.(\d+)", text)
        if match:
            return int(match.group(1)), int(match.group(2))
        raise SystemExit(f"Unparseable VERSION file contents: {text!r} (want e.g. 1.0)")
    # First run before VERSION was seeded: upstream's latest release tag.
    return 1, 4


def sync(major: int, minor: int) -> list[str]:
    changed: list[str] = []
    VERSION_FILE.write_text(f"{major}.{minor}\n", encoding="utf-8")
    changed.append("VERSION")

    for rel_path, pattern, fmt in SYNC_TARGETS:
        path = ROOT / rel_path
        if not path.exists():
            print(f"::warning::{rel_path} not found; skipping version sync")
            continue
        text = path.read_text(encoding="utf-8")
        new_text, count = pattern.subn(rf"\g<1>{fmt(major, minor)}", text, count=1)
        if count == 0:
            print(f"::warning::no version string matched in {rel_path}")
            continue
        if new_text != text:
            path.write_text(new_text, encoding="utf-8")
            changed.append(rel_path)

    rc_path = ROOT / RESOURCE_RC
    if rc_path.exists():
        text = rc_path.read_text(encoding="utf-8")
        comma = f"{major},{minor},0,0"
        dotted = f"{major}.{minor}.0.0"
        new_text = re.sub(r"(FILEVERSION\s+)\d+,\d+,\d+,\d+", rf"\g<1>{comma}", text)
        new_text = re.sub(r"(PRODUCTVERSION\s+)\d+,\d+,\d+,\d+", rf"\g<1>{comma}", new_text)
        new_text = re.sub(
            r'(VALUE\s+"(?:FileVersion|ProductVersion)"\s*,\s*")\d+\.\d+\.\d+\.\d+(")',
            rf"\g<1>{dotted}\g<2>", new_text)
        if new_text != text:
            rc_path.write_text(new_text, encoding="utf-8")
            changed.append(RESOURCE_RC)
    else:
        print(f"::warning::{RESOURCE_RC} not found; skipping version sync")

    return changed


def main(argv: list[str]) -> int:
    major, minor = read_version()
    if "--check" in argv:
        print(f"{major}.{minor}")
        return 0
    if "--sync" in argv:
        changed = sync(major, minor)
        print(f"Synced version {major}.{minor} (updated: {', '.join(changed)})")
        return 0

    minor += 1
    changed = sync(major, minor)
    version = f"{major}.{minor}"
    print(f"Bumped version to {version} (updated: {', '.join(changed)})")

    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as handle:
            handle.write(f"version={version}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
