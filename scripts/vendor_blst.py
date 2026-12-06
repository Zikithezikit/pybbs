#!/usr/bin/env python3
"""Copy the pinned blst sources into extern/blst, or check that they match.

extern/blst.json names the upstream repository, the release tag, the commit
that tag points to and the paths we keep. Without arguments this script
replaces extern/blst with those paths from that commit. With --check it
compares instead and exits non-zero on any difference, so a local edit to the
vendored tree cannot go unnoticed.

To move to a new blst release, edit the tag and commit in extern/blst.json,
run this script and commit the result on its own.
"""

from __future__ import annotations

import argparse
import filecmp
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN_FILE = ROOT / "extern" / "blst.json"
VENDOR_DIR = ROOT / "extern" / "blst"


def run_git(args: list[str], cwd: Path) -> str:
    """Run git and return its stdout, raising on failure."""
    result = subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["git", *args],  # noqa: S607 - git comes from PATH by design
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def fetch_upstream(pin: dict[str, object], workdir: Path) -> Path:
    """Fetch the pinned commit into workdir and return the checkout path."""
    checkout = workdir / "blst"
    checkout.mkdir()
    # blst uses SHA-1 object names; say so in case git defaults to SHA-256.
    run_git(["init", "--quiet", "--object-format=sha1"], checkout)
    run_git(["remote", "add", "origin", str(pin["repository"])], checkout)
    run_git(["fetch", "--quiet", "--depth", "1", "origin", f"refs/tags/{pin['tag']}"], checkout)
    run_git(["checkout", "--quiet", "FETCH_HEAD"], checkout)
    head = run_git(["rev-parse", "HEAD"], checkout)
    if head != pin["commit"]:
        msg = f"tag {pin['tag']} is at {head}, but extern/blst.json pins {pin['commit']}"
        raise SystemExit(msg)
    return checkout


def copy_paths(checkout: Path, paths: list[str], destination: Path) -> None:
    """Replace destination with the selected paths of the checkout."""
    if destination.exists():
        shutil.rmtree(destination)
    for relative in paths:
        source = checkout / relative
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if source.is_dir():
            shutil.copytree(source, target)
        else:
            shutil.copy2(source, target)


def list_files(base: Path) -> set[str]:
    """Return every file below base as a POSIX path relative to it."""
    return {path.relative_to(base).as_posix() for path in base.rglob("*") if path.is_file()}


def differences(expected: Path, actual: Path) -> list[str]:
    """Describe how the tree at actual differs from the tree at expected."""
    expected_files = list_files(expected)
    actual_files = list_files(actual) if actual.exists() else set()
    report = [f"missing: {name}" for name in sorted(expected_files - actual_files)]
    report += [f"unexpected: {name}" for name in sorted(actual_files - expected_files)]
    report += [
        f"modified: {name}"
        for name in sorted(expected_files & actual_files)
        if not filecmp.cmp(expected / name, actual / name, shallow=False)
    ]
    return report


def main() -> int:
    """Vendor or check blst according to the command line."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare instead of copying")
    options = parser.parse_args()

    pin = json.loads(PIN_FILE.read_text(encoding="utf-8"))
    paths = [str(path) for path in pin["paths"]]
    with tempfile.TemporaryDirectory() as tmp:
        checkout = fetch_upstream(pin, Path(tmp))
        if not options.check:
            copy_paths(checkout, paths, VENDOR_DIR)
            print(f"extern/blst now holds blst {pin['tag']} ({pin['commit']})")
            return 0
        staged = Path(tmp) / "expected"
        copy_paths(checkout, paths, staged)
        report = differences(staged, VENDOR_DIR)
    for line in report:
        print(line, file=sys.stderr)
    if report:
        print(f"extern/blst differs from blst {pin['tag']}", file=sys.stderr)
        return 1
    print(f"extern/blst matches blst {pin['tag']} ({pin['commit']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
