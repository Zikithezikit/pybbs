#!/usr/bin/env python3
"""Download the external test vectors and check them against the manifest.

tests/vectors/manifest.json pins every source by commit and every file by its
SHA-256. The files are stored under tests/vectors/external/, which is not
committed. A file that is already there is only checked. A file whose digest
does not match the manifest is an error, whether it was just downloaded or
found on disk: the script never replaces it silently.

With --offline nothing is downloaded and a missing file is an error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "tests" / "vectors" / "manifest.json"
EXTERNAL = ROOT / "tests" / "vectors" / "external"
RAW_URL = "https://raw.githubusercontent.com/{repository}/{commit}/{path}"
DOWNLOAD_TIMEOUT_SECONDS = 60
# Characters that are fine in a URL path but not in a Windows file name.
UNSAFE_NAME_CHARACTERS = ':*?"<>|'


def local_path(section: str, name: str) -> Path:
    """Return where a manifest file is stored on disk."""
    safe = name
    for character in UNSAFE_NAME_CHARACTERS:
        safe = safe.replace(character, "_")
    return EXTERNAL / section / safe


def source_url(source: dict[str, object], name: str) -> str:
    """Build the download URL of one file of a manifest section."""
    directory = str(source["directory"]).strip("/")
    path = f"{directory}/{name}" if directory not in {"", "."} else name
    return RAW_URL.format(
        repository=source["repository"],
        commit=source["commit"],
        path=urllib.parse.quote(path),
    )


def download(url: str) -> bytes:
    """Fetch a URL and return the body."""
    if not url.startswith("https://raw.githubusercontent.com/"):
        msg = f"refusing to download from {url}"
        raise ValueError(msg)
    with urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:  # noqa: S310
        body: bytes = response.read()
    return body


def ensure_file(section: str, source: dict[str, object], name: str, *, offline: bool) -> str | None:
    """Make sure one file is present and correct. Return an error or None."""
    expected = dict(source["files"])[name]  # type: ignore[call-overload]
    target = local_path(section, name)
    if target.exists():
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected:
            return f"{section}/{name}: SHA-256 is {actual}, the manifest says {expected}"
        return None
    if offline:
        return f"{section}/{name}: missing"
    body = download(source_url(source, name))
    actual = hashlib.sha256(body).hexdigest()
    if actual != expected:
        return f"{section}/{name}: downloaded SHA-256 is {actual}, the manifest says {expected}"
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".part")
    temporary.write_bytes(body)
    temporary.replace(target)
    return None


def main() -> int:
    """Fetch or check every file in the manifest."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--offline", action="store_true", help="check only, never download")
    options = parser.parse_args()

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    errors = []
    count = 0
    for section, source in manifest.items():
        for name in source["files"]:
            count += 1
            error = ensure_file(section, source, name, offline=options.offline)
            if error is not None:
                errors.append(error)
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        print(f"{len(errors)} of {count} vector files are missing or wrong", file=sys.stderr)
        return 1
    print(f"{count} vector files match tests/vectors/manifest.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
