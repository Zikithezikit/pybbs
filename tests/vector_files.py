"""Access to the external test vectors, with their pinned digests enforced.

Every read goes through the manifest: a file that is missing or whose SHA-256
differs from tests/vectors/manifest.json fails the test that asked for it.
"""

from __future__ import annotations

import functools
import hashlib
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "tests" / "vectors" / "manifest.json"
EXTERNAL = ROOT / "tests" / "vectors" / "external"
SUITE_DIRECTORIES = ("bls12-381-sha-256", "bls12-381-shake-256")
# The same replacement scripts/fetch_vectors.py applies to file names.
UNSAFE_NAME_CHARACTERS = ':*?"<>|'


class VectorFileError(Exception):
    """A vector file is missing or does not match the manifest."""


@functools.cache
def manifest() -> dict[str, Any]:
    """Return the parsed manifest."""
    loaded: dict[str, Any] = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    return loaded


def path(section: str, name: str) -> Path:
    """Return the local path of a manifest file."""
    safe = name
    for character in UNSAFE_NAME_CHARACTERS:
        safe = safe.replace(character, "_")
    return EXTERNAL / section / safe


@functools.cache
def read_bytes(section: str, name: str) -> bytes:
    """Return the verified content of a manifest file."""
    files = manifest()[section]["files"]
    if name not in files:
        msg = f"{section}/{name} is not in the manifest"
        raise VectorFileError(msg)
    target = path(section, name)
    if not target.exists():
        msg = f"{target} is missing; run scripts/fetch_vectors.py"
        raise VectorFileError(msg)
    content = target.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    if digest != files[name]:
        msg = f"{target} has SHA-256 {digest}, the manifest says {files[name]}"
        raise VectorFileError(msg)
    return content


def load_json(section: str, name: str) -> Any:  # noqa: ANN401 - arbitrary JSON
    """Return the parsed JSON of a verified manifest file."""
    return json.loads(read_bytes(section, name))


def bbs_fixture(suite_directory: str, name: str) -> Any:  # noqa: ANN401 - arbitrary JSON
    """Return one fixture of a BBS ciphersuite, for example 'keypair.json'."""
    return load_json("bbs", f"{suite_directory}/{name}")


def bbs_fixture_names(kind: str) -> list[str]:
    """Return the fixture file names of a kind ('signature' or 'proof')."""
    prefix = f"{SUITE_DIRECTORIES[0]}/{kind}/"
    names = [
        name.removeprefix(prefix) for name in manifest()["bbs"]["files"] if name.startswith(prefix)
    ]
    return sorted(f"{kind}/{name}" for name in names)
