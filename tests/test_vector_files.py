"""The vector manifest is complete, enforced, and tamper-evident."""

from __future__ import annotations

import importlib.util
import sys
from typing import TYPE_CHECKING

import pytest
import vector_files

if TYPE_CHECKING:
    from pathlib import Path
    from types import ModuleType

SCRIPT_PATH = vector_files.ROOT / "scripts" / "fetch_vectors.py"
SHA256_HEX_LENGTH = 64
FULL_COMMIT_LENGTH = 40


@pytest.fixture(scope="module")
def fetch_vectors() -> ModuleType:
    spec = importlib.util.spec_from_file_location("fetch_vectors", SCRIPT_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def all_manifest_files() -> list[tuple[str, str]]:
    return [
        (section, name)
        for section, source in vector_files.manifest().items()
        for name in source["files"]
    ]


def test_manifest_pins_full_commits_and_digests() -> None:
    for section, source in vector_files.manifest().items():
        assert len(source["commit"]) == FULL_COMMIT_LENGTH, section
        assert source["files"], section
        for digest in source["files"].values():
            assert len(digest) == SHA256_HEX_LENGTH
            int(digest, 16)


@pytest.mark.parametrize(("section", "name"), all_manifest_files())
def test_every_manifest_file_is_present_and_unchanged(section: str, name: str) -> None:
    assert vector_files.read_bytes(section, name)


def test_bbs_manifest_covers_both_suites_completely() -> None:
    names = set(vector_files.manifest()["bbs"]["files"])
    assert "messages.json" in names
    for suite in vector_files.SUITE_DIRECTORIES:
        for name in ("keypair", "MapMessageToScalarAsHash", "generators", "h2s", "mockedRng"):
            assert f"{suite}/{name}.json" in names
        assert sum(name.startswith(f"{suite}/signature/") for name in names) == 10
        assert sum(name.startswith(f"{suite}/proof/") for name in names) == 15


def test_unknown_file_is_refused() -> None:
    with pytest.raises(vector_files.VectorFileError, match="not in the manifest"):
        vector_files.read_bytes("bbs", "no-such-file.json")


def test_fetch_script_reports_a_changed_file(
    fetch_vectors: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fetch_vectors, "EXTERNAL", tmp_path)
    source = vector_files.manifest()["bbs"]
    target = fetch_vectors.local_path("bbs", "messages.json")
    target.parent.mkdir(parents=True)
    original = vector_files.read_bytes("bbs", "messages.json")

    target.write_bytes(original)
    assert fetch_vectors.ensure_file("bbs", source, "messages.json", offline=True) is None

    target.write_bytes(original + b" ")
    error = fetch_vectors.ensure_file("bbs", source, "messages.json", offline=True)
    assert error is not None
    assert "the manifest says" in error
    # The script must not have "repaired" the file.
    assert target.read_bytes() == original + b" "


def test_fetch_script_reports_a_missing_file_when_offline(
    fetch_vectors: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fetch_vectors, "EXTERNAL", tmp_path)
    source = vector_files.manifest()["bbs"]
    error = fetch_vectors.ensure_file("bbs", source, "messages.json", offline=True)
    assert error is not None
    assert error.endswith("missing")


def test_fetch_script_rejects_a_download_with_the_wrong_digest(
    fetch_vectors: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fetch_vectors, "EXTERNAL", tmp_path)
    monkeypatch.setattr(fetch_vectors, "download", lambda _url: b"not the pinned content")
    source = vector_files.manifest()["bbs"]
    error = fetch_vectors.ensure_file("bbs", source, "messages.json", offline=False)
    assert error is not None
    assert "downloaded SHA-256" in error
    assert not fetch_vectors.local_path("bbs", "messages.json").exists()


def test_fetch_script_builds_pinned_urls_and_safe_names(fetch_vectors: ModuleType) -> None:
    source = vector_files.manifest()["rfc9380"]
    name = "BLS12381G1_XMD:SHA-256_SSWU_RO_.json"
    url = fetch_vectors.source_url(source, name)
    assert url.startswith("https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hash-to-curve/")
    assert source["commit"] in url
    assert ":SHA" not in url
    assert ":" not in fetch_vectors.local_path("rfc9380", name).name
    with pytest.raises(ValueError, match="refusing"):
        fetch_vectors.download("https://example.com/file")
