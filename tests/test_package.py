"""Checks on the package as installed: import, metadata and exception types."""

from __future__ import annotations

import re

import pybbs
from pybbs import _native


def test_import_runs_the_self_test() -> None:
    # Importing pybbs already ran it; a second run must pass as well.
    _native.self_test()


def test_version_is_a_pep440_string() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+((a|b|rc)\d+)?(\.dev\d+)?", pybbs.__version__)


def test_every_exception_derives_from_bbs_error() -> None:
    names = [name for name in pybbs.__all__ if name.endswith("Error")]
    assert "BbsError" in names
    for name in names:
        assert issubclass(getattr(pybbs, name), pybbs.BbsError)


def test_exception_bases_match_their_meaning() -> None:
    assert issubclass(pybbs.InvalidInputError, ValueError)
    assert issubclass(pybbs.KeyMismatchError, pybbs.InvalidInputError)
    assert issubclass(pybbs.SelfTestError, ImportError)
    assert not issubclass(pybbs.InvalidSignatureError, ValueError)


def test_all_names_exist() -> None:
    for name in pybbs.__all__:
        assert hasattr(pybbs, name)


def test_test_hooks_exist_exactly_in_development_builds(*, release_build: bool) -> None:
    # A wheel must not carry the test-only entry points, and a development
    # build must have them or the tests that need them would not run.
    assert hasattr(_native, "test_hooks") is not release_build
