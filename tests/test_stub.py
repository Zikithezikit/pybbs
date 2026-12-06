"""The committed stub of the native module must match the generated one."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pybbs

# A development build has the test-only submodule, which stubgen imports in
# the stub of its parent, followed by a blank line. The committed stub
# describes a release build.
TEST_HOOKS_IMPORT = "from pybbs._native import test_hooks as test_hooks\n\n"


def test_committed_stub_matches_the_native_module(tmp_path: Path, *, release_build: bool) -> None:
    generated = tmp_path / "_native.pyi"
    subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, "-m", "nanobind.stubgen", "-q", "-m", "pybbs._native", "-o", generated],
        check=True,
    )
    stub = generated.read_text(encoding="utf-8")
    assert (TEST_HOOKS_IMPORT in stub) is not release_build
    committed = Path(pybbs.__file__).with_name("_native.pyi")
    assert committed.read_text(encoding="utf-8") == stub.replace(TEST_HOOKS_IMPORT, ""), (
        "src/pybbs/_native.pyi is out of date; regenerate it from a release build with "
        "python -m nanobind.stubgen -m pybbs._native -o src/pybbs/_native.pyi"
    )
