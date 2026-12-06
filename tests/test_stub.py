"""The committed stub of the native module must match the generated one."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pybbs


def test_committed_stub_matches_the_native_module(tmp_path: Path) -> None:
    generated = tmp_path / "_native.pyi"
    subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, "-m", "nanobind.stubgen", "-q", "-m", "pybbs._native", "-o", generated],
        check=True,
    )
    committed = Path(pybbs.__file__).with_name("_native.pyi")
    assert committed.read_text(encoding="utf-8") == generated.read_text(encoding="utf-8"), (
        "src/pybbs/_native.pyi is out of date; regenerate it with "
        "python -m nanobind.stubgen -m pybbs._native -o src/pybbs/_native.pyi"
    )
