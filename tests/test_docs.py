"""The examples in the documentation run and the documented names exist."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import pybbs

ROOT = Path(__file__).resolve().parent.parent
PYTHON_BLOCK = re.compile(r"^```python\n(.*?)^```", re.DOTALL | re.MULTILINE)


def python_blocks(path: Path) -> list[str]:
    return PYTHON_BLOCK.findall(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("index", range(len(python_blocks(ROOT / "README.md"))))
def test_readme_examples_run(index: int) -> None:
    code = python_blocks(ROOT / "README.md")[index]
    exec(compile(code, f"README.md example {index + 1}", "exec"), {})  # noqa: S102


def test_the_readme_has_examples() -> None:
    assert len(python_blocks(ROOT / "README.md")) >= 2


def test_every_public_name_is_in_the_api_reference() -> None:
    reference = (ROOT / "docs" / "api.md").read_text(encoding="utf-8")
    missing = [name for name in pybbs.__all__ if name != "__version__" and name not in reference]
    assert missing == []


def test_the_docs_link_to_files_that_exist() -> None:
    link = re.compile(r"\]\(([^)#:]+)(?:#[^)]*)?\)")
    documents = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
    broken = [
        f"{document.name}: {target}"
        for document in documents
        for target in link.findall(document.read_text(encoding="utf-8"))
        if not (document.parent / target).exists()
    ]
    assert broken == []
