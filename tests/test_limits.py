"""The limits in the Python package are the ones of the core."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from pybbs import _limits

if TYPE_CHECKING:
    from native_hooks import Hooks


@pytest.mark.hooks
def test_python_limits_match_the_core(hooks: Hooks) -> None:
    python = {name: value for name, value in vars(_limits).items() if name.isupper()}
    assert python == hooks.limits()


def test_documented_sizes() -> None:
    assert _limits.SECRET_KEY_SIZE == 32
    assert _limits.PUBLIC_KEY_SIZE == 96
    assert _limits.SIGNATURE_SIZE == 80
    assert _limits.PROOF_SIZE_FLOOR == 3 * 48 + 4 * 32
