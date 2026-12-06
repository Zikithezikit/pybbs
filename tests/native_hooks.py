"""The test-only entry points of the native module, with their types.

pybbs._native.test_hooks exists only in a build with PYBBS_TEST_HOOKS=ON, so
the generated stub does not describe it. This protocol does, for mypy.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, cast

from pybbs import _native

if TYPE_CHECKING:
    from collections.abc import Sequence


class Hooks(Protocol):
    """Signatures of the functions in src/bindings/test_hooks.cpp."""

    def shake256(self, data: bytes, output_size: int, /) -> bytes: ...
    def shake256_in_pieces(self, data: bytes, output_size: int, piece_size: int, /) -> bytes: ...
    def expand_message(self, suite: int, message: bytes, dst: bytes, size: int, /) -> bytes: ...
    def hash_to_scalar(self, suite: int, message: bytes, dst: bytes, /) -> bytes: ...
    def hash_to_curve_g1(self, suite: int, message: bytes, dst: bytes, /) -> bytes: ...
    def api_id(self, suite: int, /) -> bytes: ...
    def create_generators(self, suite: int, count: int, split: int, /) -> list[bytes]: ...
    def fixed_point_p1(self, suite: int, /) -> bytes: ...
    def compute_p1(self, suite: int, /) -> bytes: ...
    def messages_to_scalars(self, suite: int, messages: Sequence[bytes], /) -> list[bytes]: ...
    def seeded_random_scalars(
        self, suite: int, seed: bytes, dst: bytes, count: int, /
    ) -> list[bytes]: ...


def load() -> Hooks:
    """Return the test-only submodule. Fails in a build without it."""
    return cast("Hooks", _native.test_hooks)  # type: ignore[attr-defined]
