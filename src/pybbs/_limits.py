"""Sizes and limits. They mirror src/core/limits.hpp; a test compares the two."""

from __future__ import annotations

from typing import Final

SCALAR_SIZE: Final = 32
SECRET_KEY_SIZE: Final = 32
PUBLIC_KEY_SIZE: Final = 96
SIGNATURE_SIZE: Final = 80
# A proof is this long plus SCALAR_SIZE for each undisclosed message.
PROOF_SIZE_FLOOR: Final = 272

MAX_MESSAGES: Final = 65_535
MAX_MESSAGE_SIZE: Final = 16 * 1024 * 1024
MAX_HEADER_SIZE: Final = MAX_MESSAGE_SIZE
MAX_PRESENTATION_HEADER_SIZE: Final = MAX_MESSAGE_SIZE
MAX_TOTAL_MESSAGE_SIZE: Final = 256 * 1024 * 1024

MIN_KEY_MATERIAL_SIZE: Final = 32
MAX_KEY_MATERIAL_SIZE: Final = 65_535
MAX_KEY_INFO_SIZE: Final = 65_535
MAX_KEY_DST_SIZE: Final = 255
