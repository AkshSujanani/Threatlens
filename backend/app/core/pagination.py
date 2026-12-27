"""Opaque cursors for newest-first lists.

Lists are ordered by primary key. `uuidv7()` keys and identity columns both grow with time, so
this is creation order, it has no ties, and it uses the primary key index.
"""

import base64
import binascii
from collections.abc import Callable, Sequence
from uuid import UUID

from app.core.errors import ApiError

MAX_BIGINT = 2**63 - 1


def encode_cursor(last_key: UUID | int) -> str:
    return base64.urlsafe_b64encode(str(last_key).encode()).decode().rstrip("=")


def _decode[K](cursor: str, parse: Callable[[str], K]) -> K:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        return parse(base64.b64decode(padded, altchars=b"-_", validate=True).decode())
    except binascii.Error, ValueError:  # includes UnicodeDecodeError
        raise ApiError(422, "invalid_cursor", "The cursor is not valid") from None


def decode_uuid_cursor(cursor: str) -> UUID:
    return _decode(cursor, UUID)


def decode_int_cursor(cursor: str) -> int:
    def parse(text: str) -> int:
        value = int(text)
        if not 0 <= value <= MAX_BIGINT:
            raise ValueError("out of range")
        return value

    return _decode(cursor, parse)


def split_page[R](
    rows: Sequence[R], limit: int, key: Callable[[R], UUID | int]
) -> tuple[Sequence[R], str | None]:
    """Fetch `limit + 1` rows and pass them here. Returns the page and its `next_cursor`."""
    if len(rows) <= limit:
        return rows, None
    page = rows[:limit]
    return page, encode_cursor(key(page[-1]))
