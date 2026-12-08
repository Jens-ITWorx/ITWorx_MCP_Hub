"""Read a bounded window of UTF-8 text by byte offset, never splitting a character."""

from __future__ import annotations

MAX_WINDOW_BYTES = 200_000


def _char_start(raw: bytes, index: int) -> int:
    """Move ``index`` back to the first byte of the UTF-8 character it falls in."""

    index = max(0, min(index, len(raw)))
    while 0 < index < len(raw) and raw[index] & 0xC0 == 0x80:
        index -= 1
    return index


def utf8_window(raw: bytes, offset: int, max_bytes: int) -> tuple[str, int | None]:
    """Return the text in ``raw[offset:offset+max_bytes]`` and the next offset.

    Both edges snap back to a character boundary, so consecutive windows
    concatenate to the original text. ``None`` means the end was reached.
    """

    if offset < 0:
        raise ValueError("offset must not be negative")
    if not 1 <= max_bytes <= MAX_WINDOW_BYTES:
        raise ValueError(f"maxBytes must be between 1 and {MAX_WINDOW_BYTES}")
    if offset > len(raw):
        raise ValueError("offset is beyond the end of the content")
    start = _char_start(raw, offset)
    end = start + max_bytes
    if end >= len(raw):
        return raw[start:].decode("utf-8", errors="replace"), None
    end = _char_start(raw, end)
    if end <= start:  # a single character larger than the window
        end = start + max_bytes
    return raw[start:end].decode("utf-8", errors="replace"), end
