from __future__ import annotations

import base64

import pytest

from packages.connector_kit.gitea import GiteaError, decode_file_window
from packages.connector_kit.text_window import utf8_window


def test_windows_concatenate_back_to_the_original_text_without_splitting_characters() -> None:
    text = "héllo wörld — ✓ " * 50
    raw = text.encode("utf-8")
    parts: list[str] = []
    offset: int | None = 0
    while offset is not None:
        chunk, offset = utf8_window(raw, offset, 7)
        parts.append(chunk)
    assert "".join(parts) == text
    assert all("�" not in part for part in parts)


def test_a_short_text_fits_in_one_window() -> None:
    assert utf8_window(b"abc", 0, 10) == ("abc", None)


@pytest.mark.parametrize(("offset", "max_bytes"), [(-1, 10), (0, 0), (0, 200_001), (4, 10)])
def test_invalid_windows_are_rejected(offset: int, max_bytes: int) -> None:
    with pytest.raises(ValueError):
        utf8_window(b"abc", offset, max_bytes)


def test_gitea_file_window_reports_next_offset_and_total() -> None:
    payload = {"content": base64.b64encode(b"0123456789").decode(), "sha": "abc"}
    assert decode_file_window(payload, 0, 4) == ("0123", 4, 10, "abc")
    assert decode_file_window(payload, 8, 4) == ("89", None, 10, "abc")
    with pytest.raises(GiteaError):
        decode_file_window(payload, 11, 4)
