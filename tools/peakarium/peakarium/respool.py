# SPDX-License-Identifier: GPL-2.0-or-later
"""Decode the binary Android ResStringPool chunk shared by AXML and ARSC."""

from __future__ import annotations

import struct

_UTF8_FLAG = 0x100
_CHUNK_STRING_POOL = 0x0001


def _read_utf8_length(
    chunk: bytes, pos: int, fail: type[ValueError]
) -> tuple[int, int]:
    if pos >= len(chunk):
        raise fail("truncated UTF-8 length")
    first = chunk[pos]
    pos += 1
    if first & 0x80:
        if pos >= len(chunk):
            raise fail("truncated UTF-8 length")
        return ((first & 0x7F) << 8) | chunk[pos], pos + 1
    return first, pos


def parse_string_pool(chunk: bytes, error_type: type[ValueError]) -> list[str]:
    """Decode one ResStringPool chunk (UTF-8 or UTF-16) using error_type."""
    fail = error_type
    if len(chunk) < 28:
        raise fail("truncated string pool")
    chunk_type, header_size, total_size = struct.unpack_from("<HHI", chunk, 0)
    if chunk_type != _CHUNK_STRING_POOL:
        raise fail("chunk is not a string pool")
    if header_size < 28 or total_size < header_size or total_size > len(chunk):
        raise fail("invalid string pool header")
    string_count = struct.unpack_from("<I", chunk, 8)[0]
    flags = struct.unpack_from("<I", chunk, 16)[0]
    strings_start = struct.unpack_from("<I", chunk, 20)[0]
    table_end = 28 + string_count * 4
    if table_end > len(chunk):
        raise fail("truncated string pool offset table")
    if strings_start < table_end or strings_start > len(chunk):
        raise fail("invalid string pool data start")
    utf8 = bool(flags & _UTF8_FLAG)
    strings: list[str] = []
    for index in range(string_count):
        offset = struct.unpack_from("<I", chunk, 28 + index * 4)[0]
        pos = strings_start + offset
        if pos >= len(chunk):
            raise fail("string offset is outside the pool")
        if utf8:
            _, pos = _read_utf8_length(chunk, pos, fail)
            byte_length, pos = _read_utf8_length(chunk, pos, fail)
            end = pos + byte_length
            if end > len(chunk):
                raise fail("truncated UTF-8 string")
            try:
                strings.append(chunk[pos:end].decode("utf-8"))
            except UnicodeDecodeError as error:
                raise fail("invalid UTF-8 string in pool") from error
        else:
            if pos + 2 > len(chunk):
                raise fail("truncated UTF-16 string length")
            length = struct.unpack_from("<H", chunk, pos)[0]
            pos += 2
            if length & 0x8000:
                if pos + 2 > len(chunk):
                    raise fail("truncated UTF-16 string length")
                length = ((length & 0x7FFF) << 16) | struct.unpack_from(
                    "<H", chunk, pos
                )[0]
                pos += 2
            end = pos + length * 2
            if end > len(chunk):
                raise fail("truncated UTF-16 string")
            try:
                strings.append(chunk[pos:end].decode("utf-16-le"))
            except UnicodeDecodeError as error:
                raise fail("invalid UTF-16 string in pool") from error
    return strings
