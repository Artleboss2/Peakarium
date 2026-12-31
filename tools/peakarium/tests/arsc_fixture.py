# SPDX-License-Identifier: GPL-2.0-or-later
"""Build small binary resources.arsc files for tests."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

TYPE_STRING = 0x03
TYPE_REFERENCE = 0x01
FLAG_SPARSE = 0x01
FLAG_OFFSET16 = 0x02


def _utf8_length(value: int) -> bytes:
    if value >= 0x80:
        return bytes([0x80 | ((value >> 8) & 0x7F), value & 0xFF])
    return bytes([value])


def string_pool(strings: list[str], *, utf16: bool = False) -> bytes:
    """A ResStringPool chunk."""
    encoded: list[bytes] = []
    for text in strings:
        if utf16:
            data = text.encode("utf-16-le")
            encoded.append(struct.pack("<H", len(data) // 2) + data + b"\x00\x00")
        else:
            data = text.encode("utf-8")
            encoded.append(
                _utf8_length(len(text)) + _utf8_length(len(data)) + data + b"\x00"
            )
    offsets = []
    cursor = 0
    for item in encoded:
        offsets.append(cursor)
        cursor += len(item)
    blob = b"".join(encoded)
    blob += b"\x00" * ((-len(blob)) % 4)
    count = len(strings)
    strings_start = 28 + 4 * count
    header = struct.pack("<HHI", 0x0001, 28, strings_start + len(blob))
    header += struct.pack(
        "<5I", count, 0, 0 if utf16 else 0x100, strings_start, 0
    )
    return header + struct.pack(f"<{count}I", *offsets) + blob


def default_config() -> bytes:
    size = 56
    return struct.pack("<I", size) + b"\x00" * (size - 4)


def locale_config(tag: bytes = b"fr") -> bytes:
    config = bytearray(default_config())
    config[8:10] = tag[:2]
    return bytes(config)


@dataclass
class TypeChunk:
    """One ResTable_type chunk; entries maps entry index to (type, data)."""

    type_id: int = 1
    entries: dict[int, tuple[int, int]] = field(default_factory=dict)
    config: bytes = field(default_factory=default_config)
    flags: int = 0
    key_index: int = 0
    compact: bool = False


def _entry(value: tuple[int, int], *, compact: bool, key: int) -> bytes:
    data_type, data = value
    if compact:
        return struct.pack("<HHI", key, (data_type << 8) | 0x0008, data)
    return struct.pack("<HHI", 8, 0, key) + struct.pack(
        "<HBBI", 8, 0, data_type, data
    )


def _type_chunk(chunk: TypeChunk) -> bytes:
    if not chunk.entries:
        entry_count = 0
        index_table = b""
        entry_data = b""
    elif chunk.flags & FLAG_SPARSE:
        keys = sorted(chunk.entries)
        entry_count = len(keys)
        offsets = []
        parts = []
        cursor = 0
        for key in keys:
            data = _entry(chunk.entries[key], compact=chunk.compact, key=chunk.key_index)
            offsets.append((key, cursor // 4))
            parts.append(data)
            cursor += len(data)
        index_table = b"".join(struct.pack("<HH", key, offset) for key, offset in offsets)
        entry_data = b"".join(parts)
    else:
        last = max(chunk.entries)
        entry_count = last + 1
        offsets: list[int | None] = []
        parts = []
        cursor = 0
        for index in range(entry_count):
            if index not in chunk.entries:
                offsets.append(None)
                continue
            data = _entry(
                chunk.entries[index], compact=chunk.compact, key=chunk.key_index
            )
            offsets.append(cursor)
            parts.append(data)
            cursor += len(data)
        if chunk.flags & FLAG_OFFSET16:
            index_table = b"".join(
                struct.pack("<H", 0xFFFF if offset is None else offset // 4)
                for offset in offsets
            )
        else:
            index_table = b"".join(
                struct.pack("<I", 0xFFFFFFFF if offset is None else offset)
                for offset in offsets
            )
        entry_data = b"".join(parts)
    index_table += b"\x00" * ((-len(index_table)) % 4)
    header_size = 20 + len(chunk.config)
    entries_start = header_size + len(index_table)
    total_size = entries_start + len(entry_data)
    header = struct.pack(
        "<HHIBBHII",
        0x0201,
        header_size,
        total_size,
        chunk.type_id,
        chunk.flags,
        0,
        entry_count,
        entries_start,
    )
    return header + chunk.config + index_table + entry_data


def build_arsc(
    strings: list[str],
    types: list[TypeChunk] | None = None,
    *,
    package_id: int = 0x7F,
    utf16: bool = False,
) -> bytes:
    """Build a resources.arsc table with one package and the given type chunks."""
    if types is None:
        types = [TypeChunk(entries={0: (TYPE_STRING, 0)})]
    global_pool = string_pool(strings, utf16=utf16)
    type_names = string_pool(["string", "drawable"])
    key_names = string_pool(["app_name"])
    type_strings_offset = 288
    key_strings_offset = type_strings_offset + len(type_names)
    children = (
        type_names
        + key_names
        + b"".join(_type_chunk(chunk) for chunk in types)
    )
    package = bytearray()
    package += struct.pack("<HHI", 0x0200, 288, 288 + len(children))
    package += struct.pack("<I", package_id)
    package += "com.example.probe".encode("utf-16-le").ljust(256, b"\x00")
    package += struct.pack(
        "<IIIII",
        type_strings_offset,
        0,
        key_strings_offset,
        0,
        0,
    )
    package += children
    body = global_pool + bytes(package)
    return struct.pack("<HHI", 0x0002, 12, 12 + len(body)) + struct.pack(
        "<I", 1
    ) + body
