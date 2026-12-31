# SPDX-License-Identifier: GPL-2.0-or-later
"""Read a string resource from an APK's binary resources.arsc.

Only what the build tool needs is decoded: the global string pool, package
chunks, type chunks (dense, 16-bit offsets and sparse) and simple entries
(standard or compact). The default configuration wins; another configuration
is a fallback.
"""

from __future__ import annotations

import struct

from .respool import parse_string_pool

_TYPE_FLAG_SPARSE = 0x01
_TYPE_FLAG_OFFSET16 = 0x02
_ENTRY_FLAG_COMPLEX = 0x0001
_ENTRY_FLAG_COMPACT = 0x0008
_TYPE_REFERENCE = 0x01
_TYPE_STRING = 0x03
_NO_ENTRY_16 = 0xFFFF
_NO_ENTRY_32 = 0xFFFFFFFF

_CHUNK_STRING_POOL = 0x0001
_RES_TABLE_TYPE = 0x0002
_RES_TABLE_PACKAGE_TYPE = 0x0200
_RES_TABLE_TYPE_TYPE = 0x0201


class ArscError(ValueError):
    """resources.arsc is malformed or uses an unsupported layout."""


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise ArscError("truncated 16-bit field")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ArscError("truncated 32-bit field")
    return struct.unpack_from("<I", data, offset)[0]


def _entry_value(
    data: bytes, start: int, chunk_end: int
) -> tuple[int, int] | None:
    """Read a simple resource entry as (data type, data); None for a bag."""
    if start < 0 or start + 8 > chunk_end:
        raise ArscError("resource entry is outside its type chunk")
    entry_size = _u16(data, start)
    flags = _u16(data, start + 2)
    if flags & _ENTRY_FLAG_COMPLEX:
        return None
    if flags & _ENTRY_FLAG_COMPACT:
        return (flags >> 8) & 0xFF, _u32(data, start + 4)
    if entry_size < 8 or start + entry_size + 8 > chunk_end:
        raise ArscError("invalid resource entry size")
    value_at = start + entry_size
    value_size = _u16(data, value_at)
    if value_size < 8:
        raise ArscError("invalid resource value size")
    data_type = data[value_at + 3]
    return data_type, _u32(data, value_at + 4)


def _type_entry(
    data: bytes,
    chunk_start: int,
    chunk_end: int,
    header_size: int,
    entries_start: int,
    entry_count: int,
    flags: int,
    entry_index: int,
) -> tuple[int, int] | None:
    """Return the simple value for one entry index from a type chunk."""
    if header_size < 20 or entries_start < header_size:
        raise ArscError("invalid type chunk offsets")
    if chunk_start + entries_start > chunk_end:
        raise ArscError("type entry data starts outside the chunk")
    table = chunk_start + header_size
    if flags & _TYPE_FLAG_SPARSE:
        if entry_count < 0 or table + entry_count * 4 > chunk_end:
            raise ArscError("truncated sparse entry table")
        for slot in range(entry_count):
            at = table + slot * 4
            index = _u16(data, at)
            if index == entry_index:
                offset = _u16(data, at + 2) * 4
                return _entry_value(data, chunk_start + entries_start + offset, chunk_end)
        return None
    if entry_index >= entry_count:
        return None
    if flags & _TYPE_FLAG_OFFSET16:
        if table + entry_count * 2 > chunk_end:
            raise ArscError("truncated 16-bit entry table")
        offset = _u16(data, table + entry_index * 2)
        if offset == _NO_ENTRY_16:
            return None
        return _entry_value(
            data, chunk_start + entries_start + offset * 4, chunk_end
        )
    if table + entry_count * 4 > chunk_end:
        raise ArscError("truncated entry table")
    offset = _u32(data, table + entry_index * 4)
    if offset == _NO_ENTRY_32:
        return None
    return _entry_value(data, chunk_start + entries_start + offset, chunk_end)


def _is_default_config(data: bytes, config_start: int, config_end: int) -> bool:
    if config_end - config_start < 4:
        raise ArscError("truncated resource configuration")
    return not any(data[config_start + 4 : config_end])


def _resolve_value(
    data: bytes, strings: list[str], value: tuple[int, int], depth: int
) -> str | None:
    data_type, raw = value
    if data_type == _TYPE_STRING:
        if raw >= len(strings):
            raise ArscError("string index is outside the global pool")
        return strings[raw] or None
    if data_type == _TYPE_REFERENCE:
        return _resolve_id(data, raw, depth + 1)
    return None


def _resolve_id(data: bytes, resource_id: int, depth: int = 0) -> str | None:
    if depth > 8:
        raise ArscError("resource reference chain is too deep")
    if resource_id <= 0 or resource_id > 0xFFFFFFFF:
        return None
    package_id = (resource_id >> 24) & 0xFF
    type_id = (resource_id >> 16) & 0xFF
    entry_index = resource_id & 0xFFFF
    if package_id == 0 or type_id == 0:
        return None

    if len(data) < 12:
        raise ArscError("resources.arsc is too short")
    chunk_type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    if chunk_type != _RES_TABLE_TYPE or header_size < 12:
        raise ArscError("resources.arsc has an invalid table header")
    if total_size < header_size or total_size > len(data):
        raise ArscError("resources.arsc size is outside the file")

    strings: list[str] | None = None
    packages: list[tuple[int, int, int]] = []
    pos = header_size
    while pos + 8 <= total_size:
        ctype, c_header, c_size = struct.unpack_from("<HHI", data, pos)
        if c_size < 8 or pos + c_size > total_size:
            raise ArscError("chunk size is outside resources.arsc")
        if ctype == _CHUNK_STRING_POOL and strings is None:
            strings = parse_string_pool(data[pos : pos + c_size], ArscError)
        elif ctype == _RES_TABLE_PACKAGE_TYPE:
            packages.append((pos, pos + c_size, c_header))
        pos += c_size
    if strings is None:
        raise ArscError("resources.arsc has no global string pool")

    for start, end, pkg_header in packages:
        if end - start < 12 or pkg_header < 284 or pkg_header > end - start:
            raise ArscError("invalid package chunk")
        if _u32(data, start + 8) != package_id:
            continue
        fallback: tuple[int, int] | None = None
        child = start + pkg_header
        while child + 8 <= end:
            ctype, c_header, c_size = struct.unpack_from("<HHI", data, child)
            if c_size < 8 or child + c_size > end:
                raise ArscError("chunk size is outside its package")
            child_end = child + c_size
            if (
                ctype == _RES_TABLE_TYPE_TYPE
                and c_size >= 24
                and c_header >= 24
                and c_header <= c_size
                and data[child + 8] == type_id
            ):
                flags = data[child + 9]
                entry_count = _u32(data, child + 12)
                entries_start = _u32(data, child + 16)
                config_size = _u32(data, child + 20)
                config_end = child + 20 + config_size
                if config_size < 4 or config_end > child_end or config_end > child + c_header:
                    raise ArscError("invalid type configuration")
                default = _is_default_config(data, child + 20, config_end)
                value = _type_entry(
                    data,
                    child,
                    child_end,
                    c_header,
                    entries_start,
                    entry_count,
                    flags,
                    entry_index,
                )
                if value is not None:
                    if default:
                        resolved = _resolve_value(data, strings, value, depth)
                        if resolved is not None:
                            return resolved
                    elif fallback is None:
                        fallback = value
            child += c_size
        if fallback is not None:
            return _resolve_value(data, strings, fallback, depth)
    return None


def resolve_string_resource(data: bytes, resource_id: int) -> str | None:
    """Resolve a resource ID to its string value, or None when absent."""
    return _resolve_id(data, resource_id)
