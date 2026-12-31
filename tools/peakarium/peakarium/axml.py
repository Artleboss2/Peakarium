# SPDX-License-Identifier: GPL-2.0-or-later
"""Read the binary AndroidManifest.xml stored in an APK.

Only the chunks the inspector needs are decoded: string pool, resource map,
start element and end element. Other chunks are skipped by size.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

ANDROID_NAMESPACE = "http://schemas.android.com/apk/res/android"

_CHUNK_STRING_POOL = 0x0001
_CHUNK_XML = 0x0003
_CHUNK_START_ELEMENT = 0x0102
_CHUNK_END_ELEMENT = 0x0103
_CHUNK_RESOURCE_MAP = 0x0180

_NO_INDEX = 0xFFFFFFFF
_UTF8_FLAG = 0x100

_TYPE_REFERENCE = 0x01
_TYPE_ATTRIBUTE = 0x02
_TYPE_STRING = 0x03
_TYPE_FLOAT = 0x04
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_INT_BOOLEAN = 0x12

# Resource IDs of the android:* attributes Peakarium reads. Optimized APKs can
# obfuscate attribute names in the string pool; the resource ID stays stable.
_ANDROID_ATTRIBUTES = {
    0x01010001: "label",
    0x01010003: "name",
    0x0101000C: "hasCode",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x0101020C: "minSdkVersion",
    0x01010202: "targetActivity",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010281: "glEsVersion",
    0x0101028E: "required",
    0x010104EA: "extractNativeLibs",
}


class AxmlError(ValueError):
    """The manifest is malformed or uses an unsupported encoding."""


@dataclass(frozen=True)
class Attribute:
    namespace: str | None
    local_name: str
    value: str | int | bool | float


@dataclass
class Element:
    name: str
    attributes: list[Attribute] = field(default_factory=list)
    children: list["Element"] = field(default_factory=list)

    def attr(
        self, local_name: str, namespace: str | None = ANDROID_NAMESPACE
    ) -> Attribute | None:
        for attribute in self.attributes:
            if attribute.local_name != local_name:
                continue
            if namespace is not None and attribute.namespace != namespace:
                continue
            return attribute
        return None

    def value(
        self, local_name: str, namespace: str | None = ANDROID_NAMESPACE
    ) -> str | int | bool | float | None:
        attribute = self.attr(local_name, namespace)
        return None if attribute is None else attribute.value

    def children_named(self, name: str) -> list["Element"]:
        return [child for child in self.children if child.name == name]


def _u16(chunk: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(chunk):
        raise AxmlError("truncated 16-bit field")
    return struct.unpack_from("<H", chunk, offset)[0]


def _u32(chunk: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(chunk):
        raise AxmlError("truncated 32-bit field")
    return struct.unpack_from("<I", chunk, offset)[0]


def _read_utf8_length(chunk: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(chunk):
        raise AxmlError("truncated UTF-8 length")
    first = chunk[pos]
    pos += 1
    if first & 0x80:
        if pos >= len(chunk):
            raise AxmlError("truncated UTF-8 length")
        return ((first & 0x7F) << 8) | chunk[pos], pos + 1
    return first, pos


def _string(strings: list[str], index: int) -> str:
    if index >= len(strings):
        raise AxmlError(f"string index {index} is outside the pool")
    return strings[index]


def _parse_string_pool(chunk: bytes) -> list[str]:
    if len(chunk) < 28:
        raise AxmlError("truncated string pool")
    string_count = _u32(chunk, 8)
    flags = _u32(chunk, 16)
    strings_start = _u32(chunk, 20)
    if 28 + string_count * 4 > len(chunk):
        raise AxmlError("truncated string offset table")
    utf8 = bool(flags & _UTF8_FLAG)
    strings: list[str] = []
    for index in range(string_count):
        offset = _u32(chunk, 28 + index * 4)
        pos = strings_start + offset
        if pos >= len(chunk):
            raise AxmlError("string offset is outside the pool")
        if utf8:
            _, pos = _read_utf8_length(chunk, pos)  # UTF-16 length, unused
            byte_length, pos = _read_utf8_length(chunk, pos)
            end = pos + byte_length
            if end > len(chunk):
                raise AxmlError("truncated UTF-8 string")
            try:
                strings.append(chunk[pos:end].decode("utf-8"))
            except UnicodeDecodeError as error:
                raise AxmlError("invalid UTF-8 string in pool") from error
        else:
            length = _u16(chunk, pos)
            pos += 2
            if length & 0x8000:
                length = ((length & 0x7FFF) << 16) | _u16(chunk, pos)
                pos += 2
            end = pos + length * 2
            if end > len(chunk):
                raise AxmlError("truncated UTF-16 string")
            try:
                strings.append(chunk[pos:end].decode("utf-16-le"))
            except UnicodeDecodeError as error:
                raise AxmlError("invalid UTF-16 string in pool") from error
    return strings


def _attribute_value(
    strings: list[str], raw: int, value_type: int, value_data: int
) -> str | int | bool | float:
    if raw != _NO_INDEX:
        return _string(strings, raw)
    if value_type == _TYPE_STRING:
        return _string(strings, value_data)
    if value_type in (_TYPE_INT_DEC, _TYPE_INT_HEX):
        return value_data
    if value_type == _TYPE_INT_BOOLEAN:
        return value_data != 0
    if value_type == _TYPE_REFERENCE:
        return f"@{value_data:#010x}"
    if value_type == _TYPE_ATTRIBUTE:
        return f"?{value_data:#010x}"
    if value_type == _TYPE_FLOAT:
        return struct.unpack("<f", struct.pack("<I", value_data))[0]
    return value_data


def _parse_start_element(
    chunk: bytes, strings: list[str], resource_ids: list[int]
) -> Element:
    if len(chunk) < 36:
        raise AxmlError("truncated start element")
    attr_ext = 16
    name_index = _u32(chunk, attr_ext + 4)
    attr_start = _u16(chunk, attr_ext + 8)
    attr_size = _u16(chunk, attr_ext + 10)
    attr_count = _u16(chunk, attr_ext + 12)
    if attr_size < 20:
        raise AxmlError("invalid attribute size")
    element = Element(name=_string(strings, name_index))
    base = attr_ext + attr_start
    for index in range(attr_count):
        offset = base + index * attr_size
        if offset + 20 > len(chunk):
            raise AxmlError("truncated attribute")
        attr_ns = _u32(chunk, offset)
        attr_name = _u32(chunk, offset + 4)
        attr_raw = _u32(chunk, offset + 8)
        value_type = chunk[offset + 15]
        value_data = _u32(chunk, offset + 16)
        resource_id = resource_ids[attr_name] if attr_name < len(resource_ids) else 0
        local_name = _ANDROID_ATTRIBUTES.get(resource_id)
        if local_name is None:
            local_name = _string(strings, attr_name)
        namespace = None if attr_ns == _NO_INDEX else _string(strings, attr_ns)
        value = _attribute_value(strings, attr_raw, value_type, value_data)
        element.attributes.append(
            Attribute(namespace=namespace, local_name=local_name, value=value)
        )
    return element


def parse_axml(data: bytes) -> Element:
    """Return the root element of a binary XML document."""
    if len(data) < 8:
        raise AxmlError("document is too short")
    chunk_type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    if chunk_type != _CHUNK_XML:
        raise AxmlError("not an Android binary XML document")
    if header_size < 8 or total_size < header_size or total_size > len(data):
        raise AxmlError("invalid document header")
    strings: list[str] = []
    resource_ids: list[int] = []
    stack: list[Element] = []
    root: Element | None = None
    pos = header_size
    end = total_size
    while pos + 8 <= end:
        ctype, chunk_header, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > end:
            raise AxmlError("chunk size is outside the document")
        chunk = data[pos : pos + chunk_size]
        if ctype == _CHUNK_STRING_POOL:
            strings = _parse_string_pool(chunk)
        elif ctype == _CHUNK_RESOURCE_MAP:
            if chunk_header < 8 or chunk_header > len(chunk):
                raise AxmlError("invalid resource map chunk")
            count = (len(chunk) - chunk_header) // 4
            resource_ids = (
                list(struct.unpack_from(f"<{count}I", chunk, chunk_header)) if count else []
            )
        elif ctype == _CHUNK_START_ELEMENT:
            element = _parse_start_element(chunk, strings, resource_ids)
            if stack:
                stack[-1].children.append(element)
            elif root is None:
                root = element
            else:
                raise AxmlError("document has more than one root element")
            stack.append(element)
        elif ctype == _CHUNK_END_ELEMENT:
            if not stack:
                raise AxmlError("end element without a start element")
            stack.pop()
        pos += chunk_size
    if root is None:
        raise AxmlError("document has no elements")
    if stack:
        raise AxmlError("element is not closed")
    return root
