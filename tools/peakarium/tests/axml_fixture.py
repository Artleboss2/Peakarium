# SPDX-License-Identifier: GPL-2.0-or-later
"""Build small binary Android XML documents for tests."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

ANDROID_NS = "http://schemas.android.com/apk/res/android"
NO_INDEX = 0xFFFFFFFF

_TYPE_STRING = 0x03
_TYPE_REFERENCE = 0x01
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_INT_BOOLEAN = 0x12

_MAPPED_ATTRIBUTES = (
    ("targetActivity", 0x01010202),
    ("versionCode", 0x0101021B),
    ("versionName", 0x0101021C),
    ("minSdkVersion", 0x0101020C),
    ("targetSdkVersion", 0x01010270),
    ("name", 0x01010003),
    ("label", 0x01010001),
    ("extractNativeLibs", 0x010104EA),
    ("hasCode", 0x0101000C),
    ("glEsVersion", 0x01010281),
    ("required", 0x0101028E),
    ("exported", 0x01010010),
)


@dataclass
class Attr:
    name: str
    value: object
    namespace: str | None = "android"
    kind: str = "str"


@dataclass
class Node:
    name: str
    attrs: list[Attr] = field(default_factory=list)
    children: list["Node"] = field(default_factory=list)


def _utf8_length(value: int) -> bytes:
    if value >= 0x80:
        return bytes([0x80 | ((value >> 8) & 0x7F), value & 0xFF])
    return bytes([value])


def android(name: str, value: object, kind: str = "str") -> Attr:
    return Attr(name=name, value=value, namespace="android", kind=kind)


def plain(name: str, value: str) -> Attr:
    return Attr(name=name, value=value, namespace=None, kind="str")


class Document:
    """One binary XML document. Attribute names with resource IDs come first."""

    def __init__(self, *, utf16: bool = False, obfuscate_version_code: bool = False) -> None:
        self.utf16 = utf16
        self.strings: list[str] = []
        self.resource_ids: list[int] = []
        self._mapped: dict[str, int] = {}
        for logical, resource_id in _MAPPED_ATTRIBUTES:
            pool_name = (
                "a" if (obfuscate_version_code and logical == "versionCode") else logical
            )
            self._mapped[logical] = self._add(pool_name, resource_id)
        self.android_ns = self._add(ANDROID_NS)
        self._add("android")

    def _add(self, text: str, resource_id: int = 0) -> int:
        for index, existing in enumerate(self.strings):
            if existing == text:
                return index
        self.strings.append(text)
        self.resource_ids.append(resource_id)
        return len(self.strings) - 1

    def encode(self, root: Node) -> bytes:
        self._collect(root)
        chunks = [
            self._string_pool(),
            self._resource_map(),
            self._namespace(0x0100),
        ]
        chunks.extend(self._node(root))
        chunks.append(self._namespace(0x0101))
        body = b"".join(chunks)
        return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body

    def _collect(self, node: Node) -> None:
        self._add(node.name)
        for attr in node.attrs:
            if attr.namespace != "android":
                self._add(attr.name)
            if attr.kind == "str":
                self._add(str(attr.value))
        for child in node.children:
            self._collect(child)

    def _string_pool(self) -> bytes:
        encoded = []
        for text in self.strings:
            if self.utf16:
                data = text.encode("utf-16-le")
                encoded.append(struct.pack("<H", len(data) // 2) + data + b"\x00\x00")
            else:
                data = text.encode("utf-8")
                if len(text) >= 0x8000:
                    raise ValueError("fixture strings stay below 32768 UTF-16 units")
                encoded.append(
                    _utf8_length(len(text)) + _utf8_length(len(data)) + data + b"\x00"
                )
        offsets = []
        cursor = 0
        for item in encoded:
            offsets.append(cursor)
            cursor += len(item)
        data_blob = b"".join(encoded)
        data_blob += b"\x00" * ((-len(data_blob)) % 4)
        count = len(self.strings)
        strings_start = 28 + 4 * count
        header = struct.pack("<HHI", 0x0001, 28, strings_start + len(data_blob))
        header += struct.pack(
            "<5I", count, 0, 0 if self.utf16 else 0x100, strings_start, 0
        )
        return header + struct.pack(f"<{count}I", *offsets) + data_blob

    def _resource_map(self) -> bytes:
        ids = self.resource_ids[: len(_MAPPED_ATTRIBUTES)]
        return struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(ids)) + struct.pack(
            f"<{len(ids)}I", *ids
        )

    def _namespace(self, chunk_type: int) -> bytes:
        prefix = self._add("android")
        return struct.pack("<HHIII", chunk_type, 16, 24, 1, NO_INDEX) + struct.pack(
            "<II", prefix, self.android_ns
        )

    def _node(self, node: Node) -> list[bytes]:
        chunks = [self._start(node)]
        for child in node.children:
            chunks.extend(self._node(child))
        chunks.append(self._end(node))
        return chunks

    def _start(self, node: Node) -> bytes:
        name_idx = self._add(node.name)
        attributes = []
        for attr in node.attrs:
            if attr.namespace == "android":
                ns = self.android_ns
                attr_name = self._mapped[attr.name]
            else:
                ns = NO_INDEX
                attr_name = self._add(attr.name)
            if attr.kind == "str":
                raw = self._add(str(attr.value))
                value_type = _TYPE_STRING
                data = raw
            else:
                raw = NO_INDEX
                if attr.kind == "reference":
                    value_type, data = _TYPE_REFERENCE, int(attr.value)
                elif attr.kind == "int":
                    value_type, data = _TYPE_INT_DEC, int(attr.value)
                elif attr.kind == "hex":
                    value_type, data = _TYPE_INT_HEX, int(attr.value)
                elif attr.kind == "bool":
                    value_type, data = _TYPE_INT_BOOLEAN, 1 if attr.value else 0
                else:
                    raise ValueError(f"unknown attribute kind: {attr.kind}")
            attributes.append(
                struct.pack("<IIIHBBI", ns, attr_name, raw, 8, 0, value_type, data)
            )
        size = 16 + 20 + 20 * len(attributes)
        header = struct.pack("<HHIII", 0x0102, 16, size, 1, NO_INDEX)
        extension = struct.pack(
            "<IIHHHHHH", NO_INDEX, name_idx, 20, 20, len(attributes), 0, 0, 0
        )
        return header + extension + b"".join(attributes)

    def _end(self, node: Node) -> bytes:
        return struct.pack(
            "<HHIIIII", 0x0103, 16, 24, 1, NO_INDEX, NO_INDEX, self._add(node.name)
        )


def _launcher_filter() -> Node:
    return Node(
        "intent-filter",
        [],
        [
            Node("action", [android("name", "android.intent.action.MAIN")]),
            Node("category", [android("name", "android.intent.category.LAUNCHER")]),
        ],
    )


def build_manifest(
    *,
    utf16: bool = False,
    obfuscate_version_code: bool = False,
    label: str | int = "Probe",
    use_alias: bool = False,
) -> bytes:
    """A manifest shaped like a native game APK."""
    document = Document(utf16=utf16, obfuscate_version_code=obfuscate_version_code)
    if use_alias:
        components = [
            Node("activity", [android("name", ".RealActivity")]),
            Node(
                "activity-alias",
                [
                    android("name", ".LaunchAlias"),
                    android("targetActivity", ".RealActivity"),
                    android("exported", True, "bool"),
                ],
                [_launcher_filter()],
            ),
        ]
    else:
        components = [
            Node(
                "activity",
                [
                    android("name", ".MainActivity"),
                    android("exported", True, "bool"),
                ],
                [_launcher_filter()],
            )
        ]
    root = Node(
        "manifest",
        [
            plain("package", "com.example.probe"),
            android("versionCode", 7, "int"),
            android("versionName", "1.2.3"),
        ],
        [
            Node(
                "uses-sdk",
                [
                    android("minSdkVersion", 26, "int"),
                    android("targetSdkVersion", 35, "int"),
                ],
            ),
            Node("uses-permission", [android("name", "android.permission.INTERNET")]),
            Node(
                "uses-feature",
                [
                    android("glEsVersion", 0x00030002, "hex"),
                    android("required", True, "bool"),
                ],
            ),
            Node(
                "application",
                [
                    (
                        android("label", label, "reference")
                        if isinstance(label, int)
                        else android("label", label)
                    ),
                    android("extractNativeLibs", False, "bool"),
                    android("hasCode", False, "bool"),
                ],
                components,
            ),
        ],
    )
    return document.encode(root)
