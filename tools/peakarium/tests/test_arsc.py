# SPDX-License-Identifier: GPL-2.0-or-later

from __future__ import annotations

import unittest

from peakarium.arsc import ArscError, resolve_string_resource
from tests.arsc_fixture import (
    FLAG_OFFSET16,
    FLAG_SPARSE,
    TYPE_REFERENCE,
    TYPE_STRING,
    TypeChunk,
    build_arsc,
    default_config,
    locale_config,
)

RESOURCE_ID = 0x7F010000


class ArscTests(unittest.TestCase):
    def test_resolves_string_in_utf8_and_utf16_pools(self) -> None:
        for utf16 in (False, True):
            with self.subTest(utf16=utf16):
                table = build_arsc(["Peakarium Démo"], utf16=utf16)
                self.assertEqual(
                    resolve_string_resource(table, RESOURCE_ID), "Peakarium Démo"
                )

    def test_follows_reference_chain(self) -> None:
        table = build_arsc(
            ["Chained"],
            [
                TypeChunk(
                    entries={
                        0: (TYPE_REFERENCE, 0x7F010001),
                        1: (TYPE_STRING, 0),
                    }
                )
            ],
        )
        self.assertEqual(resolve_string_resource(table, RESOURCE_ID), "Chained")

    def test_default_configuration_wins_over_locale(self) -> None:
        table = build_arsc(
            ["Default", "Français"],
            [
                TypeChunk(
                    entries={0: (TYPE_STRING, 1)},
                    config=locale_config(b"fr"),
                ),
                TypeChunk(entries={0: (TYPE_STRING, 0)}, config=default_config()),
            ],
        )
        self.assertEqual(resolve_string_resource(table, RESOURCE_ID), "Default")

    def test_locale_is_used_when_default_entry_is_missing(self) -> None:
        table = build_arsc(
            ["Default", "Français"],
            [
                TypeChunk(entries={}, config=default_config()),
                TypeChunk(
                    entries={0: (TYPE_STRING, 1)},
                    config=locale_config(b"fr"),
                ),
            ],
        )
        self.assertEqual(resolve_string_resource(table, RESOURCE_ID), "Français")

    def test_sparse_entry_table(self) -> None:
        table = build_arsc(
            ["Sparse Label"],
            [
                TypeChunk(
                    flags=FLAG_SPARSE,
                    entries={5: (TYPE_STRING, 0)},
                )
            ],
        )
        self.assertEqual(
            resolve_string_resource(table, 0x7F010005), "Sparse Label"
        )
        self.assertIsNone(resolve_string_resource(table, 0x7F010004))

    def test_16_bit_entry_offsets(self) -> None:
        table = build_arsc(
            ["Zero", "Two"],
            [
                TypeChunk(
                    flags=FLAG_OFFSET16,
                    entries={
                        0: (TYPE_STRING, 0),
                        2: (TYPE_STRING, 1),
                    },
                )
            ],
        )
        self.assertEqual(resolve_string_resource(table, 0x7F010000), "Zero")
        self.assertEqual(resolve_string_resource(table, 0x7F010002), "Two")
        self.assertIsNone(resolve_string_resource(table, 0x7F010001))

    def test_compact_entry(self) -> None:
        table = build_arsc(
            ["Compact Label"],
            [TypeChunk(entries={0: (TYPE_STRING, 0)}, compact=True)],
        )
        self.assertEqual(
            resolve_string_resource(table, RESOURCE_ID), "Compact Label"
        )

    def test_unknown_package_type_or_entry_returns_none(self) -> None:
        table = build_arsc(["Label"])
        self.assertIsNone(resolve_string_resource(table, 0x7E010000))
        self.assertIsNone(resolve_string_resource(table, 0x7F020000))
        self.assertIsNone(resolve_string_resource(table, 0x7F010002))
        self.assertIsNone(resolve_string_resource(table, 0))

    def test_non_string_value_returns_none(self) -> None:
        table = build_arsc(
            ["Label"],
            [TypeChunk(entries={0: (0x10, 42)})],
        )
        self.assertIsNone(resolve_string_resource(table, RESOURCE_ID))

    def test_malformed_tables_raise(self) -> None:
        cases = {
            "empty": b"",
            "short": b"\x00" * 8,
            "bad magic": b"NOTATABLE" + b"\x00" * 32,
            "truncated": build_arsc(["Label"])[:-6],
        }
        for name, data in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(ArscError):
                    resolve_string_resource(data, RESOURCE_ID)

    def test_string_index_outside_pool_raises(self) -> None:
        table = build_arsc(
            ["Label"],
            [TypeChunk(entries={0: (TYPE_STRING, 99)})],
        )
        with self.assertRaises(ArscError):
            resolve_string_resource(table, RESOURCE_ID)

    def test_reference_loop_is_refused(self) -> None:
        table = build_arsc(
            ["Unused"],
            [TypeChunk(entries={0: (TYPE_REFERENCE, RESOURCE_ID)})],
        )
        with self.assertRaises(ArscError):
            resolve_string_resource(table, RESOURCE_ID)


if __name__ == "__main__":
    unittest.main()
