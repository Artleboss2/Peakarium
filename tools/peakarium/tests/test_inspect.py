# SPDX-License-Identifier: GPL-2.0-or-later

from __future__ import annotations

import contextlib
import io
import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from peakarium.apk import ApkError, inspect_apk
from peakarium.axml import AxmlError, parse_axml
from peakarium.cli import main
from tests.arsc_fixture import TYPE_STRING, TypeChunk, build_arsc
from tests.axml_fixture import build_manifest


def make_apk(
    directory: Path,
    *,
    abis: tuple[str, ...] = ("arm64-v8a", "armeabi-v7a"),
    manifest: bytes | None = None,
    resources: bytes | None = None,
    name: str = "probe.apk",
) -> Path:
    path = directory / name
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        if manifest is not False:
            archive.writestr(
                "AndroidManifest.xml",
                build_manifest() if manifest is None else manifest,
            )
        for abi in abis:
            archive.writestr(f"lib/{abi}/libmain.so", b"\x7fELF" + b"\x00" * 120)
        if resources is not None:
            archive.writestr("resources.arsc", resources)
        archive.writestr("assets/level.bin", b"level")
    return path


class AXMLTests(unittest.TestCase):
    def test_reads_manifest_attributes(self) -> None:
        root = parse_axml(build_manifest())
        self.assertEqual(root.name, "manifest")
        self.assertEqual(root.value("package", namespace=None), "com.example.probe")
        self.assertEqual(root.value("versionCode"), 7)
        self.assertEqual(root.value("versionName"), "1.2.3")
        application = root.children_named("application")[0]
        self.assertEqual(application.value("label"), "Probe")
        self.assertIs(application.value("extractNativeLibs"), False)

    def test_reads_utf16_string_pool(self) -> None:
        root = parse_axml(build_manifest(utf16=True))
        self.assertEqual(root.value("package", namespace=None), "com.example.probe")
        self.assertEqual(root.value("versionName"), "1.2.3")

    def test_obfuscated_attribute_name_uses_resource_id(self) -> None:
        root = parse_axml(build_manifest(obfuscate_version_code=True))
        self.assertEqual(root.value("versionCode"), 7)
        self.assertEqual(root.value("versionName"), "1.2.3")

    def test_rejects_short_documents(self) -> None:
        with self.assertRaises(AxmlError):
            parse_axml(b"\x00")
        with self.assertRaises(AxmlError):
            parse_axml(struct.pack("<HHI", 0x0003, 8, 8))

    def test_rejects_a_truncated_chunk(self) -> None:
        document = bytearray(build_manifest())
        struct.pack_into("<I", document, 4, len(document) + 64)
        with self.assertRaises(AxmlError):
            parse_axml(bytes(document))

    def test_rejects_non_xml_data(self) -> None:
        with self.assertRaises(AxmlError):
            parse_axml(b"<?xml version='1.0'?><manifest/>")


class InspectTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self._temporary.name)

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_reports_manifest_and_libraries(self) -> None:
        report = inspect_apk(make_apk(self.directory))
        self.assertEqual(report.package, "com.example.probe")
        self.assertEqual(report.version_code, 7)
        self.assertEqual(report.version_name, "1.2.3")
        self.assertEqual(report.min_sdk, 26)
        self.assertEqual(report.target_sdk, 35)
        self.assertEqual(report.label, "Probe")
        self.assertEqual(report.main_activity, "com.example.probe.MainActivity")
        self.assertEqual(report.permissions, ["android.permission.INTERNET"])
        self.assertEqual(
            report.features,
            [{"glEsVersion": 0x00030002, "required": True}],
        )
        self.assertEqual(report.abis, ["arm64-v8a", "armeabi-v7a"])
        self.assertTrue(report.has_arm64_code)
        self.assertEqual(
            [(library.abi, library.name) for library in report.arm64_libraries],
            [("arm64-v8a", "libmain.so")],
        )
        self.assertEqual(report.asset_count, 1)
        payload = report.to_dict()
        self.assertEqual(payload["arm64_libraries"][0]["name"], "libmain.so")
        json.dumps(payload)

    def test_utf16_manifest_is_read(self) -> None:
        report = inspect_apk(
            make_apk(self.directory, manifest=build_manifest(utf16=True))
        )
        self.assertEqual(report.package, "com.example.probe")
        self.assertEqual(report.label, "Probe")

    def test_activity_alias_resolves_target_activity(self) -> None:
        report = inspect_apk(
            make_apk(self.directory, manifest=build_manifest(use_alias=True))
        )
        self.assertEqual(report.main_activity, "com.example.probe.RealActivity")

    def test_long_label_uses_extended_utf8_lengths(self) -> None:
        label = "Probe " + "A" * 200
        report = inspect_apk(
            make_apk(self.directory, manifest=build_manifest(label=label))
        )
        self.assertEqual(report.label, label)

    def test_label_resource_is_resolved_from_arsc(self) -> None:
        resources = build_arsc(
            ["Probe App"],
            [TypeChunk(type_id=1, entries={1: (TYPE_STRING, 0)})],
        )
        report = inspect_apk(
            make_apk(
                self.directory,
                manifest=build_manifest(label=0x7F010001),
                resources=resources,
            )
        )
        self.assertEqual(report.label, "Probe App")
        self.assertEqual(report.label_reference, 0x7F010001)
        self.assertEqual(report.to_dict()["label_reference"], 0x7F010001)

    def test_label_resource_without_arsc_stays_unresolved(self) -> None:
        report = inspect_apk(
            make_apk(self.directory, manifest=build_manifest(label=0x7F010001))
        )
        self.assertIsNone(report.label)
        self.assertEqual(report.label_reference, 0x7F010001)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = main(["inspect", report.path])
        self.assertEqual(status, 0)
        self.assertIn("unresolved resource @0x7f010001", output.getvalue())

    def test_malformed_arsc_leaves_label_unresolved(self) -> None:
        report = inspect_apk(
            make_apk(
                self.directory,
                manifest=build_manifest(label=0x7F010001),
                resources=b"not a resource table",
            )
        )
        self.assertIsNone(report.label)
        self.assertEqual(report.label_reference, 0x7F010001)

    def test_32_bit_only_apk_has_no_arm64_code(self) -> None:
        report = inspect_apk(make_apk(self.directory, abis=("armeabi-v7a",)))
        self.assertFalse(report.has_arm64_code)
        self.assertEqual(report.arm64_libraries, [])
        self.assertEqual(report.abis, ["armeabi-v7a"])

    def test_apk_without_manifest_is_rejected(self) -> None:
        with self.assertRaises(ApkError):
            inspect_apk(make_apk(self.directory, manifest=False))

    def test_non_zip_file_is_rejected(self) -> None:
        path = self.directory / "not-an-apk.apk"
        path.write_bytes(b"this is not a zip")
        with self.assertRaises(ApkError):
            inspect_apk(path)

    def test_corrupt_manifest_stream_is_rejected(self) -> None:
        path = make_apk(self.directory, name="corrupt.apk")
        raw = bytearray(path.read_bytes())
        name = b"AndroidManifest.xml"
        name_pos = raw.find(name)
        header = raw.rfind(b"PK\x03\x04", 0, name_pos)
        self.assertGreaterEqual(header, 0)
        name_length, extra_length = struct.unpack_from("<HH", raw, header + 26)
        data_start = header + 30 + name_length + extra_length
        raw[data_start + 4] ^= 0xFF
        path.write_bytes(bytes(raw))
        with self.assertRaises(ApkError):
            inspect_apk(path)

    def test_malformed_resource_map_is_rejected(self) -> None:
        document = bytearray(build_manifest())
        position = 8
        while position + 8 <= len(document):
            chunk_type, _, chunk_size = struct.unpack_from("<HHI", document, position)
            self.assertGreaterEqual(chunk_size, 8)
            if chunk_type == 0x0180:
                struct.pack_into("<H", document, position + 2, 0xFFFF)
                break
            position += chunk_size
        else:
            self.fail("fixture has no resource map chunk")
        with self.assertRaises(AxmlError):
            parse_axml(bytes(document))

    def test_cli_json_output(self) -> None:
        path = make_apk(self.directory)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = main(["inspect", str(path), "--json"])
        self.assertEqual(status, 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["package"], "com.example.probe")
        self.assertTrue(payload["has_arm64_code"])

    def test_cli_human_output(self) -> None:
        path = make_apk(self.directory)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = main(["inspect", str(path)])
        self.assertEqual(status, 0)
        text = output.getvalue()
        self.assertIn("Peakarium inspect", text)
        self.assertIn("arm64-v8a found", text)

    def test_cli_reports_errors_with_exit_code_2(self) -> None:
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            status = main(["inspect", str(self.directory / "missing.apk")])
        self.assertEqual(status, 2)
        self.assertIn("peakarium:", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
