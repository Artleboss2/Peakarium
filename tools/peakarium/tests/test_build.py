# SPDX-License-Identifier: GPL-2.0-or-later

from __future__ import annotations

import contextlib
import io
import json
import stat
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from peakarium.build import BuildError, build_apk, default_output_path
from peakarium.cli import main
from tests.arsc_fixture import TYPE_STRING, TypeChunk, build_arsc
from tests.axml_fixture import Document, Node, android, build_manifest, plain


def make_macho() -> bytes:
    def segment(name: str, maxprot: int, initprot: int, fileoff: int = 0) -> bytes:
        command = struct.pack("<II", 0x19, 72)
        fields = struct.pack(
            "<QQQQIIII", 0, 0x4000, fileoff, 0x4000, maxprot, initprot, 0, 0
        )
        return command + name.encode().ljust(16, b"\0") + fields

    data_offset = 32 + 4 * 72 + 24
    commands = b"".join(
        (
            segment("__TEXT", 5, 5),
            segment("__GUEST_0", 1, 1),
            segment("__PEAKARIUM_DATA", 2, 2, data_offset),
            segment("__LINKEDIT", 1, 1),
            struct.pack("<IIIIII", 0x32, 24, 2, 0x001A0000, 0x001B0000, 0),
        )
    )
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, 5, len(commands), 0x85, 0)
    return header + commands + b"PKRMACH1" + b"\0" * 24


def make_app(directory: Path) -> Path:
    app = directory / "Peakarium.app"
    (app / "Frameworks").mkdir(parents=True)
    (app / "Info.plist").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0"><dict/></plist>\n',
        encoding="utf-8",
    )
    executable = app / "Peakarium"
    executable.write_bytes(b"\xcf\xfa\xed\xfe" + b"\0" * 60)
    executable.chmod(0o755)
    (app / "Frameworks" / "keep.dylib").write_bytes(b"existing framework")
    (app / "Resource.txt").write_text("payload", encoding="utf-8")
    return app


def make_apk(
    directory: Path,
    *,
    name: str = "probe.apk",
    arm64: dict[str, bytes] | None = None,
    other_abis: tuple[str, ...] = ("armeabi-v7a",),
    assets: dict[str, bytes] | None = None,
    manifest: bytes | None = None,
    resources: bytes | None = None,
) -> Path:
    if arm64 is None:
        arm64 = {"libmain.so": b"\x7fELF" + b"\0" * 120}
    if assets is None:
        assets = {"level.bin": b"level"}
    path = directory / name
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", build_manifest() if manifest is None else manifest)
        for library, content in arm64.items():
            archive.writestr(f"lib/arm64-v8a/{library}", content)
        for abi in other_abis:
            archive.writestr(f"lib/{abi}/libmain.so", b"\x7fELF" + b"\0" * 120)
        for relative, content in assets.items():
            archive.writestr(f"assets/{relative}", content)
        if resources is not None:
            archive.writestr("resources.arsc", resources)
        archive.writestr("classes.dex", b"dex")
    return path


def make_converter(
    directory: Path,
    *,
    payload: bytes | None = None,
    fail_marker: bytes = b"BAD",
    fail_message: str = "refused: text relocations",
) -> tuple[Path, Path]:
    if payload is None:
        payload = make_macho()
    payload_path = directory / "converter-output.bin"
    payload_path.write_bytes(payload)
    script = directory / "fake-converter.py"
    log = directory / "converter-calls.txt"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        f"with open({str(log)!r}, 'a', encoding='utf-8') as handle:\n"
        "    handle.write(' '.join(args) + '\\n')\n"
        "if args[:1] != ['convert'] or '-o' not in args:\n"
        "    print('bad arguments', file=sys.stderr)\n"
        "    sys.exit(64)\n"
        "source = Path(args[1]).read_bytes()\n"
        f"if {fail_marker!r} in source:\n"
        f"    print({fail_message!r})\n"
        "    sys.exit(2)\n"
        f"Path(args[args.index('-o') + 1]).write_bytes(Path({str(payload_path)!r}).read_bytes())\n"
        "print('converted')\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script, log


def custom_manifest(*, package: str | None = "com.example.probe", label: object = "Probe") -> bytes:
    attributes = [] if package is None else [plain("package", package)]
    application_attributes = []
    if label is not None:
        if isinstance(label, int):
            application_attributes.append(android("label", label, "reference"))
        else:
            application_attributes.append(android("label", str(label)))
    root = Node(
        "manifest",
        attributes,
        [
            Node("uses-sdk", [android("minSdkVersion", 26, "int")]),
            Node("application", application_attributes),
        ],
    )
    return Document().encode(root)


class BuildTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self._temporary.name)
        self.app = make_app(self.directory)
        self.output = self.directory / "dist" / "Peakarium-com.example.probe.ipa"
        self.payload = make_macho()

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_builds_two_libraries_assets_and_manifest(self) -> None:
        apk = make_apk(
            self.directory,
            arm64={"libunity.so": b"UNITY", "libmain.so": b"MAIN"},
            assets={"level.bin": b"level", "sub/data.txt": b"data"},
            other_abis=(),
        )
        converter, log = make_converter(self.directory, payload=self.payload)
        alias = self.app / "Frameworks" / "alias.dylib"
        alias.symlink_to("keep.dylib")
        report = build_apk(
            apk=apk,
            app=self.app,
            converter=converter,
            output=self.output,
            graphics="angle-vulkan",
            entry_library="libmain.so",
        )
        self.assertEqual(report.apk, str(apk))
        self.assertEqual(report.package, "com.example.probe")
        self.assertEqual(report.app, str(self.app))
        self.assertEqual(report.output, str(self.output))
        self.assertEqual(report.output_size, self.output.stat().st_size)
        self.assertEqual(report.library_count, 2)
        self.assertEqual(report.asset_count, 2)
        self.assertFalse(
            (self.app / "Frameworks" / "libmain.dylib").exists(),
            "source app must stay unchanged",
        )
        self.assertFalse((self.app / "peakarium.json").exists())
        with zipfile.ZipFile(self.output) as archive:
            self.assertIsNone(archive.testzip())
            names = set(archive.namelist())
            self.assertEqual(report.entry_count, len(names))
            self.assertIn("Payload/Peakarium.app/Info.plist", names)
            self.assertIn("Payload/Peakarium.app/Resource.txt", names)
            self.assertIn("Payload/Peakarium.app/Frameworks/keep.dylib", names)
            self.assertIn("Payload/Peakarium.app/Frameworks/libmain.dylib", names)
            self.assertIn("Payload/Peakarium.app/Frameworks/libunity.dylib", names)
            self.assertIn("Payload/Peakarium.app/Payload/level.bin", names)
            self.assertIn("Payload/Peakarium.app/Payload/sub/data.txt", names)
            self.assertNotIn("Payload/Peakarium.app/classes.dex", names)
            manifest = json.loads(archive.read("Payload/Peakarium.app/peakarium.json"))
            self.assertEqual(
                manifest,
                {
                    "schemaVersion": 1,
                    "packageName": "com.example.probe",
                    "label": "Probe",
                    "versionName": "1.2.3",
                    "versionCode": 7,
                    "supportedABIs": ["arm64-v8a"],
                    "graphics": "angle-vulkan",
                    "entryLibrary": "libmain.so",
                    "libraries": ["libmain.so", "libunity.so"],
                    "assetsDirectory": "Payload",
                },
            )
            self.assertTrue(
                archive.read("Payload/Peakarium.app/peakarium.json").endswith(b"\n")
            )
            for name in (
                "Payload/Peakarium.app/Frameworks/libmain.dylib",
                "Payload/Peakarium.app/Frameworks/libunity.dylib",
            ):
                info = archive.getinfo(name)
                self.assertEqual(archive.read(info), self.payload)
                self.assertEqual((info.external_attr >> 16) & 0o777, 0o755)
            executable = archive.getinfo("Payload/Peakarium.app/Peakarium")
            self.assertEqual((executable.external_attr >> 16) & 0o777, 0o755)
            link = archive.getinfo("Payload/Peakarium.app/Frameworks/alias.dylib")
            self.assertTrue(stat.S_ISLNK(link.external_attr >> 16))
            self.assertEqual(archive.read(link), b"keep.dylib")
        calls = log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0].startswith("convert "))
        self.assertIn("-o ", calls[0])
        self.assertIn("libmain.so", calls[0])
        self.assertIn("libunity.so", calls[1])

    def test_no_assets_and_no_entry_library_write_nulls(self) -> None:
        apk = make_apk(
            self.directory,
            arm64={"libzeta.so": b"Z", "libalpha.so": b"A"},
            assets={},
            other_abis=(),
        )
        converter, log = make_converter(self.directory, payload=self.payload)
        report = build_apk(
            apk=apk,
            app=self.app,
            converter=converter,
            output=self.output,
        )
        self.assertEqual(report.library_count, 2)
        self.assertEqual(report.asset_count, 0)
        with zipfile.ZipFile(self.output) as archive:
            manifest = json.loads(archive.read("Payload/Peakarium.app/peakarium.json"))
            self.assertIsNone(manifest["assetsDirectory"])
            self.assertIsNone(manifest["entryLibrary"])
            self.assertEqual(manifest["libraries"], ["libalpha.so", "libzeta.so"])
            self.assertEqual(manifest["graphics"], "angle-metal")
            self.assertNotIn("Payload/Peakarium.app/Payload/level.bin", archive.namelist())
        calls = log.read_text(encoding="utf-8").splitlines()
        self.assertIn("libalpha.so", calls[0])
        self.assertIn("libzeta.so", calls[1])

    def test_default_output_path(self) -> None:
        path = default_output_path("com.example.probe")
        self.assertEqual(path.name, "Peakarium-com.example.probe.ipa")
        self.assertEqual(path.parent.name, "xtool")
        for bad in ("com/evil", "..", "com..example", "com example", ""):
            with self.assertRaisesRegex(BuildError, "not safe"):
                default_output_path(bad)

    def test_unsafe_package_refused_for_default_output(self) -> None:
        apk = make_apk(
            self.directory,
            manifest=custom_manifest(package="com.example/evil"),
            other_abis=(),
        )
        converter, _ = make_converter(self.directory, payload=self.payload)
        with self.assertRaisesRegex(BuildError, "not safe"):
            build_apk(apk=apk, app=self.app, converter=converter)

    def test_collects_every_converter_failure(self) -> None:
        apk = make_apk(
            self.directory,
            arm64={"libbad2.so": b"BAD2", "libbad1.so": b"BAD1"},
            other_abis=(),
        )
        converter, log = make_converter(self.directory, payload=self.payload)
        with self.assertRaises(BuildError) as raised:
            build_apk(apk=apk, app=self.app, converter=converter, output=self.output)
        message = str(raised.exception)
        self.assertIn("libbad1.so", message)
        self.assertIn("libbad2.so", message)
        self.assertIn("text relocations", message)
        self.assertIn("2 libraries", message)
        self.assertFalse(self.output.exists())
        self.assertEqual(len(log.read_text(encoding="utf-8").splitlines()), 2)
        self.assertFalse((self.app / "Frameworks" / "libbad1.dylib").exists())

    def test_invalid_container_is_rejected(self) -> None:
        apk = make_apk(self.directory, other_abis=())
        converter, _ = make_converter(self.directory, payload=b"not a mach-o")
        with self.assertRaisesRegex(BuildError, "Mach-O"):
            build_apk(apk=apk, app=self.app, converter=converter, output=self.output)
        self.assertFalse(self.output.exists())

    def test_apk_without_arm64_is_refused(self) -> None:
        apk = make_apk(self.directory, arm64={}, other_abis=("armeabi-v7a",))
        converter, log = make_converter(self.directory, payload=self.payload)
        with self.assertRaisesRegex(BuildError, "no arm64-v8a"):
            build_apk(apk=apk, app=self.app, converter=converter, output=self.output)
        self.assertFalse(self.output.exists())
        self.assertFalse(log.exists())

    def test_missing_package_is_refused(self) -> None:
        apk = make_apk(
            self.directory, manifest=custom_manifest(package=None), other_abis=()
        )
        converter, _ = make_converter(self.directory, payload=self.payload)
        with self.assertRaisesRegex(BuildError, "package name is missing"):
            build_apk(apk=apk, app=self.app, converter=converter, output=self.output)
        self.assertFalse(self.output.exists())

    def test_missing_label_is_refused(self) -> None:
        apk = make_apk(
            self.directory, manifest=custom_manifest(label=None), other_abis=()
        )
        converter, _ = make_converter(self.directory, payload=self.payload)
        with self.assertRaisesRegex(BuildError, "label is missing"):
            build_apk(apk=apk, app=self.app, converter=converter, output=self.output)
        self.assertFalse(self.output.exists())

    def test_empty_label_is_refused(self) -> None:
        apk = make_apk(
            self.directory, manifest=custom_manifest(label=""), other_abis=()
        )
        converter, _ = make_converter(self.directory, payload=self.payload)
        with self.assertRaisesRegex(BuildError, "label is missing"):
            build_apk(apk=apk, app=self.app, converter=converter, output=self.output)
        self.assertFalse(self.output.exists())

    def test_resource_label_is_refused_without_arsc(self) -> None:
        apk = make_apk(
            self.directory, manifest=custom_manifest(label=0x7F010001), other_abis=()
        )
        converter, _ = make_converter(self.directory, payload=self.payload)
        with self.assertRaisesRegex(BuildError, "resources.arsc"):
            build_apk(apk=apk, app=self.app, converter=converter, output=self.output)
        self.assertFalse(self.output.exists())

    def test_resource_label_is_resolved_from_arsc(self) -> None:
        resources = build_arsc(
            ["Probe APK"],
            [TypeChunk(type_id=1, entries={1: (TYPE_STRING, 0)})],
        )
        apk = make_apk(
            self.directory,
            manifest=custom_manifest(label=0x7F010001),
            resources=resources,
            other_abis=(),
        )
        converter, _ = make_converter(self.directory, payload=self.payload)
        report = build_apk(apk=apk, app=self.app, converter=converter, output=self.output)
        self.assertEqual(report.package, "com.example.probe")
        with zipfile.ZipFile(self.output) as archive:
            manifest = json.loads(archive.read("Payload/Peakarium.app/peakarium.json"))
        self.assertEqual(manifest["label"], "Probe APK")

    def test_entry_library_must_exist_in_apk(self) -> None:
        apk = make_apk(self.directory, other_abis=())
        converter, _ = make_converter(self.directory, payload=self.payload)
        with self.assertRaisesRegex(BuildError, "--entry-library libmissing.so"):
            build_apk(
                apk=apk,
                app=self.app,
                converter=converter,
                output=self.output,
                entry_library="libmissing.so",
            )
        self.assertFalse(self.output.exists())

    def test_unknown_graphics_backend_is_refused(self) -> None:
        apk = make_apk(self.directory, other_abis=())
        converter, _ = make_converter(self.directory, payload=self.payload)
        with self.assertRaisesRegex(BuildError, "graphics backend"):
            build_apk(
                apk=apk,
                app=self.app,
                converter=converter,
                output=self.output,
                graphics="metal",
            )
        self.assertFalse(self.output.exists())

    def test_asset_path_traversal_is_refused(self) -> None:
        apk = make_apk(self.directory, other_abis=())
        with zipfile.ZipFile(apk, "a") as archive:
            archive.writestr("assets/../escape.txt", b"escape")
        converter, _ = make_converter(self.directory, payload=self.payload)
        with self.assertRaisesRegex(BuildError, "traversal"):
            build_apk(apk=apk, app=self.app, converter=converter, output=self.output)
        self.assertFalse(self.output.exists())

    def test_asset_collision_with_app_payload_is_refused(self) -> None:
        (self.app / "Payload").mkdir()
        (self.app / "Payload" / "level.bin").write_bytes(b"existing")
        apk = make_apk(self.directory, assets={"level.bin": b"new"}, other_abis=())
        converter, _ = make_converter(self.directory, payload=self.payload)
        with self.assertRaisesRegex(BuildError, "collides"):
            build_apk(apk=apk, app=self.app, converter=converter, output=self.output)
        self.assertFalse(self.output.exists())
        self.assertEqual((self.app / "Payload" / "level.bin").read_bytes(), b"existing")

    def test_missing_app_bundle_is_refused(self) -> None:
        apk = make_apk(self.directory, other_abis=())
        converter, _ = make_converter(self.directory, payload=self.payload)
        with self.assertRaisesRegex(BuildError, "xtool dev build"):
            build_apk(
                apk=apk,
                app=self.directory / "Missing.app",
                converter=converter,
                output=self.output,
            )
        self.assertFalse(self.output.exists())

    def test_directory_without_info_plist_is_refused(self) -> None:
        bad_app = self.directory / "NotAnApp.app"
        bad_app.mkdir()
        apk = make_apk(self.directory, other_abis=())
        converter, _ = make_converter(self.directory, payload=self.payload)
        with self.assertRaisesRegex(BuildError, "Info.plist"):
            build_apk(apk=apk, app=bad_app, converter=converter, output=self.output)
        self.assertFalse(self.output.exists())

    def test_missing_converter_is_refused(self) -> None:
        apk = make_apk(self.directory, other_abis=())
        with self.assertRaisesRegex(BuildError, "converter binary not found"):
            build_apk(
                apk=apk,
                app=self.app,
                converter=self.directory / "missing-converter",
                output=self.output,
            )
        self.assertFalse(self.output.exists())

    def test_unreadable_apk_is_refused(self) -> None:
        converter, _ = make_converter(self.directory, payload=self.payload)
        with self.assertRaises(BuildError):
            build_apk(
                apk=self.directory / "missing.apk",
                app=self.app,
                converter=converter,
                output=self.output,
            )
        self.assertFalse(self.output.exists())

    def test_cli_prints_build_summary(self) -> None:
        apk = make_apk(
            self.directory,
            arm64={"libmain.so": b"MAIN", "libunity.so": b"UNITY"},
            other_abis=(),
        )
        converter, _ = make_converter(self.directory, payload=self.payload)
        output_text = io.StringIO()
        with contextlib.redirect_stdout(output_text):
            status = main(
                [
                    "build",
                    str(apk),
                    "--app",
                    str(self.app),
                    "--converter",
                    str(converter),
                    "--output",
                    str(self.output),
                    "--graphics",
                    "moltenvk",
                    "--entry-library",
                    "libmain.so",
                ]
            )
        self.assertEqual(status, 0)
        text = output_text.getvalue()
        self.assertIn("Peakarium build", text)
        self.assertIn("com.example.probe", text)
        self.assertIn("2 converted container(s)", text)
        self.assertIn("Sideloadly", text)
        self.assertTrue(self.output.is_file())
        with zipfile.ZipFile(self.output) as archive:
            manifest = json.loads(archive.read("Payload/Peakarium.app/peakarium.json"))
        self.assertEqual(manifest["graphics"], "moltenvk")
        self.assertEqual(manifest["entryLibrary"], "libmain.so")

    def test_existing_framework_collision_is_refused(self) -> None:
        apk = make_apk(self.directory, other_abis=())
        converter, log = make_converter(self.directory, payload=self.payload)
        existing = self.app / "Frameworks" / "libmain.dylib"
        existing.write_bytes(b"existing")
        with self.assertRaisesRegex(BuildError, "already exists"):
            build_apk(apk=apk, app=self.app, converter=converter, output=self.output)
        self.assertFalse(self.output.exists())
        self.assertFalse(log.exists())
        self.assertEqual(existing.read_bytes(), b"existing")

    def test_frameworks_symlink_is_refused(self) -> None:
        app = self.directory / "Symlink.app"
        app.mkdir()
        (app / "Info.plist").write_text("plist", encoding="utf-8")
        outside = self.directory / "outside"
        outside.mkdir()
        (app / "Frameworks").symlink_to(outside, target_is_directory=True)
        apk = make_apk(self.directory, other_abis=())
        converter, _ = make_converter(self.directory, payload=self.payload)
        with self.assertRaisesRegex(BuildError, "symlink"):
            build_apk(apk=apk, app=app, converter=converter, output=self.output)
        self.assertFalse(self.output.exists())
        self.assertEqual(list(outside.iterdir()), [])

    def test_manifest_symlink_in_app_is_refused(self) -> None:
        outside = self.directory / "outside.txt"
        outside.write_text("keep", encoding="utf-8")
        (self.app / "peakarium.json").symlink_to(outside)
        apk = make_apk(self.directory, other_abis=())
        converter, _ = make_converter(self.directory, payload=self.payload)
        with self.assertRaisesRegex(BuildError, "symlink"):
            build_apk(apk=apk, app=self.app, converter=converter, output=self.output)
        self.assertFalse(self.output.exists())
        self.assertEqual(outside.read_text(encoding="utf-8"), "keep")

    def test_cli_reports_errors_with_exit_code_2(self) -> None:
        converter, _ = make_converter(self.directory, payload=self.payload)
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            status = main(
                [
                    "build",
                    str(self.directory / "missing.apk"),
                    "--app",
                    str(self.app),
                    "--converter",
                    str(converter),
                    "--output",
                    str(self.output),
                ]
            )
        self.assertEqual(status, 2)
        self.assertIn("peakarium:", errors.getvalue())
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
