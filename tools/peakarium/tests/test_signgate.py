# SPDX-License-Identifier: GPL-2.0-or-later

from __future__ import annotations

import contextlib
import io
import stat
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from peakarium.cli import main
from peakarium.signgate import (
    FRAMEWORK_INFO_PLIST,
    FRAMEWORK_PROBE_BUNDLE_PATH,
    PROBE_BUNDLE_PATH,
    SigningGateError,
    probe_bundle_path,
    stage_signing_gate,
    verify_container,
)


def make_macho(
    *,
    magic: int = 0xFEEDFACF,
    cputype: int = 0x0100000C,
    filetype: int = 6,
    platform: int = 2,
    write_execute: bool = False,
) -> bytes:
    def segment(
        name: str, maxprot: int, initprot: int, fileoff: int = 0
    ) -> bytes:
        command = struct.pack("<II", 0x19, 72)
        fields = struct.pack(
            "<QQQQIIII",
            0,
            0x4000,
            fileoff,
            0x4000,
            maxprot,
            initprot,
            0,
            0,
        )
        return command + name.encode().ljust(16, b"\0") + fields

    wx_prot = 6 if write_execute else 1
    data_offset = 32 + 4 * 72 + 24
    commands = b"".join(
        (
            segment("__TEXT", 5, 5),
            segment("__GUEST_0", wx_prot, wx_prot),
            segment("__PEAKARIUM_DATA", 2, 2, data_offset),
            segment("__LINKEDIT", 1, 1),
            struct.pack(
                "<IIIIII", 0x32, 24, platform, 0x001A0000, 0x001B0000, 0
            ),
        )
    )
    header = struct.pack(
        "<IIIIIIII", magic, cputype, 0, filetype, 5, len(commands), 0x85, 0
    )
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


def make_converter(
    directory: Path,
    *,
    output: bytes | None = None,
    exit_code: int = 0,
    message: str = "converted",
) -> Path:
    payload = directory / "converter-output.bin"
    if output is not None:
        payload.write_bytes(output)
    script = directory / "fake-converter.py"
    log = directory / "converter-args.txt"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "from pathlib import Path\n"
        f"EXIT = {exit_code}\n"
        f"PAYLOAD = {str(payload)!r}\n"
        f"LOG = {str(log)!r}\n"
        "Path(LOG).write_text('\\n'.join(sys.argv[1:]), encoding='utf-8')\n"
        "if EXIT:\n"
        f"    print({message!r})\n"
        "    sys.exit(EXIT)\n"
        "target = Path(sys.argv[sys.argv.index('-o') + 1])\n"
        "target.write_bytes(Path(PAYLOAD).read_bytes())\n"
        f"print({message!r})\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


class VerifyContainerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self._temporary.name)

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_accepts_arm64_ios_dylib(self) -> None:
        path = self.directory / "libprobe.dylib"
        data = make_macho()
        path.write_bytes(data)
        self.assertEqual(verify_container(path), len(data))

    def test_rejects_writable_and_executable_segment(self) -> None:
        path = self.directory / "wx.dylib"
        path.write_bytes(make_macho(write_execute=True))
        with self.assertRaisesRegex(SigningGateError, "writable and executable"):
            verify_container(path)

    def test_rejects_non_ios_build(self) -> None:
        path = self.directory / "macos.dylib"
        path.write_bytes(make_macho(platform=1))
        with self.assertRaisesRegex(SigningGateError, "not built for iOS"):
            verify_container(path)

    def test_rejects_non_arm64_file(self) -> None:
        path = self.directory / "x86.dylib"
        path.write_bytes(make_macho(cputype=0x01000007))
        with self.assertRaisesRegex(SigningGateError, "not arm64"):
            verify_container(path)

    def test_rejects_non_dylib_file(self) -> None:
        path = self.directory / "executable"
        path.write_bytes(make_macho(filetype=2))
        with self.assertRaisesRegex(SigningGateError, "not a dylib"):
            verify_container(path)

    def test_rejects_missing_metadata_magic(self) -> None:
        path = self.directory / "bad.dylib"
        path.write_bytes(make_macho()[:-32] + b"X" * 32)
        with self.assertRaisesRegex(SigningGateError, "PKRMACH1"):
            verify_container(path)


class StageSigningGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self._temporary.name)
        self.app = make_app(self.directory)
        self.fixture = self.directory / "libprobe.so"
        self.fixture.write_bytes(b"\x7fELF" + b"\0" * 60)
        self.output = self.directory / "dist" / "Peakarium-signing-gate.ipa"
        self.container = make_macho()

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_stages_probe_and_packages_ipa(self) -> None:
        converter = make_converter(self.directory, output=self.container)
        alias = self.app / "Frameworks" / "alias.dylib"
        alias.symlink_to("keep.dylib")
        report = stage_signing_gate(
            app=self.app,
            fixture=self.fixture,
            converter=converter,
            output=self.output,
        )
        self.assertEqual(report.app, str(self.app))
        self.assertEqual(report.fixture, str(self.fixture))
        self.assertEqual(report.layout, "loose")
        self.assertEqual(report.probe_path, PROBE_BUNDLE_PATH)
        self.assertEqual(report.probe_size, len(self.container))
        self.assertEqual(report.output, str(self.output))
        self.assertTrue(self.output.is_file())
        self.assertEqual(report.output_size, self.output.stat().st_size)
        self.assertFalse(
            (self.app / "Frameworks" / "libprobe.dylib").exists(),
            "source app bundle must stay unchanged",
        )
        with zipfile.ZipFile(self.output) as archive:
            self.assertIsNone(archive.testzip())
            names = set(archive.namelist())
            self.assertIn("Payload/Peakarium.app/Info.plist", names)
            self.assertIn("Payload/Peakarium.app/Peakarium", names)
            self.assertIn("Payload/Peakarium.app/Resource.txt", names)
            self.assertIn("Payload/Peakarium.app/Frameworks/keep.dylib", names)
            self.assertIn(f"Payload/Peakarium.app/{PROBE_BUNDLE_PATH}", names)
            probe = archive.getinfo(f"Payload/Peakarium.app/{PROBE_BUNDLE_PATH}")
            self.assertEqual(archive.read(probe), self.container)
            self.assertEqual((probe.external_attr >> 16) & 0o777, 0o755)
            executable = archive.getinfo("Payload/Peakarium.app/Peakarium")
            self.assertEqual((executable.external_attr >> 16) & 0o777, 0o755)
            link = archive.getinfo("Payload/Peakarium.app/Frameworks/alias.dylib")
            self.assertTrue(stat.S_ISLNK(link.external_attr >> 16))
            self.assertEqual(archive.read(link), b"keep.dylib")
        self.assertEqual(report.entry_count, len(names))
        arguments = (
            (self.directory / "converter-args.txt").read_text(encoding="utf-8").splitlines()
        )
        self.assertEqual(arguments[0], "convert")
        self.assertEqual(arguments[1], str(self.fixture))
        self.assertEqual(arguments[2], "-o")
        self.assertTrue(arguments[3].endswith("/Frameworks/libprobe.dylib"))

    def test_stages_framework_fallback_with_info_plist(self) -> None:
        converter = make_converter(self.directory, output=self.container)
        report = stage_signing_gate(
            app=self.app,
            fixture=self.fixture,
            converter=converter,
            output=self.output,
            layout="framework",
        )
        self.assertEqual(report.layout, "framework")
        self.assertEqual(report.probe_path, FRAMEWORK_PROBE_BUNDLE_PATH)
        self.assertEqual(report.probe_size, len(self.container))
        self.assertFalse(
            (self.app / "Frameworks" / "libprobe.framework").exists(),
            "source app bundle must stay unchanged",
        )
        with zipfile.ZipFile(self.output) as archive:
            self.assertIsNone(archive.testzip())
            names = set(archive.namelist())
            self.assertIn(f"Payload/Peakarium.app/{FRAMEWORK_PROBE_BUNDLE_PATH}", names)
            self.assertIn(
                "Payload/Peakarium.app/Frameworks/libprobe.framework/Info.plist", names
            )
            self.assertNotIn(
                f"Payload/Peakarium.app/{PROBE_BUNDLE_PATH}", names
            )
            probe = archive.getinfo(
                f"Payload/Peakarium.app/{FRAMEWORK_PROBE_BUNDLE_PATH}"
            )
            self.assertEqual(archive.read(probe), self.container)
            self.assertEqual((probe.external_attr >> 16) & 0o777, 0o755)
            plist = archive.read(
                "Payload/Peakarium.app/Frameworks/libprobe.framework/Info.plist"
            ).decode("utf-8")
            self.assertEqual(plist, FRAMEWORK_INFO_PLIST)
            self.assertIn("<string>libprobe</string>", plist)
            self.assertIn("<string>FMWK</string>", plist)
        self.assertEqual(report.entry_count, len(names))
        arguments = (
            (self.directory / "converter-args.txt").read_text(encoding="utf-8").splitlines()
        )
        self.assertEqual(arguments[0], "convert")
        self.assertEqual(arguments[1], str(self.fixture))
        self.assertEqual(arguments[2], "-o")
        self.assertTrue(
            arguments[3].endswith("/Frameworks/libprobe.framework/libprobe")
        )

    def test_rejects_unknown_layout(self) -> None:
        converter = make_converter(self.directory, output=self.container)
        with self.assertRaisesRegex(SigningGateError, "unknown signing-gate layout"):
            stage_signing_gate(
                app=self.app,
                fixture=self.fixture,
                converter=converter,
                output=self.output,
                layout="bundle",
            )
        self.assertFalse(self.output.exists())
        with self.assertRaisesRegex(SigningGateError, "unknown signing-gate layout"):
            probe_bundle_path("bundle")

    def test_cli_prints_gate_summary(self) -> None:
        converter = make_converter(self.directory, output=self.container)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = main(
                [
                    "signing-gate",
                    "--app",
                    str(self.app),
                    "--fixture",
                    str(self.fixture),
                    "--converter",
                    str(converter),
                    "--output",
                    str(self.output),
                ]
            )
        self.assertEqual(status, 0)
        text = output.getvalue()
        self.assertIn("Peakarium signing gate", text)
        self.assertIn("layout      loose", text)
        self.assertIn(PROBE_BUNDLE_PATH, text)
        self.assertIn("Sideloadly", text)
        self.assertTrue(self.output.is_file())

    def test_cli_framework_layout(self) -> None:
        converter = make_converter(self.directory, output=self.container)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = main(
                [
                    "signing-gate",
                    "--layout",
                    "framework",
                    "--app",
                    str(self.app),
                    "--fixture",
                    str(self.fixture),
                    "--converter",
                    str(converter),
                    "--output",
                    str(self.output),
                ]
            )
        self.assertEqual(status, 0)
        text = output.getvalue()
        self.assertIn("layout      framework", text)
        self.assertIn(FRAMEWORK_PROBE_BUNDLE_PATH, text)
        with zipfile.ZipFile(self.output) as archive:
            self.assertIn(
                f"Payload/Peakarium.app/{FRAMEWORK_PROBE_BUNDLE_PATH}",
                archive.namelist(),
            )

    def test_rejects_missing_app_bundle(self) -> None:
        converter = make_converter(self.directory, output=self.container)
        with self.assertRaisesRegex(SigningGateError, "xtool dev build"):
            stage_signing_gate(
                app=self.directory / "Missing.app",
                fixture=self.fixture,
                converter=converter,
                output=self.output,
            )
        self.assertFalse(self.output.exists())

    def test_rejects_directory_without_info_plist(self) -> None:
        bad_app = self.directory / "NotAnApp.app"
        bad_app.mkdir()
        converter = make_converter(self.directory, output=self.container)
        with self.assertRaisesRegex(SigningGateError, "Info.plist"):
            stage_signing_gate(
                app=bad_app,
                fixture=self.fixture,
                converter=converter,
                output=self.output,
            )

    def test_converter_refusal_is_reported(self) -> None:
        converter = make_converter(
            self.directory, exit_code=2, message="refused: text relocations"
        )
        with self.assertRaisesRegex(SigningGateError, "text relocations"):
            stage_signing_gate(
                app=self.app,
                fixture=self.fixture,
                converter=converter,
                output=self.output,
            )
        self.assertFalse(self.output.exists())

    def test_invalid_macho_is_rejected(self) -> None:
        converter = make_converter(self.directory, output=b"not a mach-o file")
        with self.assertRaisesRegex(SigningGateError, "Mach-O"):
            stage_signing_gate(
                app=self.app,
                fixture=self.fixture,
                converter=converter,
                output=self.output,
            )
        self.assertFalse(self.output.exists())

    def test_cli_reports_errors_with_exit_code_2(self) -> None:
        converter = make_converter(self.directory, output=self.container)
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            status = main(
                [
                    "signing-gate",
                    "--app",
                    str(self.directory / "Missing.app"),
                    "--fixture",
                    str(self.fixture),
                    "--converter",
                    str(converter),
                    "--output",
                    str(self.output),
                ]
            )
        self.assertEqual(status, 2)
        self.assertIn("peakarium:", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
