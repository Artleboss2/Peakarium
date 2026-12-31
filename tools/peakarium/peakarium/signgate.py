# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage the milestone 1 signing-gate IPA.

The gate proves that Sideloadly re-signs nested code in `Frameworks/`. The
converter turns the probe fixture into a Mach-O dylib, this module places it
in the xtool-built app bundle and zips the result into an unsigned IPA. The
app calls `dlopen()` on `Frameworks/libprobe.dylib` at launch and reports the
result on screen.
"""

from __future__ import annotations

import os
import shutil
import stat
import struct
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

PROBE_NAME = "libprobe.dylib"
PROBE_BUNDLE_PATH = f"Frameworks/{PROBE_NAME}"

_MH_MAGIC_64 = 0xFEEDFACF
_CPU_TYPE_ARM64 = 0x0100000C
_MH_DYLIB = 6
_LC_SEGMENT_64 = 0x19
_LC_BUILD_VERSION = 0x32
_PLATFORM_IOS = 2
_VM_PROT_WRITE = 2
_VM_PROT_EXECUTE = 4
_REQUIRED_SEGMENTS = ("__TEXT", "__PEAKARIUM_DATA", "__LINKEDIT")


class SigningGateError(ValueError):
    """The signing gate IPA cannot be staged."""


@dataclass(frozen=True)
class SigningGateReport:
    app: str
    fixture: str
    probe_size: int
    output: str
    output_size: int
    entry_count: int


def verify_container(path: Path) -> int:
    """Check the converted Mach-O dylib before packaging. Return its size."""
    try:
        data = path.read_bytes()
    except OSError as error:
        raise SigningGateError(
            f"{path}: cannot read converted container ({error})"
        ) from error
    if len(data) < 32:
        raise SigningGateError(f"{path}: truncated Mach-O header")
    (
        magic,
        cputype,
        _subtype,
        filetype,
        ncmds,
        sizeofcmds,
        _flags,
        _reserved,
    ) = struct.unpack_from("<IIIIIIII", data)
    if magic != _MH_MAGIC_64:
        raise SigningGateError(f"{path}: not a 64-bit Mach-O file")
    if cputype != _CPU_TYPE_ARM64:
        raise SigningGateError(f"{path}: Mach-O file is not arm64")
    if filetype != _MH_DYLIB:
        raise SigningGateError(f"{path}: Mach-O file is not a dylib")
    if ncmds == 0 or sizeofcmds == 0 or 32 + sizeofcmds > len(data):
        raise SigningGateError(f"{path}: invalid Mach-O load commands")
    offset = 32
    command_end = 32 + sizeofcmds
    segments: set[str] = set()
    has_build_version = False
    has_metadata = False
    for _ in range(ncmds):
        if offset + 8 > command_end:
            raise SigningGateError(f"{path}: load command exceeds header")
        cmd, cmdsize = struct.unpack_from("<II", data, offset)
        if cmdsize < 8 or cmdsize % 8 != 0 or offset + cmdsize > command_end:
            raise SigningGateError(f"{path}: malformed load command")
        if cmd == _LC_SEGMENT_64:
            if cmdsize < 72:
                raise SigningGateError(f"{path}: truncated segment command")
            segname = (
                data[offset + 8 : offset + 24]
                .split(b"\0", 1)[0]
                .decode("ascii", "replace")
            )
            fileoff = struct.unpack_from("<Q", data, offset + 40)[0]
            if segname == "__PEAKARIUM_DATA":
                if fileoff + 8 > len(data) or data[fileoff : fileoff + 8] != b"PKRMACH1":
                    raise SigningGateError(
                        f"{path}: PKRMACH1 metadata missing from __PEAKARIUM_DATA"
                    )
                has_metadata = True
            maxprot, initprot = struct.unpack_from("<II", data, offset + 56)
            for label, protection in (("maxprot", maxprot), ("initprot", initprot)):
                if (protection & (_VM_PROT_WRITE | _VM_PROT_EXECUTE)) == (
                    _VM_PROT_WRITE | _VM_PROT_EXECUTE
                ):
                    raise SigningGateError(
                        f"{path}: segment {segname} is writable and executable "
                        f"({label})"
                    )
            segments.add(segname)
        elif cmd == _LC_BUILD_VERSION:
            if cmdsize < 24:
                raise SigningGateError(f"{path}: truncated build version command")
            platform, _minos, _sdk, _ntools = struct.unpack_from(
                "<IIII", data, offset + 8
            )
            if platform != _PLATFORM_IOS:
                raise SigningGateError(f"{path}: Mach-O file is not built for iOS")
            has_build_version = True
        offset += cmdsize
    if offset != command_end:
        raise SigningGateError(f"{path}: Mach-O load command size mismatch")
    if not has_build_version:
        raise SigningGateError(f"{path}: missing iOS build version")
    for segment in _REQUIRED_SEGMENTS:
        if segment not in segments:
            raise SigningGateError(f"{path}: missing segment {segment}")
    if not has_metadata:
        raise SigningGateError(f"{path}: missing PKRMACH1 metadata")
    return len(data)


def _run_converter(converter: Path, fixture: Path, destination: Path) -> None:
    if not converter.is_file():
        raise SigningGateError(
            f"{converter}: converter binary not found (run make -C tools/converter)"
        )
    if not fixture.is_file():
        raise SigningGateError(f"{fixture}: probe fixture not found")
    try:
        result = subprocess.run(
            [str(converter), "convert", str(fixture), "-o", str(destination)],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        raise SigningGateError(
            f"{converter}: cannot run converter ({error})"
        ) from error
    if result.returncode != 0:
        detail = (result.stdout + result.stderr).strip()
        message = f"converter refused {fixture} (exit {result.returncode})"
        raise SigningGateError(f"{message}: {detail}" if detail else message)
    if not destination.is_file():
        raise SigningGateError(f"converter did not write {destination}")


def _write_ipa(payload: Path, destination: Path) -> int:
    entries = 0
    with zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(payload.rglob("*"), key=lambda item: item.as_posix()):
            arcname = path.relative_to(payload.parent).as_posix()
            if path.is_symlink():
                info = zipfile.ZipInfo(arcname)
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(info, os.readlink(path))
            elif path.is_dir():
                archive.write(path, arcname + "/")
            else:
                archive.write(path, arcname)
            entries += 1
    return entries


def stage_signing_gate(
    *,
    app: Path,
    fixture: Path,
    converter: Path,
    output: Path,
) -> SigningGateReport:
    """Stage `Frameworks/libprobe.dylib` in the app and write an unsigned IPA."""
    app = Path(app)
    fixture = Path(fixture)
    converter = Path(converter)
    output = Path(output)
    if not app.is_dir():
        raise SigningGateError(
            f"{app}: app bundle not found "
            "(run xtool dev build --ipa --configuration release first)"
        )
    if not (app / "Info.plist").is_file():
        raise SigningGateError(f"{app}: not an app bundle (missing Info.plist)")
    with tempfile.TemporaryDirectory(prefix="peakarium-signing-gate-") as temporary:
        workspace = Path(temporary)
        payload = workspace / "Payload"
        payload.mkdir()
        staged_app = payload / app.name
        shutil.copytree(app, staged_app, symlinks=True)
        frameworks = staged_app / "Frameworks"
        frameworks.mkdir(parents=True, exist_ok=True)
        probe = frameworks / PROBE_NAME
        _run_converter(converter, fixture, probe)
        probe.chmod(0o755)
        probe_size = verify_container(probe)
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            prefix=output.name + ".",
            suffix=".tmp",
            dir=output.parent,
            delete=False,
        ) as temporary_file:
            temporary_ipa = Path(temporary_file.name)
        try:
            entry_count = _write_ipa(payload, temporary_ipa)
            os.replace(temporary_ipa, output)
        except BaseException:
            temporary_ipa.unlink(missing_ok=True)
            raise
    return SigningGateReport(
        app=str(app),
        fixture=str(fixture),
        probe_size=probe_size,
        output=str(output),
        output_size=output.stat().st_size,
        entry_count=entry_count,
    )
