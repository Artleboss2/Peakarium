# SPDX-License-Identifier: GPL-2.0-or-later
"""Build an unsigned Peakarium IPA from an APK and an xtool-built app bundle."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

from .apk import ApkError, NativeLibrary, inspect_apk
from .packaging import write_ipa
from .signgate import SigningGateError, verify_container

_REPO_ROOT = Path(__file__).resolve().parents[3]
GRAPHICS_BACKENDS = ("angle-metal", "angle-vulkan", "moltenvk")
_PACKAGE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_ZIP_READ_ERRORS = (
    zipfile.BadZipFile,
    KeyError,
    zlib.error,
    RuntimeError,
    NotImplementedError,
    EOFError,
    OSError,
)


class BuildError(ValueError):
    """The APK cannot be built into an IPA."""


@dataclass(frozen=True)
class BuildReport:
    apk: str
    package: str
    app: str
    output: str
    output_size: int
    entry_count: int
    library_count: int
    asset_count: int


def default_output_path(package: str) -> Path:
    """Default IPA path for a package, refusing unsafe file name characters."""
    if (
        not _PACKAGE_PATTERN.fullmatch(package)
        or ".." in package
        or package in (".", "..")
    ):
        raise BuildError(
            f"package name {package!r} is not safe for the default IPA file name; "
            "pass --output"
        )
    return _REPO_ROOT / "xtool" / f"Peakarium-{package}.ipa"


def _library_targets(
    libraries: list[NativeLibrary],
) -> list[tuple[NativeLibrary, str]]:
    """Map each arm64-v8a .so to its staged Frameworks/*.dylib name."""
    targets: list[tuple[NativeLibrary, str]] = []
    seen: set[str] = set()
    for library in libraries:
        name = library.name
        if (
            "/" in name
            or "\\" in name
            or "\0" in name
            or not name.endswith(".so")
            or not name[:-3]
            or name[:-3].startswith(".")
        ):
            raise BuildError(f"unsafe arm64-v8a library name: {name!r}")
        staged = name[:-3] + ".dylib"
        if staged in seen:
            raise BuildError(f"two arm64-v8a libraries map to Frameworks/{staged}")
        seen.add(staged)
        targets.append((library, staged))
    return targets


def _plan_assets(archive: zipfile.ZipFile) -> list[tuple[tuple[str, ...], str]]:
    """Validate APK assets/ entries before staging. Return (path parts, member)."""
    assets: list[tuple[tuple[str, ...], str]] = []
    seen: set[str] = set()
    seen_folded: set[str] = set()
    for info in archive.infolist():
        member = info.filename
        if not member.startswith("assets/"):
            continue
        if info.is_dir() or member.endswith("/"):
            continue
        relative = member[len("assets/") :]
        if (
            not relative
            or relative.startswith("/")
            or "\\" in relative
            or "\0" in relative
        ):
            raise BuildError(f"asset {member!r}: unsafe path")
        parts = tuple(relative.split("/"))
        if any(part in ("", ".", "..") for part in parts):
            raise BuildError(f"asset {member!r}: path traversal is refused")
        key = "/".join(parts)
        if key in seen or key.casefold() in seen_folded:
            raise BuildError(f"asset {member!r}: duplicate asset path")
        seen.add(key)
        seen_folded.add(key.casefold())
        assets.append((parts, member))
    return assets


def _extract_assets(
    archive: zipfile.ZipFile,
    assets: list[tuple[tuple[str, ...], str]],
    staged_app: Path,
) -> int:
    for parts, member in assets:
        current = staged_app
        for part in ("Payload", *parts[:-1]):
            current = current / part
            if current.is_symlink():
                raise BuildError(f"asset {member!r}: path crosses a symlink in the app")
            if current.exists() and not current.is_dir():
                raise BuildError(f"asset {member!r}: collides with an existing file")
            if not current.exists():
                current.mkdir()
        target = current / parts[-1]
        if target.is_symlink() or target.exists():
            raise BuildError(f"asset {member!r}: collides with an existing file")
        try:
            target.write_bytes(archive.read(member))
        except _ZIP_READ_ERRORS as error:
            raise BuildError(f"asset {member!r}: cannot be read ({error})") from error
    return len(assets)


def _convert_libraries(
    *,
    archive: zipfile.ZipFile,
    targets: list[tuple[NativeLibrary, str]],
    converter: Path,
    frameworks: Path,
    inputs: Path,
) -> None:
    inputs.mkdir(parents=True, exist_ok=True)
    errors: list[str] = []
    for library, staged_name in targets:
        name = library.name
        member = f"lib/{library.abi}/{name}"
        try:
            source = inputs / name
            source.write_bytes(archive.read(member))
        except _ZIP_READ_ERRORS as error:
            errors.append(f"{name}: cannot read {member} ({error})")
            continue
        destination = frameworks / staged_name
        if destination.is_symlink() or destination.exists():
            errors.append(
                f"{name}: Frameworks/{staged_name} already exists in the app bundle"
            )
            continue
        try:
            result = subprocess.run(
                [
                    str(converter),
                    "convert",
                    str(source),
                    "-o",
                    str(destination),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as error:
            errors.append(f"{name}: cannot run converter ({error})")
            continue
        if result.returncode != 0:
            detail = (result.stdout + result.stderr).strip()
            message = f"{name}: converter refused (exit {result.returncode})"
            errors.append(f"{message}: {detail}" if detail else message)
            continue
        if not destination.is_file():
            errors.append(f"{name}: converter did not write {staged_name}")
            continue
        try:
            verify_container(destination)
        except (SigningGateError, OSError) as error:
            errors.append(f"{name}: {error}")
            continue
        destination.chmod(0o755)
    if errors:
        raise BuildError(
            "conversion failed for "
            f"{len(errors)} librar{'y' if len(errors) == 1 else 'ies'}:\n"
            + "\n".join(f"  {error}" for error in errors)
        )


def build_apk(
    *,
    apk: Path,
    app: Path,
    converter: Path,
    output: Path | None = None,
    graphics: str = "angle-metal",
    entry_library: str | None = None,
) -> BuildReport:
    """Convert an APK's arm64-v8a libraries, stage the app and write an IPA."""
    apk = Path(apk)
    app = Path(app)
    converter = Path(converter)
    if graphics not in GRAPHICS_BACKENDS:
        raise BuildError(
            f"unknown graphics backend {graphics!r} "
            f"(expected one of {', '.join(GRAPHICS_BACKENDS)})"
        )
    if not app.is_dir():
        raise BuildError(
            f"{app}: app bundle not found "
            "(run xtool dev build --ipa --configuration release first)"
        )
    if not (app / "Info.plist").is_file():
        raise BuildError(f"{app}: not an app bundle (missing Info.plist)")
    if not converter.is_file():
        raise BuildError(
            f"{converter}: converter binary not found (run make -C tools/converter)"
        )
    if not os.access(converter, os.X_OK):
        raise BuildError(f"{converter}: converter is not executable")

    try:
        facts = inspect_apk(apk)
    except (ApkError, OSError) as error:
        raise BuildError(str(error)) from error
    if not facts.package:
        raise BuildError(f"{apk}: package name is missing from AndroidManifest.xml")
    if not facts.label:
        if facts.label_reference is not None:
            raise BuildError(
                f"{apk}: application label resource "
                f"@{facts.label_reference:#010x} cannot be resolved from "
                "resources.arsc (missing, malformed or not a string)"
            )
        raise BuildError(f"{apk}: application label is missing or empty")
    if not facts.has_arm64_code:
        raise BuildError(f"{apk}: incompatible - no arm64-v8a library")
    libraries = list(facts.arm64_libraries)
    library_names = [library.name for library in libraries]
    if entry_library is not None and entry_library not in library_names:
        raise BuildError(
            f"--entry-library {entry_library}: not among the APK arm64-v8a "
            f"libraries ({', '.join(library_names)})"
        )
    targets = _library_targets(libraries)
    destination = Path(output) if output is not None else default_output_path(facts.package)

    try:
        archive = zipfile.ZipFile(apk)
    except (zipfile.BadZipFile, OSError) as error:
        raise BuildError(f"{apk}: {error}") from error
    with archive, tempfile.TemporaryDirectory(prefix="peakarium-build-") as temporary:
        workspace = Path(temporary)
        payload = workspace / "Payload"
        payload.mkdir()
        staged_app = payload / app.name
        assets = _plan_assets(archive)
        shutil.copytree(app, staged_app, symlinks=True)
        frameworks = staged_app / "Frameworks"
        if frameworks.is_symlink():
            raise BuildError(f"{app}: Frameworks/ must not be a symlink")
        if frameworks.exists() and not frameworks.is_dir():
            raise BuildError(f"{app}: Frameworks is not a directory")
        frameworks.mkdir(parents=True, exist_ok=True)
        _convert_libraries(
            archive=archive,
            targets=targets,
            converter=converter,
            frameworks=frameworks,
            inputs=workspace / "inputs",
        )
        asset_count = _extract_assets(archive, assets, staged_app)
        manifest = {
            "schemaVersion": 1,
            "packageName": facts.package,
            "label": facts.label,
            "versionName": facts.version_name or "",
            "versionCode": facts.version_code or 0,
            "supportedABIs": ["arm64-v8a"],
            "graphics": graphics,
            "entryLibrary": entry_library,
            "libraries": sorted(library_names),
            "assetsDirectory": "Payload" if asset_count else None,
        }
        manifest_path = staged_app / "peakarium.json"
        if manifest_path.is_symlink():
            raise BuildError(f"{app}: peakarium.json must not be a symlink")
        if manifest_path.exists() and not manifest_path.is_file():
            raise BuildError(f"{app}: peakarium.json must not be a directory")
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            prefix=destination.name + ".",
            suffix=".tmp",
            dir=destination.parent,
            delete=False,
        ) as temporary_file:
            temporary_ipa = Path(temporary_file.name)
        try:
            entry_count = write_ipa(payload, temporary_ipa)
            os.replace(temporary_ipa, destination)
        except BaseException:
            temporary_ipa.unlink(missing_ok=True)
            raise

    return BuildReport(
        apk=str(apk),
        package=facts.package,
        app=str(app),
        output=str(destination),
        output_size=destination.stat().st_size,
        entry_count=entry_count,
        library_count=len(libraries),
        asset_count=asset_count,
    )
