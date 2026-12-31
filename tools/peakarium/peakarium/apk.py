# SPDX-License-Identifier: GPL-2.0-or-later
"""Inspect an APK: manifest facts and native libraries. Build-time only."""

from __future__ import annotations

import re
import zipfile
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .arsc import ArscError, resolve_string_resource
from .axml import AxmlError, Element, parse_axml

SUPPORTED_ABI = "arm64-v8a"


class ApkError(ValueError):
    """The file is not an APK Peakarium can inspect."""


@dataclass(frozen=True)
class NativeLibrary:
    abi: str
    name: str
    uncompressed_size: int


@dataclass(frozen=True)
class ApkReport:
    path: str
    size_bytes: int
    package: str | None
    version_code: int | None
    version_name: str | None
    min_sdk: int | None
    target_sdk: int | None
    label: str | None
    label_reference: int | None
    main_activity: str | None
    permissions: list[str]
    features: list[dict[str, Any]]
    abis: list[str]
    arm64_libraries: list[NativeLibrary]
    has_arm64_code: bool
    asset_count: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _int_value(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _string_attr(element: Element, name: str) -> str | None:
    value = element.value(name)
    return value if isinstance(value, str) else None


def _qualify(package: str | None, name: str) -> str:
    if package is None:
        return name
    if name.startswith("."):
        return package + name
    if "." not in name:
        return package + "." + name
    return name


def _has_main_launcher(component: Element) -> bool:
    for intent_filter in component.children_named("intent-filter"):
        has_main = any(
            action.value("name") == "android.intent.action.MAIN"
            for action in intent_filter.children_named("action")
        )
        has_launcher = any(
            category.value("name") == "android.intent.category.LAUNCHER"
            for category in intent_filter.children_named("category")
        )
        if has_main and has_launcher:
            return True
    return False


def _launcher_activity(manifest: Element, package: str | None) -> str | None:
    for application in manifest.children_named("application"):
        for component in application.children:
            if component.name not in ("activity", "activity-alias"):
                continue
            target = None
            if component.name == "activity-alias":
                target = _string_attr(component, "targetActivity")
            if target is None:
                target = _string_attr(component, "name")
            if target is not None and _has_main_launcher(component):
                return _qualify(package, target)
    return None


def _native_libraries(archive: zipfile.ZipFile) -> tuple[list[NativeLibrary], int]:
    libraries: list[NativeLibrary] = []
    asset_count = 0
    for info in archive.infolist():
        parts = info.filename.split("/")
        if (
            len(parts) == 3
            and parts[0] == "lib"
            and parts[1]
            and parts[2].endswith(".so")
            and len(parts[2]) > 3
        ):
            libraries.append(
                NativeLibrary(
                    abi=parts[1], name=parts[2], uncompressed_size=info.file_size
                )
            )
        elif parts[0] == "assets" and len(parts) > 1 and not info.is_dir():
            asset_count += 1
    return libraries, asset_count


def _features(manifest: Element) -> list[dict[str, Any]]:
    features: list[dict[str, Any]] = []
    for feature in manifest.children_named("uses-feature"):
        entry: dict[str, Any] = {}
        name = _string_attr(feature, "name")
        if name is not None:
            entry["name"] = name
        gl_es = _int_value(feature.value("glEsVersion"))
        if gl_es is not None:
            entry["glEsVersion"] = gl_es
        required = feature.value("required")
        if isinstance(required, bool):
            entry["required"] = required
        if entry:
            features.append(entry)
    return features


def inspect_apk(path: Path) -> ApkReport:
    """Read an APK and report what Peakarium needs to run it."""
    path = Path(path)
    try:
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile as error:
        raise ApkError(f"{path}: not a ZIP archive") from error
    with archive:
        try:
            manifest_bytes = archive.read("AndroidManifest.xml")
        except KeyError as error:
            raise ApkError(f"{path}: AndroidManifest.xml is missing") from error
        except (
            zipfile.BadZipFile,
            zlib.error,
            RuntimeError,
            NotImplementedError,
            EOFError,
        ) as error:
            raise ApkError(
                f"{path}: AndroidManifest.xml cannot be read ({error})"
            ) from error
        try:
            manifest = parse_axml(manifest_bytes)
        except AxmlError as error:
            raise ApkError(f"{path}: {error}") from error
        if manifest.name != "manifest":
            raise ApkError(
                f"{path}: root element is <{manifest.name}>, expected <manifest>"
            )
        package_value = manifest.value("package", namespace=None)
        package = package_value if isinstance(package_value, str) else None
        uses_sdk = next(iter(manifest.children_named("uses-sdk")), None)
        application = next(iter(manifest.children_named("application")), None)
        label = None
        label_reference: int | None = None
        if application is not None:
            label_value = application.value("label")
            if isinstance(label_value, str):
                reference = re.fullmatch(r"@(0x[0-9A-Fa-f]{8})", label_value)
                if reference is not None:
                    resource_id = int(reference.group(1), 16)
                    label_reference = resource_id or None
                elif label_value:
                    label = label_value
        if label is None and label_reference is not None:
            try:
                resources = archive.read("resources.arsc")
            except KeyError:
                resources = None
            except (
                zipfile.BadZipFile,
                zlib.error,
                RuntimeError,
                NotImplementedError,
                EOFError,
            ) as error:
                raise ApkError(
                    f"{path}: resources.arsc cannot be read ({error})"
                ) from error
            if resources is not None:
                try:
                    resolved = resolve_string_resource(resources, label_reference)
                except ArscError:
                    resolved = None
                if resolved:
                    label = resolved
        permissions = sorted(
            {
                name
                for child in manifest.children
                if child.name in ("uses-permission", "uses-permission-sdk-23")
                for name in (_string_attr(child, "name"),)
                if name is not None
            }
        )
        libraries, asset_count = _native_libraries(archive)

    arm64 = sorted(
        (library for library in libraries if library.abi == SUPPORTED_ABI),
        key=lambda library: library.name,
    )
    return ApkReport(
        path=str(path),
        size_bytes=path.stat().st_size,
        package=package,
        version_code=_int_value(manifest.value("versionCode")),
        version_name=_string_attr(manifest, "versionName"),
        min_sdk=_int_value(uses_sdk.value("minSdkVersion")) if uses_sdk else None,
        target_sdk=_int_value(uses_sdk.value("targetSdkVersion")) if uses_sdk else None,
        label=label,
        label_reference=label_reference,
        main_activity=_launcher_activity(manifest, package),
        permissions=permissions,
        features=_features(manifest),
        abis=sorted({library.abi for library in libraries}),
        arm64_libraries=arm64,
        has_arm64_code=bool(arm64),
        asset_count=asset_count,
    )
