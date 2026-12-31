# SPDX-License-Identifier: GPL-2.0-or-later
"""Command-line entry point for Peakarium build-time tools."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .apk import ApkError, ApkReport, inspect_apk


def format_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{size} B"


def format_report(report: ApkReport) -> str:
    """Human-readable report for the command line."""
    lines: list[str] = []
    name = Path(report.path).name
    lines.append(f"Peakarium inspect - {name} ({format_size(report.size_bytes)})")
    lines.append(f"  package       {report.package or '?'}")
    version = report.version_name or "?"
    lines.append(f"  version       {version} ({report.version_code})")
    lines.append(
        f"  sdk           min {report.min_sdk or '?'} / target {report.target_sdk or '?'}"
    )
    lines.append(f"  label         {report.label or '(reference or missing)'}")
    lines.append(f"  launcher      {report.main_activity or '(none found)'}")
    abis = ", ".join(report.abis) if report.abis else "(no native code)"
    lines.append(f"  abis          {abis}")
    if report.has_arm64_code:
        count = len(report.arm64_libraries)
        noun = "library" if count == 1 else "libraries"
        lines.append(f"  arm64 code    yes - {count} {noun}")
        for library in report.arm64_libraries:
            size = format_size(library.uncompressed_size)
            lines.append(f"    lib/{library.abi}/{library.name}  {size}")
    else:
        lines.append("  arm64 code    no")
    permissions = ", ".join(report.permissions) if report.permissions else "(none)"
    lines.append(f"  permissions   {permissions}")
    if report.features:
        rendered = []
        for feature in report.features:
            parts = []
            if "name" in feature:
                parts.append(feature["name"])
            if "glEsVersion" in feature:
                parts.append(f"glEs={feature['glEsVersion']:#010x}")
            if feature.get("required") is False:
                parts.append("optional")
            rendered.append(" ".join(parts))
        lines.append(f"  features      {'; '.join(rendered)}")
    lines.append(f"  assets        {report.asset_count} file(s)")
    if report.has_arm64_code:
        verdict = "arm64-v8a found - Peakarium can attempt this APK"
    else:
        verdict = "incompatible - no arm64-v8a library"
    lines.append(f"  verdict       {verdict}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="peakarium",
        description="Peakarium build-time tools: inspect an APK before building an IPA.",
    )
    parser.add_argument("--version", action="version", version=f"peakarium {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    inspect_parser = subparsers.add_parser(
        "inspect",
        help="Read an APK and report its manifest facts and arm64-v8a libraries.",
    )
    inspect_parser.add_argument("apk", type=Path, help="Path to the APK file.")
    inspect_parser.add_argument(
        "--json", action="store_true", help="Print the report as JSON."
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "inspect":
        try:
            report = inspect_apk(args.apk)
        except (ApkError, OSError) as error:
            print(f"peakarium: {error}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(format_report(report))
        return 0
    return 2
