# SPDX-License-Identifier: GPL-2.0-or-later
"""Command-line entry point for Peakarium build-time tools."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .apk import ApkError, ApkReport, inspect_apk
from .build import (
    GRAPHICS_BACKENDS,
    BuildError,
    BuildReport,
    build_apk,
)
from .signgate import (
    SIGNING_GATE_LAYOUTS,
    SigningGateError,
    SigningGateReport,
    stage_signing_gate,
)

_REPO_ROOT = Path(__file__).resolve().parents[3]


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
    if report.label:
        label_text = report.label
    elif report.label_reference is not None:
        label_text = f"(unresolved resource @{report.label_reference:#010x})"
    else:
        label_text = "(missing)"
    lines.append(f"  label         {label_text}")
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


def format_signing_gate_report(report: SigningGateReport) -> str:
    """Human-readable report for the staging command."""
    probe = f"{report.probe_path} ({format_size(report.probe_size)})"
    ipa = (
        f"{report.output} ({format_size(report.output_size)}, "
        f"{report.entry_count} entries)"
    )
    return "\n".join(
        (
            "Peakarium signing gate",
            f"  app         {report.app}",
            f"  fixture     {report.fixture}",
            f"  layout      {report.layout}",
            f"  probe       {probe}",
            f"  ipa         {ipa}",
            "  next        drag the IPA into Sideloadly, sign it, and install it on the iPhone 11",
        )
    )


def format_build_report(report: BuildReport) -> str:
    """Human-readable report for the build command."""
    ipa = (
        f"{report.output} ({format_size(report.output_size)}, "
        f"{report.entry_count} entries)"
    )
    return "\n".join(
        (
            "Peakarium build",
            f"  apk         {report.apk}",
            f"  package     {report.package}",
            f"  app         {report.app}",
            f"  libraries   {report.library_count} converted container(s)",
            f"  assets      {report.asset_count} file(s)",
            f"  ipa         {ipa}",
            "  next        drag the IPA into Sideloadly, sign it, and install it on the iPhone 11",
        )
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="peakarium",
        description=(
            "Peakarium build-time tools: inspect an APK, build an unsigned IPA, "
            "stage signing-gate IPAs and serve the local upload desk."
        ),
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
    build_parser_command = subparsers.add_parser(
        "build",
        help="Convert an APK and stage an unsigned IPA with its arm64 libraries.",
    )
    build_parser_command.add_argument("apk", type=Path, help="Path to the APK file.")
    build_parser_command.add_argument(
        "--app",
        type=Path,
        default=_REPO_ROOT / "xtool" / "Peakarium.app",
        help="xtool-built app bundle (default: %(default)s).",
    )
    build_parser_command.add_argument(
        "--converter",
        type=Path,
        default=_REPO_ROOT / "tools" / "converter" / "build" / "peakarium-converter",
        help="converter binary (default: %(default)s).",
    )
    build_parser_command.add_argument(
        "--output",
        type=Path,
        default=None,
        help="unsigned IPA to write (default: xtool/Peakarium-<package>.ipa).",
    )
    build_parser_command.add_argument(
        "--graphics",
        choices=GRAPHICS_BACKENDS,
        default="angle-metal",
        help="graphics backend written to peakarium.json (default: %(default)s).",
    )
    build_parser_command.add_argument(
        "--entry-library",
        metavar="NAME",
        default=None,
        help="arm64-v8a library to record as the entry library.",
    )
    signing_gate_parser = subparsers.add_parser(
        "signing-gate",
        help=(
            "Stage the milestone 1 signing-gate IPA with the probe as "
            "Frameworks/libprobe.dylib or Frameworks/libprobe.framework/libprobe."
        ),
    )
    signing_gate_parser.add_argument(
        "--app",
        type=Path,
        default=_REPO_ROOT / "xtool" / "Peakarium.app",
        help="xtool-built app bundle (default: %(default)s).",
    )
    signing_gate_parser.add_argument(
        "--fixture",
        type=Path,
        default=_REPO_ROOT / "tools" / "converter" / "tests" / "fixtures" / "libprobe.so",
        help="ELF fixture to convert (default: %(default)s).",
    )
    signing_gate_parser.add_argument(
        "--converter",
        type=Path,
        default=_REPO_ROOT / "tools" / "converter" / "build" / "peakarium-converter",
        help="converter binary (default: %(default)s).",
    )
    signing_gate_parser.add_argument(
        "--output",
        type=Path,
        default=_REPO_ROOT / "xtool" / "Peakarium-signing-gate.ipa",
        help="unsigned IPA to write (default: %(default)s).",
    )
    signing_gate_parser.add_argument(
        "--layout",
        choices=SIGNING_GATE_LAYOUTS,
        default="loose",
        help=(
            "probe packaging: loose Frameworks/libprobe.dylib (default) or "
            "framework Frameworks/libprobe.framework/libprobe fallback."
        ),
    )
    desk_parser = subparsers.add_parser(
        "desk",
        help="Serve a local page with an APK upload button that builds an unsigned IPA.",
    )
    desk_parser.add_argument(
        "--app",
        type=Path,
        default=_REPO_ROOT / "xtool" / "Peakarium.app",
        help="xtool-built app bundle (default: %(default)s).",
    )
    desk_parser.add_argument(
        "--converter",
        type=Path,
        default=_REPO_ROOT / "tools" / "converter" / "build" / "peakarium-converter",
        help="converter binary (default: %(default)s).",
    )
    desk_parser.add_argument(
        "--output-dir",
        type=Path,
        default=_REPO_ROOT / "xtool",
        help="directory for the generated IPA (default: %(default)s).",
    )
    desk_parser.add_argument(
        "--graphics",
        choices=GRAPHICS_BACKENDS,
        default="angle-metal",
        help="graphics backend written to peakarium.json (default: %(default)s).",
    )
    desk_parser.add_argument(
        "--entry-library",
        metavar="NAME",
        default=None,
        help="arm64-v8a library to record as the entry library.",
    )
    desk_parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="loopback port to listen on (default: %(default)s).",
    )
    desk_parser.add_argument(
        "--no-open",
        action="store_true",
        help="do not open the default browser.",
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
    if args.command == "build":
        try:
            report = build_apk(
                apk=args.apk,
                app=args.app,
                converter=args.converter,
                output=args.output,
                graphics=args.graphics,
                entry_library=args.entry_library,
            )
        except (BuildError, OSError) as error:
            print(f"peakarium: {error}", file=sys.stderr)
            return 2
        print(format_build_report(report))
        return 0
    if args.command == "signing-gate":
        try:
            report = stage_signing_gate(
                app=args.app,
                fixture=args.fixture,
                converter=args.converter,
                output=args.output,
                layout=args.layout,
            )
        except (SigningGateError, OSError) as error:
            print(f"peakarium: {error}", file=sys.stderr)
            return 2
        print(format_signing_gate_report(report))
        return 0
    if args.command == "desk":
        from .desk import serve

        try:
            serve(
                app=args.app,
                converter=args.converter,
                output_dir=args.output_dir,
                graphics=args.graphics,
                entry_library=args.entry_library,
                port=args.port,
                open_browser=not args.no_open,
            )
        except (OSError, ValueError) as error:
            print(f"peakarium: {error}", file=sys.stderr)
            return 2
        return 0
    return 2
