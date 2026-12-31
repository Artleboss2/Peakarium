#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Draw the Peakarium app icon (1024x1024 PNG, standard library only).

Usage: python3 tools/make_icon.py
Writes Support/AppIcon.png.
"""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

SIZE = 1024


def clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return low if value < low else high if value > high else value


def mix(a: tuple[float, float, float], b: tuple[float, float, float], t: float) -> tuple[float, float, float]:
    return (
        a[0] + (b[0] - a[0]) * t,
        a[1] + (b[1] - a[1]) * t,
        a[2] + (b[2] - a[2]) * t,
    )


def polygon(points: list[tuple[float, float]]) -> tuple[list[tuple[float, float]], list[tuple[float, float, float, float, float, float]]]:
    """Return CCW points and inward edge data (start x, start y, inward nx, inward ny, ...)."""
    area = 0.0
    count = len(points)
    for index in range(count):
        x0, y0 = points[index]
        x1, y1 = points[(index + 1) % count]
        area += x0 * y1 - x1 * y0
    ordered = list(points) if area > 0 else list(reversed(points))
    edges = []
    for index in range(count):
        x0, y0 = ordered[index]
        x1, y1 = ordered[(index + 1) % count]
        dx, dy = x1 - x0, y1 - y0
        length = math.hypot(dx, dy)
        edges.append((x0, y0, -dy / length, dx / length))
    return ordered, edges


def coverage(edges: list[tuple[float, float, float, float, float, float]], x: float, y: float) -> float:
    """Anti-aliased coverage of a convex polygon at a point, from edge distances."""
    inside = 1e9
    for x0, y0, nx, ny in edges:
        distance = (x - x0) * nx + (y - y0) * ny
        if distance < inside:
            inside = distance
    return clamp(inside + 0.5)


def segment_coverage(ax: float, ay: float, bx: float, by: float, width: float, x: float, y: float) -> float:
    dx, dy = bx - ax, by - ay
    length_sq = dx * dx + dy * dy
    t = clamp(((x - ax) * dx + (y - ay) * dy) / length_sq)
    px, py = ax + dx * t, ay + dy * t
    distance = math.hypot(x - px, y - py)
    return clamp(width + 0.5 - distance)


def gradient_color(top: tuple[float, float, float], bottom: tuple[float, float, float], top_y: float, bottom_y: float, y: float) -> tuple[float, float, float]:
    return mix(top, bottom, clamp((y - top_y) / (bottom_y - top_y)))


def build_image() -> bytes:
    s = float(SIZE)

    def pt(x: float, y: float) -> tuple[float, float]:
        return (x * s, y * s)

    # Main ridge, right ridge, snow cap. Drawn in this order.
    main_poly, main_edges = polygon([pt(0.470, 0.185), pt(0.095, 0.810), pt(0.500, 0.810)])
    right_poly, right_edges = polygon([pt(0.655, 0.315), pt(0.370, 0.810), pt(0.905, 0.810)])
    cap_poly, cap_edges = polygon(
        [pt(0.470, 0.185), pt(0.385, 0.352), pt(0.432, 0.330), pt(0.470, 0.352), pt(0.508, 0.326), pt(0.556, 0.352)]
    )
    glow_x, glow_y = 0.47 * s, 0.30 * s

    rows = bytearray()
    for py in range(SIZE):
        rows.append(0)
        y = py + 0.5
        for px in range(SIZE):
            x = px + 0.5
            # Background: deep obsidian green, slightly lighter toward bottom right.
            t = clamp((x / s) * 0.35 + (y / s) * 0.65)
            color = mix((0.012, 0.035, 0.031), (0.028, 0.095, 0.082), t)
            # Soft glow behind the peak.
            distance = math.hypot(x - glow_x, y - glow_y) / (0.62 * s)
            glow = max(0.0, 1.0 - distance)
            glow = glow * glow * 0.55
            color = mix(color, (0.10, 0.80, 0.60), glow)

            # Main ridge: icy cyan at the top, jade at the base.
            alpha = coverage(main_edges, x, y)
            if alpha > 0:
                fill = gradient_color((0.42, 0.91, 1.0), (0.07, 0.83, 0.60), 0.185 * s, 0.810 * s, y)
                color = mix(color, fill, alpha)
            # Right ridge: emerald, overlapping for depth.
            alpha = coverage(right_edges, x, y)
            if alpha > 0:
                fill = gradient_color((0.16, 0.93, 0.70), (0.04, 0.55, 0.53), 0.315 * s, 0.810 * s, y)
                color = mix(color, fill, alpha)
            # Dark seam between the two ridges.
            seam = segment_coverage(0.655 * s, 0.315 * s, 0.370 * s, 0.810 * s, 4.0, x, y) * 0.62
            if seam > 0:
                color = mix(color, (0.008, 0.040, 0.035), seam)
            # Snow cap near the summit.
            alpha = coverage(cap_edges, x, y)
            if alpha > 0:
                fill = gradient_color((0.95, 1.0, 0.99), (0.70, 0.98, 0.91), 0.185 * s, 0.352 * s, y)
                color = mix(color, fill, alpha)

            r = int(clamp(color[0]) * 255 + 0.5)
            g = int(clamp(color[1]) * 255 + 0.5)
            b = int(clamp(color[2]) * 255 + 0.5)
            rows.extend((r, g, b))
    return bytes(rows)


def png_chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def encode_png(width: int, height: int, raw_rows: bytes) -> bytes:
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", header)
        + png_chunk(b"IDAT", zlib.compress(raw_rows, 9))
        + png_chunk(b"IEND", b"")
    )


def main() -> None:
    target = Path(__file__).resolve().parent.parent / "Support" / "AppIcon.png"
    target.write_bytes(encode_png(SIZE, SIZE, build_image()))
    print(f"wrote {target}")


if __name__ == "__main__":
    main()
