#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Draw the Peakarium app icon (1024x1024 PNG, standard library only).

Flat geometric design, no gradients: a tall dominant summit with a large
snow cap and a summit beacon, and a separate lower ridge with a clear gap.

Usage: python3 tools/make_icon.py
Writes Support/AppIcon.png.
"""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

SIZE = 1024
SUPERSAMPLE = 3

# Flat palette.
BACKGROUND = bytes((7, 24, 22))          # deep obsidian green
MAIN_LIGHT = bytes((43, 219, 188))       # icy teal, lit face
MAIN_SHADE = bytes((16, 164, 146))       # deeper teal, shaded face
RIDGE = bytes((13, 126, 112))            # separate lower ridge
SNOW = bytes((247, 255, 252))            # near-white snow cap
BEACON = bytes((255, 200, 87))           # warm summit beacon


def fill_polygon(buffer: bytearray, width: int, height: int,
                 points: list[tuple[float, float]], color: bytes) -> None:
    """Fill a polygon in a flat RGB bytearray with a scanline rasterizer."""
    scaled = [(x * width, y * height) for x, y in points]
    top = max(0, int(math.floor(min(y for _, y in scaled))))
    bottom = min(height - 1, int(math.ceil(max(y for _, y in scaled))))
    count = len(scaled)
    for py in range(top, bottom + 1):
        y = py + 0.5
        crossings: list[float] = []
        for index in range(count):
            x0, y0 = scaled[index]
            x1, y1 = scaled[(index + 1) % count]
            if (y0 <= y < y1) or (y1 <= y < y0):
                crossings.append(x0 + (y - y0) * (x1 - x0) / (y1 - y0))
        crossings.sort()
        for index in range(0, len(crossings) - 1, 2):
            left = max(0, int(math.ceil(crossings[index] - 0.5)))
            right = min(width - 1, int(math.floor(crossings[index + 1] - 0.5)))
            if right < left:
                continue
            start = (py * width + left) * 3
            buffer[start:start + (right - left + 1) * 3] = color * (right - left + 1)


def star(cx: float, cy: float, outer: float, inner: float) -> list[tuple[float, float]]:
    """Four-point summit beacon."""
    points: list[tuple[float, float]] = []
    for index in range(8):
        radius = outer if index % 2 == 0 else inner
        angle = -math.pi / 2 + index * math.pi / 4
        points.append((cx + math.cos(angle) * radius, cy + math.sin(angle) * radius))
    return points


def edge_x(apex: tuple[float, float], base: tuple[float, float], y: float) -> float:
    """Return the X coordinate on the edge apex-base at height y."""
    return apex[0] + (y - apex[1]) * (base[0] - apex[0]) / (base[1] - apex[1])


def render() -> bytearray:
    width = height = SIZE * SUPERSAMPLE
    canvas = bytearray(BACKGROUND * (width * height))

    # Main summit geometry; the seam splits the lit and shaded faces.
    main_apex = (0.460, 0.145)
    main_seam_base = (0.470, 0.865)
    main_left_base = (0.100, 0.865)
    main_right_base = (0.630, 0.865)

    # Separate lower ridge: no overlap with the main mountain.
    ridge_peak = (0.745, 0.405)
    ridge_left_base = (0.655, 0.865)
    ridge_right_base = (0.915, 0.865)

    fill_polygon(canvas, width, height,
                 [ridge_peak, ridge_right_base, ridge_left_base], RIDGE)
    fill_polygon(canvas, width, height,
                 [main_apex, main_seam_base, main_left_base], MAIN_LIGHT)
    fill_polygon(canvas, width, height,
                 [main_apex, main_right_base, main_seam_base], MAIN_SHADE)

    # Snow cap: corners sit on the main slopes, and the zigzag stays inside.
    cap_y = 0.352
    cap_left = (edge_x(main_apex, main_left_base, cap_y), cap_y)
    cap_right = (edge_x(main_apex, main_right_base, cap_y), cap_y)
    snow = [
        main_apex,
        cap_right,
        (0.488, 0.324),
        (0.464, 0.374),
        (0.438, 0.322),
        (0.411, 0.362),
        (0.385, 0.318),
        cap_left,
    ]
    fill_polygon(canvas, width, height, snow, SNOW)

    # Summit beacon above the apex, with a clear gap.
    fill_polygon(canvas, width, height, star(0.460, 0.085, 0.027, 0.008), BEACON)

    # Box-filter downsample to 1024x1024 for clean edges.
    output = bytearray(SIZE * SIZE * 3)
    samples = SUPERSAMPLE * SUPERSAMPLE
    half = samples // 2
    for y in range(SIZE):
        row_offset = y * SIZE * 3
        for x in range(SIZE):
            red = green = blue = 0
            for sy in range(SUPERSAMPLE):
                base = (((y * SUPERSAMPLE + sy) * width) + x * SUPERSAMPLE) * 3
                for sx in range(SUPERSAMPLE):
                    offset = base + sx * 3
                    red += canvas[offset]
                    green += canvas[offset + 1]
                    blue += canvas[offset + 2]
            offset = row_offset + x * 3
            output[offset] = (red + half) // samples
            output[offset + 1] = (green + half) // samples
            output[offset + 2] = (blue + half) // samples
    return output


def png_chunk(kind: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + kind
        + data
        + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    )


def encode_png(width: int, height: int, raw_pixels: bytes) -> bytes:
    stride = width * 3
    raw_rows = b"".join(
        b"\x00" + raw_pixels[y * stride:(y + 1) * stride] for y in range(height)
    )
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", header)
        + png_chunk(b"IDAT", zlib.compress(raw_rows, 9))
        + png_chunk(b"IEND", b"")
    )


def main() -> None:
    target = Path(__file__).resolve().parent.parent / "Support" / "AppIcon.png"
    target.write_bytes(encode_png(SIZE, SIZE, render()))
    print(f"wrote {target}")


if __name__ == "__main__":
    main()
