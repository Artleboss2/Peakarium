#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Draw the Peakarium app icon (1024x1024 PNG, standard library only).

Full-bleed teal-to-blue gradient with the dark two-peak mountain glyph used
by the in-app brand badge in HomeView.swift.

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

# Same colours as the in-app brand badge: gradient from #2BE6A8 to #1F99ED
# and the dark glyph #05120F (rounded to 8-bit channels).
TOP_LEFT = (0x2B, 0xE6, 0xA8)
BOTTOM_RIGHT = (0x1F, 0x99, 0xED)
GLYPH = bytes((0x05, 0x12, 0x0F))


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


def gradient_canvas(width: int, height: int) -> bytearray:
    """Diagonal top-left to bottom-right linear gradient, flat RGB bytes."""
    r0, g0, b0 = TOP_LEFT
    r1, g1, b1 = BOTTOM_RIGHT
    dr, dg, db = r1 - r0, g1 - g0, b1 - b0
    inv = 1.0 / (2 * (width - 1))
    canvas = bytearray(width * height * 3)
    pos = 0
    for y in range(height):
        ty = y * inv
        for x in range(width):
            t = ty + x * inv
            canvas[pos] = int(r0 + dr * t + 0.5)
            canvas[pos + 1] = int(g0 + dg * t + 0.5)
            canvas[pos + 2] = int(b0 + db * t + 0.5)
            pos += 3
    return canvas


def render() -> bytearray:
    width = height = SIZE * SUPERSAMPLE
    canvas = gradient_canvas(width, height)

    # Two overlapping peaks, matching the mountain.2.fill badge in HomeView:
    # a tall left summit and a lower right ridge with the same baseline.
    main_peak = [
        (0.420, 0.235),
        (0.645, 0.785),
        (0.115, 0.785),
    ]
    right_ridge = [
        (0.675, 0.430),
        (0.885, 0.785),
        (0.500, 0.785),
    ]
    fill_polygon(canvas, width, height, main_peak, GLYPH)
    fill_polygon(canvas, width, height, right_ridge, GLYPH)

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
