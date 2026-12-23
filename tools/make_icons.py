"""Draws the extension icons (three traffic-light dots on a forest-green tile) with the standard library only."""
import struct
import zlib
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "extension" / "icons"
TILE = (16, 47, 39)           # Forest #102f27
DOTS = [(216, 80, 63), (224, 161, 0), (63, 180, 104)]
SS = 4  # supersampling


def render(size: int) -> bytes:
    n = size * SS
    radius = n * 0.22
    dot_r = n * 0.105
    centres = [(n * (0.24 + 0.26 * i), n * 0.5) for i in range(3)]
    acc = [[(0, 0, 0, 0)] * size for _ in range(size)]
    for y in range(size):
        for x in range(size):
            r = g = b = a = 0
            for sy in range(SS):
                for sx in range(SS):
                    px, py = x * SS + sx + 0.5, y * SS + sy + 0.5
                    cx = min(max(px, radius), n - radius)
                    cy = min(max(py, radius), n - radius)
                    if (px - cx) ** 2 + (py - cy) ** 2 > radius ** 2:
                        continue
                    col = TILE
                    for (dx, dy), c in zip(centres, DOTS):
                        if (px - dx) ** 2 + (py - dy) ** 2 <= dot_r ** 2:
                            col = c
                    r, g, b, a = r + col[0], g + col[1], b + col[2], a + 1
            acc[y][x] = (r // a, g // a, b // a, 255 * a // (SS * SS)) if a else (0, 0, 0, 0)
    raw = b"".join(b"\0" + bytes(v for px in row for v in px) for row in acc)

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for s in (16, 32, 48, 128):
        (OUT / f"{s}.png").write_bytes(render(s))
        print("wrote", OUT / f"{s}.png")
