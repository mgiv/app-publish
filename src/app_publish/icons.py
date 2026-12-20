"""Multi-resolution .ico inspection and generation.

Writing follows the layout Windows shell/PE resources want:
  - entries <= 128 px: 32-bit bottom-up DIB frames with an AND mask
  - 256 px: PNG-compressed frame
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass
from pathlib import Path

from .errors import AppPublishError

DEFAULT_SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)
REQUIRED_SMALL_SIZES = (16, 32, 48)


@dataclass(frozen=True)
class IcoEntry:
    width: int
    height: int
    bit_count: int
    bytes_len: int
    offset: int
    is_png: bool


def read_ico(path: str | Path) -> list[IcoEntry]:
    p = Path(path)
    data = p.read_bytes()
    if len(data) < 6:
        raise AppPublishError(f"not an .ico file (too short): {p}", code="icon_invalid")
    reserved, rtype, count = struct.unpack_from("<HHH", data, 0)
    if reserved != 0 or rtype != 1 or count == 0:
        raise AppPublishError(f"not a valid .ico header: {p}", code="icon_invalid")
    if 6 + count * 16 > len(data):
        raise AppPublishError(f"truncated .ico directory: {p}", code="icon_invalid")
    entries: list[IcoEntry] = []
    for i in range(count):
        w, h, _colors, _res, _planes, bit_count, size, offset = struct.unpack_from("<BBBBHHII", data, 6 + i * 16)
        width = 256 if w == 0 else w
        height = 256 if h == 0 else h
        if offset + size > len(data):
            raise AppPublishError(f"truncated .ico image entry {i}: {p}", code="icon_invalid")
        is_png = data[offset : offset + 8] == b"\x89PNG\r\n\x1a\n"
        entries.append(IcoEntry(width=width, height=height, bit_count=bit_count, bytes_len=size, offset=offset, is_png=is_png))
    return entries


def ico_health(path: str | Path) -> dict:
    """Return size list and missing expected sizes for an .ico file (never raises for missing)."""
    p = Path(path)
    if not p.is_file():
        return {"exists": False, "valid": False, "sizes": [], "missing_small": list(REQUIRED_SMALL_SIZES), "missing_256": True, "entries": []}
    try:
        entries = read_ico(p)
    except AppPublishError as exc:
        return {"exists": True, "valid": False, "sizes": [], "missing_small": list(REQUIRED_SMALL_SIZES), "missing_256": True, "entries": [], "error": exc.message}
    sizes = sorted({e.width for e in entries})
    missing_small = [s for s in REQUIRED_SMALL_SIZES if s not in sizes]
    return {
        "exists": True,
        "valid": not missing_small,
        "sizes": sizes,
        "missing_small": missing_small,
        "missing_256": 256 not in sizes,
        "entries": [{"width": e.width, "height": e.height, "bit_count": e.bit_count, "is_png": e.is_png, "bytes": e.bytes_len} for e in entries],
    }


def _parse_sizes(value: str | list[int] | None) -> list[int]:
    if value is None:
        return list(DEFAULT_SIZES)
    if isinstance(value, str):
        parts = [x.strip() for x in value.split(",") if x.strip()]
        try:
            sizes = [int(x) for x in parts]
        except ValueError:
            raise AppPublishError(f"invalid --sizes value: {value!r}", code="usage")
    else:
        sizes = list(value)
    if not sizes or any(s < 1 or s > 256 for s in sizes):
        raise AppPublishError("--sizes entries must be in 1..256", code="usage")
    return sorted(set(sizes))


def build_ico(source: str | Path, out: str | Path, sizes: str | list[int] | None = None) -> dict:
    """Convert a square PNG (or any Pillow-readable image) into a multi-size .ico."""
    try:
        from PIL import Image  # type: ignore
    except Exception as exc:  # pragma: no cover - exercised only without Pillow
        raise AppPublishError(
            "icon building needs Pillow (pip install Pillow); install it or supply a prepared .ico",
            code="icon_dependency_missing",
        ) from exc

    src = Path(source)
    dst = Path(out)
    if not src.is_file():
        raise AppPublishError(f"icon source not found: {src}", code="icon_source_missing")
    size_list = _parse_sizes(sizes)
    if 256 not in size_list:
        raise AppPublishError("icon sizes must include 256 for Explorer", code="icon_invalid")

    img = Image.open(src).convert("RGBA")
    w, h = img.size
    if w != h:
        side = max(w, h)
        square = Image.new("RGBA", (side, side), (0, 0, 0, 0))
        square.paste(img, ((side - w) // 2, (side - h) // 2))
        img = square
    master = img

    frames: list[tuple[int, bytes, bool]] = []
    for s in size_list:
        frame = master.resize((s, s), Image.LANCZOS) if s != master.size[0] else master
        if s >= 256:
            buf = io.BytesIO()
            frame.save(buf, format="PNG", optimize=True)
            frames.append((s, buf.getvalue(), True))
        else:
            rgba = frame.tobytes("raw", "BGRA") if frame.mode == "RGBA" else frame.convert("RGBA").tobytes("raw", "BGRA")
            row = s * 4
            top_down = b"".join(rgba[y * row : (y + 1) * row] for y in range(s))
            xor = b"".join(top_down[(s - 1 - y) * row : (s - y) * row] for y in range(s))
            alpha = frame.getchannel("A").tobytes()
            stride = ((s + 31) // 32) * 4
            mask = bytearray(stride * s)
            for y in range(s):
                ay = (s - 1 - y) * s
                base_row = y * stride
                for x in range(s):
                    if alpha[ay + x] == 0:
                        mask[base_row + (x // 8)] |= 1 << (7 - (x % 8))
            header = struct.pack("<IiiHHIIiiII", 40, s, s * 2, 1, 32, 0, len(xor) + len(mask), 0, 0, 0, 0)
            frames.append((s, header + xor + bytes(mask), False))

    count = len(frames)
    out_buf = bytearray(struct.pack("<HHH", 0, 1, count))
    offset = 6 + 16 * count
    payload = bytearray()
    directory = bytearray()
    for s, blob, _is_png in frames:
        dim = 0 if s >= 256 else s
        directory += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(blob), offset)
        offset += len(blob)
        payload += blob
    out_buf += directory + payload
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(bytes(out_buf))
    health = ico_health(dst)
    return {"out": str(dst), "sizes": health["sizes"], "bytes": dst.stat().st_size, "entries": health["entries"]}
