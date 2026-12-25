"""Writes the seeds in bench/cve/<library>/seeds: ordinary, valid files.

They come from the public file formats and a standard encoder, not from any
project's regression files, which often are the crashing inputs themselves.
Nothing here is chosen for a CVE: every standard Exif tag appears once, and all
four maker-note formats libexif reads are treated alike.

    python bench/cve/make_seeds.py     # the Ogg files need ffmpeg with libvorbis
"""

from __future__ import annotations

import struct
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ASCII, SHORT, LONG, RATIONAL, UNDEFINED, SRATIONAL, BYTE = 2, 3, 4, 5, 7, 10, 1
SIZE = {BYTE: 1, ASCII: 1, SHORT: 2, LONG: 4, RATIONAL: 8, UNDEFINED: 1, SRATIONAL: 8}
Entry = tuple[int, int, bytes]

# Exif 2.2, tables 3, 4, 5 and 12: tag -> (type, count). IFD pointers are added below.
IFD0 = {0x100: (LONG, 1), 0x101: (LONG, 1), 0x102: (SHORT, 3), 0x103: (SHORT, 1),
        0x106: (SHORT, 1), 0x10E: (ASCII, 8), 0x10F: (ASCII, 8), 0x110: (ASCII, 8),
        0x111: (LONG, 1), 0x112: (SHORT, 1), 0x115: (SHORT, 1), 0x116: (LONG, 1),
        0x117: (LONG, 1), 0x11A: (RATIONAL, 1), 0x11B: (RATIONAL, 1), 0x11C: (SHORT, 1),
        0x128: (SHORT, 1), 0x12D: (SHORT, 768), 0x131: (ASCII, 8), 0x132: (ASCII, 20),
        0x13B: (ASCII, 8), 0x13E: (RATIONAL, 2), 0x13F: (RATIONAL, 6), 0x211: (RATIONAL, 3),
        0x212: (SHORT, 2), 0x213: (SHORT, 1), 0x214: (RATIONAL, 6), 0x8298: (ASCII, 8),
        0x9C9B: (BYTE, 8), 0x9C9C: (BYTE, 8), 0x9C9D: (BYTE, 8), 0x9C9E: (BYTE, 8),
        0x9C9F: (BYTE, 8)}
EXIF = {0x829A: (RATIONAL, 1), 0x829D: (RATIONAL, 1), 0x8822: (SHORT, 1), 0x8824: (ASCII, 8),
        0x8827: (SHORT, 1), 0x8828: (UNDEFINED, 8), 0x9000: (UNDEFINED, 4), 0x9003: (ASCII, 20),
        0x9004: (ASCII, 20), 0x9101: (UNDEFINED, 4), 0x9102: (RATIONAL, 1),
        0x9201: (SRATIONAL, 1), 0x9202: (RATIONAL, 1), 0x9203: (SRATIONAL, 1),
        0x9204: (SRATIONAL, 1), 0x9205: (RATIONAL, 1), 0x9206: (RATIONAL, 1), 0x9207: (SHORT, 1),
        0x9208: (SHORT, 1), 0x9209: (SHORT, 1), 0x920A: (RATIONAL, 1), 0x9214: (SHORT, 4),
        0x9286: (UNDEFINED, 16), 0x9290: (ASCII, 4), 0x9291: (ASCII, 4), 0x9292: (ASCII, 4),
        0xA000: (UNDEFINED, 4), 0xA001: (SHORT, 1), 0xA002: (LONG, 1), 0xA003: (LONG, 1),
        0xA004: (ASCII, 13), 0xA20B: (RATIONAL, 1), 0xA20C: (UNDEFINED, 8),
        0xA20E: (RATIONAL, 1), 0xA20F: (RATIONAL, 1), 0xA210: (SHORT, 1), 0xA214: (SHORT, 2),
        0xA215: (RATIONAL, 1), 0xA217: (SHORT, 1), 0xA300: (UNDEFINED, 1), 0xA301: (UNDEFINED, 1),
        0xA302: (UNDEFINED, 8), 0xA401: (SHORT, 1), 0xA402: (SHORT, 1), 0xA403: (SHORT, 1),
        0xA404: (RATIONAL, 1), 0xA405: (SHORT, 1), 0xA406: (SHORT, 1), 0xA407: (SHORT, 1),
        0xA408: (SHORT, 1), 0xA409: (SHORT, 1), 0xA40A: (SHORT, 1), 0xA40B: (UNDEFINED, 8),
        0xA40C: (SHORT, 1), 0xA420: (ASCII, 33)}
GPS = {0x0: (BYTE, 4), 0x1: (ASCII, 2), 0x2: (RATIONAL, 3), 0x3: (ASCII, 2), 0x4: (RATIONAL, 3),
       0x5: (BYTE, 1), 0x6: (RATIONAL, 1), 0x7: (RATIONAL, 3), 0x8: (ASCII, 4), 0x9: (ASCII, 2),
       0x10: (ASCII, 2), 0x11: (RATIONAL, 1), 0x12: (ASCII, 8), 0x1D: (ASCII, 11)}


def value(kind: int, count: int, order: str) -> bytes:
    if kind == ASCII:
        return (b"2000:01:01 00:00:00" + b"x" * count)[:count - 1] + b"\0"
    if kind in (BYTE, UNDEFINED):
        return (b"0220" + b"a\0" * count)[:count]
    if kind == SHORT:
        return struct.pack(f"{order}{count}H", *[1] * count)
    if kind == LONG:
        return struct.pack(f"{order}{count}I", *[1] * count)
    return struct.pack(f"{order}{2 * count}I", *[3, 2] * count)


def table(tags: dict[int, tuple[int, int]], order: str) -> list[Entry]:
    return [(t, k, value(k, n, order)) for t, (k, n) in tags.items()]


def ifd(entries: list[Entry], at: int, order: str) -> bytes:
    """An IFD that starts at offset `at`, with its values behind it."""
    entries = sorted(entries)
    data_at = at + 2 + 12 * len(entries) + 4
    head, data = struct.pack(order + "H", len(entries)), b""
    for tag, kind, raw in entries:
        head += struct.pack(order + "HHI", tag, kind, len(raw) // SIZE[kind])
        if len(raw) <= 4:
            head += raw.ljust(4, b"\0")
        else:
            head += struct.pack(order + "I", data_at + len(data))
            data += raw + b"\0" * (len(raw) % 2)
    return head + struct.pack(order + "I", 0) + data


def exif(order: str, make: bytes, note: bytes) -> bytes:
    def pointer(at: int) -> bytes:
        return struct.pack(order + "I", at)

    base = [e for e in table(IFD0, order) if e[0] != 0x10F] + [(0x10F, ASCII, make + b"\0")]
    size0 = len(ifd([*base, (0x8769, LONG, b"0000"), (0x8825, LONG, b"0000")], 8, order))
    exif_at = 8 + size0
    sub = ifd([*table(EXIF, order), (0x927C, UNDEFINED, note)], exif_at, order)
    gps_at = exif_at + len(sub)
    first = ifd([*base, (0x8769, LONG, pointer(exif_at)), (0x8825, LONG, pointer(gps_at))],
                8, order)
    mark = b"II*\0" if order == "<" else b"MM\0*"
    return (b"Exif\0\0" + mark + pointer(8) + first + sub + ifd(table(GPS, order), gps_at, order))


def maker_note(order: str) -> bytes:
    """Tags 1 to 32 with small values that fit in the entry, so that nothing
    depends on what a vendor counts offsets from."""
    return ifd([(t, SHORT, value(SHORT, 1 + t % 2, order)) for t in range(1, 33)], 0, order)


def main() -> None:
    out = HERE / "libexif" / "seeds"
    little, big = maker_note("<"), maker_note(">")
    for name, order, make, note in (
            ("plain-le", "<", b"Camera", b"none"), ("plain-be", ">", b"Camera", b"none"),
            ("canon", "<", b"Canon", little),
            ("fuji", "<", b"FUJIFILM", b"FUJIFILM\x0c\0\0\0" + little),
            ("olympus", "<", b"OLYMPUS", b"OLYMP\0\x01\0" + little),
            ("nikon", ">", b"NIKON", b"Nikon\0\x02\0\0\0MM\0*\0\0\0\x08" + big),
            ("pentax", ">", b"PENTAX", b"AOC\0MM" + big)):
        (out / name).write_bytes(exif(order, make, note))
    for name, source, extra in (
            ("mono.ogg", "sine=frequency=440:sample_rate=8000:duration=0.2", ["-ac", "1"]),
            ("stereo.ogg", "sine=frequency=440:sample_rate=44100:duration=0.1", ["-ac", "2"])):
        subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-f", "lavfi", "-i", source, *extra,
                        "-c:a", "libvorbis", "-fflags", "+bitexact", "-flags", "+bitexact",
                        str(HERE / "stb_vorbis" / "seeds" / name)], check=True)
    (HERE / "expat" / "seeds" / "plain.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE r SYSTEM "r.dtd" [\n'
        '<!ELEMENT r (a|b)*>\n<!ATTLIST a x CDATA "1" y ID #IMPLIED>\n<!ENTITY e "text">\n'
        '<!ENTITY % p "<!ELEMENT b (#PCDATA)>">\n%p;\n<!NOTATION n PUBLIC "n">\n]>\n'
        '<r xmlns:q="urn:q"><!-- c --><a y="i">&e;&#65;</a><q:b q:z="2"><![CDATA[d]]></q:b>'
        "<?pi x?></r>\n")
    (HERE / "cJSON" / "seeds" / "patch").write_text(
        '{"a":[1,-2.5e3,true,null],"b":{"c":"x\\u00e9\\n"}}\n'
        '[{"op":"add","path":"/a/1","value":7},{"op":"remove","path":"/b/c"},'
        '{"op":"move","from":"/a/0","path":"/d"},{"op":"test","path":"/a","value":[]}]')
    (HERE / "cJSON" / "seeds" / "pointer").write_text('{"a":[1,{"b~c/d":2}]}\n/a/1/b~0c~1d')


if __name__ == "__main__":
    main()
