#!/usr/bin/env python3
"""Generate signed publish submissions at the deployed external frame and upload caps."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

EXTERNAL_FRAME_BYTES = 64 * 1024 * 1024
UPLOAD_BYTES = 90 * 1024 * 1024
MAX_WIRE_BYTES = 95_436_804
ZSTD_MAGIC = bytes.fromhex("28b52ffd")
EMPTY_BLOCK = b"\0\0\0"
ZERO_BLOCKS = EMPTY_BLOCK * 16384


def constants():
    fixture = Path(__file__).resolve().parents[1] / "publish_fixture.hirsel"
    return {
        name: json.loads(value)
        for name, value in re.findall(
            r'const (\w+): String =\s*("(?:\\.|[^"\\])*")', fixture.read_text()
        )
    }


def frame_parts(raw, size):
    # The three header lengths cover all residues modulo a 3-byte empty raw block.
    headers = [
        ZSTD_MAGIC + bytes((0x20, len(raw))),
        ZSTD_MAGIC + b"\x80\0" + struct.pack("<I", len(raw)),
        ZSTD_MAGIC + b"\xc0\0" + struct.pack("<Q", len(raw)),
    ]
    last = ((len(raw) << 3) | 1).to_bytes(3, "little") + raw
    for header in headers:
        padding = size - len(header) - len(last)
        if padding >= 0 and padding % len(EMPTY_BLOCK) == 0:
            break
    else:
        raise ValueError(f"cannot encode frame of {size} bytes")
    yield header
    while padding:
        block = ZERO_BLOCKS[:padding]
        yield block
        padding -= len(block)
    yield last


def library_root(raw):
    domain = b"hirsel.library-root.v1"
    return hashlib.sha256(framed_le(domain) + framed_le(raw)).hexdigest()


def framed_le(data):
    return struct.pack("<Q", len(data)) + data


def write_submission(path, row, entries):
    metadata = json.dumps(row, separators=(",", ":"), ensure_ascii=False).encode()
    size = 4 + len(metadata) + sum(4 + length for _, length in entries)
    if size > MAX_WIRE_BYTES:
        raise ValueError(f"submission requires {size} wire bytes")
    frames = []
    with path.open("xb") as out:
        out.write(struct.pack(">I", len(metadata)))
        out.write(metadata)
        for (raw, length), expected in zip(entries, row[3], strict=True):
            if library_root(raw) != expected:
                raise ValueError(f"source does not authenticate as {expected}")
            out.write(struct.pack(">I", length))
            digest = hashlib.sha256()
            for chunk in frame_parts(raw, length):
                digest.update(chunk)
                out.write(chunk)
            frames.append({
                "root": expected,
                "compressed_bytes": length,
                "expanded_bytes": len(raw),
                "compressed_sha256": digest.hexdigest(),
            })
    return {"body": path.name, "wire_bytes": size, "frames": frames}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="directory for the signed HTTP request bodies")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    seed = constants()
    first = bytes.fromhex(seed["FIRST_C"])
    child = bytes.fromhex(seed["CHILD_C"])
    first_row = json.loads(seed["FIRST_KEY_META"])
    child_row = json.loads(seed["CHILD_META"])
    # The child intent authenticates its head. The existing witnessed locator binds the
    # dependency, and the frame-root list tells the writer that its bytes accompany the head.
    child_row[3].append(first_row[3][0])
    rows = [
        write_submission(args.out / "first.submit", first_row, [(first, EXTERNAL_FRAME_BYTES)]),
        write_submission(
            args.out / "child.submit", child_row,
            [(child, EXTERNAL_FRAME_BYTES), (first, UPLOAD_BYTES - EXTERNAL_FRAME_BYTES)],
        ),
    ]
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
