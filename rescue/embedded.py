# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Identify bounded binary objects without trusting original filenames or member counts."""

import re
import tempfile
import zlib
from pathlib import Path
from types import SimpleNamespace

from . import progress
from .evidence import MIB
from .native import command, invoke

PNG = b"\x89PNG\r\n\x1a\n"
TYPES = {
    "gzip": "gz",
    "bzip2": "bz2",
    "xz": "xz",
    "zip": "zip",
    "7z": "7z",
    "rar": "rar",
    "cab": "cab",
    "zstd": "zst",
    "tar": "tar",
}


def png_spans(data):
    """Find bounded PNG envelopes with checked chunk CRCs and a complete end marker."""
    cursor = 0
    view = memoryview(data)
    # Candidate and chunk ceilings bound work on repeated signatures or tiny chunks.
    for _ in range(128):
        start = data.find(PNG, cursor)
        if start < 0:
            break
        cursor = pos = start + len(PNG)
        saw_data = False
        for chunk_idx in range(4096):
            if pos + 12 > len(data):
                break
            size = int.from_bytes(data[pos : pos + 4], "big")
            typ = data[pos + 4 : pos + 8]
            end = pos + 12 + size
            if end > len(data) or not re.fullmatch(b"[A-Za-z]{4}", typ):
                break
            if chunk_idx == 0 and (typ != b"IHDR" or size != 13):
                break
            if chunk_idx and typ == b"IHDR":
                break
            if zlib.crc32(view[pos + 4 : end - 4]) != int.from_bytes(
                data[end - 4 : end], "big"
            ):
                break
            saw_data |= typ == b"IDAT"
            if typ == b"IEND":
                if size == 0 and saw_data:
                    yield (
                        start,
                        end - start,
                        "png",
                        "PNG chunk boundaries and CRCs pass; pixel data untested",
                    )
                    cursor = end
                break
            pos = end
            progress.checkpoint()


def spans(cfg, data, directory):
    """Ask the native signature parser for physical extents; ignore untyped gaps."""
    with tempfile.TemporaryDirectory(dir=directory, prefix="embedded-scan-") as tmp:
        sample = Path(tmp) / "sample.bin"
        sample.write_bytes(data)
        # Listing an embedded stream can itself require decoding. Limit that work
        # independently of its compressed byte count and honor a shorter user limit.
        bounded = SimpleNamespace(exe=cfg.exe, timeout=min(cfg.timeout or 30, 30))
        result = invoke(
            bounded,
            command(cfg, "l", sample, "-slt", "-t#"),
            work=len(data),
            cap=MIB,
            title="Locate embedded archives",
        )
    found = []
    if not result.stopped and result.code == 0:
        _, sep, entries = (
            result.out.decode("utf-8", "replace")
            .replace("\r\n", "\n")
            .partition("\n----------\n")
        )
        for record in entries.split("\n\n") if sep else ():
            fields = dict(
                line.split(" = ", 1) for line in record.splitlines() if " = " in line
            )
            suffix = TYPES.get(fields.get("Type", "").lower())
            if suffix and all(
                re.fullmatch("[0-9]{1,20}", fields.get(k, ""))
                for k in ("Size", "Offset")
            ):
                off, size = int(fields["Offset"]), int(fields["Size"])
                if 0 < size <= len(data) - off:
                    found.append(
                        (off, size, suffix, "7-Zip parser extent; content unverified")
                    )
            if len(found) >= 128:
                break
    # PNG is outside the archive parser's usual format set. Check its own envelope.
    return sorted(found + list(png_spans(data))), result.stopped or (
        f"parser exit {result.code}" if result.code else ""
    )
