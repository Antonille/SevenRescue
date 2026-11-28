# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Bounded text and code-fragment detection with byte provenance."""

import itertools
import json
import re


def strings(chunks, dest, cap, origin=None):
    """Scan in overlapping windows, retaining source byte offsets for each match."""
    patterns = [
        ("ASCII", rb"[\x20-\x7e]{8,512}", "ascii"),
        (
            "UTF-8",
            rb"(?:[\x20-\x7e]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}){6,256}",
            "utf-8",
        ),
        ("UTF-16LE", rb"(?:[\x20-\x7e]\x00){6,256}", "utf-16le"),
        ("UTF-16BE", rb"(?:\x00[\x20-\x7e]){6,256}", "utf-16be"),
    ]
    sizes = count = offset = 0
    carry = b""
    # A match can cross a read boundary; track consumed offsets separately for each encoding.
    last = {label: 0 for label, _, _ in patterns}
    with dest.open("xb") as out:
        for piece in itertools.chain(chunks, [None]):
            data = carry + (piece or b"")
            # Keep enough overlap for the longest pattern and flush it on the final sentinel.
            safe_end = len(data) if piece is None else max(0, len(data) - 1024)
            for label, pattern, codec in patterns:
                start = max(0, last[label] - offset)
                for match in re.finditer(pattern, data[start:]):
                    a, b = start + match.start(), start + match.end()
                    if a >= safe_end:
                        break
                    try:
                        decoded = match[0].decode(codec)
                    except UnicodeDecodeError:
                        continue
                    # Pure ASCII already has a dedicated record; avoid counting the same match twice.
                    if label == "UTF-8" and (
                        decoded.isascii() or not decoded.isprintable()
                    ):
                        continue
                    row = (
                        json.dumps(
                            dict(
                                **(origin or {}),
                                id=f"{dest.stem}@{offset + a:016x}/{label}",
                                offset=offset + a,
                                length_bytes=b - a,
                                kind="code-like"
                                if re.search(
                                    r"(?:^\s*(?:def |class |import |from |SELECT |#include|function |const |return |param\()|=>|</?\w+[^>]*>|[{};]\s*$)",
                                    decoded,
                                    re.I,
                                )
                                else "text-like",
                                encoding=label,
                                text=decoded,
                            ),
                            ensure_ascii=False,
                        ).encode()
                        + b"\n"
                    )
                    # Apply the output budget to whole JSON records so a capped export stays parseable.
                    if sizes + len(row) > cap:
                        return count, sizes, True
                    out.write(row)
                    sizes += len(row)
                    count += 1
                    last[label] = offset + b
            offset += safe_end
            carry = data[safe_end:]
    return count, sizes, False
