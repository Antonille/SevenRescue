# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Evidence that can be stated before extraction, and outcome accounting after it."""

import json
import re
import struct
import zlib
from collections import Counter
from pathlib import Path

from .evidence import MAGIC, MIB
from .native import command, invoke


def files(entries):
    """Select directory entries that represent recoverable file members."""
    return [
        m
        for m in entries
        if m.get("Folder") != "+"
        and not str(m.get("Attributes", "")).startswith("D")
        and m.get("Anti") != "+"
    ]


def size_of(m):
    """Return a bounded, nonnegative declared member size or None if unavailable."""
    value = m.get("Size", "")
    return int(value) if re.fullmatch(r"\d{1,20}", str(value)) else None


def byte_sum(values):
    """Total known sizes while preserving uncertainty when any size is unknown."""
    vals = list(values)
    return sum(vals) if all(x is not None for x in vals) else None


def manifest(path):
    """Read a bounded reference inventory and validate its member schema."""
    if not path:
        return None
    p = Path(path)
    if p.stat().st_size > 32 * MIB:
        raise ValueError("Expected inventory exceeds 32 MiB.")
    items = json.loads(p.read_text(encoding="utf-8-sig"))
    if not isinstance(items, list) or any(
        not isinstance(m, dict) or not isinstance(m.get("Path"), str) for m in items
    ):
        raise ValueError(
            "Expected inventory must be a SevenRescue inventory.json array with Path fields."
        )
    return files(items)


def absent(expected, entries, reliable):
    """Match expected pathnames with multiplicity against a reliable directory listing."""
    if expected is None or not reliable:
        return None
    # Archive paths are case-sensitive; allow the host's two separator conventions.
    # Keep duplicate names as separate inventory entries, including repeated occurrences.
    names = Counter(m["Path"].replace("\\", "/") for m in files(entries))
    missing = []
    for m in expected:
        key = m["Path"].replace("\\", "/")
        if names[key]:
            names[key] -= 1
        else:
            missing.append({"name": m["Path"], "expected_bytes": size_of(m)})
    return missing


def segment_geometry(src):
    """Compare available physical bytes with the span declared by a valid start header."""
    out = {
        "physical_bytes": src.size,
        "declared_end": None,
        "shortfall": None,
        "surplus": None,
        "payload_region_declared": None,
        "payload_region_present": None,
        "missing_volumes": src.missing,
    }
    if 1 not in src.parts:
        return out
    # Logical offsets after a missing volume are indeterminate.
    # Only the first contiguous extent has dependable offsets when an interior volume is missing.
    span = src.sizes[1] if src.missing else src.size
    first = src.read(0, min(MIB, span))
    pos = first.find(MAGIC)
    if pos < 0 or pos + 32 > span:
        return out
    h = src.read(pos, 32)
    if h[6] != 0 or int.from_bytes(h[8:12], "little") != zlib.crc32(h[12:]):
        return out
    offset, length, _ = struct.unpack("<QQI", h[12:])
    end = pos + 32 + offset + length
    out.update(
        declared_end=end,
        shortfall=max(0, end - src.size),
        surplus=max(0, src.size - end),
        payload_region_declared=offset,
    )
    if not src.missing:
        out["payload_region_present"] = min(offset, max(0, src.size - pos - 32))
    return out


def initial(cfg, src, ls, notes, expected):
    """Combine directory, CRC, test and extent evidence into the opening diagnosis."""
    g = segment_geometry(src)
    members = files(ls.members)
    declared = len(members) if ls.listed else None
    raw_notes = " ".join(notes).lower()
    native = " ".join(ls.notes).lower()
    complete = ls.listed and ls.directory_complete
    missing = absent(expected, ls.members, complete)
    if (
        expected is not None
        and not ls.listed
        and (
            not src.size
            or g["payload_region_declared"]
            and g["payload_region_present"] == 0
        )
    ):
        missing = [
            {"name": m["Path"], "expected_bytes": size_of(m)}
            for m in expected
            if size_of(m)
        ]
    if not src.size:
        cat = "Empty source"
    elif src.missing:
        cat = "Missing archive volumes"
    elif g["shortfall"]:
        cat = "Missing archive data"
    elif "password required" in native:
        cat = "Encrypted content inaccessible"
    elif "unsupported" in native:
        cat = "Unsupported decoder or format"
    elif any(
        t in raw_notes
        for t in ("crc mismatch", "signature bytes differ", "unfinished start header")
    ):
        cat = "Header corrupted"
    elif "payload checksum mismatch" in native or "compressed data error" in native:
        cat = "Archive data corrupted"
    elif missing:
        cat = "Expected files missing from directory"
    elif g["surplus"]:
        cat = "Extra bytes after archive"
    elif not ls.listed and "no supported 7z" in raw_notes:
        cat = "Archive structure unrecognizable"
    elif "differs from the trusted" in raw_notes:
        cat = "Archive differs from reference"
    elif ls.passed:
        cat = "Initial analysis shows no errors"
    elif "metadata error" in native or "invalid header" in native:
        cat = "Header damage suspected"
    else:
        cat = "Archive integrity undetermined"
    good = []
    bad = []
    if ls.passed:
        good = members
    elif cat == "Archive data corrupted" and complete:
        # A failed solid block can implicate several files. Test literal selectors;
        # unexamined members stay unknown. Bound redundant solid decoding.
        counts = Counter(m["Path"] for m in ls.members)
        budget = cfg.limit
        for m in members[: min(cfg.initial_member_tests, cfg.max_members)]:
            name = m["Path"]
            size = size_of(m)
            if (
                counts[name] != 1
                or not name
                or name.startswith("@")
                or any(ord(c) < 32 or c == "\ufffd" for c in name)
                or size is None
                or size > budget
            ):
                continue
            budget -= size
            r = invoke(
                cfg,
                command(cfg, "t", src.path, "-spd", "-ssc", "-r-", member=name),
                work=size,
                title="Initial member test · " + name,
                cap=65536,
            )
            log = (r.err + r.out.decode("utf-8", "replace")).lower()
            if r.code == 0 and not r.stopped and "no files to process" not in log:
                good.append(m)
            elif (
                not r.stopped
                and any(s in log for s in ("crc failed", "data error", "crc error"))
                and "wrong password" not in log
            ):
                bad.append(m)
    return dict(
        category=cat,
        **g,
        reference_expected_files=None if expected is None else len(expected),
        reference_expected_bytes=None
        if expected is None
        else byte_sum(size_of(m) for m in expected),
        listed_files=declared,
        listed_bytes=byte_sum(size_of(m) for m in members) if ls.listed else None,
        tested_good_files=len(good),
        tested_good_bytes=byte_sum(size_of(m) for m in good),
        tested_bad_files=len(bad),
        affected_declared_bytes=byte_sum(size_of(m) for m in bad),
        unclassified_files=declared - len(good) - len(bad) if ls.listed else None,
        complete_directory=complete,
        absent_from_inventory=missing,
    )


def fmt(x):
    """Format a count for a reader, preserving an explicitly unknown value."""
    return "unknown" if x is None else f"{x:,}"


def opening(d):
    """Render the category and separate member and container measurement tables."""
    lost = d["absent_from_inventory"]
    from .display import table

    rows = [
        ("Listed in directory", d["listed_files"], d["listed_bytes"]),
        ("Passed initial test", d["tested_good_files"], d["tested_good_bytes"]),
        ("Failed initial test", d["tested_bad_files"], d["affected_declared_bytes"]),
        (
            "Unclassified",
            d["unclassified_files"],
            0 if d["unclassified_files"] == 0 else None,
        ),
    ]
    if d.get("reference_expected_files") is not None:
        rows.append(
            (
                "Expected by inventory",
                d["reference_expected_files"],
                d["reference_expected_bytes"],
            )
        )
    rows.append(
        (
            "Absent expected names",
            len(lost) if lost is not None else None,
            byte_sum(m["expected_bytes"] for m in lost) if lost is not None else None,
        )
    )
    physical = [
        ("Bytes available", d["physical_bytes"]),
        ("Expected archive end", d["declared_end"]),
        ("Shortfall", d["shortfall"]),
        ("Surplus", d["surplus"]),
        (
            "Missing volumes",
            ", ".join(map(str, d["missing_volumes"])) or "none observed",
        ),
    ]
    return (
        d["category"]
        + "\n"
        + table(
            ("Directory / payload", "Files", "Uncompressed B"), rows, numbers=(1, 2)
        )
        + "\n"
        + table(("Container", "Value"), physical, numbers=(1,))
    )


GROUPS = (
    "Fully recovered",
    "Partially recovered / suspect",
    "Content unavailable after data error",
    "Missing from recovered directory",
    "Unresolved / unattempted",
    "Missing packed content",
)


def outcome(node):
    """Assign each member to one final outcome and total declared and emitted bytes."""
    d = node.get("diagnosis", {})
    buckets = {k: [] for k in GROUPS}
    for m in node["members"]:
        c = m["condition"]
        if m.get("missing_extent"):
            key = GROUPS[5]
        elif c in ("CRC verified", "decoder complete"):
            key = GROUPS[0]
        elif c in ("partial", "suspect"):
            key = GROUPS[1]
        elif m.get("data_failure"):
            key = GROUPS[2]
        else:
            key = GROUPS[4]
        buckets[key].append(m)
    missing = node.get("final_absent", d.get("absent_from_inventory"))
    physical_known = bool(
        d.get("physical_bytes") == 0
        or (d.get("payload_region_declared") and d.get("payload_region_present") == 0)
    )
    if physical_known:
        buckets[GROUPS[5]].extend(missing or [])
    else:
        buckets[GROUPS[3]] = missing or []
    known = node.get("final_listed", d.get("listed_files"))
    unidentified = max(0, known - len(node["members"])) if known is not None else None
    # A missing expected pathname and a failed listed pathname are disjoint.
    table = {}
    for key, items in buckets.items():
        n = len(items)
        size = byte_sum(m.get("expected_bytes") for m in items)
        if (
            key == GROUPS[5]
            and not items
            and (not d.get("complete_directory") and missing is None)
        ):
            n = size = None
        if key == GROUPS[3] and missing is None:
            n = size = None
        if key == GROUPS[4] and unidentified != 0:
            n = None if unidentified is None else n + unidentified
            size = (
                None
                if unidentified is None
                else (
                    node.get("final_listed_bytes", d.get("listed_bytes"))
                    if not node["members"]
                    else None
                )
            )
        table[key] = dict(
            files=n,
            declared_bytes=size,
            output_bytes=sum(m.get("bytes", 0) for m in items),
        )
    return table


def verdict(node):
    """Describe mechanisms consistent with the evidence and the attempted recovery depth."""
    d = node.get("diagnosis", {})
    p = node["products"]
    for product in p:
        if product["kind"] == "archive" and product.get("condition") in (
            "exact trusted SHA-256 match",
            "PAR2 length and MD5 verified",
        ):
            return f"Container restored with {product['condition']}. Member recovery results appear in the outcome table."
    rows = node["members"]
    full = sum(m["condition"] in ("CRC verified", "decoder complete") for m in rows)
    if full:
        return f"{full:,} member(s) decoded completely. See the outcome table for any damaged or unresolved members."
    stage = node.get("recovery_stage", "diagnosis only")
    prefix = f"No complete member recovered ({stage}). "
    if "source_error" in node:
        return (
            prefix
            + "A source read or stability check failed. An independent image or copy is needed to assess the unread regions."
        )
    if d.get("physical_bytes") == 0:
        return (
            prefix
            + "The supplied file contains zero bytes. Local content recovery is impossible from this file alone. Obtain another copy or parity."
        )
    if d.get("category") == "Whole file contains zeros":
        return (
            prefix
            + "Every supplied byte is zero. An overwrite, sparse placeholder or failed write fits. No original nonzero content can be reconstructed from this copy alone."
        )
    if d.get("missing_volumes"):
        return (
            prefix
            + "This is an incomplete multipart set. Matching volumes or parity offer the best prospect; isolated intact blocks may still help."
        )
    if d.get("shortfall"):
        if d.get("payload_region_declared") and d.get("payload_region_present") == 0:
            return (
                prefix
                + "The start header describes a packed region, but none of that region is present. Original payload bytes must come from elsewhere."
            )
        return (
            prefix
            + f"The archive is {d['shortfall']:,} bytes shorter than its validated header implies. A partial write, incomplete transfer or truncation fits. Surviving packed bytes may support further specialist recovery."
        )
    if d.get("category") == "Encrypted content inaccessible":
        return (
            prefix
            + "Key availability or damaged encrypted data prevents decoding. The correct password and an independent copy can change the outcome."
        )
    if d.get("surplus"):
        return (
            prefix
            + "The file extends beyond the archive end declared in its header. A trailer, wrapper or joined archive could account for the extra bytes."
        )
    if d.get("category") == "Initial analysis shows no errors":
        if d.get("listed_files") == 0:
            return "A readable empty archive declares no files; there was no member payload to recover."
        if stage == "diagnosis only":
            return (
                prefix
                + "The native integrity test passed. Recovery of the listed files is likely."
            )
    if d.get("category") == "Header corrupted" and not node.get("final_listed"):
        return (
            prefix
            + "Header damage prevents reliable directory or stream interpretation. A matching end directory, parity or original copy offers a stronger recovery path than text carving."
        )
    if d.get("category") == "Archive data corrupted" and any(
        m.get("data_failure") for m in rows
    ):
        return (
            prefix
            + "The directory identifies payloads, but the decoder cannot reconstruct their streams. Further recovery depends on independent restart data, redundancy, or another copy."
        )
    if stage == "diagnosis only":
        return prefix + "Recovery potential remains untested."
    if any(m["bytes"] for m in rows) or any(
        i["kind"] in ("possible text", "raw fragment") for i in p
    ):
        return (
            prefix
            + "Some bytes or text survived; original boundaries or integrity remain uncertain. Structural comparison or application-specific carving may help."
        )
    if d.get("category") == "Archive structure unrecognizable":
        return (
            prefix
            + "No usable archive structure was identified. Replacement, extensive overwrite or a wrong file type fit. Recovery from these bytes alone is uncertain."
        )
    return (
        prefix
        + "Available evidence cannot establish irreversible loss. Review the attempted methods, decoder limits, original copies and parity."
    )


def absent_packed_members(src, candidate, listing):
    """Map missing whole packed streams only for checked plain-header, one-stream blocks."""
    if not src.missing or 1 not in src.parts or not listing.listed:
        return {}
    width = src.sizes[1]
    gaps = [((n - 1) * width, n * width) for n in src.missing]

    def overlaps(a, b):
        """Return whether the candidate range intersects an expected physical gap."""
        return any(a < q and p < b for p, q in gaps)

    with candidate.open("rb") as f:
        h = f.read(32)
        if (
            len(h) != 32
            or h[:6] != MAGIC
            or zlib.crc32(h[12:]) != int.from_bytes(h[8:12], "little")
        ):
            return {}
        off, size, crc = struct.unpack("<QQI", h[12:])
        if size > MIB or overlaps(32 + off, 32 + off + size):
            return {}
        f.seek(32 + off)
        header = f.read(size)
    # A placeholder volume must never act as evidence for a member boundary.
    if zlib.crc32(header) != crc or not header.startswith(b"\x01\x04\x06"):
        return {}
    # Only the plain single-stream header layout below supports this physical-gap inference.
    it = iter(header[3:])

    def number():
        """Consume one variable-length 7z integer from the bounded directory cursor."""
        first = next(it)
        mask = 128
        value = 0
        for i in range(8):
            if not first & mask:
                return value + ((first & (mask - 1)) << (8 * i))
            value += next(it) << (8 * i)
            mask >>= 1
        return value

    try:
        pos = 32 + number()
        count = number()
        if count > len(listing.members) or next(it) != 9:
            return {}
        lengths = [number() for _ in range(count)]
    except StopIteration:
        return {}
    groups = {}
    for m in files(listing.members):
        b = m.get("Block", "")
        if b.isdecimal():
            groups.setdefault(int(b), []).append(m)
    # Reject ambiguous block numbering before assigning packed byte ranges to member names.
    if sorted(groups) != list(range(count)) or pos + sum(lengths) > 32 + off:
        return {}
    result = {}
    for i, length in enumerate(lengths):
        members = groups[i]
        first = members[0]
        if first.get("Packed Size") != str(length) or first.get("Method", "").split(
            ":"
        )[0] not in ("Copy", "LZMA", "LZMA2"):
            return {}
        covered = sum(max(0, min(pos + length, q) - max(pos, p)) for p, q in gaps)
        if covered == length and length:
            for m in members:
                if size_of(m):
                    result[m["Path"]] = {
                        "start": pos,
                        "length": length,
                        "block": i,
                        "basis": "entire packed block falls in absent uniform-size volume range",
                    }
        pos += length
    return result
