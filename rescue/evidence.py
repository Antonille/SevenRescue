# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Read-only byte evidence and constrained candidate construction."""

import hashlib
import re
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path

from . import progress

MAGIC = b"7z\xbc\xaf'\x1c"
MIB = 1024 * 1024
CRC_LIMIT = 64 * MIB


def safe_name(name):
    """Create a short filesystem-safe basename for a product retained on Windows."""
    # A listed path supplies a display name only; discard its directory components.
    base = re.split(r"[/\\]", name)[-1]
    base = re.sub(r"[^\w.() -]", "_", base).strip(" .") or "unnamed"
    if base.split(".")[0].upper() in {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(10)),
        *(f"LPT{i}" for i in range(10)),
    }:
        base = "_" + base
    return base[:100].rstrip(" .") or "unnamed"


class Source:
    """Present the available physical volumes as a read-only byte source."""

    def __init__(self, path):
        """Discover numbered siblings and record a baseline for detecting source changes."""
        path = Path(path).resolve(strict=True)
        if not path.is_file():
            raise ValueError(f"Expected a regular file: {path}")
        match = re.fullmatch(r"(.+\.7z)\.(\d{3,6})", path.name, re.I)
        self.missing = []
        self.split = bool(match)
        self.title = match[1] if match else path.name
        if match:
            base = match[1]
            parts = {}
            for p in path.parent.iterdir():
                m = re.fullmatch(re.escape(base) + r"\.(\d{3,6})", p.name, re.I)
                if m and p.is_file():
                    i = int(m[1])
                    if i in parts or i < 1 or i > 10000:
                        raise ValueError(
                            "Ambiguous or unsupported split volume numbering."
                        )
                    parts[i] = p
            self.missing = [i for i in range(1, max(parts) + 1) if i not in parts]
            # Hash and read split sets in numeric volume order, independent of directory enumeration.
            self.parts = dict(sorted(parts.items()))
        else:
            self.parts = {1: path}
        self.path = next(iter(self.parts.values()))
        self.sizes = {i: p.stat().st_size for i, p in self.parts.items()}
        self.size = sum(self.sizes.values())
        # Capture the initial identity before reading so later inspections can detect live changes.
        self.stamp = self.state()

    def state(self):
        """Collect identity, size and timestamp for each supplied physical volume."""
        values = []
        for p in self.parts.values():
            s = p.stat()
            values.append((s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns))
        return values

    def check(self):
        """Raise when any recorded source file changed since discovery."""
        if self.state() != self.stamp:
            raise OSError(
                "Source changed during inspection. Quiesce the writer or sync client and retry from a stable copy."
            )

    def chunks(self, start=0, length=None):
        """Yield available bytes from the requested range in volume order."""
        for i, p in self.parts.items():
            size = self.sizes[i]
            if start >= size:
                start -= size
                continue
            remaining = size - start if length is None else min(length, size - start)
            with p.open("rb") as f:
                f.seek(start)
                while remaining:
                    chunk = f.read(min(MIB, remaining))
                    # A short underlying file can otherwise be mistaken for a clean end of the requested range.
                    if not chunk:
                        raise OSError(
                            f"Short read in {p.name}. An active writer or I/O fault is possible."
                        )
                    progress.checkpoint()
                    yield chunk
                    remaining -= len(chunk)
                    if length is not None:
                        length -= len(chunk)
            start = 0
            if length == 0:
                break

    def read(self, start, length):
        """Materialize one bounded range from the concatenated supplied parts."""
        return b"".join(self.chunks(start, length))

    def digest(self):
        """Return the SHA-256 of supplied volumes in order after a stability check."""
        h = hashlib.sha256()
        for chunk in progress.advance_source(self.chunks()):
            h.update(chunk)
        self.check()
        return h.hexdigest()


@dataclass
class Patch:
    """Specify output length, offset edits and the risks associated with a candidate."""

    label: str
    edits: list
    length: int
    risk: str
    aggressive: bool = True
    # Only set for a separate salvage container with a confirmed displaced directory.
    insert_zeros: tuple[int, int] | None = None


def single_bit(data, expected):
    """CRC differences propagate linearly through equal trailing bytes."""
    wanted = zlib.crc32(data) ^ expected
    zero = zlib.crc32(b"\0")
    syndromes = [zlib.crc32(bytes([1 << bit])) ^ zero for bit in range(8)]
    # Accept only a unique single-bit syndrome within the bounded candidate data.
    found = []
    for index in reversed(range(len(data))):
        for bit, delta in enumerate(syndromes):
            if delta == wanted:
                found.append((index, data[index] ^ (1 << bit)))
        syndromes = [zlib.crc32(b"\0", d) ^ zero for d in syndromes]
    return found[0] if len(found) == 1 else None


def tail_candidates(src):
    # Common plain and encoded directory openings in the final 64 KiB.
    # Exhaustive trial of arbitrary header/stream boundaries is outside this mode.
    """Propose start headers pointing to plausible surviving end directories."""
    start = max(32, src.size - 65536)
    data = src.read(start, 65536)
    if not data.endswith(b"\0"):
        return []
    matches = list(re.finditer(rb"\x17\x06|\x01[\x02-\x05]", data))
    choices = sorted(matches, key=lambda m: (m[0] != b"\x17\x06", -m.start()))[:4]
    plans = []
    for match in choices:
        pos = start + match.start()
        tail = data[match.start() :]
        fields = struct.pack("<QQI", pos - 32, len(tail), zlib.crc32(tail))
        h = MAGIC + b"\x00\x04" + struct.pack("<I", zlib.crc32(fields)) + fields
        plans.append(
            Patch(
                f"Reconstruct erased start header using directory candidate at byte {pos}",
                [(0, h)],
                src.size,
                "Assumes an ordinary 7z stream at offset zero and an intact directory ending at EOF. Header CRCs are generated. Requires a native listing; only an external digest establishes original identity.",
            )
        )
    return plans


def displaced_directory(src, pos, offset, length, crc):
    """Locate a CRC-matching tail only if the original pointer no longer validates."""
    expected = pos + 32 + offset
    tail = src.size - length
    if not (0 < length <= MIB and tail >= pos + 32 and expected != tail):
        return None
    if expected + length <= src.size and zlib.crc32(src.read(expected, length)) == crc:
        return None
    data = src.read(tail, length)
    if data[:1] in (b"\x01", b"\x17") and zlib.crc32(data) == crc:
        return tail
    return None


def metadata_extent(src, start, offset, length, crc):
    """Read leading PackInfo in a CRC-valid encoded-header descriptor, if supported."""
    if not (0 < length <= MIB and start + offset + length <= src.size):
        return None
    data = src.read(start + offset, length)
    if not data.startswith(b"\x17\x06") or zlib.crc32(data) != crc:
        return None
    it = iter(data[2:])

    def uint():
        """Decode one 7z variable-length integer, least significant extra byte first."""
        head = next(it)
        value = 0
        for i in range(8):
            mask = 0x80 >> i
            if not head & mask:
                return value + ((head & (mask - 1)) << (8 * i))
            value += next(it) << (8 * i)
        return value

    try:
        pos, count = uint(), uint()
        if not 0 < count <= 64 or next(it) != 9:
            return None
        sizes = [uint() for _ in range(count)]
    except StopIteration:
        return None
    size = sum(sizes)
    if size and pos + size <= offset:
        return start + pos, size
    return None


def inspect_header(src):
    """Inspect signature, checksums and extents and return findings and candidate edits."""
    notes, patches = [], []
    if src.missing:
        return (
            [
                f"Missing volume numbers: {src.missing[:100]}. Later bytes have unknown logical offsets. Retrieve matching volumes from the same set."
            ],
            [],
            None,
        )
    first = src.read(0, min(MIB, src.size))
    pos = first.find(MAGIC)
    if pos < 0:
        pos = 0
    h = src.read(pos, 32)
    if len(h) < 32:
        return (
            [
                f"Only {src.size} bytes available; a complete 7z signature header needs 32. Empty file, interrupted write or truncated copy is possible."
            ],
            [],
            None,
        )
    magic_ok = h[:6] == MAGIC
    version_ok = h[6] == 0
    stored, offset, size, expected = struct.unpack("<IQQI", h[8:])
    start_ok = zlib.crc32(h[12:]) == stored
    end = pos + 32 + offset + size
    fits = end <= src.size and size <= CRC_LIMIT
    next_ok = fits and zlib.crc32(src.read(pos + 32 + offset, size)) == expected
    if not magic_ok and not (version_ok and start_ok and next_ok and size):
        plans = (
            tail_candidates(src) if h[:32].count(0) >= 16 or h[:6].count(0) >= 4 else []
        )
        return (
            [
                "No supported 7z signature/header combination found in the first MiB. Check file type, first volume, prefix damage or an incorrectly named download."
            ],
            plans,
            None,
        )
    if not version_ok:
        return (
            [
                f"7z major version {h[6]} is unfamiliar; a newer format or damaged version byte is possible."
            ],
            [],
            None,
        )
    if pos:
        notes.append(
            f"7z signature at offset {pos:,}; a self-extracting stub or wrapper can be legitimate."
        )
    if not magic_ok:
        notes.append(
            "Signature bytes differ, but independent checks on both header regions pass."
        )
        patches.append(
            Patch(
                "Restore standard six-byte signature",
                [(0, MAGIC)],
                src.size,
                "The header fields anchor the signature replacement.",
                False,
            )
        )
    if start_ok:
        notes.append(
            f"Start-header CRC passes. Declared archive end at byte {end:,}, available length {src.size:,}."
        )
        displaced = displaced_directory(src, pos, offset, size, expected)
        if displaced is not None:
            fields = struct.pack("<QQI", displaced - pos - 32, size, expected)
            patches.append(
                Patch(
                    "Point to displaced CRC-matching end directory",
                    [(pos + 8, struct.pack("<I", zlib.crc32(fields)) + fields)],
                    src.size,
                    "Changes the directory pointer only. This can expose names; packed stream offsets and compressed metadata may still be wrong.",
                )
            )
            gap = pos + 32 + offset - displaced
            if 0 < gap <= 8 * MIB and src.read(displaced, 1) == b"\x01":
                # A native reader may reject a relocated plain directory when its
                # packed stream sizes would overlap it. Keep those original extents
                # in a separate candidate, without claiming to locate the actual loss.
                patches.append(
                    Patch(
                        "Align surviving plain directory with synthetic padding",
                        [],
                        src.size + gap,
                        f"Inserts {gap:,} invented zero bytes immediately before the matching directory. Names may be recoverable, but the actual loss could be anywhere in the payload. Treat affected content as suspect.",
                        insert_zeros=(displaced, gap),
                    )
                )
            notes.append(
                f"End-directory checksum matches at byte {displaced:,} instead of its original location. Interior loss, insertion or mismatched revisions are possible."
            )
        if end > src.size:
            notes.append(
                f"{end - src.size:,} bytes short of the declared end. "
                + (
                    "The matching tail directory survives."
                    if displaced is not None
                    else "An incomplete copy, missing final volume or truncation is likely."
                )
            )
        elif size > CRC_LIMIT:
            notes.append(
                "Next-header CRC exceeds the 64 MiB Python inspection limit; consult the native test."
            )
        elif not next_ok:
            notes.append(
                "Next-header CRC mismatch. Metadata bytes disagree with the checksum in the intact start header."
            )
            if 0 < size <= 65536:
                fix = single_bit(src.read(pos + 32 + offset, size), expected)
                if fix:
                    patches.append(
                        Patch(
                            "Correct one candidate bit in next header",
                            [(pos + 32 + offset + fix[0], bytes([fix[1]]))],
                            src.size,
                            "Assumes a single bad bit. A CRC collision or multiple errors can fit that assumption.",
                        )
                    )
        else:
            notes.append(f"Next-header CRC passes ({size:,} metadata bytes).")
            if end < src.size and magic_ok:
                notes.append(
                    f"{src.size - end:,} trailing bytes outside the declared archive. A wrapper, padding, appended data or a second archive may be intentional."
                )
                patches.append(
                    Patch(
                        "Trim bytes after declared end",
                        [],
                        end,
                        "Removes all trailing bytes from the new copy, including possible intentional data.",
                    )
                )
    else:
        notes.append(
            "Start-header CRC mismatch. The pointer, lengths, checksum field or final write may be damaged."
        )
        if next_ok and size:
            patches.append(
                Patch(
                    "Rebuild start-header CRC",
                    [(pos + 8, struct.pack("<I", zlib.crc32(h[12:])))],
                    src.size,
                    "The referenced end header independently matches its stored CRC. A passing test cannot establish historical identity.",
                    False,
                )
            )
        else:
            fix = single_bit(h[12:], stored)
            if fix:
                arr = bytearray(h[12:])
                arr[fix[0]] = fix[1]
                off, n, c = struct.unpack("<QQI", arr)
                if (
                    n <= CRC_LIMIT
                    and pos + 32 + off + n <= src.size
                    and zlib.crc32(src.read(pos + 32 + off, n)) == c
                ):
                    patches.append(
                        Patch(
                            "Correct one start-header field bit",
                            [(pos + 12, bytes(arr))],
                            src.size,
                            "Assumes a single bit error and independently checks the resulting next-header reference.",
                        )
                    )
            if (
                not patches
                and magic_ok
                and 0 < size <= CRC_LIMIT
                and src.size >= pos + 32 + size
            ):
                located = src.size - size
                if zlib.crc32(src.read(located, size)) == expected:
                    fields = struct.pack("<QQI", located - pos - 32, size, expected)
                    patches.append(
                        Patch(
                            "Relocate CRC-matching next header at end of file",
                            [(pos + 8, struct.pack("<I", zlib.crc32(fields)) + fields)],
                            src.size,
                            "Infers the end-header offset from the surviving size and CRC.",
                        )
                    )
            if not patches and magic_ok and pos == 0 and src.size > 32:
                patches.extend(tail_candidates(src))
            if not patches and magic_ok and src.size > pos + 32:
                notes.append(
                    "An interrupted archive writer can leave an unfinished start header. The end metadata may still be present."
                )
                patches.append(
                    Patch(
                        "Try upstream unfinished-header fallback",
                        [(pos + 8, b"\0" * 24)],
                        src.size,
                        "Asks 7-Zip to discover end metadata. Only a nonempty independently testable listing is accepted.",
                    )
                )
    return notes, patches, pos + 32 if magic_ok else None


def write_candidate(src, patch, dest):
    """Copy the selected extent and apply edits only to a fresh destination."""
    with dest.open("xb") as stream:
        if patch.insert_zeros:
            at, count = patch.insert_zeros
            for chunk in progress.advance_source(src.chunks(length=at)):
                stream.write(chunk)
            stream.seek(count, 1)
            for chunk in progress.advance_source(src.chunks(at)):
                stream.write(chunk)
        else:
            for c in progress.advance_source(src.chunks(length=patch.length)):
                stream.write(c)
        for offset, value in patch.edits:
            stream.seek(offset)
            stream.write(value)
    src.check()
