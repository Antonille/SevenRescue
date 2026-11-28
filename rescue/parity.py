# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Recover one ordinary archive from an explicitly selected single-target PAR2 set."""

import re
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace

from . import progress
from .evidence import MIB, safe_name
from .native import invoke


def recover(cfg, src, work, remaining, ask):
    """Stage a compatible single-target PAR2 set, run repair and verify the resulting bytes."""
    exe = shutil.which(cfg.par2_exe)
    if not exe:
        raise ValueError("The optional par2cmdline executable was not found.")
    if (
        src.split
        or safe_name(src.path.name) != src.path.name
        or not src.path.name.lower().endswith(".7z")
    ):
        raise ValueError(
            "Integrated PAR2 recovery requires one plain .7z filename. See RESEARCH.md for multi-target sets."
        )
    index = Path(cfg.par2).resolve(strict=True)
    if index.suffix.lower() != ".par2" or not index.is_file():
        raise ValueError("Select a PAR2 index or recovery volume.")
    prefix = re.sub(r"\.vol\d+\+\d+$", "", index.stem, flags=re.I)
    names = re.compile(re.escape(prefix) + r"(?:\.vol\d+\+\d+)?\.par2$", re.I)
    siblings = [index] + sorted(
        p
        for p in index.parent.iterdir()
        if p != index and names.fullmatch(p.name) and p.is_file()
    )
    if sum(p.stat().st_size for p in siblings) > cfg.limit or src.size > cfg.limit:
        raise ValueError("PAR2 inputs exceed the configured staging limit.")
    bundle = work / "verified-input.par2"
    set_id = target = main_id = None
    size = md5 = None
    allowed = {b"Main", b"FileDesc", b"IFSC", b"RecvSlic"}
    with bundle.open("xb") as out:
        for sibling in siblings:
            with sibling.open("rb") as f:
                while header := f.read(64):
                    progress.checkpoint()
                    if len(header) != 64 or header[:8] != b"PAR2\0PKT":
                        raise ValueError(
                            "Malformed PAR2 packet boundary in " + sibling.name
                        )
                    length = struct.unpack_from("<Q", header, 8)[0]
                    if (
                        length < 64
                        or length % 4
                        or length > cfg.limit
                        or length - 64 > sibling.stat().st_size - f.tell()
                    ):
                        raise ValueError("Invalid PAR2 packet length.")
                    if set_id is None:
                        set_id = header[32:48]
                    kind = header[56:].rstrip(b"\0")
                    if (
                        header[32:48] != set_id
                        or header[48:56] != b"PAR 2.0\0"
                        or kind not in allowed
                    ):
                        f.seek(length - 64, 1)
                        continue
                    if kind in (b"Main", b"FileDesc"):
                        if length > 4096:
                            raise ValueError(
                                "Unsupported multi-target or malformed PAR2 metadata."
                            )
                        data = f.read(length - 64)
                        if kind == b"Main":
                            if (
                                len(data) != 28
                                or struct.unpack_from("<I", data, 8)[0] != 1
                            ):
                                raise ValueError(
                                    "PAR2 set describes multiple targets; use the manual copy workflow."
                                )
                            # Bind the main packet to its one declared file before accepting a file description.
                            main_id = data[12:]
                        else:
                            if len(data) < 57 or data[56:].rstrip(
                                b"\0"
                            ) != src.path.name.encode("utf-8"):
                                raise ValueError(
                                    "PAR2 target name differs from the single input filename."
                                )
                            new = (
                                data[:16],
                                data[16:32],
                                struct.unpack_from("<Q", data, 48)[0],
                            )
                            if target is not None and new != (target, md5, size):
                                raise ValueError("Conflicting target descriptors.")
                            # Use the PAR2 digest for its format-defined check; a trusted original SHA-256 is stronger.
                            target, md5, size = new
                        out.write(header + data)
                    else:
                        out.write(header)
                        left = length - 64
                        while left:
                            part = f.read(min(left, MIB))
                            if not part:
                                raise OSError("PAR2 volume changed during read.")
                            out.write(part)
                            left -= len(part)
                            progress.checkpoint()
    if target is None or target != main_id or size is None or size > remaining:
        raise ValueError(
            "Missing single-target PAR2 metadata or output exceeds remaining budget."
        )
    # PAR2 utilities can modify their target in place; give the utility a private target copy.
    staged = work / src.path.name
    if not ask(
        f"PAR2 describes one {size:,}-byte archive. Try parity reconstruction in a private working copy? Success depends on available recovery blocks; output is checked against the set."
    ):
        return None, "PAR2 recovery declined."
    with src.path.open("rb") as a, staged.open("xb") as b:
        progress.step("Stage PAR2 source", src.size, "copy", progress.copy_stream, a, b)
    worker = SimpleNamespace(exe=exe, timeout=cfg.timeout)
    r = invoke(
        worker, ["r", "-q", "-t1", "-m128", str(bundle)], cap=MIB, cwd=work, work=size
    )
    log = (r.out.decode("utf-8", "replace") + " " + r.err).strip()[-1200:]
    if r.code or r.stopped:
        return None, "PAR2 repair unsuccessful. " + (
            r.stopped or log or f"Exit {r.code}."
        )
    if staged.stat().st_size != size or progress.digest(staged, "md5").digest() != md5:
        return (
            None,
            "PAR2 output failed the recorded length or whole-file MD5 check.",
        )
    return staged, "Length and whole-file MD5 match the supplied PAR2 descriptor."
