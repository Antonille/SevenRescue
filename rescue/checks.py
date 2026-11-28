# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Read a file or split set in physical-volume coordinates."""

import hashlib
import os
import subprocess
from pathlib import Path

from . import progress
from .evidence import MIB


def read_segments(src, report, previous=None):
    """Monitor a source scan and retain its status when a user stops the operation."""
    label = "Repeat source read" if previous is not None else "Source integrity scan"
    try:
        return progress.step(
            label, src.size, "read", _read_segments, src, report, previous
        )
    except progress.Quit:
        report["status"] = "quit"
        raise
    except progress.Skip:
        report["status"] = "skipped"
        raise


def _read_segments(src, report, previous):
    """Hash each physical segment, track short reads and compare an optional earlier pass."""
    h = hashlib.sha256()
    segments = []
    report.update(
        segment_bytes=MIB,
        bytes_read=0,
        segments_read=0,
        zero_segments=0,
        changed_segments=0,
        first_changed=[],
        status="running",
    )
    for index, path in src.parts.items():
        offset = 0
        try:
            with path.open("rb") as stream:
                while offset < src.sizes[index]:
                    length = min(MIB, src.sizes[index] - offset)
                    data = stream.read(length)
                    if len(data) != length:
                        raise OSError("Short physical read")
                    digest = hashlib.sha256(data).digest()
                    seq = len(segments)
                    if previous is not None and (
                        seq >= len(previous) or digest != previous[seq]
                    ):
                        report["changed_segments"] += 1
                        if len(report["first_changed"]) < 32:
                            report["first_changed"].append(
                                {"volume": index, "offset": offset, "length": length}
                            )
                    # Preserve segment order so later differences can be attributed to a volume and offset.
                    segments.append(digest)
                    h.update(data)
                    # An all-zero segment is an observation; valid data can also contain long runs of zeros.
                    report["zero_segments"] += data.count(0) == length
                    report["segments_read"] += 1
                    report["bytes_read"] += length
                    offset += length
                    progress.tick(report["bytes_read"])
        except OSError as e:
            report.update(
                status="read failed", volume=index, offset=offset, error=str(e)
            )
            raise
    try:
        src.check()
    except OSError as e:
        report.update(status="source changed", error=str(e))
        raise
    report["status"] = "reads differ" if report["changed_segments"] else "completed"
    return h.hexdigest(), segments


def disk_check(path, timeout):
    """Request Windows volume status for a local fixed drive and capture the diagnostic."""
    if os.name != "nt":
        return dict(
            status="unavailable",
            detail="Windows volume status requires a Windows host.",
        )
    import ctypes

    drive = Path(path).drive
    if len(drive) != 2 or ctypes.windll.kernel32.GetDriveTypeW(drive + "\\") != 3:
        return dict(
            status="unavailable",
            detail="Archive is not on a local fixed drive. Check the storage host for NAS or mapped-drive errors.",
        )
    exe = os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"), "System32", "chkdsk.exe"
    )
    try:
        from types import SimpleNamespace

        from .native import invoke

        r = invoke(
            SimpleNamespace(exe=exe, timeout=timeout),
            [drive],
            cap=2 * MIB,
            title="Read-only volume check · " + drive,
        )
        if r.stopped:
            return dict(status="incomplete", volume=drive, detail=r.stopped)
        # CHKDSK emits OEM console text even when the Python process writes reports as UTF-8.
        encoding = "cp" + str(ctypes.windll.kernel32.GetOEMCP())
        return dict(
            status="completed" if r.code == 0 else "attention required",
            volume=drive,
            exit_code=r.code,
            detail=(r.out.decode(encoding, "replace") + r.err).strip()[-3200:]
            or "No volume status text returned.",
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return dict(status="incomplete", volume=drive, detail=str(e))
