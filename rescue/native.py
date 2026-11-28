# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Bound native process output, execution time and diagnostic capture."""

import os
import re
import subprocess
import threading
import time
import zlib
from dataclasses import dataclass

from . import progress
from .evidence import MIB


@dataclass
class Result:
    """Capture native exit status, bounded diagnostics and a checksum of emitted stdout."""

    code: int
    out: bytes
    err: str
    size: int
    crc: str
    stopped: str


def invoke(cfg, args, sink=None, cap=8 * MIB, cwd=None, *, work=None, title=None):
    """Run a monitored native command, translating local skips into incomplete results."""
    name = title or {
        "l": "List directory",
        "t": "Test archive",
        "x": "Decode member",
        "r": "PAR2 repair",
    }.get(args[0], "Run decoder")
    family = "parity" if args[0] == "r" else "decode"
    try:
        with progress.operation(name, work, family) as task:
            result = _invoke(cfg, args, sink, cap, cwd, work)
            if task and work and result.code == 0 and not result.stopped:
                task.done = work
            return result
    except progress.Skip as exc:
        if not progress.local_skip(exc):
            raise
        # The caller discards interrupted member output; never certify a prefix.
        if sink is not None:
            sink.seek(0)
            sink.truncate()
        return Result(1, b"", "", 0, "00000000", "skipped by user")


def _invoke(cfg, args, sink, cap, cwd, work):
    """Drain both native pipes concurrently and enforce output and deadline limits."""
    proc = subprocess.Popen(
        [cfg.exe, *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        cwd=cwd,
        env={**os.environ, "LC_ALL": "C.UTF-8"},
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    out, err, stopped, errors = bytearray(), bytearray(), [], []
    count = crc = 0
    percent = None
    read_percent = args[0] == "t" and "-bsp2" in args

    def stop(reason):
        """Record a termination reason and stop the native process if still running."""
        stopped.append(reason)
        if proc.poll() is None:
            proc.kill()

    def drain(stream, is_out):
        """Consume a single output pipe while preserving the payload and its CRC."""
        nonlocal count, crc, percent
        try:
            with stream:
                while block := stream.read1(65536):
                    if not is_out:
                        if read_percent:
                            values = re.findall(
                                rb"(?:^|[\x08\r\n ]) *([0-9]{1,3})%(?=[ \x08\r\n]|$)",
                                block,
                            )
                            if values:
                                percent = min(100, int(values[-1]))
                            # Keep the latest diagnostics even on long, noisy tests.
                            err.extend(block)
                            del err[:-65536]
                        else:
                            err.extend(block[: max(0, 65536 - len(err))])
                        continue
                    # Checksum exactly the bytes retained, including when the output cap truncates a chunk.
                    kept = block[: max(0, cap - count)]
                    if sink is None:
                        out.extend(kept)
                    else:
                        sink.write(kept)
                    crc = zlib.crc32(kept, crc)
                    count += len(kept)
                    if len(kept) != len(block):
                        stop("output limit")
                        break
        except Exception as e:
            errors.append(e)
            stop("I/O failure")

    # Drain both pipes concurrently: either full pipe can block the native decoder.
    readers = [
        threading.Thread(target=drain, args=(proc.stdout, True)),
        threading.Thread(target=drain, args=(proc.stderr, False)),
    ]
    for r in readers:
        r.start()
    try:
        deadline = time.monotonic() + cfg.timeout if cfg.timeout is not None else None
        while proc.poll() is None:
            remaining = deadline - time.monotonic() if deadline is not None else 0.25
            if remaining <= 0:
                stop("time limit")
                break
            try:
                proc.wait(min(0.25, remaining))
            except subprocess.TimeoutExpired:
                amount = (
                    count
                    if sink is not None
                    else (
                        int(work * percent / 100)
                        if work and percent is not None
                        else None
                    )
                )
                progress.tick(amount)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        # Collect final pipe output before interpreting exit status or the payload checksum.
        for r in readers:
            r.join()
    if errors:
        raise errors[0]
    return Result(
        proc.returncode,
        bytes(out),
        err.decode("utf-8", "replace").replace("\x08", " "),
        count,
        f"{crc:08X}",
        ", ".join(stopped),
    )


def command(cfg, verb, path, *extra, member=None):
    """Assemble literal decoder arguments for listing, testing or one-member extraction."""
    args = [verb, "-bsp2" if verb == "t" else "-bd", "-bb0", "-sccUTF-8", *extra]
    if cfg.password is not None:
        args.append("-p" + cfg.password)
    args.extend(["--", str(path)])
    if member is not None:
        args.append(member)
    return args


def diagnostic(result):
    """Translate native failure indicators into cautious, human-readable explanations."""
    msg = (result.out.decode("utf-8", "replace") + "\n" + result.err).lower()
    if result.stopped:
        return f"Inspection limited by {result.stopped}. Integrity remains unknown."
    if any(
        phrase in msg
        for phrase in (
            "enter password",
            "wrong password",
            "password is incorrect",
            "can not open encrypted",
            "cannot open encrypted",
        )
    ):
        return "Password required, incorrect key, or damaged encrypted data. Retry with the known password; ciphertext alone cannot distinguish these causes."
    if "unsupported method" in msg or "unsupported compression" in msg:
        return "Unsupported compression/filter method. Use a compatible decoder before concluding the bytes are corrupt."
    if "memory" in msg:
        return (
            "Decoder memory problem. Retry on a machine with enough available memory."
        )
    if "unexpected end" in msg:
        return "Unexpected end of input. A stream or volume ended before the decoder finished."
    if "crc failed" in msg or "crc error" in msg:
        return "Payload checksum mismatch. Decoded content differs from the recorded CRC. Transfer, storage, or original creation damage can produce the same result."
    if "data error" in msg:
        return "Compressed data error. A decoder could not reconstruct a valid stream; a damaged solid block can affect several files."
    if "headers error" in msg:
        return "Archive metadata error. Names or stream boundaries may be unavailable or unreliable."
    if "cannot open" in msg or "can not open" in msg or "is not archive" in msg:
        return "Archive could not be opened. Missing metadata, a mislabeled format or a missing first volume are possible."
    if result.code == 1 and ("tail" in msg or "after the end" in msg):
        return "Trailing data warning. The embedded archive may still be readable."
    return {
        1: "7-Zip issued a warning; inspect its diagnostic.",
        7: "7-Zip rejected its command line.",
        8: "7-Zip ran out of memory.",
        255: "7-Zip was interrupted or required input.",
    }.get(result.code, "7-Zip reported an error. The cause is unresolved.")


def native_note(result):
    """Combine the interpreted status with a bounded excerpt of native evidence."""
    lines = (result.err + "\n" + result.out.decode("utf-8", "replace")).splitlines()
    selected = [
        s.strip()[:300]
        for s in lines
        if re.search(
            r"error|warning|unexpected|failed|password|cannot|can not|unsupported|break signal|after the end",
            s,
            re.I,
        )
    ]
    return diagnostic(result) + " " + " | ".join(selected[-6:])


@dataclass
class Listing:
    """Store the parsed directory and independent evidence about integrity and listing success."""

    members: list
    typ: str
    listed: bool
    passed: bool
    notes: list
    directory_complete: bool = False
    anonymous_stream: bool = False


def scan(cfg, path, force_7z=False):
    """List the archive, apply the test budget and check integrity where possible."""
    fmt = ["-t7z"] if force_7z else []
    ls = invoke(cfg, command(cfg, "l", path, "-slt", *fmt))
    msg = ls.out.decode("utf-8", "replace").replace("\r\n", "\n")
    # Only records after the technical-list separator describe archive members.
    pre, sep, tail = msg.partition("\n----------\n")
    kinds = re.findall(r"^Type = (.+)$", pre, re.M)
    notes, members = [], []
    banner = re.search(
        r"^7-Zip[^\r\n]{0,36}? (\d+\.\d+)(?: \(([^)\r\n]{1,16})\))?", pre, re.M
    )
    if banner:
        notes.append(
            "Decoder version: 7-Zip "
            + banner[1]
            + (" (" + banner[2] + ")" if banner[2] else "")
            + "."
        )
    if ls.code or ls.stopped:
        notes.append(native_note(ls))
    if ls.stopped:
        return Listing([], "", False, False, notes)
    typ = kinds[-1] if kinds else ""
    groups = re.split(r"\n\n+", tail.strip("\n"))
    anonymous = False
    for group in groups:
        fields = dict(
            line.split(" = ", 1) for line in group.split("\n") if " = " in line
        )
        # Single-stream wrappers can describe bytes without an original name.
        # A whole-container selector is safe only for one record of a stream type.
        if (
            typ in {"xz", "gzip", "bzip2", "zstd"}
            and len(groups) == 1
            and not fields.get("Path")
            and "Size" in fields
        ):
            fields["Path"] = "unnamed-decoded-stream"
            anonymous = True
            notes.append(
                "Single decoded stream has no stored filename. The output label is synthetic."
            )
        if "Path" in fields and "Size" in fields:
            members.append(fields)
    listed = bool(typ and (sep or ls.code == 0))
    if listed:
        notes.append(f"7-Zip identified {typ}; {len(members):,} listed entries.")
    if not listed:
        return Listing(
            members, typ, False, False, notes or ["7-Zip returned no usable listing."]
        )
    sizes = [
        int(m["Size"]) if re.fullmatch(r"\d{1,20}", m["Size"]) else cfg.limit + 1
        for m in members
    ]
    if len(members) > cfg.max_members or sum(sizes) > cfg.limit:
        notes.append(
            "Full archive test deferred: listed data exceeds the configured member or decoded-byte limit. Individual recovery is still budgeted."
        )
        return Listing(
            members, typ, True, False, notes, ls.code == 0 and not anonymous, anonymous
        )
    t = invoke(
        cfg,
        command(cfg, "t", path, *fmt),
        cap=MIB,
        work=sum(sizes),
        title="Integrity test · " + path.name,
    )
    passed = t.code == 0 and not t.stopped and ls.code == 0
    notes.append(
        "Native integrity test passed for the readable archive."
        if passed
        else (
            native_note(t)
            if t.code or t.stopped
            else "Native test passed with a listing warning."
        )
    )
    return Listing(
        members, typ, True, passed, notes, ls.code == 0 and not anonymous, anonymous
    )
