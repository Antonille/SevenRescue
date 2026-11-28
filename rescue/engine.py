# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Coordinate archive diagnosis, candidate validation and provenance-aware salvage."""

import json
import re
import tempfile
import zlib
from collections import Counter
from pathlib import Path

from . import accounting, decoder_hook, embedded, progress
from .checks import disk_check, read_segments
from .evidence import (
    MAGIC,
    MIB,
    Patch,
    Source,
    inspect_header,
    safe_name,
    single_bit,
    write_candidate,
)
from .fragments import strings
from .native import Listing, command, invoke, scan

NEST = (
    ".7z",
    ".zip",
    ".rar",
    ".tar",
    ".tgz",
    ".tbz",
    ".gz",
    ".bz2",
    ".xz",
    ".txz",
    ".cab",
    ".wim",
    ".iso",
    ".jar",
    ".apk",
    ".zst",
    ".7z.001",
)
SIGS = (
    MAGIC,
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"Rar!\x1a\x07",
    b"\x1f\x8b",
    b"BZh",
    b"\xfd7zXZ\0",
    b"MSCF",
    b"\x28\xb5\x2f\xfd",
)


def sha(path):
    """Hash a completed candidate with progress reporting for identity comparisons."""
    return progress.digest(path).hexdigest()


def nested(path, name):
    """Recognize a possible nested archive from its filename or leading signature."""
    with path.open("rb") as f:
        head = f.read(512)
    return (
        name.lower().endswith(NEST)
        or head.startswith(SIGS)
        or head[257:262] == b"ustar"
    )


def preview(ls):
    """Summarize declared member counts and likely output before asking for consent."""
    files = [
        m
        for m in ls.members
        if m.get("Folder") != "+" and not m.get("Attributes", "").startswith("D")
    ]
    total = sum(int(m["Size"]) for m in files if re.fullmatch(r"\d{1,20}", m["Size"]))
    if ls.listed:
        expectation = (
            "Listed contents are likely readable."
            if ls.passed
            else "Anywhere from zero to the listed total may decode; failed members can yield partial or suspect bytes."
        )
        return f"{len(files):,} file entries, {total:,} declared bytes. {expectation} Products: inventory.json and individual files or marked fragments."
    return "No usable file table. File count and original sizes unknown. Possible products are offset-tagged text and, with consent, an unnamed binary stream. Either can be empty."


def copy_bit_candidate(src, ls, packed):
    # Restrict this inference to an unfiltered single-member Copy archive.
    """Propose a bounded one-bit correction for a single stored member with a CRC."""
    if ls.typ != "7z" or ls.passed or packed is None or len(ls.members) != 1:
        return None
    m = ls.members[0]
    if (
        m.get("Method") != "Copy"
        or m.get("Block") != "0"
        or m.get("Packed Size") != m.get("Size")
        or not re.fullmatch(r"[0-9A-Fa-f]{8}", m.get("CRC", ""))
    ):
        return None
    if not re.fullmatch(r"\d{1,5}", m["Size"]) or not 0 < int(m["Size"]) <= 65536:
        return None
    data = src.read(packed, int(m["Size"]))
    expected = int(m["CRC"], 16)
    if len(data) != int(m["Size"]) or zlib.crc32(data) == expected:
        return None
    bit = single_bit(data, expected)
    if bit:
        return Patch(
            "Correct one candidate bit in stored payload",
            [(packed + bit[0], bytes([bit[1]]))],
            src.size,
            "Assumes an ordinary single Copy stream starts immediately after the signature header and exactly one bit changed. Verify against a trusted original hash.",
        )


def read_prefix(stream, length):
    """Yield up to the requested prefix without loading a whole file."""
    while length and (chunk := stream.read(min(MIB, length))):
        length -= len(chunk)
        yield chunk


class Run:
    """Own one recovery session, its shared budgets, evidence and product records."""

    def __init__(self, cfg, ask, show):
        """Initialize the output ledger, cumulative limits and operator callbacks."""
        self.c, self.show = cfg, show

        def paused_ask(msg, default):
            """Exclude time awaiting an ordinary decision from the work estimate."""
            monitor = progress.CURRENT.get()
            if monitor:
                with monitor.paused():
                    return ask(msg, default)
            return ask(msg, default)

        self.ask = paused_ask
        # Share the output allowance across parent files, repaired candidates and nested layers.
        self.remaining = cfg.limit
        self.slots = cfg.max_members
        self.nodes = 0
        self.doc = dict(
            mode="simulation" if cfg.simulate else "recovery",
            archives=[],
            actions=[],
            output=None,
            errors=[],
        )
        self.root = None

    def consent(self, msg, default=True, aggressive=False):
        """Apply batch or interactive authorization to the proposed operation."""
        if self.c.batch:
            return self.c.aggressive if aggressive else self.c.yes or self.c.simulate
        # Simulations still require a live decision for heuristic changes in interactive mode.
        if self.c.simulate and not aggressive:
            return True
        return self.ask(progress.Critical(msg) if aggressive else msg, default)

    def add(self, node, msg):
        """Record a finding and optionally show it in the live detail stream."""
        node["findings"].append(msg)
        if self.c.verbose or msg.startswith(
            ("Candidate:", "PAR2 candidate.", "Nested inspection limit")
        ):
            self.show(msg)

    def run(self, src):
        """Inspect the root archive and scope simulated or staged files to temporary storage."""
        # Keep simulations disposable even when a decoder fails midway through a run.
        with tempfile.TemporaryDirectory(prefix="sevenrescue-") as tmp:
            self.temp = Path(tmp)
            self.visit(src, None, src.path.name, 0, set())
        return self.doc

    def directory(self, src):
        """Reserve a new destination, resolving automatic-name collisions without overwriting."""
        if self.c.simulate:
            path = self.temp / "simulation"
        elif self.c.output:
            path = Path(self.c.output).absolute()
        else:
            base = src.path.parent / (safe_name(src.title) + ".recovery")
            for i in range(100000):
                path = base if i == 0 else base.with_name(base.name + f"-{i}")
                try:
                    path.mkdir()
                    break
                except FileExistsError:
                    continue
            else:
                raise FileExistsError("No unused output name.")
            return path
        path.mkdir(parents=True, exist_ok=False)
        return path

    def change(self, node, src, folder, patch=None, gap=False, donor=None):
        """Build a separate candidate and decide whether its tests support further recovery."""
        cfg = self.c
        splice = cfg.donor_range if donor else None
        if splice:
            at, remove, offset, count = splice
            if (
                src.split
                or at + remove > src.size
                or offset + count > donor.stat().st_size
            ):
                node["actions"].append(
                    "Range donor excluded: requires a single source and in-bounds byte ranges."
                )
                return None
            size = src.size - remove + count
            label = "Rebuild from a donor byte range"
            risk = f"Replace [{at}, {at + remove}) with donor [{offset}, {offset + count}). A wrong alignment changes content. Only an exact trusted whole-archive hash will be retained."
            aggressive = True
        elif donor:
            label = "Restore supplied hash-matched donor"
            risk = "Requires a trusted original SHA-256."
            size = donor.stat().st_size
            aggressive = False
        elif gap:
            label = "Insert placeholder bytes for missing middle volumes"
            risk = "Assumes uniform volume size. Invented zero bytes may produce plausible false content; later intact independent blocks might survive."
            size = src.size + len(src.missing) * src.sizes[1]
            aggressive = True
        else:
            label, risk, size, aggressive = (
                patch.label,
                patch.risk,
                patch.length,
                patch.aggressive,
            )
        if size > self.remaining:
            self.add(
                node,
                f"{label} exceeds remaining output budget ({size:,} bytes needed).",
            )
            return None
        info = f"{label}. One {size:,}-byte candidate archive. {risk}"
        self.add(node, info)
        if aggressive and not self.consent(
            info + " Try this aggressive method?", False, True
        ):
            node["actions"].append("Aggressive method skipped: " + label)
            return None
        if not aggressive and not self.consent(
            progress.Critical(info + " Create this candidate?")
        ):
            node["actions"].append("Candidate declined: " + label)
            return None
        trial = folder / "candidate.tmp"
        dest = folder / "archive-candidate.7z"
        if splice:
            with (
                donor.open("rb") as part,
                trial.open("xb") as out,
                progress.operation("Assemble range donor", size, "copy"),
            ):
                part.seek(offset)
                from itertools import chain

                chunks = chain(
                    src.chunks(0, at), read_prefix(part, count), src.chunks(at + remove)
                )
                for block in progress.advance_source(chunks):
                    out.write(block)
            src.check()
            if sha(trial) != cfg.sha256:
                trial.unlink()
                node["actions"].append(
                    "Range donor rejected: assembled bytes differ from the trusted SHA-256."
                )
                return None
        elif donor:
            with donor.open("rb") as a, trial.open("xb") as b:
                progress.step(
                    "Copy recovery data", size, "copy", progress.copy_stream, a, b
                )
            if sha(trial) != cfg.sha256:
                raise OSError("Donor changed or did not match the trusted digest.")
        elif gap:
            with trial.open("xb") as b:
                for idx in range(1, max(src.parts) + 1):
                    if idx in src.parts:
                        with src.parts[idx].open("rb") as a:
                            progress.step(
                                "Copy volume " + src.parts[idx].name,
                                src.sizes[idx],
                                "copy",
                                progress.copy_stream,
                                a,
                                b,
                            )
                    else:
                        b.seek(src.sizes[1], 1)
        else:
            progress.step(
                "Construct archive candidate",
                patch.length,
                "copy",
                write_candidate,
                src,
                patch,
                trial,
            )
        ls = scan(
            cfg, trial, force_7z=trial.stat().st_size >= 32 and src.read(0, 2) == b"MZ"
        )
        digest = sha(trial)
        exact = bool(node["depth"] == 0 and cfg.sha256 == digest)
        useful = (
            ls.typ == "7z"
            and ls.listed
            and (
                ls.members
                or ls.passed
                and patch
                and (
                    not patch.aggressive
                    or patch.label == "Trim bytes after declared end"
                )
            )
        )
        if exact or useful:
            trial.rename(dest)
            self.remaining -= size
            condition = (
                "exact trusted SHA-256 match"
                if exact
                else "passes native archive test; original identity unknown"
                if ls.passed
                else "salvage container only; failed or incomplete integrity test"
            )
            if node["depth"] == 0 and cfg.sha256 and not exact:
                condition += "; differs from the supplied original SHA-256"
            node["products"].append(
                dict(
                    kind="archive",
                    file=self.rel(dest),
                    bytes=size,
                    condition=condition,
                    sha256=digest,
                )
            )
            node["actions"].append(label + " — " + condition)
            self.add(node, "Candidate: " + condition + ". " + preview(ls))
            return dest, ls
        trial.unlink()
        node["actions"].append(
            label + " yielded no verifiable or listable candidate; discarded."
        )
        return None

    def rel(self, p):
        """Record a product location relative to the session output directory."""
        return str(p.relative_to(self.root))

    def visit(self, src, folder, label, depth, ancestors):
        """Run one archive layer and record the scope of a user-requested skip."""
        index = len(self.doc["archives"])
        try:
            with progress.operation("Inspect archive · " + label):
                self._visit(src, folder, label, depth, ancestors)
        except progress.Skip as exc:
            if not progress.local_skip(exc):
                raise
            self.doc["actions"].append(
                "Skipped "
                + exc.task.name
                + "; remaining work on "
                + label
                + " was omitted."
            )
            if len(self.doc["archives"]) > index:
                self.doc["archives"][index]["actions"].append(
                    "Required or aggregate operation skipped: " + exc.task.name
                )

    def _visit(self, src, folder, label, depth, ancestors):
        """Diagnose the layer, obtain consent, evaluate candidates and visit eligible children."""
        cfg = self.c
        self.nodes += 1
        node = dict(
            archive=label,
            depth=depth,
            findings=[],
            actions=[],
            products=[],
            members=[],
            source_bytes=src.size,
        )
        node["source_files"] = [
            dict(volume=i, name=p.name, bytes=src.sizes[i])
            for i, p in src.parts.items()
        ]
        self.doc["archives"].append(node)
        node["checks"] = {"source_read": {}}
        checks = node["checks"]
        try:
            digest, segments = read_segments(src, checks["source_read"])
        except OSError as e:
            node["source_error"] = str(e)
            if not depth:
                checks["volume_status"] = disk_check(src.path, cfg.timeout)
            raise
        node["source_sha256"] = digest
        if digest in ancestors:
            self.add(node, "Repeated ancestor digest. Recursion stopped.")
            return
        first = src.read(0, 6)
        notes, patches, packed = (
            inspect_header(src)
            if src.title.lower().endswith(".7z") or first == MAGIC
            else ([], [], None)
        )
        if not depth and cfg.sha256:
            notes.append(
                "Source matches the trusted original SHA-256."
                if not src.missing and cfg.sha256 == digest
                else "Source differs from the trusted original SHA-256 or has missing volumes. A passing archive test still permits a different valid version."
            )
        if not depth and cfg.windows_events:
            from .platforms import storage_events

            notes.extend(storage_events())
        if src.missing:
            ls = Listing(
                [],
                "",
                False,
                False,
                [
                    "Incomplete split set. Native testing of the complete archive is unavailable."
                ],
            )
        else:
            ls = scan(
                cfg, src.path, force_7z=bool(packed and packed > 32 and not src.split)
            )
        expected = cfg.expected_members if not depth else None
        d = accounting.initial(cfg, src, ls, notes, expected)
        sr = checks["source_read"]
        if (
            sr["segments_read"]
            and sr["segments_read"] == sr["zero_segments"]
            and not ls.listed
            and not src.missing
        ):
            d["category"] = "Whole file contains zeros"
        node["diagnosis"] = d
        self.show(accounting.opening(d))
        self.add(
            node,
            f"Segment read: {checks['source_read']['bytes_read']:,} bytes in {checks['source_read']['segments_read']:,} segments; {checks['source_read']['zero_segments']} entirely zero segments.",
        )
        if not depth and (
            cfg.reread or not ls.passed or (cfg.sha256 and cfg.sha256 != digest)
        ):
            checks["repeat_read"] = {}
            try:
                repeated, _ = read_segments(src, checks["repeat_read"], segments)
                if repeated != digest:
                    raise OSError("Two reads returned different hashes.")
            except progress.Skip as exc:
                if not progress.local_skip(exc):
                    raise
                notes.append("Repeat comparison skipped by user.")
            except OSError as e:
                node["source_error"] = str(e)
                checks["volume_status"] = disk_check(src.path, cfg.timeout)
                raise
            else:
                notes.append(
                    "Repeat segment check: two complete reads returned matching SHA-256 values for every segment."
                )
        if not depth and (cfg.disk_check or d["category"] == "Archive data corrupted"):
            checks["volume_status"] = disk_check(src.path, cfg.timeout)
        if "volume_status" in checks:
            notes.append(
                "Volume status: "
                + checks["volume_status"]["status"]
                + " — "
                + checks["volume_status"]["detail"]
            )
        for note in notes:
            self.add(node, note)
        bit_patch = copy_bit_candidate(src, ls, packed)
        if bit_patch:
            patches.append(bit_patch)
        if (
            not depth
            and src.title.lower().endswith(".7z")
            and ls.typ
            and ls.typ != "7z"
        ):
            self.add(
                node,
                f"The extension says 7z but the decoder identifies {ls.typ}. A mislabeled intact file is possible.",
            )
        for note in ls.notes:
            self.add(node, note)
        node["initial_integrity"] = "passed" if ls.passed else "failed or undetermined"
        node["forecast"] = preview(ls)
        self.show(label + " — " + node["forecast"])
        plans = [
            f"{patch.label}: one {patch.length:,}-byte candidate. {patch.risk}"
            for patch in patches
        ]
        if src.missing:
            plans.append(
                "Retrieve the exact missing volumes. A surviving uniform-size middle gap may also permit a placeholder salvage attempt."
            )
        if not depth and cfg.donor:
            plans.append(
                "Try the supplied byte range on a private copy and require the trusted whole-archive SHA-256."
                if cfg.donor_range
                else "Check the supplied donor against the trusted hash, then offer a complete copy."
            )
        if not depth and cfg.par2:
            plans.append(
                "Attempt single-target reconstruction from the supplied PAR2 set; feasibility depends on available recovery slices."
            )
        if not plans and not ls.passed:
            plans.append(
                "No supported container-byte correction identified. A trusted donor or pre-existing parity may still restore the archive."
            )
        trailer = next(
            (p.length for p in patches if p.label == "Trim bytes after declared end"),
            None,
        )
        if trailer is not None and src.read(trailer, 8).startswith(SIGS):
            plans.append(
                f"A second archive signature starts at byte {trailer:,}. Its {src.size - trailer:,}-byte tail can be saved and inspected separately."
            )
        else:
            trailer = None
        node["repair_options"] = plans
        for plan in plans:
            self.show("Repair option: " + plan)
        if not depth:
            if cfg.par2:
                self.show(
                    "A trusted PAR2 set was supplied. One parity-restored archive may be available; its size and feasibility will be checked."
                )
            self.show(
                f"Aggregate recovery limits: {cfg.limit:,} output bytes, {cfg.max_members:,} member attempts. Nested archives receive their own diagnosis."
            )
            if not self.consent("Proceed with the described recovery products?", True):
                node["actions"].append(
                    "Diagnosis only; recovery declined or unattended consent absent."
                )
                return
            backup = cfg.backup
            if backup is None:
                backup = (
                    False
                    if cfg.batch or cfg.simulate
                    else self.ask(
                        progress.Critical(
                            f"Make a verified backup of all supplied source volumes ({src.size:,} bytes) before recovery?"
                        ),
                        True,
                    )
                )
            self.root = self.directory(src)
            folder = self.root
            self.doc["output"] = None if cfg.simulate else str(folder)
            if backup:
                if cfg.simulate:
                    self.doc["actions"].append(
                        f"Would back up {len(src.parts)} source file(s), {src.size:,} bytes."
                    )
                else:
                    # Publish the final backup name only after a complete independent hash comparison.
                    backups = folder / "backup.incomplete"
                    backups.mkdir()
                    with progress.operation("Back up source set", src.size, "copy"):
                        completed = 0
                        for p in src.parts.values():
                            dest = backups / p.name
                            with p.open("rb") as a, dest.open("xb") as b:
                                while chunk := a.read(MIB):
                                    b.write(chunk)
                                    completed += len(chunk)
                                    progress.tick(completed)
                    if (
                        progress.step(
                            "Verify backup",
                            src.size,
                            "read",
                            Source(backups / src.path.name).digest,
                        )
                        != digest
                    ):
                        raise OSError(
                            "Backup SHA-256 verification failed. Recovery stopped."
                        )
                    # The rename makes a verified backup distinguishable from an interrupted copy.
                    backups.rename(folder / "backup")
                    self.doc["actions"].append(
                        f"Backup verified: {len(src.parts)} file(s), {src.size:,} bytes, in backup/."
                    )
            else:
                self.doc["actions"].append("No optional backup requested.")
        else:
            if not self.consent(f"Inspect/recover nested {label!r}? " + preview(ls)):
                node["actions"].append("Nested recovery declined.")
                return
            folder.mkdir()
        src.check()
        active = src.path
        donor = Path(cfg.donor).resolve() if not depth and cfg.donor else None
        options = []
        if not depth and cfg.par2:
            import os

            from .parity import recover

            with tempfile.TemporaryDirectory(prefix="parity-", dir=folder) as staging:
                try:
                    repaired, note = progress.step(
                        "Stage and verify PAR2 repair",
                        src.size,
                        "parity",
                        recover,
                        cfg,
                        src,
                        Path(staging),
                        self.remaining,
                        lambda m: self.consent(progress.Critical(m)),
                    )
                except progress.Skip as exc:
                    if not progress.local_skip(exc):
                        raise
                    repaired, note = None, "PAR2 recovery skipped."
                except (ValueError, OSError) as e:
                    repaired, note = None, "PAR2 unavailable: " + str(e)
                self.add(node, note)
                if repaired:
                    phash = sha(repaired)
                    if cfg.sha256 and cfg.sha256 != phash:
                        self.add(
                            node,
                            "PAR2 result differs from trusted SHA-256. Discarded; check parity provenance.",
                        )
                    else:
                        dest = folder / "parity-restored.7z"
                        os.rename(repaired, dest)
                        self.remaining -= dest.stat().st_size
                        node["products"].append(
                            dict(
                                kind="archive",
                                file=self.rel(dest),
                                bytes=dest.stat().st_size,
                                condition="exact trusted SHA-256 match"
                                if cfg.sha256
                                else "PAR2 length and MD5 verified",
                                sha256=phash,
                            )
                        )
                        active = dest
                        ls = scan(cfg, dest)
                        self.add(
                            node,
                            "PAR2 candidate. " + " ".join(ls.notes) + " " + preview(ls),
                        )
                        if not self.consent(
                            "Recover member products from PAR2 output? " + preview(ls)
                        ):
                            return
                        patches = []
                        donor = None
        if donor and cfg.donor_range and digest != cfg.sha256:
            if donor.is_file():
                options.append(dict(donor=donor))
            else:
                self.add(node, "Cannot read the supplied donor range file.")
        elif donor and (src.missing or digest != cfg.sha256):
            try:
                donor_hash = sha(donor)
            except progress.Skip as exc:
                if not progress.local_skip(exc):
                    raise
                donor_hash = None
                self.add(node, "Donor hash check skipped.")
            except OSError as e:
                donor_hash = None
                self.add(node, "Cannot read the supplied donor: " + str(e))
            if donor_hash == cfg.sha256:
                options.append(dict(donor=donor))
            else:
                self.add(
                    node, "Supplied donor does not match the trusted digest; excluded."
                )
        if (
            src.missing
            and 1 in src.parts
            and len({s for i, s in src.sizes.items() if i != max(src.parts)}) == 1
            and src.sizes[max(src.parts)] <= src.sizes[1]
        ):
            options.append(dict(gap=True))
        options.extend(dict(patch=p) for p in patches)
        for kwargs in options:
            try:
                with progress.discard_on_cancel(folder / "candidate.tmp"):
                    candidate = self.change(node, src, folder, **kwargs)
            except progress.Skip as exc:
                if not progress.local_skip(exc):
                    raise
                (folder / "candidate.tmp").unlink(missing_ok=True)
                node["actions"].append("Candidate skipped: " + exc.task.name)
                continue
            if candidate:
                active, ls = candidate
                if kwargs.get("gap"):
                    node["missing_packed_extents"] = accounting.absent_packed_members(
                        src, active, ls
                    )
                node["findings"].extend(ls.notes)
                if not self.consent("Use the candidate for recovery? " + preview(ls)):
                    node["actions"].append("Member recovery from candidate declined.")
                    return
                break
        node["recovery_stage"] = (
            "member recovery attempted"
            if ls.listed
            else "directory unavailable; salvage assessed"
        )
        node["final_listed"] = len(accounting.files(ls.members)) if ls.listed else None
        node["final_listed_bytes"] = (
            accounting.byte_sum(
                accounting.size_of(m) for m in accounting.files(ls.members)
            )
            if ls.listed
            else None
        )
        node["final_absent"] = accounting.absent(
            expected, ls.members, ls.directory_complete
        )
        if node["final_absent"] is None:
            node["final_absent"] = d["absent_from_inventory"]
        children = []
        if ls.listed:
            with (folder / "inventory.json").open("x", encoding="utf-8") as f:
                json.dump(ls.members, f, ensure_ascii=True, indent=2)
            node["products"].append(
                dict(
                    kind="inventory",
                    file=self.rel(folder / "inventory.json"),
                    entries=len(ls.members),
                )
            )
            try:
                progress.step(
                    "Recover listed members",
                    len(ls.members),
                    "members",
                    self.extract,
                    node,
                    ls,
                    active,
                    folder,
                    children,
                )
            except progress.Skip as exc:
                if not progress.local_skip(exc):
                    raise
                (folder / "extracting.tmp").unlink(missing_ok=True)
                node["actions"].append("Remaining member extraction skipped.")
        if (
            cfg.recover_fragments
            or cfg.carve_embedded
            or not ls.listed
            or (not cfg.batch and d["category"] != "Initial analysis shows no errors")
            or any(
                m["condition"] not in ("CRC verified", "decoder complete")
                for m in node["members"]
            )
        ):
            experimental = (
                (not ls.listed or not ls.passed)
                and not any(m.get("Encrypted") == "+" for m in ls.members)
                and d["category"] != "Encrypted content inaccessible"
            )
            raw = self.carve(src, node, folder, packed, experimental)
            if raw and not cfg.norecurse and nested(raw, raw.name):
                children.append(
                    (raw, "unnamed decoded stream [unverified parent bytes]")
                )
        if cfg.carve_embedded or (
            not cfg.batch
            and not ls.passed
            and self.ask(
                "Search suspect bytes for embedded archives and CRC-checked PNG objects? Original names are unknown. Scan up to 8 MiB per layer.",
                False,
            )
        ):
            self.carve_objects(src, node, folder, packed, children, ls)
        src.check()
        if not cfg.norecurse:
            if trailer is not None:
                size = src.size - trailer
                msg = f"Save {size:,} trailing bytes as a separate archive candidate and inspect it? The signature could be coincidental."
                if size > self.remaining:
                    self.add(
                        node,
                        "Trailing archive candidate exceeds remaining byte budget.",
                    )
                elif self.consent(msg, False, True):
                    tail = folder / "trailing-archive.fragment"
                    try:
                        with (
                            progress.discard_on_cancel(tail),
                            progress.operation("Copy trailing archive", size, "copy"),
                            tail.open("xb") as f,
                        ):
                            for chunk in progress.advance_source(
                                src.chunks(trailer, size)
                            ):
                                f.write(chunk)
                    except progress.Skip as exc:
                        if not progress.local_skip(exc):
                            raise
                        node["actions"].append("Trailing archive copy skipped.")
                    else:
                        self.remaining -= size
                        node["products"].append(
                            dict(
                                kind="trailing archive candidate",
                                bytes=size,
                                file=self.rel(tail),
                                source_offset=trailer,
                            )
                        )
                        children.append((tail, "trailing archive candidate"))
            for path, name in children:
                if (
                    depth >= cfg.depth
                    or self.nodes >= cfg.max_archives
                    or self.slots <= 0
                ):
                    self.add(node, "Nested inspection limit reached at " + repr(name))
                    continue
                self.show("Checking nested archive " + repr(name))
                self.visit(
                    Source(path),
                    path.parent / (path.name + ".recovery"),
                    label + " > " + name,
                    depth + 1,
                    ancestors | {digest},
                )

    def extract(self, node, ls, path, folder, children):
        """Decode eligible members to new files and collect possible children for recursion."""
        # An ambiguous duplicate pathname cannot select one specific member through the CLI.
        counts = Counter(m["Path"] for m in ls.members)
        volumes = {}
        for i, m in enumerate(ls.members, 1):
            progress.tick(i - 1)
            name = m["Path"]
            if m.get("Folder") == "+" or m.get("Attributes", "").startswith("D"):
                continue
            row = dict(
                name=name,
                condition="unrecovered",
                bytes=0,
                expected_bytes=accounting.size_of(m),
            )
            node["members"].append(row)
            extent = node.get("missing_packed_extents", {}).get(name)
            if extent:
                row.update(
                    missing_extent=extent,
                    reason="All packed bytes of this block fall inside a missing volume. No original stream bytes are present.",
                )
                continue
            if self.slots <= 0:
                row["reason"] = "Member attempt budget exhausted."
                continue
            if (
                counts[name] != 1
                or not name
                or name.startswith("@")
                or any(ord(c) < 32 or c == "\ufffd" for c in name)
                or any(
                    m.get(k) not in (None, "", "-")
                    for k in ("Symbolic Link", "Hard Link", "Alternate Stream", "Anti")
                )
                or re.search(r"\bl[rwx-]{9}", m.get("Attributes", ""))
            ):
                row["reason"] = (
                    "Ambiguous name, link, alternate stream, or special entry; inventory retained."
                )
                continue
            self.slots -= 1
            size = int(m["Size"]) if re.fullmatch(r"\d{1,20}", m["Size"]) else None
            if self.remaining <= 0 and size != 0:
                row["reason"] = "Decoded-byte budget exhausted."
                continue
            # A decoder can emit a prefix and then fail. Classify bytes before giving them an output name.
            part = folder / "extracting.tmp"
            with progress.discard_on_cancel(part), part.open("xb") as out:
                r = invoke(
                    self.c,
                    command(
                        self.c,
                        "x",
                        path,
                        "-so",
                        "-spd",
                        "-ssc",
                        "-r-",
                        *(
                            ["-t7z"]
                            if ls.typ == "7z"
                            and not re.fullmatch(r"\.\d{3,6}", path.suffix)
                            else []
                        ),
                        member=None if ls.anonymous_stream else name,
                    ),
                    sink=out,
                    work=size,
                    title="Extract · " + name,
                    cap=min(
                        self.remaining, size if size is not None else self.remaining
                    ),
                )
            self.remaining -= r.size
            matched = size == r.size and not r.code and not r.stopped
            crc = m.get("CRC", "").upper()
            if matched and crc and crc == r.crc:
                condition = "CRC verified"
            elif matched and not crc and size != 0:
                condition = "decoder complete"
            elif matched and size == 0 and ls.passed:
                condition = "decoder complete"
            elif r.size:
                condition = (
                    "partial" if size is not None and r.size < size else "suspect"
                )
            else:
                part.unlink()
                err = r.err.lower()
                row["data_failure"] = bool(
                    not r.stopped
                    and m.get("Encrypted") != "+"
                    and "password" not in err
                    and any(
                        x in err
                        for x in (
                            "data error",
                            "crc failed",
                            "crc error",
                            "unexpected end",
                        )
                    )
                )
                row["reason"] = (
                    r.stopped or r.err.strip()[-400:] or "No confirmed member bytes."
                )
                continue
            good = condition in ("CRC verified", "decoder complete")
            # Numeric prefix preserves duplicates of basenames and avoids device names.
            dest = (
                folder
                / ("files" if good else "fragments")
                / (f"{i:06d}_" + safe_name(name) + ("" if good else ".fragment"))
            )
            volume = re.fullmatch(r"(.+\.7z)\.(\d{3,6})", name, re.I)
            if volume and good and not self.c.norecurse:
                key = volume[1]
                group = volumes.setdefault(key, folder / "files" / f"{i:06d}_volumes")
                dest = group / ("nested.7z." + volume[2])
            dest.parent.mkdir(parents=True, exist_ok=True)
            part.rename(dest)
            row.update(
                condition=condition,
                bytes=r.size,
                file=self.rel(dest),
                expected_bytes=size,
                listed_crc=crc or None,
                observed_crc=r.crc,
            )
            if r.stopped or r.code:
                row["reason"] = (
                    r.stopped or r.err.strip()[-400:] or f"Decoder exit {r.code}."
                )
            if not self.c.norecurse and not (volume and good) and nested(dest, name):
                children.append(
                    (dest, name if good else name + " [unverified parent member]")
                )
        for key, group in volumes.items():
            # Inspect a nested volume set once, starting with its lowest available part.
            first = min(group.iterdir(), key=lambda p: int(p.suffix[1:]))
            children.append((first, key + first.suffix))
        return children

    def carve_objects(self, src, node, folder, packed, children, listing):
        """Carve bounded copies with explicit coordinate systems; never invent member names."""
        left = min(self.c.scan_bytes, 8 * MIB)
        sources = [
            (self.root / p["file"], 0, p["bytes"], p["file"], "decoded trial")
            for p in node["products"]
            if p["kind"] == "raw fragment"
        ]
        sources.extend(
            (self.root / m["file"], 0, m["bytes"], m["file"], "decoded member")
            for m in node["members"]
            if m.get("file") and m["condition"] in ("partial", "suspect")
        )
        for i, path in src.parts.items():
            start = packed if i == 1 and packed else 0
            size = max(0, src.sizes[i] - start)
            if start and not src.split:
                declared = node["diagnosis"].get("payload_region_declared")
                if declared is not None:
                    size = min(size, declared)
            sources.append((path, start, size, path.name, "physical volume"))
        seen = 0
        for path, start, length, origin, coordinates in sources:
            count = min(length, left)
            if not count or not self.remaining or seen >= 128:
                continue
            try:
                with (
                    progress.operation("Scan embedded objects", count, "carve"),
                    path.open("rb") as f,
                ):
                    f.seek(start)
                    data = f.read(count)
                    left -= len(data)
                    spans, note = embedded.spans(self.c, data, folder)
            except progress.Skip as exc:
                if not progress.local_skip(exc):
                    raise
                node["actions"].append("Embedded-object scan skipped.")
                continue
            if note:
                node["actions"].append("Embedded parser: " + note)
            # Avoid handing an already listed archive back to recursion as its own child.
            spans = [
                span
                for span in spans
                if not (
                    listing.listed
                    and coordinates == "physical volume"
                    and start + span[0] == 0
                    and span[1] == src.size
                    and listing.typ in embedded.TYPES
                )
            ]
            if spans:
                amount = sum(s[1] for s in spans)
                message = f"{len(spans)} embedded candidate(s) in {origin!r}, {amount:,} bytes before limits, format(s) {', '.join(sorted({s[2] for s in spans}))}. Boundaries are provisional; original filenames are unknown."
                self.show(message)
                if not self.consent(
                    message + " Save candidates within the remaining budget?"
                ):
                    node["actions"].append(
                        "Embedded products declined for " + repr(origin)
                    )
                    continue
            for off, size, ext, condition in spans:
                if seen >= 128:
                    break
                if size > self.remaining:
                    continue
                seen += 1
                dest = folder / f"embedded-{seen:03d}-at-{start + off:08x}.{ext}"
                with dest.open("xb") as out:
                    out.write(memoryview(data)[off : off + size])
                self.remaining -= size
                node["products"].append(
                    dict(
                        kind="embedded object",
                        file=self.rel(dest),
                        bytes=size,
                        origin=origin,
                        coordinate=coordinates,
                        offset=start + off,
                        condition=condition,
                    )
                )
                if ext != "png":
                    children.append(
                        (
                            dest,
                            f"{dest.name} from {origin!r} [{coordinates}, offset {start + off}]",
                        )
                    )
        node["actions"].append(
            f"Embedded scan: {min(self.c.scan_bytes, 8 * MIB) - left:,} bytes examined, {seen} candidate object(s) saved; objects can overlap other products."
        )

    def carve(self, src, node, folder, packed, experimental):
        """Export selected text matches and bounded raw trials with provenance records."""
        cfg = self.c
        limit = cfg.scan_bytes
        selected = cfg.recover_fragments
        if not selected and not cfg.batch:
            selected = self.ask(
                f"Export indexed text/code fragments for {node['archive']!r}? Up to {limit:,} input bytes per scan pool. Decoded offsets identify member bytes; raw strings may be coincidental.",
                True,
            )
        index = []

        def emit(chunks, filename, origin, input_size):
            """Write one capped fragment stream and add its evidence coordinates to the index."""
            dest = folder / filename
            try:
                n, size, capped = progress.step(
                    "Carve fragments · " + origin["origin"],
                    input_size,
                    "carve",
                    strings,
                    progress.advance_source(chunks),
                    dest,
                    min(self.remaining, limit),
                    origin,
                )
            except (progress.Skip, progress.Quit) as exc:
                dest.unlink(missing_ok=True)
                if isinstance(exc, progress.Quit) or not progress.local_skip(exc):
                    raise
                node["actions"].append("Skipped " + exc.task.name)
                return
            self.remaining -= size
            if not n:
                dest.unlink()
                return
            item = dict(
                kind="possible text",
                file=self.rel(dest),
                runs=n,
                bytes=size,
                condition="unverified",
                output_cap_reached=capped,
                **origin,
            )
            node["products"].append(item)
            index.append(item)

        if selected:
            node["recovery_stage"] = "text and code fragmentation scan attempted"
            # Named decoded streams give the strongest provenance. Names and offsets
            # from raw compressed bytes cannot safely be assigned to members.
            left = limit
            # Spend the bounded fragment-scan budget on suspect decoded members first.
            rows = sorted(
                node["members"],
                key=lambda m: m["condition"] in ("decoder complete", "CRC verified"),
            )
            for i, m in enumerate(rows):
                if left <= 0 or self.remaining <= 0:
                    break
                if not m.get("file"):
                    continue
                n = min(left, m["bytes"])
                with (self.root / m["file"]).open("rb") as f:
                    emit(
                        read_prefix(f, n),
                        f"text-member-{i + 1:06d}-{safe_name(m['name'])}.jsonl",
                        dict(
                            origin=m["name"],
                            coordinate="decoded member",
                            source_product=m["file"],
                        ),
                        n,
                    )
                left -= n
            left = limit
            for i, p in src.parts.items():
                if left <= 0 or not self.remaining:
                    break
                n = min(left, src.sizes[i])
                with p.open("rb") as f:
                    emit(
                        read_prefix(f, n),
                        f"text-volume-{i:03d}.jsonl",
                        dict(origin=p.name, coordinate="physical volume", volume=i),
                        n,
                    )
                left -= n
        else:
            node["actions"].append("Text/code export not selected.")
        raw = None
        if (
            experimental
            and packed is not None
            and self.remaining
            and src.size > packed
            and not src.missing
        ):
            if cfg.batch:
                node["actions"].append(
                    "Experimental decoder skipped: requires a live prompt."
                )
            else:
                extent = node["diagnosis"].get("payload_region_declared")
                data = src.read(
                    packed,
                    min(
                        limit,
                        8 * MIB,
                        extent if extent is not None else src.size - packed,
                    ),
                )
                trials = decoder_hook.candidates(data)
                if trials:
                    prompt = f"Try candidate raw decoders (LZMA1 defaults or neighboring LZMA2 frame settings) for {node['archive']!r}? Up to {len(trials)} trials on the first {len(data):,} packed bytes. Methods: {', '.join(dict.fromkeys(p.name for p, _ in trials))}. Each trial can emit up to {min(8 * MIB, limit, self.remaining):,} unverified bytes. Incorrect properties can produce plausible false content."
                    if self.ask(progress.Critical(prompt), False):
                        node["recovery_stage"] = "experimental raw decoding attempted"
                        for i, (provider, trial) in enumerate(trials):
                            if not self.remaining:
                                break
                            dest = folder / (
                                "raw-stream.fragment"
                                if i == 0
                                else f"raw-stream-{i + 1}.fragment"
                            )
                            try:
                                n, why = progress.step(
                                    "Experimental decoder",
                                    len(data) - trial.start,
                                    "decode",
                                    provider.decode,
                                    data,
                                    trial,
                                    dest,
                                    min(self.remaining, limit, 8 * MIB),
                                )
                            except (progress.Skip, progress.Quit) as exc:
                                dest.unlink(missing_ok=True)
                                if isinstance(
                                    exc, progress.Quit
                                ) or not progress.local_skip(exc):
                                    raise
                                node["actions"].append("Experimental trial skipped.")
                                continue
                            self.remaining -= n
                            node["actions"].append(
                                f"{provider.name} trial at archive byte {packed + trial.start:,}: {why}, {n:,} bytes."
                            )
                            if n:
                                item = dict(
                                    kind="raw fragment",
                                    file=self.rel(dest),
                                    bytes=n,
                                    condition="unverified decoder hypothesis",
                                    source_offset=packed + trial.start,
                                    donor_frame_offset=None
                                    if trial.donor is None
                                    else packed + trial.donor,
                                    property_byte=trial.property_byte,
                                    method=trial.description,
                                    provider=provider.name,
                                )
                                node["products"].append(item)
                                if selected and self.remaining:
                                    with dest.open("rb") as f:
                                        emit(
                                            read_prefix(f, min(n, limit)),
                                            f"text-{dest.stem}.jsonl",
                                            dict(
                                                origin=dest.name,
                                                coordinate="decoded trial",
                                                packed_anchor=packed + trial.start,
                                            ),
                                            min(n, limit),
                                        )
                                raw = raw or dest
                            else:
                                dest.unlink()
                    else:
                        node["actions"].append("Experimental raw decoder declined.")
                else:
                    node["actions"].append(
                        "No supported LZMA1 prefix or LZMA2 restart evidence in scan window."
                    )
        if selected:
            with (folder / "fragment-index.json").open("x", encoding="utf-8") as f:
                json.dump(
                    {
                        "archive": node["archive"],
                        "source_sha256": node.get("source_sha256"),
                        "streams": index,
                    },
                    f,
                    indent=2,
                )
            node["products"].append(
                dict(
                    kind="fragment index",
                    file=self.rel(folder / "fragment-index.json"),
                    runs=sum(p["runs"] for p in index),
                )
            )
        return raw
