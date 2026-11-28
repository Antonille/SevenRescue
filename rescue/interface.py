# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Shared command-line configuration, execution and report formatting."""

import argparse
import getpass
import json
import re
import shutil
import sys
from pathlib import Path

from . import accounting, display, progress
from .engine import Run
from .evidence import MIB, Source


def parser():
    """Define supported CLI options and defaults shared with the graphical interface."""
    p = argparse.ArgumentParser(
        description="Inspect archives and recover verified files or labeled fragments into a new directory."
    )
    p.add_argument(
        "--carve-embedded",
        action="store_true",
        help="look for bounded archive and PNG objects in suspect bytes or raw decoder outputs",
    )
    p.add_argument(
        "--donor-range",
        metavar="AT:REMOVE:FROM:COUNT",
        help="replace a byte range on a copy using --donor; requires --sha256, aggressive consent, decimal byte offsets",
    )
    p.add_argument("archive", nargs="?")
    p.add_argument(
        "--recover-fragments",
        action="store_true",
        help="export indexed member, physical-volume and decoded-trial text/code fragments",
    )
    p.add_argument(
        "--expected-inventory",
        metavar="JSON",
        help="independent original inventory.json for identifying expected names absent from the outer archive",
    )
    p.add_argument(
        "--disk-check",
        action="store_true",
        help="request read-only Windows CHKDSK status on the root archive's local fixed drive",
    )
    p.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default="auto",
        help="terminal colors (default: auto; honors NO_COLOR)",
    )
    p.add_argument(
        "--initial-member-tests",
        type=int,
        default=32,
        help="maximum individual initial tests after payload failure (default 32; 0 skips them)",
    )
    p.add_argument(
        "--verbose",
        action="store_true",
        help="also show detailed findings live before the final report",
    )
    p.add_argument("--gui", action="store_true", help="open the graphical interface")
    p.add_argument(
        "--simulate",
        action="store_true",
        help="rehearse with disposable temporary products",
    )
    p.add_argument(
        "--output", "-o", help="exact NEW output directory; default is beside the input"
    )
    p.add_argument(
        "--report",
        help="new .json for machine-readable report, otherwise human-readable text",
    )
    p.add_argument(
        "--yes", action="store_true", help="approve ordinary recovery in batch mode"
    )
    p.add_argument(
        "--non-interactive",
        action="store_true",
        help="never prompt; use --yes for a real recovery",
    )
    p.add_argument(
        "--backup",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="make/skip a verified backup before real recovery",
    )
    p.add_argument(
        "--aggressive",
        action="store_true",
        help="allow candidate guesses and trimming in batch; interactive users still confirm each method",
    )
    p.add_argument(
        "--norecurse", action="store_true", help="skip nested archive checks"
    )
    p.add_argument(
        "--sha256",
        help="trusted SHA-256 for the original archive (joined bytes for split sets)",
    )
    p.add_argument(
        "--par2",
        help="trusted matching single-target PAR2 index; stage and verify repair using optional par2cmdline",
    )
    p.add_argument("--par2-exe", default="par2", help="optional par2cmdline executable")
    p.add_argument(
        "--donor", help="single-file original copy, requires matching --sha256"
    )
    p.add_argument(
        "--windows-events",
        action="store_true",
        help="consult recent local Windows System storage events (read-only)",
    )
    p.add_argument(
        "--reread", action="store_true", help="read source twice to check stability"
    )
    p.add_argument(
        "--ask-password",
        action="store_true",
        help="prompt privately for a known password; used for nested layers too",
    )
    p.add_argument(
        "--seven-zip",
        default="7z",
        metavar="EXE",
        help="native decoder executable (default: 7z)",
    )
    p.add_argument(
        "--max-mib",
        default=4096,
        type=int,
        help="shared candidate and decoded product budget (default 4096 MiB)",
    )
    p.add_argument(
        "--scan-mib",
        default=64,
        type=int,
        help="text/raw scan limit per layer (default 64 MiB)",
    )
    p.add_argument(
        "--max-members", default=10000, type=int, help="shared member attempt budget"
    )
    p.add_argument(
        "--max-archives", default=128, type=int, help="total archive node budget"
    )
    p.add_argument(
        "--depth", default=5, type=int, help="maximum nested depth; root is zero"
    )
    p.add_argument(
        "--timeout",
        type=int,
        help="optional hard deadline in seconds per native command",
    )
    return p


def summary(doc):
    """Render the initial diagnosis, per-layer evidence, recovery totals and final verdict."""
    table = display.table
    simulated = doc["mode"] == "simulation"
    lines = [
        accounting.opening(doc["initial_diagnosis"])
        if doc.get("initial_diagnosis")
        else "Diagnosis unavailable",
        "SEVENRESCUE  |  " + doc["mode"].upper(),
    ]
    status = (
        "Quit by user"
        if doc.get("exit_code") == 130
        else "Incomplete"
        if doc.get("exit_code") == 2
        else "Issues or skipped work"
        if doc.get("exit_code")
        else "Completed"
    )
    lines.append(
        table(
            ("Run", "Result"),
            [
                ("Status", status),
                (
                    "Products",
                    "Simulated · temporary"
                    if simulated
                    else doc.get("output") or "No recovery directory",
                ),
                ("Archive layers", len(doc["archives"])),
            ],
        )
    )
    for node in doc["archives"]:
        lines.append("\nArchive: " + repr(node["archive"]))
        if node["depth"] and "diagnosis" in node:
            lines.append(accounting.opening(node["diagnosis"]))
        lines.append("RECOVERY OUTCOME" + ("  |  simulated" if simulated else ""))
        lines.append(
            table(
                ("Outcome", "Files", "Declared B", "Output B"),
                [
                    (name, v["files"], v["declared_bytes"], v["output_bytes"])
                    for name, v in node["outcomes"].items()
                ],
                numbers=(1, 2, 3),
            )
        )
        extras = node["fragment_totals"]
        if extras["runs"] or extras["raw_bytes"]:
            lines.append(
                table(
                    ("Fragment result", "Count / bytes"),
                    [
                        ("Text or code runs", extras["runs"]),
                        ("Stream exports", extras["streams"]),
                        ("JSONL bytes", extras["jsonl_bytes"]),
                        ("Raw decoded bytes", extras["raw_bytes"]),
                    ],
                    numbers=(1,),
                )
            )
        checks = []
        supporting = []
        for key, v in node.get("checks", {}).items():
            if "bytes_read" in v:
                info = f"{v['bytes_read']:,} B / {v['segments_read']:,} segments"
                if key == "repeat_read":
                    info += f" / {v['changed_segments']:,} changed"
                else:
                    info += f" / {v['zero_segments']:,} all-zero"
            else:
                info = v.get("volume", "")
                if v.get("exit_code") is not None:
                    info += f"  exit {v['exit_code']}"
            checks.append(
                (key.replace("_", " ").capitalize(), v.get("status", "unknown"), info)
            )
            for field in ("detail", "error"):
                if v.get(field):
                    supporting.append(str(v[field]))
            for part in v.get("first_changed", []):
                supporting.append(
                    f"Changed segment in volume {part['volume']} at byte {part['offset']:,} ({part['length']:,} B)."
                )
        if checks:
            lines.append(table(("Check", "Status", "Result"), checks))
        if node["members"]:
            lines.append(
                table(
                    ("Member", "Status", "Expected B", "Output B", "Output path"),
                    [
                        (
                            m["name"],
                            m["condition"],
                            m.get("expected_bytes"),
                            m["bytes"],
                            m.get("file", "—"),
                        )
                        for m in node["members"]
                    ],
                    numbers=(2, 3),
                )
            )
            supporting.extend(
                f"{m['name']!r} — {m['reason']}"
                for m in node["members"]
                if m.get("reason")
            )
        if node["products"]:
            lines.append(
                table(
                    ("Product", "File", "Bytes", "Condition"),
                    [
                        (
                            p["kind"],
                            p["file"],
                            p.get("bytes", "—"),
                            p.get("condition", "—"),
                        )
                        for p in node["products"]
                    ],
                    numbers=(2,),
                )
            )
        carved = [p for p in node["products"] if p["kind"] == "embedded object"]
        if carved:
            lines.append(
                table(
                    ("Carved product", "Source", "Coordinate space", "Offset B"),
                    [
                        (p["file"], p["origin"], p["coordinate"], p["offset"])
                        for p in carved
                    ],
                    numbers=(3,),
                )
            )
        if node.get("source_sha256"):
            supporting.append("Source SHA-256  " + node["source_sha256"])
        for p in node["products"]:
            if "sha256" in p:
                supporting.append(p["file"] + " SHA-256  " + p["sha256"])
        if node.get("final_absent"):
            lines.append(
                table(
                    ("Missing expected pathname", "Declared B"),
                    [(m["name"], m["expected_bytes"]) for m in node["final_absent"]],
                    numbers=(1,),
                )
            )
        notes = [
            *node.get("actions", []),
            *supporting,
            *node.get("findings", []),
            *node.get("repair_options", []),
        ]
        if notes:
            lines.append("Evidence and actions")
            lines.extend("  • " + n for n in dict.fromkeys(notes))
        if node["depth"]:
            lines.append("FINAL VERDICT  |  " + node["verdict"])
    decisions = doc.get("time_decisions", [])
    if decisions:
        lines.append(
            table(
                ("Operation", "Decision", "Estimate", "Elapsed"),
                [
                    (
                        d["operation"],
                        d["decision"],
                        display.duration(d["estimated_seconds"]),
                        display.duration(d["elapsed_seconds"]),
                    )
                    for d in decisions
                ],
            )
        )
    if doc["member_totals"]:
        lines.append("Member totals · all inspected layers")
        lines.append(
            table(
                ("Result", "Files", "Output B"),
                [(k, v["files"], v["bytes"]) for k, v in doc["member_totals"].items()],
                numbers=(1, 2),
            )
        )
    lines.extend(doc["actions"])
    lines.extend("ERROR: " + e for e in doc["errors"])
    verdict = (
        doc["archives"][0]["verdict"]
        if doc["archives"]
        else "No archive examined; recovery likelihood is unknown."
    )
    lines.append("FINAL VERDICT  |  " + verdict)
    return "\n".join(lines)


def execute(
    cfg, ask, show, password=None, gui=False, progress_event=None, long_choice=None
):
    """Validate options, run one inspection, and write or display its final report."""
    cfg.batch = cfg.non_interactive or (
        not gui and (not sys.stdin or not sys.stdin.isatty())
    )
    cfg.limit = cfg.max_mib * MIB
    cfg.scan_bytes = cfg.scan_mib * MIB
    cfg.password = password
    run = Run(cfg, ask, show)

    def default_choice(name, estimated, elapsed):
        """Map a simple yes-or-no callback to a three-way long-operation decision."""
        msg = display.wait_message(name, estimated, elapsed)
        if ask(msg + " Continue?", True):
            return "continue"
        return (
            "skip" if ask("Skip this operation? Choose No to quit.", True) else "quit"
        )

    monitor = progress.Monitor(
        progress_event or (lambda e: show(display.progress_text(e))),
        None if cfg.batch else long_choice or default_choice,
    )
    report = Path(cfg.report).absolute() if cfg.report else None
    status = 0
    try:
        if not cfg.archive:
            raise ValueError("Choose an archive.")
        if (
            min(
                cfg.max_mib,
                cfg.scan_mib,
                cfg.max_members,
                cfg.max_archives,
                cfg.timeout if cfg.timeout is not None else 1,
            )
            < 1
            or cfg.depth < 0
            or cfg.initial_member_tests < 0
        ):
            raise ValueError("Limits must be positive; depth can also be zero.")
        if cfg.sha256:
            cfg.sha256 = cfg.sha256.lower()
            if not re.fullmatch(r"[0-9a-f]{64}", cfg.sha256):
                raise ValueError("Expected 64 hexadecimal digits for --sha256.")
        # A filename alone cannot establish that an external donor belongs to the damaged archive.
        if cfg.donor_range:
            if (
                not cfg.donor
                or not cfg.sha256
                or not re.fullmatch(r"[0-9]{1,20}(?::[0-9]{1,20}){3}", cfg.donor_range)
            ):
                raise ValueError(
                    "--donor-range requires AT:REMOVE:FROM:COUNT, --donor and a trusted --sha256."
                )
            cfg.donor_range = tuple(map(int, cfg.donor_range.split(":")))
            if not cfg.donor_range[3]:
                raise ValueError("COUNT must be positive.")
        if cfg.donor and not cfg.sha256:
            raise ValueError("A trusted --sha256 is required to use --donor.")
        # The final exclusive create also protects against a file appearing after this preflight.
        if report and (report.exists() or not report.parent.is_dir()):
            raise ValueError("Report needs a new filename in an existing directory.")
        if cfg.output and not cfg.simulate:
            out = Path(cfg.output).resolve()
            if out.exists():
                raise ValueError(
                    "Choose a NEW output directory. Existing directories are preserved."
                )
            if report and (out == report.resolve() or out in report.resolve().parents):
                raise ValueError("Choose a report outside the new recovery directory.")
        cfg.exe = shutil.which(cfg.seven_zip)
        if not cfg.exe:
            raise ValueError(
                f"Cannot find {cfg.seven_zip!r}. Install 7-Zip and put 7z on PATH, or supply --seven-zip."
            )
        if cfg.ask_password and not gui:
            if cfg.batch:
                raise ValueError(
                    "--ask-password requires an interactive console or the GUI."
                )
            cfg.password = getpass.getpass("Known archive password: ") or None
        cfg.expected_members = accounting.manifest(cfg.expected_inventory)
        with monitor.bind():
            run.run(Source(cfg.archive))
    except progress.Quit as e:
        run.doc["actions"].append(str(e))
        status = 130
    except (OSError, ValueError, RuntimeError, KeyboardInterrupt, EOFError) as e:
        status = 2
        message = str(e) or "Interrupted."
        if isinstance(e, OSError):
            message += " Check access, disk space and I/O errors. Any already written products remain in the output directory; temporary or unfinished files are not verified."
        run.doc["errors"].append(message)
    finally:
        # Drop the session reference before rendering or serializing the final report.
        cfg.password = None
    doc = run.doc
    doc["time_decisions"] = monitor.decisions
    # A user-skipped step makes the run incomplete even if all attempted members pass.
    if not status and any(d["decision"] == "skip" for d in monitor.decisions):
        status = 1
    if not status and any(
        n.get("initial_integrity") != "passed"
        or any(
            m["condition"] in ("partial", "suspect", "unrecovered")
            for m in n["members"]
        )
        for n in doc["archives"]
    ):
        status = 1
    if not status and any(
        "differs from the trusted" in s for n in doc["archives"] for s in n["findings"]
    ):
        status = 1
    outcomes = {}
    for node in doc["archives"]:
        for member in node["members"]:
            group = outcomes.setdefault(member["condition"], {"files": 0, "bytes": 0})
            group["files"] += 1
            group["bytes"] += member["bytes"]
    doc["member_totals"] = outcomes
    for node in doc["archives"]:
        if node.get("source_error"):
            d = node.get("diagnosis")
            if d:
                d["category"] = "Source read or consistency failure"
            else:
                node["diagnosis"] = dict(
                    category="Source read or consistency failure",
                    physical_bytes=node["source_bytes"],
                    listed_files=None,
                    listed_bytes=None,
                    tested_good_files=0,
                    tested_bad_files=0,
                    tested_good_bytes=0,
                    affected_declared_bytes=0,
                    unclassified_files=None,
                    declared_end=None,
                    shortfall=None,
                    surplus=None,
                    absent_from_inventory=None,
                    missing_volumes=[],
                )
        node["outcomes"] = accounting.outcome(node)
        exports = [p for p in node["products"] if p["kind"] == "possible text"]
        node["fragment_totals"] = dict(
            runs=sum(p["runs"] for p in exports),
            streams=len(exports),
            jsonl_bytes=sum(p["bytes"] for p in exports),
            raw_bytes=sum(
                p["bytes"] for p in node["products"] if p["kind"] == "raw fragment"
            ),
        )
        node["verdict"] = accounting.verdict(node)
        if status == 130:
            node["verdict"] = "Run stopped by user. " + node["verdict"]
        elif "diagnosis" not in node and not node["members"]:
            node["verdict"] = "Inspection incomplete. Recovery likelihood is unknown."
        if node.get("diagnosis", {}).get("absent_from_inventory"):
            status = status or 1
    doc = {
        "initial_diagnosis": doc["archives"][0].get("diagnosis")
        if doc["archives"]
        else None,
        **doc,
    }
    doc["exit_code"] = status
    txt = summary(doc)
    if report:
        try:
            with report.open("x", encoding="utf-8") as f:
                f.write(
                    (
                        json.dumps(doc, ensure_ascii=True, indent=2)
                        if report.suffix.lower() == ".json"
                        else txt
                    )
                    + "\n"
                )
            show("Report saved: " + str(report))
        except OSError as e:
            txt += "\nReport could not be created: " + str(e)
            status = 2
            show(txt)
    else:
        show(txt)
    return status


def main():
    """Dispatch to the graphical interface or wire the console prompts and progress display."""
    if sys.version_info < (3, 14):
        raise SystemExit("SevenRescue requires Python 3.14 or later.")
    cfg = parser().parse_args()
    if cfg.gui or (not cfg.archive and not cfg.non_interactive):
        from .gui import launch

        launch(cfg)
        return 0

    enabled = display.color_enabled(cfg.color, sys.stdout)

    import time
    from shutil import get_terminal_size

    terminal = sys.stderr.isatty()
    last_event = [None, 0.0]

    def on_progress(event):
        """Render in-place terminal progress or throttle redirected status messages."""
        if event["status"] != "running" and not terminal:
            return
        now = time.monotonic()
        if not terminal and event["name"] == last_event[0] and now - last_event[1] < 15:
            return
        last_event[:] = [event["name"], now]
        line = display.progress_text(event)
        if terminal:
            width = max(10, get_terminal_size((90, 24)).columns - 1)
            print(
                "\r" + display.style(line[:width].ljust(width), enabled, "progress"),
                file=sys.stderr,
                end="\n" if event["status"] != "running" else "",
                flush=True,
            )
        else:
            print(line, file=sys.stderr, flush=True)

    def long_choice(name, estimate, elapsed):
        """Prompt until the console operator selects continue, skip or quit."""
        print(
            "\n"
            + display.style(
                display.wait_message(name, estimate, elapsed), enabled, "prompt"
            ),
            flush=True,
        )
        while True:
            ans = input("[C]ontinue / [S]kip operation / [Q]uit run: ").strip().lower()
            if ans in ("", "c", "continue"):
                return "continue"
            if ans in ("s", "skip"):
                return "skip"
            if ans in ("q", "quit"):
                return "quit"

    def ask(msg, default):
        """Read a yes-or-no response while preserving the specified default."""
        critical = isinstance(msg, progress.Critical)
        response = (
            input(
                display.style(
                    ("CRITICAL DECISION  |  " if critical else "")
                    + msg
                    + (" [Y/n] " if default else " [y/N] "),
                    enabled,
                    "critical" if critical else "prompt",
                )
            )
            .strip()
            .lower()
        )
        return default if not response else response in ("yes", "y")

    return execute(
        cfg,
        ask,
        lambda s: print(display.style(s, enabled), flush=True),
        progress_event=on_progress,
        long_choice=long_choice,
    )
