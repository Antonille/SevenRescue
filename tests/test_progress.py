"""Threshold, cancellation and user-interface regressions using short real jobs."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rescue import display, progress
from rescue.interface import execute, parser
from rescue.native import invoke


class Timing(unittest.TestCase):
    def setUp(self):
        self.time = 0.0
        self.events = []
        self.choices = []

        def choose(*args):
            self.choices.append(args)
            return "continue"

        self.monitor = progress.Monitor(
            self.events.append, choose, clock=lambda: self.time
        )
        self.monitor.rates["read"] = 1

    def test_exact_thresholds(self):
        with self.monitor.bind():
            for seconds in (60, 61, 300, 301):
                self.events.clear()
                self.choices.clear()
                with progress.operation("read", seconds):
                    pass
                self.assertEqual(bool(self.events), seconds > 60)
                self.assertEqual(bool(self.choices), seconds > 300)

    def test_slow_observed_read_and_pause(self):
        with self.monitor.bind(), progress.operation("mixed read", 50):
            with self.monitor.paused():
                self.time += 1000
            self.time += 10
            progress.tick(1)
            self.assertEqual(self.events[-1]["fraction"], 0.02)
            self.assertEqual(self.choices, [("mixed read", 500.0, 10.0)])
            self.time += 1
            progress.tick(2)
            self.assertEqual(len(self.choices), 1)

    def test_long_enclosing_operation_with_medium_length_child(self):
        with self.monitor.bind(), progress.operation("Inspect archive"):
            self.time = 301
            with progress.operation("Read one member", 70):
                self.assertEqual(self.choices, [("Inspect archive", None, 301)])
                self.assertEqual(self.events[-1]["name"], "Read one member")

    def test_unknown_duration_fallback(self):
        with self.monitor.bind(), progress.operation("disk status"):
            self.time = 61
            progress.tick()
            self.assertIsNone(self.events[-1]["fraction"])
            self.time = 301
            progress.tick()
            self.assertEqual(self.choices[0], ("disk status", None, 301))

    def test_live_native_skip_and_quit(self):
        with tempfile.TemporaryDirectory() as tmp:
            for action in ("skip", "quit"):
                marker = Path(tmp) / action
                script = "from pathlib import Path;import sys,time;Path(sys.argv[1]).touch();time.sleep(20)"
                m = progress.Monitor(
                    lambda _: None,
                    lambda *_: action,
                    clock=lambda: 301.0 if marker.exists() else 0.0,
                )
                start = time.monotonic()
                with m.bind():
                    cfg = SimpleNamespace(exe=sys.executable, timeout=None)
                    if action == "skip":
                        self.assertIn(
                            "skipped", invoke(cfg, ["-c", script, str(marker)]).stopped
                        )
                    else:
                        with self.assertRaises(progress.Quit):
                            invoke(cfg, ["-c", script, str(marker)])
                self.assertEqual(m.decisions[0]["decision"], action)
                self.assertLess(time.monotonic() - start, 5)

    def test_table_wrap_and_shading(self):
        long = "abc測定" * 18
        table = display.table(
            ("Member", "Output B"),
            [(long, 123456), ("short", 1)],
            numbers=(1,),
            width=34,
        )
        import unicodedata

        self.assertTrue(
            all(
                sum(
                    2 if unicodedata.east_asian_width(c) in ("F", "W") else 1
                    for c in line
                )
                <= 34
                for line in table.splitlines()
            )
        )
        self.assertIn("123,456", table)
        styled = display.style(table, True)
        self.assertIn(display.CODES["table_header"] + "m", styled)
        self.assertIn(display.CODES["band"] + "m", styled)
        self.assertNotIn("\x1b", display.style(table, False))
        self.assertIn(
            "\x1b[1;91m", display.style("CRITICAL DECISION", True, "critical")
        )


BIN = os.environ.get("SEVENRESCUE_7Z") or shutil.which("7z") or shutil.which("7zz")


@unittest.skipUnless(BIN, "7z required")
class LongRun(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        (self.path / "a.txt").write_bytes(b"A" * 1024)
        self.archive = self.path / "example.7z"
        subprocess.run(
            [BIN, "a", str(self.archive), "a.txt"],
            cwd=self.path,
            check=True,
            capture_output=True,
        )
        self.original = self.archive.read_bytes()

    def run_case(self, args, rates, action):
        report = self.path / "log.json"
        dest = self.path / "out"
        cfg = parser().parse_args(
            [
                str(self.archive),
                "--report",
                str(report),
                "--output",
                str(dest),
                "--seven-zip",
                BIN,
                *args,
            ]
        )
        prompts = []
        events = []
        waits = []

        def wait(name, eta, elapsed):
            waits.append(name)
            return action(name)

        def yes(msg, default):
            prompts.append(msg)
            return True

        with patch.dict(progress.RATES, rates):
            code = execute(
                cfg,
                yes,
                lambda _: None,
                gui=True,
                progress_event=events.append,
                long_choice=wait,
            )
        self.assertEqual(self.archive.read_bytes(), self.original)
        return code, json.loads(report.read_text()), dest, prompts, events, waits

    def test_skip_integrity_then_recover(self):
        code, d, dest, _, _, waits = self.run_case(
            ["--no-backup"],
            {"decode": 1},
            lambda name: "skip" if name.startswith("Integrity test") else "continue",
        )
        self.assertIn(
            "CRC verified", [m["condition"] for m in d["archives"][0]["members"]]
        )
        self.assertEqual(code, 1)
        self.assertTrue(any(w.startswith("Integrity test") for w in waits))
        self.assertTrue((dest / "files").exists())

    def test_quit_preserves_completed_products_and_report(self):
        code, d, dest, _, _, _ = self.run_case(
            ["--no-backup", "--recover-fragments"], {"carve": 1}, lambda _: "quit"
        )
        self.assertEqual(code, 130)
        self.assertEqual(d["time_decisions"][-1]["decision"], "quit")
        self.assertTrue((dest / "inventory.json").exists())
        self.assertTrue((dest / "files/000001_a.txt").exists())
        self.assertFalse(list(dest.glob("text-*.jsonl")))

    def test_gui_batch_mode_never_prompts(self):
        code, d, dest, prompts, events, waits = self.run_case(
            ["--non-interactive", "--yes"],
            {"decode": 1},
            lambda _: self.fail("unexpected timing prompt"),
        )
        self.assertEqual(code, 0)
        self.assertTrue(events)
        self.assertEqual((prompts, waits), ([], []))

    def test_required_check_skip(self):
        code, d, dest, _, _, _ = self.run_case([], {"read": 0.1}, lambda _: "skip")
        self.assertEqual(code, 1)
        self.assertFalse(dest.exists())
        self.assertEqual(d["archives"][0]["checks"]["source_read"]["status"], "skipped")

    def test_backup_choice_tagged_critical(self):
        code, d, _, prompts, _, _ = self.run_case([], {}, lambda _: "continue")
        self.assertTrue(
            any(isinstance(p, progress.Critical) and "backup" in p for p in prompts)
        )
