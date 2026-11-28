"""Drive the Tk form and complete a simulated archive check with its real worker."""

import os
import shutil
import subprocess
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from tkinter import ttk
from unittest.mock import patch

from rescue.gui import launch
from rescue.interface import parser


class GuiSmoke(unittest.TestCase):
    def test_open_and_simulate(self):
        exe = (
            os.environ.get("SEVENRESCUE_7Z")
            or shutil.which("7z")
            or shutil.which("7zz")
        )
        if not exe:
            self.skipTest("Requires the native decoder")
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("Requires a desktop display")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            archive = path / "example.7z"
            (path / "a.txt").write_text("GUI sample")
            subprocess.run(
                [exe, "a", str(archive), "a.txt"],
                cwd=path,
                check=True,
                capture_output=True,
            )
            cfg = parser().parse_args([str(archive), "--simulate", "--seven-zip", exe])
            result = []
            color_tags = []

            def widgets(parent):
                for item in parent.winfo_children():
                    yield item
                    yield from widgets(item)

            def watch():
                log = next(w for w in widgets(root) if isinstance(w, tk.Text))
                content = log.get("1.0", "end")
                if "Finished (exit" in content:
                    color_tags.extend(log.tag_names("1.0"))
                    result.append(content)
                    root.destroy()
                else:
                    root.after(50, watch)

            def click():
                next(
                    w
                    for w in widgets(root)
                    if isinstance(w, ttk.Button)
                    and w.cget("text") == "Diagnose archive"
                ).invoke()
                watch()

            root.after(100, click)
            root.after(15000, root.destroy)
            with patch("rescue.gui.tk.Tk", return_value=root):
                launch(cfg)
            self.assertTrue(result, "GUI did not complete a rehearsal before timeout")
            self.assertIn("summary", color_tags)
            self.assertIn("CRC verified", result[0])
            self.assertIn("Finished (exit 0)", result[0])
            self.assertFalse((path / "example.7z.recovery").exists())

    def test_long_wait_buttons_and_critical_dialog(self):
        from rescue.progress import Critical

        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("Requires a desktop display")
        decisions, observed = [], []

        def worker(cfg, ask, show, password, *, gui, progress_event, long_choice):
            progress_event(
                dict(
                    name="Test member",
                    elapsed=10,
                    estimate=400,
                    fraction=0.025,
                    status="running",
                )
            )
            decisions.append(long_choice("Test member", 400, 10))
            decisions.append(ask(Critical("Create candidate?"), False))
            return 0

        def widgets(parent):
            for item in parent.winfo_children():
                yield item
                yield from widgets(item)

        def watch():
            children = list(widgets(root))
            dialog = next((w for w in children if isinstance(w, tk.Toplevel)), None)
            if dialog and dialog.winfo_viewable():
                if dialog.title() == "Long operation":
                    buttons = {
                        b.cget("text"): b
                        for b in widgets(dialog)
                        if isinstance(b, ttk.Button)
                    }
                    meter = next(w for w in children if isinstance(w, ttk.Progressbar))
                    observed.append((sorted(buttons), float(meter["value"])))
                    buttons["Skip operation"].invoke()
                elif dialog.title() == "Critical recovery decision":
                    label = next(w for w in widgets(dialog) if isinstance(w, tk.Label))
                    observed.append(label.cget("fg"))
                    next(
                        b
                        for b in widgets(dialog)
                        if isinstance(b, ttk.Button) and b.cget("text") == "No"
                    ).invoke()
            log = next(w for w in children if isinstance(w, tk.Text))
            if "Finished (exit" in log.get("1.0", "end"):
                root.destroy()
                return
            root.after(15, watch)

        def click():
            next(
                b
                for b in widgets(root)
                if isinstance(b, ttk.Button) and b.cget("text") == "Diagnose archive"
            ).invoke()
            watch()

        root.after(50, click)
        root.after(5000, root.destroy)
        cfg = parser().parse_args(["example.7z"])
        with (
            patch("rescue.gui.tk.Tk", return_value=root),
            patch("rescue.gui.execute", worker),
        ):
            launch(cfg)
        self.assertEqual(decisions, ["skip", False])
        self.assertEqual(
            observed, [(["Continue", "Quit run", "Skip operation"], 2.5), "#ff4444"]
        )
