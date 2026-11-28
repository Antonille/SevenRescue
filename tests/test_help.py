"""Check the offline GUI help and the installed guide location."""

import tkinter as tk
import unittest
from pathlib import Path
from tkinter import ttk
from unittest.mock import patch

from rescue import help_view


class HelpTests(unittest.TestCase):
    def test_bundled_guide_and_installer(self):
        """Both portable and installed layouts must resolve the same PDF path."""
        root = Path(help_view.__file__).resolve().parent.parent
        self.assertTrue(
            (root / "docs/SevenRescue-User-Guide.pdf").read_bytes().startswith(b"%PDF-")
        )
        self.assertIn("'docs'", (root / "Install.ps1").read_text())

    def test_help_and_viewer(self):
        """Reuse one modeless window and send the bundled guide to the local viewer."""
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("Requires a display")
        self.addCleanup(root.destroy)
        win = help_view.show_help(root)
        self.assertIs(help_view.show_help(root), win)
        tabs = next(w for w in win.winfo_children() if isinstance(w, ttk.Notebook))
        self.assertEqual(len(tabs.tabs()), 5)
        self.assertIn("Embedded files", [tabs.tab(t, "text") for t in tabs.tabs()])
        if help_view.os.name == "nt":
            with patch.object(help_view.os, "startfile") as viewer:
                help_view.open_guide(win)
            path = viewer.call_args.args[0]
        else:
            with patch.object(help_view.subprocess, "Popen") as viewer:
                help_view.open_guide(win)
            path = viewer.call_args.args[0][1]
        self.assertEqual(Path(path).name, "SevenRescue-User-Guide.pdf")
