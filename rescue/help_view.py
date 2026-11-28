# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Offline help shared by portable and installed copies of SevenRescue."""

import os
import subprocess
import sys
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText

TOPICS = {
    "First recovery": """Keep the original archive and its split volumes together. If the drive is unreliable, work from a known stable copy on another drive.

1. Browse to the archive or drag it onto the installed SevenRescue desktop shortcut.
2. Select Simulate, then Diagnose archive. Read the suspected category, the number of listed files and the final verdict. This rehearsal uses temporary disk space.
3. To keep files, clear Simulate. Choose a new output folder. Click Diagnose archive and review the forecast before agreeing.
4. Accept the verified backup if you need another copy of the input. A backup of a damaged archive preserves those damaged bytes.
5. Look for CRC verified members first. Inspect suspect files separately. Compare important results with independently recorded hashes.""",
    "Controls and waiting": """Archive selects the input. New output folder must name a directory that does not yet exist. Optional report must name a new file outside that directory. Use .json for structured results.

Skip nested archives limits inspection to the outer layer. Check read stability compares two reads. Use a password prompts for a known password. Export fragments saves indexed text and code candidates. Carve embedded files searches for archived streams and PNG objects whose original names may be lost.

Non-interactive suppresses questions. Approve batch recovery authorizes ordinary live output in that mode. Configure backup or aggressive batch options on the command line.

Long operations show progress above one minute. Above five minutes, Continue, Skip operation and Quit run are available interactively. Skipping a required check can stop recovery for the current archive. Quit preserves completed live products and reports unfinished work.""",
    "Read the results": """Listed means a name survived in the archive directory. Declared bytes measure the original uncompressed size recorded there. Output bytes measure what the decoder actually emitted.

CRC verified means size and the stored checksum agree. Decoder complete means the decoder finished without an individual CRC confirmation. Partial or suspect bytes can include plausible but incorrect content. Missing packed content requires evidence of absent stream bytes. Unknown means the available evidence cannot establish a value.

An opening error can also arise from missing volumes, an unavailable password or an unsupported method. Read the final verdict and the underlying check results before choosing another attempt.""",
    "Embedded files": """Choose Carve embedded files to look for recognizable objects in suspect bytes. Each saved candidate records a source and offset. A decoded stream and a physical volume use different coordinates. The first 8 MiB per layer is shared across eligible inputs. Leave nested checking enabled to test candidate archives and recover their contents.

A displaced directory may still reveal filenames. The actual loss could be elsewhere in the payload. A specialist who has independent replacement bytes and a known whole-archive SHA-256 can use --donor-range on the command line. See the PDF guide for an example.""",
    "Fragments and risk": """Open fragment-index.json to find JSON Lines exports. A named member's offset is relative to decoded bytes. A physical-volume offset refers to the archive part. A code-like match is a text hint and can be coincidental.

Aggressive repairs create separate candidates. Trimming can discard a real trailer. Placeholder bytes and raw LZMA1 guesses or borrowed LZMA2 properties can yield incorrect data. Only a trusted original hash establishes byte-for-byte archive identity.

You assume all risk of using SevenRescue and its output. There is no warranty, to the extent permitted by law. Recovered files and reports can contain sensitive information. Review before sharing.""",
}


def open_guide(parent):
    """Open the bundled PDF in the system viewer and explain viewer errors locally."""
    guide = (
        Path(__file__).resolve().parent.parent / "docs" / "SevenRescue-User-Guide.pdf"
    )
    if not guide.is_file():
        messagebox.showerror(
            "User guide missing",
            "Extract or reinstall the complete package, including the docs folder.",
            parent=parent,
        )
        return
    try:
        # Use a fixed local path and pass it as one argument, even when it has spaces.
        if os.name == "nt":
            os.startfile(guide)
        else:
            subprocess.Popen(
                ["open" if sys.platform == "darwin" else "xdg-open", str(guide)]
            )
    except OSError as exc:
        messagebox.showerror(
            "PDF viewer unavailable",
            f"Open the guide manually:\n{guide}\n\n{exc}",
            parent=parent,
        )


def show_help(parent):
    """Open one modeless, keyboard-accessible help window per application."""
    existing = parent.children.get("help_window")
    if existing is not None:
        existing.lift()
        existing.focus_set()
        return existing
    win = tk.Toplevel(parent, name="help_window")
    win.title("SevenRescue Help")
    win.geometry("760x525")
    win.columnconfigure(0, weight=1)
    win.rowconfigure(0, weight=1)
    tabs = ttk.Notebook(win)
    tabs.grid(row=0, column=0, sticky="nsew", padx=12, pady=12)
    for title, content in TOPICS.items():
        page = ttk.Frame(tabs)
        tabs.add(page, text=title)
        text = ScrolledText(page, wrap="word", padx=12, pady=10, font="TkTextFont")
        text.pack(fill="both", expand=True)
        text.insert("1.0", content)
        # Retain selectable text for copying a filename or command.
        text.configure(state="disabled")
    actions = ttk.Frame(win)
    actions.grid(row=1, column=0, sticky="e", padx=12, pady=(0, 12))
    ttk.Button(
        actions, text="Open PDF user guide", command=lambda: open_guide(win)
    ).pack(side="left", padx=5)
    ttk.Button(actions, text="Close", command=win.destroy).pack(side="left", padx=5)
    win.bind("<Escape>", lambda _: win.destroy())
    tabs.focus_set()
    return win
