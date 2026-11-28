# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Graphical archive selection, recovery decisions and report display."""

import queue
import threading
import tkinter as tk
from copy import copy
from tkinter import filedialog, messagebox, simpledialog, ttk
from tkinter.scrolledtext import ScrolledText

from .display import TK_COLORS, progress_text, styled_lines, wait_message
from .help_view import show_help
from .interface import execute
from .progress import Critical


def launch(defaults):
    """Start the desktop interface and keep all Tk widget updates on its main thread."""
    root = tk.Tk()
    root.title("SevenRescue • Archive diagnosis and recovery")
    root.geometry("980x690")
    body = ttk.Frame(root, padding=14)
    body.pack(fill="both", expand=True)
    body.columnconfigure(1, weight=1)
    values = {}

    def field(row, title, key, picker):
        """Create a labeled path entry and a browse button sharing the same variable."""
        v = tk.StringVar(value=getattr(defaults, key) or "")
        values[key] = v
        ttk.Label(body, text=title).grid(
            row=row, column=0, sticky="w", padx=(0, 10), pady=4
        )
        ttk.Entry(body, textvariable=v).grid(row=row, column=1, sticky="ew")

        def choose():
            """Transfer a successful picker selection into the corresponding entry."""
            selected = picker()
            if selected:
                v.set(selected)

        ttk.Button(body, text="Browse...", command=choose).grid(
            row=row, column=2, padx=(6, 0)
        )

    field(0, "Archive", "archive", filedialog.askopenfilename)
    field(
        1,
        "New output folder",
        "output",
        lambda: filedialog.asksaveasfilename(
            title="Choose a NEW recovery folder name", confirmoverwrite=False
        ),
    )
    field(
        2,
        "Optional report",
        "report",
        lambda: filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text report", "*.txt"), ("JSON report", "*.json")],
        ),
    )
    opts = ttk.Frame(body)
    opts.grid(row=3, columnspan=3, sticky="w", pady=6)
    for key, title in [
        ("simulate", "Simulate"),
        ("norecurse", "Skip nested archives"),
        ("ask_password", "Use a password"),
        ("reread", "Check read stability"),
        ("recover_fragments", "Export fragments"),
        ("non_interactive", "Non-interactive"),
        ("yes", "Approve batch recovery"),
        ("carve_embedded", "Carve embedded files"),
    ]:
        v = tk.BooleanVar(value=getattr(defaults, key))
        values[key] = v
        index = len(values) - 4
        ttk.Checkbutton(opts, text=title, variable=v).grid(
            row=index // 4, column=index % 4, sticky="w", padx=(0, 12)
        )
    log = ScrolledText(body, wrap="word", height=12)
    log.configure(font="TkFixedFont")
    for tag, color in TK_COLORS.items():
        log.tag_configure(tag, foreground=color)
    log.tag_configure("table_header", background="#29475a")
    log.tag_configure("band", background="#edf3f6")
    log.tag_configure("critical", background="#260608")
    meter = ttk.Frame(body)
    meter.grid(row=5, columnspan=3, sticky="ew")
    meter.columnconfigure(0, weight=1)
    meter_label = ttk.Label(meter)
    meter_label.grid(row=0, column=0, sticky="w")
    bar = ttk.Progressbar(meter, maximum=100)
    bar.grid(row=1, column=0, sticky="ew")
    meter.grid_remove()
    log.grid(row=6, columnspan=3, sticky="nsew", pady=(10, 0))
    body.rowconfigure(6, weight=1)
    # Only the main thread may touch Tk widgets. The worker sends data and waits on reply queues.
    events = queue.Queue()
    running = False

    def ask(msg, default):
        """Send a recovery decision to the GUI thread and wait for its answer."""
        reply = queue.Queue(1)
        events.put(("ask", (msg, default, reply)))
        return reply.get()

    def show(msg):
        """Queue a log message from the worker without directly touching Tk."""
        events.put(("log", msg))

    def start():
        """Collect the current controls, obtain any password and start a background run."""
        nonlocal running
        cfg = copy(defaults)
        for k, v in values.items():
            setattr(cfg, k, v.get())
        if not cfg.archive:
            messagebox.showinfo("SevenRescue", "Choose an archive first.")
            return
        pwd = None
        if cfg.ask_password and cfg.non_interactive:
            messagebox.showinfo(
                "Password input", "Clear Non-interactive to supply a password."
            )
            return
        if cfg.ask_password:
            pwd = simpledialog.askstring(
                "Archive password",
                "Known password (passed to the local 7z process):",
                show="*",
                parent=root,
            )
            if pwd is None:
                return
            pwd = pwd or None
        running = True
        # One active worker owns the current form and its destination choices.
        button.state(["disabled"])
        log.delete("1.0", "end")

        def work():
            """Execute one configured recovery and notify the GUI at completion."""
            try:
                code = execute(
                    cfg,
                    ask,
                    show,
                    pwd,
                    gui=True,
                    progress_event=lambda e: events.put(("progress", e)),
                    long_choice=long_choice,
                )
                show(f"Finished (exit {code}).")
            except Exception as e:
                show("Stopped: " + str(e))
            finally:
                events.put(("done", None))

        threading.Thread(target=work, daemon=True).start()

    def long_choice(name, estimate, elapsed):
        """Wait for the operator's continue, skip or quit selection."""
        reply = queue.Queue(1)
        events.put(("long", (wait_message(name, estimate, elapsed), reply)))
        return reply.get()

    def dialog(title, msg, options, default, critical=False):
        """Display a modal choice and return its selected action token."""
        win = tk.Toplevel(root)
        win.withdraw()
        win.title(title)
        win.transient(root)
        selected = tk.StringVar(value=default)

        def choose(value):
            """Commit the selected value before destroying the modal window."""
            selected.set(value)
            win.destroy()

        text = tk.Label(
            win, text=msg, wraplength=490, justify="left", anchor="w", padx=16, pady=14
        )
        if critical:
            text.configure(
                fg="#ff4444", bg="#220407", font=("TkDefaultFont", 11, "bold")
            )
        text.pack(fill="x")
        buttons = ttk.Frame(win, padding=10)
        buttons.pack()
        for label, value in options:
            b = ttk.Button(buttons, text=label, command=lambda v=value: choose(v))
            b.pack(side="left", padx=5)
            if value == default:
                b.focus_set()
        win.protocol("WM_DELETE_WINDOW", lambda: choose(default))
        win.bind("<Escape>", lambda _: choose(default))
        win.deiconify()
        # Keep modal choices associated with the operator decision currently blocking the worker.
        win.grab_set()
        root.wait_window(win)
        return selected.get()

    def tick():
        """Drain worker messages in batches so the interface remains responsive."""
        nonlocal running
        for _ in range(150):
            try:
                kind, data = events.get_nowait()
            except queue.Empty:
                break
            if kind == "ask":
                msg, default, reply = data
                critical = isinstance(msg, Critical)
                log.insert(
                    "end",
                    ("CRITICAL DECISION  |  " if critical else "Decision  |  ")
                    + msg
                    + "\n",
                    "critical" if critical else "prompt",
                )
                if critical:
                    reply.put(
                        dialog(
                            "Critical recovery decision",
                            msg,
                            [("Yes", "yes"), ("No", "no")],
                            "yes" if default else "no",
                            True,
                        )
                        == "yes"
                    )
                else:
                    reply.put(
                        messagebox.askyesno(
                            "Recovery decision",
                            msg,
                            parent=root,
                            default="yes" if default else "no",
                        )
                    )
            elif kind == "long":
                msg, reply = data
                reply.put(
                    dialog(
                        "Long operation",
                        msg,
                        [
                            ("Continue", "continue"),
                            ("Skip operation", "skip"),
                            ("Quit run", "quit"),
                        ],
                        "continue",
                    )
                )
            elif kind == "progress":
                if data["status"] == "running":
                    meter.grid()
                    meter_label.config(text=progress_text(data).split("] ", 1)[-1])
                    if data["fraction"] is None:
                        if str(bar["mode"]) != "indeterminate":
                            bar.config(mode="indeterminate")
                            bar.start(80)
                    else:
                        bar.stop()
                        bar.config(mode="determinate", value=100 * data["fraction"])
                else:
                    bar.stop()
                    bar.config(mode="determinate", value=0)
                    meter.grid_remove()
            elif kind == "log":
                for line, tag in styled_lines(data):
                    log.insert("end", line + "\n", tag)
                log.see("end")
            else:
                running = False
                button.state(["!disabled"])
        root.after(50, tick)

    def close():
        """Close an idle application or explain how to finish an active run."""
        if running:
            messagebox.showinfo(
                "SevenRescue",
                "A recovery is running. Answer any decision prompts and wait for the final report before closing.",
            )
        else:
            root.destroy()

    button = ttk.Button(body, text="Diagnose archive", command=start)
    button.grid(row=4, columnspan=3, sticky="w")
    ttk.Button(body, text="Help (F1)", command=lambda: show_help(root)).grid(
        row=4, column=2, sticky="e"
    )
    root.bind("<F1>", lambda _: show_help(root))
    root.protocol("WM_DELETE_WINDOW", close)
    root.after(50, tick)
    root.mainloop()
