# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Accessible terminal and desktop formatting for recovery reports."""

import os


def role(line):
    """Choose a semantic color role from a human-readable output line."""
    if line.startswith(
        (
            "Initial analysis",
            "End directory found",
            "Git LFS pointer",
            "Header corrupt",
            "Header damage",
            "Archive integrity",
            "Archive data",
            "Archive structure",
            "Archive differs",
            "Empty source",
            "Whole file",
            "Missing archive",
            "Expected files",
            "Encrypted content",
            "Extra bytes",
            "Unsupported decoder",
            "Source read",
            "Diagnosis unavailable",
        )
    ):
        return "summary"
    if line.startswith(
        (
            "RECOVERY OUTCOME",
            "FINAL VERDICT",
            "SEVENRESCUE",
            "Outcome ",
            "Verdict ",
            "Diagnosis ",
        )
    ):
        return "summary"
    if line.startswith(
        ("Proceed", "Make a verified", "Decision", "Try ", "Recover possible")
    ):
        return "prompt"
    if line.startswith(("ERROR", "Stopped", "Missing ", "Segment mismatch")):
        return "warning"
    if line.startswith(
        (
            "Checking",
            "Archive:",
            "Repair option",
            "Segment read",
            "Report saved",
            "Finished",
        )
    ):
        return "progress"
    return "detail"


CODES = {
    "summary": "1;96",
    "table_header": "1;97;44",
    "band": "97;48;5;237",
    "critical": "1;91",
    "prompt": "1;93",
    "warning": "1;91",
    "progress": "36",
    "detail": "0",
}
TK_COLORS = {
    "summary": "#095472",
    "table_header": "#ffffff",
    "band": "#252525",
    "critical": "#ff4444",
    "prompt": "#794400",
    "warning": "#aa2222",
    "progress": "#166440",
    "detail": "#252525",
}


def color_enabled(mode, stream):
    """Resolve the requested color policy and enable Windows virtual terminal output."""
    if (
        mode == "never"
        or mode == "auto"
        and ("NO_COLOR" in os.environ or not stream.isatty())
    ):
        return False
    # Windows consoles require virtual-terminal processing for ANSI color sequences.
    if os.name == "nt" and stream.isatty():
        import ctypes
        import msvcrt

        h = ctypes.c_void_p(msvcrt.get_osfhandle(stream.fileno()))
        state = ctypes.c_ulong()
        k = ctypes.windll.kernel32
        if not k.GetConsoleMode(h, ctypes.byref(state)) or not k.SetConsoleMode(
            h, state.value | 4
        ):
            return mode == "always"
    return True


def style(msg, enabled, forced=None):
    """Apply terminal colors to a message when the selected output permits them."""
    if not enabled:
        return msg
    return "\n".join(
        f"\x1b[{CODES[forced or kind]}m{line}\x1b[0m"
        for line, kind in styled_lines(msg)
    )


def duration(seconds):
    """Format elapsed or estimated seconds in human units, preserving unknown times."""
    if seconds is None:
        return "unknown"
    seconds = max(0, round(seconds))
    minutes, sec = divmod(seconds, 60)
    return (
        f"{minutes // 60}h {minutes % 60:02d}m"
        if minutes >= 60
        else f"{minutes}m {sec:02d}s"
    )


def wait_message(name, estimate, elapsed):
    """Describe a long operation and the three choices offered to its operator."""
    return f"{name}\nEstimated total: {duration(estimate)}    Elapsed: {duration(elapsed)}\nContinue this operation, skip it, or quit and report completed work?"


def progress_text(event):
    """Show measured completion or a moving indicator with the elapsed time and ETA."""
    if event["status"] != "running":
        return f"{event['name']}  |  {event['status']}"
    frac = event["fraction"]
    if frac is None:
        pos = int(event["elapsed"] * 2) % 18
        bar = (" " * pos + "===" + " " * 18)[:20]
        pct = "working"
    else:
        blocks = min(20, int(frac * 20))
        bar = "#" * blocks + "-" * (20 - blocks)
        pct = f"{frac:5.1%}"
    est = event["estimate"]
    eta = (
        duration(est - event["elapsed"])
        if est is not None and est > event["elapsed"]
        else "unknown"
    )
    return f"[{bar}] {pct}  ETA {eta}  |  elapsed {duration(event['elapsed'])}  |  {event['name']}"


def table(headers, rows, *, numbers=(), width=None):
    """Fit result columns to display cells. Preserve complete long values on wrap."""
    import shutil
    import unicodedata

    def cells(c):
        """Estimate the terminal-cell width of one Unicode code point."""
        return (
            0
            if unicodedata.combining(c)
            else 2
            if unicodedata.east_asian_width(c) in ("F", "W")
            else 1
        )

    def length(s):
        """Measure a string in terminal cells for numeric alignment and wrapping."""
        return sum(cells(c) for c in s)

    def clean(x):
        """Convert a table value to printable text on a single logical line."""
        if x is None:
            return "unknown"
        if isinstance(x, int) and not isinstance(x, bool):
            return f"{x:,}"
        return "".join(
            " " if c.isspace() else c if c.isprintable() else "?" for c in str(x)
        )

    data = [[clean(x) for x in headers]] + [[clean(x) for x in row] for row in rows]
    widths = [max(length(row[i]) for row in data) for i in range(len(headers))]
    # Keep headers readable before distributing spare terminal cells to wider values.
    minimum = [max(5, min(12, length(h))) for h in headers]
    budget = max(
        sum(minimum),
        (width or min(118, shutil.get_terminal_size((100, 24)).columns))
        - 3 * (len(headers) - 1)
        - 2,
    )
    # Clamp huge input strings before the width-balancing loop; wrapped text still retains them.
    widths = [min(w, budget) for w in widths]
    while sum(widths) > budget:
        i = max(range(len(widths)), key=lambda i: widths[i] - minimum[i])
        widths[i] -= 1

    def wrap(s, w):
        """Split a field on cell boundaries while retaining its full display text."""
        if length(s) <= w:
            return [s]
        chunks = []
        part = ""
        used = 0
        for c in s:
            if part and used + cells(c) > w:
                chunks.append(part)
                part = ""
                used = 0
            part += c
            used += cells(c)
        chunks.append(part)
        return chunks

    result = []
    for idx, row in enumerate(data):
        parts = [wrap(s, w) for s, w in zip(row, widths)]
        for n in range(max(map(len, parts))):
            items = []
            for i, (p, w) in enumerate(zip(parts, widths)):
                value = p[n] if n < len(p) else ""
                pad = " " * (w - length(value))
                items.append(pad + value if i in numbers else value + pad)
            result.append("  " + " | ".join(items).rstrip())
        if idx == 0:
            result.append("  " + "-+-".join("-" * w for w in widths))
    return "\n".join(result)


def styled_lines(msg):
    """Associate rendered lines with heading, alternating table or ordinary text roles."""
    lines = msg.split("\n")
    shaded = False
    inside = False
    for i, line in enumerate(lines):
        if (
            i + 1 < len(lines)
            and lines[i + 1].startswith("  --")
            and "-+-" in lines[i + 1]
        ):
            kind = "table_header"
            inside = True
            shaded = False
        elif inside and line.startswith("  --") and "-+-" in line:
            kind = "progress"
        elif inside and line.startswith("  ") and " |" in line:
            kind = "band" if shaded else "detail"
            shaded = not shaded
        else:
            kind = role(line)
            inside = False
        yield line, kind
