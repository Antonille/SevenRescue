# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Cooperative, per-run monitoring. Duration thresholds use active monotonic time."""

import hashlib
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

CURRENT = ContextVar("sevenrescue_monitor", default=None)
MIB = 1 << 20
RATES = {
    "read": 64 * MIB,
    "copy": 48 * MIB,
    "decode": 12 * MIB,
    "carve": 4 * MIB,
    "parity": 8 * MIB,
    "members": 25,
}


class Skip(Exception):
    """Carry the exact operation the operator chose to omit."""

    def __init__(self, task):
        """Retain the selected task so surrounding stages can distinguish a nested skip."""
        self.task = task
        super().__init__(task.name)


class Quit(Exception):
    """Signal a request to stop the run while retaining completed product records."""

    pass


class Critical(str):
    """A consequential write/repair decision, styled explicitly by the UI."""


@dataclass(eq=False)
class Task:
    """Hold measurement and decision state for one active operation."""

    name: str
    total: int | None
    family: str
    start: float
    done: int = 0
    asked: bool = False
    shown: bool = False


class Monitor:
    """Coordinate estimates, progress output and timed decisions for one run."""

    def __init__(self, display, choose=None, clock=time.monotonic):
        """Set callbacks, rate estimates and an injectable monotonic clock."""
        self.display = display
        self.choose = choose
        self.clock = clock
        self.stack = []
        # Learn throughput per run so a slow network source cannot bias unrelated future jobs.
        self.rates = RATES.copy()
        self.last = -1e30
        self.visible = None
        self.decisions = []

    @contextmanager
    def bind(self):
        """Set this monitor for the current context and restore the previous binding on exit."""
        # Keep concurrent workers isolated without threading a monitor argument through each codec.
        token = CURRENT.set(self)
        try:
            yield self
        finally:
            CURRENT.reset(token)

    @contextmanager
    def paused(self):
        """Exclude operator decision time from all currently active estimates."""
        t = self.clock()
        try:
            yield
        finally:
            # Do not report human decision time as disk or decoder throughput.
            delay = self.clock() - t
            for task in self.stack:
                task.start += delay

    def estimate(self, task, elapsed):
        """Predict total duration from observed throughput or the initial family rate."""
        estimate = None if task.total is None else task.total / self.rates[task.family]
        if task.total and 0 < task.done <= task.total and elapsed >= 2:
            estimate = elapsed * task.total / task.done
        return estimate

    def tick(self, done=None, force=False):
        """Update active work and offer eligible long-operation decisions."""
        if not self.stack:
            return
        if done is not None:
            self.stack[-1].done = done
        now = self.clock()
        if not force and now - self.last < 0.25:
            return
        self.last = now
        visible = None
        for t in reversed(self.stack):
            elapsed = max(0, now - t.start)
            estimate = self.estimate(t, elapsed)
            duration = max(elapsed, estimate or 0)
            if duration > 60 or t.shown:
                if visible is None:
                    visible = t
                    fraction = min(1, t.done / t.total) if t.total and t.done else None
                    event = dict(
                        name=t.name,
                        elapsed=elapsed,
                        estimate=estimate,
                        fraction=fraction,
                        done=t.done,
                        total=t.total,
                        family=t.family,
                        status="running",
                    )
                    self.display(event)
                    t.shown = True
                    self.visible = t
            if duration > 300 and self.choose and (not t.total or t.done < t.total):
                if t.asked:
                    break
                t.asked = True
                with self.paused():
                    action = self.choose(t.name, estimate, elapsed)
                # Treat an unrecognized UI result as an interruption rather than authorizing more work.
                if action not in ("continue", "skip", "quit"):
                    action = "quit"
                self.decisions.append(
                    dict(
                        operation=t.name,
                        decision=action,
                        estimated_seconds=estimate,
                        elapsed_seconds=round(elapsed, 2),
                    )
                )
                if action == "skip":
                    raise Skip(t)
                if action == "quit":
                    raise Quit(f"Quit during {t.name}.")
                # Do not immediately show another decision for an enclosing stage.
                break

    @contextmanager
    def task(self, name, total, family):
        """Push a monitored operation and publish its terminal status on exit."""
        t = Task(name, total, family, self.clock())
        self.stack.append(t)
        state = "interrupted"
        try:
            self.tick(force=True)
            yield t
            state = "finished"
            elapsed = self.clock() - t.start
            if total and t.done >= total and elapsed >= 1:
                self.rates[family] = total / elapsed
        except Skip:
            state = "skipped"
            raise
        finally:
            self.stack.pop()
            if self.visible is t:
                self.display(dict(name=name, status=state))
                self.visible = None


@contextmanager
def operation(name, total=None, family="read"):
    """Create an optional monitored scope that also works without a bound monitor."""
    monitor = CURRENT.get()
    if monitor is None:
        yield None
    else:
        with monitor.task(name, total, family) as task:
            yield task


def tick(done=None):
    """Report an absolute completed-unit count to the current operation."""
    monitor = CURRENT.get()
    if monitor:
        monitor.tick(done)


def step(name, total, family, fn, *args, **kwargs):
    """Invoke a callable inside a named and sized operation."""
    with operation(name, total, family):
        return fn(*args, **kwargs)


def copy_stream(source, dest):
    """Copy buffered chunks while reporting absolute bytes completed."""
    count = 0
    while chunk := source.read(MIB):
        dest.write(chunk)
        count += len(chunk)
        tick(count)


def digest(path, algorithm="sha256"):
    """Stream a file through the chosen hash algorithm and return the hash object."""
    h = hashlib.new(algorithm)
    count = 0
    with (
        operation("Hash " + Path(path).name, Path(path).stat().st_size),
        Path(path).open("rb") as f,
    ):
        while chunk := f.read(MIB):
            h.update(chunk)
            count += len(chunk)
            tick(count)
    return h


def advance_source(chunks):
    """Report cumulative input bytes after the consumer processes each chunk."""
    count = 0
    for chunk in chunks:
        yield chunk
        count += len(chunk)
        tick(count)


def checkpoint():
    """Heartbeat for work whose absolute completion is unknown."""
    tick()


def local_skip(exc):
    """Determine whether the selected operation has already left the monitor stack."""
    monitor = CURRENT.get()
    return monitor is None or exc.task not in monitor.stack


@contextmanager
def discard_on_cancel(path):
    """Use only for a fresh path owned by the active recovery directory."""
    try:
        yield
    except (Skip, Quit, KeyboardInterrupt):
        path.unlink(missing_ok=True)
        raise
