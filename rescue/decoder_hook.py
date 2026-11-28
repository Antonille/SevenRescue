# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Prompt-only raw compression recovery. Providers propose bounded trials on copies."""

import lzma
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from . import progress
from .evidence import MIB


@dataclass(frozen=True)
class Trial:
    """Describe a bounded raw decoding hypothesis with its source and donor offsets."""

    start: int
    property_byte: int | None
    donor: int | None
    description: str


def property_ok(value):
    """Check whether the encoded LZMA literal-context properties are supported."""
    return value < 225 and (value % 9) + (value // 9 % 5) <= 4


def reset_header(data, i):
    """Return the predicted end of an LZMA2 reset chunk or None for invalid input."""
    if i + 6 > len(data) or data[i] < 0xE0:
        return None
    return i + 6 + int.from_bytes(data[i + 3 : i + 5], "big") + 1


def neighbor_trials(data):
    # Start at a dictionary reset. A later candidate needs a plausible following frame.
    """Yield bounded restart and property substitutions using nearby frame evidence."""
    # Bound the candidate list before proposing edits to avoid a combinatorial search.
    headers = []
    for i, control in enumerate(data):
        if control < 0xE0:
            continue
        end = reset_header(data, i)
        if end is None:
            continue
        if i == 0 or (
            end <= len(data)
            and (end == len(data) or data[end] in (0, 1, 2) or data[end] >= 128)
        ):
            headers.append(i)
            if len(headers) >= 128:
                break
    # A same-stream neighbor is strongest when its frame boundary leads directly to
    # the damaged reset, or the damaged frame leads to the donor reset.
    for i in headers:
        end = reset_header(data, i)
        if property_ok(data[i + 5]):
            yield Trial(
                i,
                None,
                None,
                "Resume at an LZMA2 dictionary reset using its surviving properties.",
            )
        else:
            for j in headers:
                if (end == j or reset_header(data, j) == i) and property_ok(
                    data[j + 5]
                ):
                    yield Trial(
                        i,
                        data[j + 5],
                        j,
                        "Borrow the property byte from an adjacent LZMA2 reset frame.",
                    )
                    break
    if data and data[0] == 1 and len(data) >= 3:
        yield Trial(
            0, None, None, "Resume at an LZMA2 uncompressed dictionary-reset frame."
        )


def classic_trials(data):
    """Suggest classic raw LZMA only at the packed start with its range-coder prefix."""
    if len(data) >= 5 and data[0] == 0 and data[1] < 128:
        yield Trial(
            0,
            None,
            None,
            "LZMA1 at packed start; assumes lc=3, lp=0, pb=2 and a 32 MiB dictionary window.",
        )


def decode_classic(data, trial, dest, cap):
    """Try one common LZMA1 configuration; successful output remains hypothetical."""
    return _decode(
        data,
        trial,
        dest,
        cap,
        {"id": lzma.FILTER_LZMA1, "dict_size": 32 * MIB, "lc": 3, "lp": 0, "pb": 2},
    )


def decode(data, trial, dest, cap):
    # LZMA2 frames do not store the outer dictionary size. A bounded window can
    # decode a reset whose subsequent back-references fit. Lost history is unknowable.
    """Attempt one raw LZMA2 hypothesis and write at most cap bytes to a new file."""
    return _decode(
        data, trial, dest, cap, {"id": lzma.FILTER_LZMA2, "dict_size": 32 * MIB}
    )


def _decode(data, trial, dest, cap, settings):
    """Drain bounded decoder output, retaining any successfully emitted prefix."""
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[settings])
    total = 0
    with dest.open("xb") as out:
        try:
            for i in range(trial.start, len(data), 512):
                progress.tick(i - trial.start)
                buf = data[i : i + 512]
                if i == trial.start and trial.property_byte is not None:
                    buf = buf[:5] + bytes([trial.property_byte]) + buf[6:]
                while True:
                    piece = dec.decompress(buf, max_length=min(65536, cap - total))
                    out.write(piece)
                    total += len(piece)
                    if dec.eof:
                        return total, "decoder end marker"
                    if total >= cap:
                        return total, "decoded-byte limit"
                    if dec.needs_input:
                        break
                    buf = b""
        except lzma.LZMAError:
            return total, "invalid compressed frame"
    return total, "input or scan limit"


@dataclass(frozen=True)
class Provider:
    """Pair a trial generator with its decoder for the prompt-only recovery hook."""

    name: str
    propose: Callable[[bytes], Iterable[Trial]]
    decode: Callable[[bytes, Trial, Path, int], tuple[int, str]]


# Providers inspect the bounded sample and decode only after interactive approval.
PROVIDERS = (
    Provider("LZMA1 default properties", classic_trials, decode_classic),
    Provider("LZMA2 neighboring frames", neighbor_trials, decode),
)


def candidates(data):
    """Collect at most eight proposed trials across the registered providers."""
    from itertools import islice

    # Limit trials across all providers, so a new provider cannot silently expand the run.
    return list(
        islice(
            (
                (provider, trial)
                for provider in PROVIDERS
                for trial in provider.propose(data)
            ),
            8,
        )
    )
