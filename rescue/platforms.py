# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Optional host context; archive paths are never interpolated into PowerShell."""

import os
import subprocess


def storage_events():
    """Query recent Windows storage events and return bounded, contextual observations."""
    if os.name != "nt":
        return [
            "Local Windows storage event correlation unavailable on this operating system."
        ]
    script = """
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$events = @(Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=(Get-Date).AddDays(-2); Id=7,51,55,98,129,153,157} -ErrorAction SilentlyContinue -ErrorVariable lookupError |
 Where-Object { $_.ProviderName -match '^(disk|Ntfs|Microsoft-Windows-Ntfs|storahci|stornvme|storport|iaStor.*)$' } |
 Select-Object -First 15)
if ($lookupError -and $lookupError[0].FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { exit 2 }
foreach ($evt in $events) {
 '{0:u} {1} event {2}: {3}' -f $evt.TimeCreated.ToUniversalTime(),$evt.ProviderName,$evt.Id,(($evt.Message -replace '\\s+',' ') -replace '^(.{240}).*','$1')
}
"""
    exe = os.path.join(
        os.environ.get("SystemRoot", "C:\\Windows"),
        "System32",
        "WindowsPowerShell",
        "v1.0",
        "powershell.exe",
    )
    try:
        p = subprocess.run(
            [exe, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            timeout=25,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return ["Storage-event lookup unavailable: " + str(e)]
    if p.returncode:
        return ["Windows storage event query failed or access was denied."]
    lines = p.stdout.decode("utf-8", "replace").splitlines()
    if not lines:
        return [
            "No matching local storage events found in the past 48 hours. Remote NAS logs and older incidents are outside this check."
        ]
    return [
        "Local storage events in the last 48 hours. Correlate device and time independently; events may concern another disk.",
        *lines,
    ]
