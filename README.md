# SevenRescue

SevenRescue helps you answer three questions about a damaged 7z archive. Which files did it contain? Which bytes can still be read? How much confidence can you place in the recovered files? It diagnoses the supplied archive, rehearses recovery on request, and writes recovered files or candidate archives into a new folder.

**SevenRescue 1.4.0.** For a first attempt, select **Simulate** in the GUI. It tries eligible recovery steps in temporary storage and shows the likely results before you commit disk space to permanent output. Press **F1** for offline help at any time from the main window.

[Detailed PDF user guide](docs/SevenRescue-User-Guide.pdf) · [Command reference](docs/reference.md) · [Corruption field guide](RESEARCH.md) · [Test record](VALIDATION.md)

## Quick install on Windows 11

1. Install Python **3.14 or later** with Tcl/Tk and the Python launcher. Install the official 64-bit 7-Zip. **7z.exe must be on your PATH for the installer.** If necessary, add the folder containing it (usually `C:\Program Files\7-Zip`) to your user PATH. Open a new Windows PowerShell 5.1 window. [Python downloads](https://www.python.org/downloads/windows/) · [Official 7-Zip downloads](https://www.7-zip.org/download.html)
2. Download the project ZIP and use **Extract All**. Open PowerShell in the extracted folder containing `Install.ps1`. Check both prerequisites and install for your user account.

   ```powershell
   Get-Command 7z.exe
   py -3.14 -c "import sys, tkinter, lzma; print(sys.version)"
   .\Install.ps1
   ```

3. Double-click the **SevenRescue** desktop shortcut or drop **one** archive or numbered volume onto it. Select **Simulate**, then **Diagnose archive**. To keep products, clear **Simulate**, review the forecast and decide whether to make the offered backup.

For a later Python interpreter, pass its full path to `.\Install.ps1 -PythonExe 'C:\Python315\python.exe'`. Existing installations and shortcuts must be moved aside before installing. If local policy blocks the installer, the portable commands below work from the extracted folder.

```powershell
py -3.14 .\sevenrescue.py --gui
py -3.14 .\sevenrescue.py '.\sample.7z' --simulate
py -3.14 .\sevenrescue.py '.\sample.7z' --backup --report '.\recovery.txt'
```

Choose a new report filename. By default a live run creates a new folder beside the archive. Use `--output` and a fresh destination on another drive if the source volume is suspect. A simulation still reads data and uses temporary disk space.

## What it can recover

| Situation | Action and limit |
|---|---|
| Archive opens, some files fail | Extracts individual members and compares available size and CRC evidence. In a solid block, one damaged stream can affect several members. |
| Signature, header or trailer damage | Constructs bounded candidate edits on copies and tests them. Only a trusted original hash can establish that a repaired archive matches the original bytes. |
| Missing split volumes | Identifies gaps between numbered parts. Some streams outside a gap may survive. An absent final volume may leave no conclusive numbering evidence. |
| Independent donor or PAR2 data | Checks a donor against a supplied SHA-256 or uses optional par2cmdline with a supported single-target parity set. Reconstruction requires sufficient external data. |
| Lost directory or partial streams | Exports a surviving inventory, decoded prefixes and indexed text/code-like matches. Raw volume offsets remain available when the original name is unknown. Random bytes may resemble text. |
| Embedded files without a directory | Use **Carve embedded files** or `--carve-embedded` to save candidate archives and PNG objects with source offsets. Nested tests can recover an unnamed stream such as XZ. |
| Displaced directory or missing range | Tries a separate candidate when the surviving directory matches its recorded checksum. An explicitly aligned donor range can restore missing bytes if the whole result matches a trusted SHA-256. |
| Apparent archive contains a Git LFS pointer | Reports the expected SHA-256 and length so you can obtain the actual archive from its repository. |
| Nested archives | Checks eligible children within byte, member and depth budgets. Use `--norecurse` to inspect only the outer layer. |
| Possible storage fault | Reports source read errors, changed segments on a repeat read, and optional Windows volume status or storage events. NAS storage health requires evidence from the storage host. |

A known password can unlock encrypted content. SevenRescue cannot recover a lost encryption password. Its interactive decoder trials cover classic LZMA1 defaults and neighboring LZMA2 frame properties. Experimental bytes require independent verification. A directory listing can survive after its files have been lost.

## Screenshots

A disposable two-file archive produced the diagnosis below. Both files emitted their declared sizes. Only the 23-byte member passed its individual checksum. The 665-byte member remains suspect.

![SevenRescue diagnosis showing one verified file and one suspect file](docs/images/diagnosis.png)

Press **F1** or select **Help (F1)** for the first-recovery checklist, controls, outcome definitions and fragment risks. **Open PDF user guide** opens the included manual.

![SevenRescue offline help with first-recovery checklist and PDF button](docs/images/help.png)

## Verification and upstream resources

Tested with **7-Zip 26.04 (x64)** using the official Linux x64 `7zz` binary and Python 3.14. Windows Explorer, native Windows `7z.exe`, PowerShell 5.1 installation and CHKDSK still require platform acceptance. The validation record identifies the automated coverage.

[7-Zip home](https://www.7-zip.org/) · [26.04 release](https://github.com/ip7z/7zip/releases/tag/26.04) · [7z format overview](https://www.7-zip.org/7z.html) · [Official damaged-archive recovery guide](https://www.7-zip.org/recover.html) · [7-Zip FAQ](https://www.7-zip.org/faq.html)

## Copyright, license and risk

Copyright © 2026 SevenRescue contributors. SevenRescue is open-source software licensed under the **GNU General Public License, version 3 or later (GPL-3.0-or-later)**. The package includes the full license. 7-Zip and optional par2cmdline are separate programs distributed by their respective projects. [GNU GPLv3](LICENSE)

**You assume all risk of using SevenRescue and its output**, including incorrect reconstruction, data loss, and the cost of recovery. The program comes without warranty to the extent permitted by applicable law. Preserve your original media and check important results against trusted originals. Recovered files, fragment exports and reports may contain private data. Review them before sharing.
