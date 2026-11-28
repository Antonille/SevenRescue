# SevenRescue command and recovery reference

SevenRescue diagnoses a damaged archive, previews the products it might recover, and writes selected results beside the input or in a new directory you choose. Start with a simulation if you want an item-by-item forecast. The same engine powers the command line, desktop drop target, and graphical interface.

## Install on Windows 11

1. Install **Python 3.14 or later**, including Tcl/Tk, from [Python for Windows](https://www.python.org/downloads/windows/). Install [7-Zip](https://www.7-zip.org/download.html) and put its installation directory on your user PATH. Open a fresh **Windows PowerShell 5.1** window. No pip packages, compiler, administrator access or cloud account are required by SevenRescue. The optional parity workflow uses a separately installed **par2cmdline**.
2. Extract this entire ZIP to a local directory. Right-click the ZIP in Explorer and select **Extract All**. Open PowerShell in the extracted directory containing `Install.ps1`.
3. Check the prerequisites and run the installer.

```powershell
py -3.14 -c "import sys, tkinter, lzma; print(sys.version)"
Get-Command 7z.exe
.\Install.ps1
```

If Windows has marked the reviewed script as downloaded, use `Unblock-File -LiteralPath .\Install.ps1` if permitted by your local policy. If your interpreter has another version or location, pass its full path, for example `.\Install.ps1 -PythonExe 'C:\Python315\python.exe'`. A new per-user installation goes in `$env:LOCALAPPDATA\SevenRescue`. An existing directory or an existing SevenRescue shortcut must be moved aside before installing there. The installer adds one desktop shortcut and leaves PATH and file associations under your control.

**GUI and drag-and-drop.** Double-click the **SevenRescue** desktop shortcut to browse for an archive, or drag **one** archive or split volume onto the shortcut. Select **Simulate** for a rehearsal, then click **Diagnose archive**. Choose a new output folder name or leave it blank. The results pane shows the diagnosis, decision prompts, and final summary. Launching `sevenrescue.py --gui` also accepts CLI settings such as a donor, parity set, or higher byte limit. On a portable installation you can use `Open-GUI.pyw` if Explorer already associates .pyw files with Python 3.14+.

**Portable CLI.** Without installing, run `py -3.14 .\sevenrescue.py --help` from the extracted folder. The application calls 7z directly with argument arrays and binary pipes. This preserves file bytes and filenames with spaces on Windows PowerShell 5.1. On Linux use `python3.14 sevenrescue.py` and, where appropriate, `--seven-zip 7zz`.

## Timing, progress and decisions

| Estimated total time for the current operation | Console and GUI behavior |
|---|---|
| Up to 1 minute | Short tasks run without a progress bar. |
| Over 1 minute | A progress bar shows the operation, elapsed time and estimated time remaining. A moving indicator appears when completion cannot be measured. |
| Over 5 minutes | Interactive runs offer **Continue**, **Skip operation** and **Quit run**. An estimate above this threshold can trigger the decision before the operation starts. |
| Unknown duration | Elapsed time triggers the same thresholds. The ETA reads **unknown** until there is enough evidence. |

Estimates start from the available byte or member count and an approximate processing rate. They adapt to measured throughput during the run. Disk latency, solid archive layout and decoder settings can change them substantially. Prompt time is excluded. Child processes are polled about four times per second. A blocked operating-system file read must return before the next progress or cancellation check.

**Skip** continues independent work and records the omission. Skipping a required source scan or an elected backup stops recovery for that archive. **Quit** stops the run and reports completed work. A live run retains completed products. An interrupted backup can be found in `backup.incomplete`. Simulations remove their temporary recovery products on exit.

For unattended runs, pass `--non-interactive` or check **Non-interactive** in the GUI. The bar remains active and timing prompts are suppressed. Add `--yes` or check **Approve batch recovery** to authorize ordinary recovery. Use `--aggressive` separately for aggressive batch operations. Native recovery commands run without a fixed deadline by default. Set `--timeout SECONDS` when a hard limit is required.

Results tables align counts and byte values, wrap long paths, and use shaded headers and alternating lines where color is supported. Evidence and explanations follow the values. Critical backup and repair decisions appear in bright red and carry a text label in the console. Use `--verbose` for live diagnostic detail. In the console, progress is sent to standard error so that redirected reports remain readable.

## First run

```powershell
$app = Join-Path $env:LOCALAPPDATA 'SevenRescue\sevenrescue.py'
py -3.14 $app 'D:\data\observations.7z' --simulate
```

A simulation hashes and inspects the original, runs native integrity checks, exercises permitted repairs and decodes members into a temporary directory so nested archives can be inspected. The report describes **what this execution actually yielded in rehearsal**. It removes temporary products on normal exit. A requested report persists. Experimental decoder trials still require a live yes/no decision, including during simulation. Simulation can take as much CPU, temporary disk space and read access as recovery. An abrupt process kill can leave a temporary directory. If a disk is returning read errors, use an image or a stable copy first. Further guidance is in **RESEARCH.md**.

To perform the recovery interactively, omit `--simulate`. The application shows counts, declared bytes, confidence, likely file formats and bounded options before requesting consent. With a missing directory, the lower bound can be zero and the number of original files can be unknowable. Before writing recovery products it offers a verified backup of the supplied archive or surviving volumes. Declining a backup still leaves the source open read-only. The backup goes inside the output directory. Point the output to a different physical drive if that is where you want the backup and recovery products.

```powershell
py -3.14 $app 'D:\data\observations.7z' --output 'F:\Recovery\Observations-run1' --report 'F:\Recovery\Observations-run1.json'
```

The parent of a named report must already exist. Choose a **new** report path outside the new output directory. A .json extension selects structured JSON. Any other extension selects human-readable UTF-8 text. Without `--report`, the final report appears in the console or GUI. Diagnostic messages also appear during a run.

## Unattended operation

| Purpose | Flags |
|---|---|
| Diagnose and stop before recovery | `--non-interactive` |
| Simulate ordinary recovery | `--simulate --non-interactive` |
| Simulate ordinary and batch-eligible aggressive techniques | `--simulate --non-interactive --aggressive` |
| Perform ordinary recovery with a source backup | `--non-interactive --yes --backup` |
| Also allow risky guesses on copies | `--non-interactive --yes --backup --aggressive` |
| Stop at the outer archive | `--norecurse` |
| Check source read stability and recent Windows storage events | `--reread --windows-events` |
| Try a known password | `--ask-password` in a console or the GUI password checkbox |
| Compare with a trusted original digest | `--sha256 HEX` |
| Restore from a known matching complete file | `--donor ORIGINAL.7z --sha256 HEX` |
| Restore using existing parity data | `--par2 archive.7z.par2` and optional `--par2-exe EXE` |

Redirected or unavailable stdin selects batch behavior. Batch recovery requires `--yes`, and batch aggressive work additionally requires `--aggressive`. Batch backup defaults to off. In an interactive session the program asks about each aggressive method, even if the flag is present. A backup flag supplies your backup decision in advance. Interactive simulations skip ordinary consent dialogs and still ask about fragment export and eligible aggressive methods.

**Known passwords.** Input is masked and omitted from reports. The native 7z interface receives a password as a child-process argument. Other authorized process observers on that computer may see it while 7z runs. One supplied password applies throughout a run. Run a recovered child separately if it uses a different password.

**Known-good reference.** Obtain the original SHA-256 from a trusted manifest or independently verified copy. The damaged archive's current hash is a useful evidence identifier. It is a reference for the damaged bytes. For split volumes use the SHA-256 of the correctly concatenated original bytes. A donor must match the supplied digest.

**Parity.** Select a trusted index or volume from a PAR2 set created before the loss. Place its conventionally named sibling recovery volumes in the same directory. The integrated route accepts a single ordinary .7z target with a matching simple filename. It stages private copies, checks the PAR2 result against its recorded length and MD5, and then tests the archive. A supplied trusted SHA-256 takes precedence. Missing parity blocks or unsupported PAR2 layouts are reported and ordinary salvage continues. For a PAR2 set protecting *several* files, follow the manual workflow in the [corruption field guide](../RESEARCH.md).

## Diagnosis, counts and verdicts

The first line gives the suspected category. The opening table reports directory-declared file counts and **uncompressed** sizes, members that passed or failed initial testing, and physical container length compared with the end declared by a CRC-valid start header. “B in failing members” means their full declared sizes. The number of altered bytes within those members is generally unknown. After a payload failure, up to 32 named members get separate initial tests by default (adjust with `--initial-member-tests N`), subject to the configured limits. Remaining members appear as unclassified. An unreadable directory produces unknown counts.

The closing table gives file counts, declared bytes and emitted bytes for each archive layer. The categories distinguish fully decoded members, partial or suspect members, listed members that yielded zero bytes on a data error, absent expected pathnames, physically missing packed content, and unresolved cases. A bad password, skipped operation or limit can leave a member unresolved. Zero bytes emitted on a data error describes this attempt; a different method may still recover content. Raw strings can come from directory metadata or coincidental matches. Counts of strings and experimental byte products appear separately and may overlap decoded members.

For an independent reference, give the **outer archive's** original SevenRescue inventory with `--expected-inventory original-inventory.json`. Matching preserves name multiplicity and folds slash conventions. An absent pathname in a complete directory does not establish that its old byte sequence occurs nowhere in the file. For an empty source, or a valid header with none of its declared packed region present, a reference can also establish missing nonempty expected members. For supported plain-header split archives, the program can map entire packed blocks into missing, uniformly sized volumes. It suppresses outputs that would otherwise consist entirely of invented placeholder data. Multi-stream codecs, compressed directory layouts, and ambiguous offsets may prevent that inference.

The final verdict states what the attempted methods established. For example, a 32-byte surviving header can prove that none of its declared packed region is available locally. When more bytes survive, a length deficit can support partial write or truncation without identifying which event occurred. Saved text and JSON reports contain plain text. The terminal uses role-based colors when supported; `--color never`, `--color always`, and the `NO_COLOR` environment variable control rendering. The GUI uses colored text tags.

## Fragment export and decoder trials

```powershell
py -3.14 .\sevenrescue.py 'D:\Data\damaged.7z' --recover-fragments --simulate
py -3.14 .\sevenrescue.py 'D:\Data\damaged.7z' --recover-fragments --non-interactive --yes --backup --report .\recovery.json
```

Interactive salvage also offers fragment export at a prompt. Batch runs use the explicit flag. Open **fragment-index.json** in each recovery directory to find the exported JSON Lines files. Each record includes its source, coordinate system, byte offset, length, encoding, text/code hint and identifier. For named members, the offset is in the decoded member. For raw-volume strings, the volume name and local byte offset identify the original bytes. For experimental output, the offset is in the decoded trial, with a separate packed-stream anchor. A decoded text position generally has no one-to-one compressed byte offset. The scanner prioritizes damaged decoded members, uses bounded input and output, and can return an empty index. Code-like classification uses syntax hints and does not validate or execute content.

**Experimental decoder.** When packed bytes survive but decoding or directory recovery fails, the tool can offer **a separate, default-No live prompt**. One provider tries common raw LZMA1 settings at the packed start when the range-coder prefix is plausible. A second provider locates plausible LZMA2 dictionary-reset frames and can borrow a properties byte from an adjoining reset frame whose packed length places it at the boundary. Restarting at a later reset can yield a suffix. The original dictionary history cannot be regenerated from a size setting. The bounded decoder uses a 32 MiB window, scans at most the first 8 MiB of eligible packed input and tries at most eight candidates. Outputs remain unverified even if the decoder reaches an end marker. Each trial records its source offset, adjacent donor offset where applicable, result and byte count. Different trials can overlap. Batch mode skips the entire experimental decoder, including when `--aggressive` is set. Known-password archive decoding remains available separately.

**Extending the hook.** In `rescue/decoder_hook.py`, a provider registers a name, a bounded sample-to-trials function and a decoder callable. A trial identifies a start offset, possible replacement property byte, donor offset and description. The decoder receives the sample, trial, new destination and output cap, and returns bytes emitted and its stop reason. Ordinary runs never load external executable plugins. Future compression-parameter solvers can be added in source while reusing the consent, provenance, budget and labeling logic.

## Recover embedded files when names are lost

Select **Carve embedded files** in the GUI, add `--carve-embedded`, or accept the offer after a failed integrity test. Start with a rehearsal.

```powershell
py -3.14 .\sevenrescue.py '.\sample.7z' --simulate --carve-embedded
```

The scan shares up to 8 MiB per archive layer across eligible raw decoder output, suspect members and physical volumes, in that order. It also respects `--scan-mib` and the remaining output allowance. It exports up to 128 objects per layer. The native signature parser gets at most 30 seconds per sample or a shorter configured timeout. A PNG with a checked envelope may still render incorrectly. Other supported formats are listed in the field guide. Nested inspection can test a carved archive and recover its children. Use `--norecurse` to retain only the carved object at this stage.

A filename such as `embedded-001-at-00000020.gz` places the candidate at hexadecimal offset 20 (32 bytes) in its recorded source. The report also gives the decimal offset and coordinate space. A decoded offset cannot generally be mapped to an exact compressed byte. Treat candidate sizes as potentially overlapping. The original member counts exclude these unnamed objects.

## Restore a known range from a donor

Supply one continuous replacement with `--donor-range AT:REMOVE:FROM:COUNT`. All four fields are **decimal bytes from zero**. At offset AT of the damaged input, discard REMOVE bytes and insert COUNT bytes starting at FROM of the donor. The rest of the input is copied unchanged. For example, if six bytes were lost at byte 45 and an independent fragment contains those bytes starting at byte 6:

```powershell
$hash = Read-Host 'Trusted SHA-256 of the complete original archive'
py -3.14 .\sevenrescue.py '.\sample.7z' --simulate --donor '.\span.bin' --donor-range 45:0:6:6 --sha256 $hash
```

Approve the aggressive method when prompted. In batch mode the method requires `--aggressive` and the usual authorization for recovery. The input must be a single physical archive. An invalid alignment or a mismatched assembled digest yields no retained donor candidate. The program cannot locate an arbitrary missing range automatically. If a CRC-matched directory survives at a shifted offset, its displacement measures the net change in length and does not reveal where the bytes changed.

## File and disk checks

All supplied source bytes pass through a SHA-256 scan in 1 MiB segments identified by physical volume and offset. The report records bytes read, segment counts, all-zero segment counts and read failures. A failed outer integrity test or trusted hash mismatch triggers a second segment comparison; `--reread` requests it explicitly. The first 32 changed segment locations are retained. A repeated read can hit the OS cache.

On Windows a payload-corruption diagnosis or root source read/stability failure requests read-only volume status. `--disk-check` requests it explicitly. The program runs `chkdsk.exe X:` without repair switches on a local fixed drive, recording status, command exit and diagnostic output. Windows may require elevation. NAS/UNC, removable drives, other operating systems, access failures and timeouts are reported as unavailable or incomplete. The optional `--windows-events` query remains useful for historical events. Volume status and consistent reads cannot pinpoint the cause of a specific damaged byte.

## Read the results

The default directory is `observations.7z.recovery`. If it already exists, the program selects a new numbered sibling. An explicit `--output` path must be unused. Byte products retain content, while filenames on disk receive numeric prefixes and safe basenames. The inventory and report preserve each original archive pathname and its output mapping. This allows identically named files from different folders to coexist. Directory entries, metadata, timestamps, permissions, alternate data streams and links are represented where listed in the inventory. The program does not install a recovered directory tree over an existing one.

| Product or status | Interpretation |
|---|---|
| `archive-candidate.7z`, `parity-restored.7z` | Container reconstructed in a separate file. Read the condition: trusted SHA-256 match, parity descriptor match, native test passed, or salvage-only container with failures. |
| `inventory.json` | Native directory listing with names, declared sizes and available CRCs, methods, block IDs or dates. A readable list can survive even if none of the payloads decode. |
| **CRC verified** under `files/` | Decoder exited normally, length matched, and the independently computed member CRC matched the listing. This checks against the archive's metadata. |
| **decoder complete** under `files/` | Decoder and length checks passed without an independent per-member CRC. An empty entry also requires a passing archive test if it has no CRC. |
| **partial** under `fragments/` | Fewer bytes than declared. The decoder may have failed, or a configured output cap was reached. Treat all emitted bytes as provisional. |
| **suspect** under `fragments/` | Bytes were emitted, possibly at the full declared length, but integrity checks failed or the member could not be fully verified. |
| **unrecovered** | No usable member bytes, ambiguous duplicate name, special entry, or an exhausted budget. Inspect the reason. |
| `text-volume-NNN.jsonl` | One JSON object per printable run, with byte offset, encoding and text. Offsets are local to each supplied volume. ASCII, printable UTF-8 and ASCII-range UTF-16LE/BE are scanned. Random data, filenames and metadata can resemble text. |
| `raw-stream.fragment`, `text-raw-stream.jsonl` | Unverified decoded prefix from a prompt-approved LZMA1 or LZMA2 trial and printable runs inside that prefix. Text offsets refer to the decoded fragment. |

**Appended archive.** When a known archive signature begins immediately after a validated 7z end, aggressive mode can save the trailing bytes and inspect that candidate independently.

**Nested archives.** The engine inspects extensions and common signatures, including unnamed embedded 7z, ZIP, gzip, XZ and bzip2 files. It also recognizes other named formats supported by the installed 7z. Both clean and damaged recovered members can be tried. Child results live beside their recovered container, and split child volumes with matching names are grouped together. A child can pass its own checks even when its enclosing member is suspect. Corrections remain separate products. They are never silently substituted back into the parent archive. Deep, repeated or oversized layers are reported at configured limits.

**Exit codes.** `0` means the inspected layers passed their integrity checks without flagged member failures. `1` means the run found an integrity issue, an untested layer or flagged member, or a mismatch with the trusted source digest. A successful repair can still return 1 because the input was damaged. Skipping an operation via the timing prompt also returns 1. `2` means setup, input/output, interruption or reporting prevented normal completion. Choosing **Quit run** at a timing decision returns `130` and writes the partial report. Inspect the report for skipped operations, scope limits, and the condition of any products.

## Resource limits and interpretation

Defaults are 4,096 MiB shared among candidate archives, extracted member bytes, raw fragments and text products; 64 MiB of text input and raw packed input per layer; 10,000 member extraction attempts; 128 archive nodes and five nested levels. Use `--max-mib`, `--scan-mib`, `--max-members`, `--max-archives`, `--depth` to change these. An archive whose listed sizes exceed the test budget skips the full native test and attempts bounded per-member recovery instead. Output that hits a cap is labeled.

The byte budget is a product limit. Optional backups, inventory/report metadata, temporary parity copies and native decoder memory require additional space. A solid archive can require decoding the same prefix repeatedly to check individual members. A configured native timeout applies independently to each command. Native listing output is bounded, as are captured diagnostics. The first MiB is searched for the 7z signature, standalone next-header checks are limited to 64 MiB, and single-bit searches to 64 KiB. An independent integrity check can succeed even if a storage fault occurred before the archive and its checksums were created.

## Verify or remove

From the extracted or installed directory, run `py -3.14 -m unittest discover -s tests -v`. Optional dependencies and a windowing display enable the relevant additional tests. See [validation record](../VALIDATION.md) for the tested environment, verified cases and Windows acceptance steps. To uninstall, remove the SevenRescue desktop shortcut and its installation directory. Keep recovery products, reports and backups you need.
