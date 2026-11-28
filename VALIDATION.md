# Validation record

**SevenRescue 1.4.0 • 27 November 2026**

Test environment: Linux x86-64, CPython **3.14.10**, native upstream **7-Zip 26.04 (x64)** (`7zz`), **par2cmdline 0.8.1**, and Tk 9.0 with a virtual display. The fixtures were generated with real encoders and then modified at known offsets. A passing test for a negative case means that the tool reported or contained the failure as expected.

**72 tests passed, with no skips.** The test suite is included under `tests/`. It invokes the real decoder. The GUI test opens the Tk form, activates its diagnosis button, lets the background worker complete a simulation, and checks the rendered result. The CLI smoke test runs the public script in a separate interpreter.

| Coverage | What the assertions establish |
|---|---|
| Source identity and backups | Real backup bytes equal the source; restoration writes to a separate path. Supplying an existing input as the report path preserves it. A missing donor permits continued member salvage. |
| Structural repair | Damaged signature, damaged start CRC, erased 32-byte start, multi-bit next-header offset damage, and a single next-header bit were repaired on copies. The tests compare the entire candidate with the pristine fixture bytes. |
| Packed content damage | In a stored two-member fixture, a damaged member was marked suspect and an independent member verified. In the small single-member Copy case, a one-bit repair reproduced the original archive. |
| Lost metadata | Cutting off the directory of an LZMA2 fixture produced a decodable unnamed stream. A separate solid archive yielded bytes from both original members without inventing a recovered directory. |
| Wrappers and suffixes | A prefixed 7z stream could be read. An appended trailer was retained unless aggressive correction was authorized. A second archive immediately following the first could be recovered and checked independently. |
| Split sets | Selecting a later volume resolved the set, and all available volumes were backed up. A missing middle volume allowed a placeholder salvage attempt while the affected payload stayed suspect. Nested split volumes were grouped correctly. |
| Parity and donor | A matched donor restored the exact input fixture. PAR2 reconstructed an independently compared, byte-identical archive. A set with insufficient recovery data produced no parity-restored product. |
| Passwords and names | Encrypted-header archives were distinguished from ordinary damage. A supplied correct password enabled recovery; an incorrect one did not produce verified members. A Unicode member name survived reporting. |
| Extraction containment | A nested ZIP member with parent-directory components produced bytes only in the recovery directory. Explicit output names require a new directory; default output collisions use a numbered sibling. |
| Fragments and limits | Byte-budget truncation produced a labeled partial file. ASCII, UTF-16 and UTF-8 examples yielded text records. A zero-byte input produced no invented payload. A native subprocess was terminated at its deadline. |
| Recursion and interaction | Corrupt nested 7z content was repaired separately. `--norecurse` skipped it. Interactive backup and aggressive-decline paths were exercised. An unattended diagnosis without consent wrote no recovery directory. |
| Simulation | On the same damaged input the simulated and live member records, product records and aggregate counts matched, including the repaired archive digest. No simulation recovery directory remained. |

### Diagnosis and fragment-provenance tests

The 1.1 tests compare initial pass/fail counts with known independently packed files; check the rejected zero-output decoder case; distinguish an absent expected name from a physically missing packed block; identify a changed segment by exact volume and offset; and export a code-like fragment linked to its member. A synthetic LZMA2 stream with damaged properties reconstructs the reference bytes only after an affirmative live decision. Its artifact retains the unverified classification. Separate tests check unattended exclusion, explicit refusal, the all-zero verdict, and the placement of the top and bottom summaries. Additional tests verify forced console color, clean redirected and saved reports, GUI text tags, propagation of volume-check results, and a header-only archive with no packed region. The real Windows CHKDSK invocation and Windows console color activation remain target-platform acceptance items.

### Timing and display tests

Controlled clocks exercise the exact 60- and 300-second boundaries, first estimates, a long enclosing stage with a shorter active child, unexpectedly slow work, missing ETAs and time spent awaiting a decision. A live child process is interrupted during execution for both Skip and Quit. Archive fixtures exercise skipping an optional integrity test, skipping a required read, preserving completed output and a partial report on Quit, and unattended behavior with the GUI settings. Formatting tests cover narrow columns, wide characters, numeric alignment, alternating shading and the bright-red prompt style. The Tk interaction test checks the live progress value, all three timing buttons and the color of an actual critical dialog, then selects Skip and declines the repair.

### Release documentation and privacy checks

The two help tests cover the bundled guide, the installer copy list, a single reusable help window, the five help topics and the PDF viewer dispatch. Both screenshots show the actual Tk application on a virtual display with a generated two-member archive. The guide was rendered for visual review and its internal page destinations and upstream links were inspected.

Across the recovery package modules, version 1.2 had 20 explanatory comment lines in 3,807 nonblank source lines. Version 1.3 had 71 explanatory comment lines across the modules, excluding license headers. Every production function, method and class has a docstring. The baseline is the project's previous release.

Public deliverables are restricted to project source, synthetic tests, documentation, the installer, screenshots and license text. Local test archives, diagnostic logs, workspace paths and account details are excluded. The application can still record user filenames, paths or recovered text in reports generated on a user's machine.

## Reproduce

Run the tests from the package directory:

```powershell
py -3.14 -m unittest discover -s tests -v
```

The suite discovers `7z` or `7zz` and optionally `par2`. You can set `$env:SEVENRESCUE_7Z` and `$env:SEVENRESCUE_PAR2` to full executable paths. A desktop display is needed for the GUI test. Review the final lines for skipped optional tests.

## Evidence added in 1.4.0

| Test fixture | Observed outcome |
|---|---|
| Classic LZMA archive stripped of its directory | Interactive raw decoding reproduced the input stream. Embedded gzip and bzip2 objects matched their original bytes and decoded-stream offsets. Batch mode skipped the experimental decoder. |
| Plain directory shifted three bytes earlier | The stored directory CRC identified the displacement. A salvage candidate exposed the original filename. No member was reported CRC verified. A duplicated valid directory appended to a healthy archive stayed classified as a trailer. |
| Six known bytes missing in the middle | A six-byte donor range restored the exact original archive with SHA-256 confirmation. Unapproved, incorrect and out-of-bounds substitutions failed closed. |
| XZ envelope inside surrounding junk | The recovered envelope matched byte-for-byte, including its reported offset. Recursive decoding reproduced the original unnamed payload. |
| Good PNG beside a bad-CRC duplicate | Only the CRC-checked envelope was saved. A truncated PNG was excluded. The orphan image did not inflate the original-file count. |
| Additional structural evidence | Two independently packed blocks and compressed-directory bounds were detected. A standard Git LFS pointer reported its external hash and size. A noncanonical prefix was rejected. |
| PAR2 file with one corrupted packet and valid redundancy | The packet checksum failure appeared in the report. The remaining packets restored the exact original archive. |

## Windows-specific acceptance

The PowerShell 5.1 installer, Windows event-log query, Explorer's drag-and-drop behavior, and native Windows 7z were not executed on Windows during this release. To verify those paths on the target workstation:

1. Run the installer in Windows PowerShell 5.1 as directed in README.md. Confirm the shortcut opens the GUI without a console.
2. Create a disposable archive containing a short text file. Drop the archive onto the installed shortcut. Its path should appear in the Archive field. Select **Simulate**, start diagnosis, and verify the original member is reported as CRC verified.
3. Run a real recovery with backup and a new destination. Compare source and backup using `Get-FileHash -Algorithm SHA256 -LiteralPath`, and compare the recovered file with its known input.
4. Run the CLI with `--simulate --windows-events`. It should return recent matching events, report an empty observation window, or explain a local query/access failure.

5. Run a large simulation interactively to check timing decisions, bar visibility and bright-red prompts in the workstation's terminal theme. Repeat with **Non-interactive** selected and confirm progress continues without questions.

The fixtures cover representative corruption patterns. They do not quantify recovery rates on naturally damaged disks or establish the physical cause of a particular checksum failure.
