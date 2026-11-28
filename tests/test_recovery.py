"""Native end-to-end tests; run from the package root with Python 3.14+."""

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace

from rescue.interface import execute, parser
from rescue.native import invoke

ROOT = Path(__file__).resolve().parents[1]
BIN = os.environ.get("SEVENRESCUE_7Z") or shutil.which("7z") or shutil.which("7zz")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@unittest.skipUnless(BIN, "7z or 7zz needed")
class Recovery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        self.source = self.d / "observations.txt"
        self.source.write_bytes(b"Calibration point 17: nominal.\n" * 100)
        self.arc = self.make("obs.7z", self.source.name)
        self.original = self.arc.read_bytes()
        self.seq = 0

    def make(self, name, *args):
        p = subprocess.run(
            [BIN, "a", "-t7z", name, *args], cwd=self.d, capture_output=True
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        return self.d / name

    def call(self, *args, archive=None, pwd=None, answer=None):
        self.seq += 1
        out = self.d / f"products-{self.seq}"
        report = self.d / f"report-{self.seq}.json"
        cfg = parser().parse_args(
            [
                str(archive or self.arc),
                "--seven-zip",
                BIN,
                *([] if answer else ["--non-interactive"]),
                "--output",
                str(out),
                "--report",
                str(report),
                *args,
            ]
        )
        execute(
            cfg,
            answer or (lambda *_: self.fail("unexpected prompt")),
            lambda _: None,
            password=pwd,
            gui=answer is not None,
        )
        doc = json.loads(report.read_text())
        self.assertFalse(doc["errors"], doc["errors"])
        return doc, doc["archives"][0], out

    def test_healthy_simulation(self):
        doc, n, out = self.call("--simulate", "--backup")
        self.assertFalse(out.exists())
        self.assertEqual(doc["exit_code"], 0)
        self.assertEqual(n["members"][0]["condition"], "CRC verified")
        self.assertIn("Would back up", doc["actions"][0])

    def test_real_backup_exact(self):
        doc, n, out = self.call("--yes", "--backup")
        self.assertEqual(self.original, (out / "backup" / self.arc.name).read_bytes())
        self.assertEqual(
            (out / n["members"][0]["file"]).read_bytes(), self.source.read_bytes()
        )

    def test_bad_signature(self):
        self.arc.write_bytes(b"FAIL!!" + self.original[6:])
        _, n, out = self.call(
            "--yes", "--sha256", hashlib.sha256(self.original).hexdigest()
        )
        self.assertEqual((out / "archive-candidate.7z").read_bytes(), self.original)
        self.assertIn("exact trusted", n["products"][0]["condition"])
        self.assertEqual(self.arc.read_bytes()[:6], b"FAIL!!")

    def test_erased_start_header(self):
        self.arc.write_bytes(bytes(32) + self.original[32:])
        _, n, out = self.call("--yes", "--aggressive")
        self.assertEqual((out / "archive-candidate.7z").read_bytes(), self.original)

    def test_start_crc(self):
        b = bytearray(self.original)
        b[9] ^= 3
        self.arc.write_bytes(b)
        _, n, out = self.call("--yes")
        self.assertEqual((out / "archive-candidate.7z").read_bytes(), self.original)
        self.assertEqual(n["members"][0]["condition"], "CRC verified")

    def test_next_header_one_bit(self):
        b = bytearray(self.original)
        b[-2] ^= 1
        self.arc.write_bytes(b)
        _, n, out = self.call("--yes", "--aggressive")
        self.assertEqual((out / "archive-candidate.7z").read_bytes(), self.original)

    def test_start_offset_multibit(self):
        b = bytearray(self.original)
        b[13] ^= 42
        self.arc.write_bytes(b)
        _, n, out = self.call("--yes", "--aggressive")
        self.assertEqual((out / "archive-candidate.7z").read_bytes(), self.original)

    def test_trailer_requires_opt_in(self):
        self.arc.write_bytes(self.original + b"APPENDED MATERIAL")
        _, _, out = self.call("--yes")
        self.assertFalse((out / "archive-candidate.7z").exists())
        _, _, out = self.call("--yes", "--aggressive")
        self.assertEqual((out / "archive-candidate.7z").read_bytes(), self.original)

    def test_sfx(self):
        self.arc.write_bytes(b"MZ" + bytes(510) + self.original)
        _, n, out = self.call("--yes")
        self.assertTrue(any("offset 512" in s for s in n["findings"]))
        self.assertEqual(n["members"][0]["condition"], "CRC verified")

    def test_copy_payload_damage(self):
        p = self.make("stored.7z", "-mx=0", self.source.name)
        original = p.read_bytes()
        b = bytearray(original)
        b[100] ^= 2
        p.write_bytes(b)
        _, n, out = self.call("--yes", archive=p)
        self.assertEqual(n["members"][0]["condition"], "suspect")
        _, n, out = self.call("--yes", "--aggressive", archive=p)
        self.assertEqual((out / "archive-candidate.7z").read_bytes(), original)

    def test_nonsolid_damage(self):
        other = self.d / "other.txt"
        other.write_text("Second independent member." * 50)
        p = self.make("pair.7z", "-ms=off", "-mx=0", self.source.name, other.name)
        b = bytearray(p.read_bytes())
        b[90] ^= 64
        p.write_bytes(b)
        _, n, out = self.call("--yes", archive=p)
        self.assertEqual(
            sorted(m["condition"] for m in n["members"]), ["CRC verified", "suspect"]
        )

    def test_partial_cap(self):
        self.source.write_bytes(b"x" * (2 * 1024 * 1024))
        p = self.make("large.7z", self.source.name)
        _, n, out = self.call("--yes", "--max-mib", "1", archive=p)
        self.assertEqual(n["members"][0]["condition"], "partial")
        self.assertEqual(n["members"][0]["bytes"], 1024 * 1024)

    def test_lost_directory_raw_lzma2(self):
        off = struct.unpack_from("<Q", self.original, 12)[0]
        self.arc.write_bytes(self.original[: 32 + off])
        _, n, out = self.call("--yes", "--aggressive", answer=lambda *_: True)
        self.assertTrue((out / "raw-stream.fragment").exists(), n)
        self.assertEqual(
            (out / "raw-stream.fragment").read_bytes(), self.source.read_bytes()
        )

    def test_text_only(self):
        self.arc.write_bytes(
            b"\xff" * 100
            + b"Data still present here"
            + b"\0\xff"
            + "Telemetry survived".encode("utf-16le")
        )
        _, n, out = self.call("--yes", "--recover-fragments")
        t = (out / "text-volume-001.jsonl").read_text()
        self.assertIn("Data still present here", t)
        self.assertIn("Telemetry survived", t)

    def test_nested_and_skip(self):
        b = bytearray(self.original)
        b[9] ^= 4
        self.arc.write_bytes(b)
        p = self.make("outer.7z", self.arc.name)
        doc, _, out = self.call("--yes", archive=p)
        self.assertEqual(len(doc["archives"]), 2)
        self.assertTrue(list(out.rglob("archive-candidate.7z")))
        doc, _, _ = self.call("--simulate", "--norecurse", archive=p)
        self.assertEqual(len(doc["archives"]), 1)

    def test_zip_with_unsafe_member_path(self):
        z = self.d / "inner.zip"
        with zipfile.ZipFile(z, "w") as f:
            f.writestr("../../elsewhere/file.txt", "text")
        p = self.make("nestzip.7z", z.name)
        doc, _, out = self.call("--yes", archive=p)
        child = doc["archives"][1]["members"][0]
        self.assertEqual((out / child["file"]).read_text(), "text")
        self.assertTrue((out / child["file"]).resolve().is_relative_to(out))
        self.assertFalse((self.d / "elsewhere").exists())

    def test_split(self):
        self.make("split.7z", "-v50b", self.source.name)
        doc, n, out = self.call("--yes", "--backup", archive=self.d / "split.7z.002")
        self.assertEqual(n["members"][0]["condition"], "CRC verified")
        self.assertGreater(len(list((out / "backup").iterdir())), 1)

    def test_nested_split(self):
        self.make("set.7z", "-v50b", self.source.name)
        p = self.make("nested-set.7z", "set.7z.*")
        doc, n, out = self.call("--yes", archive=p)
        self.assertEqual(len(doc["archives"]), 2)
        self.assertEqual(doc["archives"][1]["members"][0]["condition"], "CRC verified")

    def test_split_gap(self):
        self.make("split.7z", "-mx=0", "-v256b", self.source.name)
        (self.d / "split.7z.003").unlink()
        _, n, out = self.call("--yes", "--aggressive", archive=self.d / "split.7z.001")
        self.assertTrue(any("Missing volume" in s for s in n["findings"]))
        self.assertEqual(n["members"][0]["condition"], "suspect")
        self.assertFalse((self.d / "split.7z.003").exists())

    def test_parity_repair(self):
        exe = os.environ.get("SEVENRESCUE_PAR2") or shutil.which("par2")
        if not exe:
            self.skipTest("Optional par2cmdline unavailable")
        index = self.d / "obs.7z.par2"
        subprocess.run(
            [exe, "c", "-q", "-t1", "-b16", "-r50", str(index), str(self.arc)],
            cwd=self.d,
            check=True,
            capture_output=True,
        )
        corrupted = bytearray(self.original)
        corrupted[40:43] = b"bad"
        self.arc.write_bytes(corrupted)
        _, n, out = self.call("--yes", "--par2", str(index), "--par2-exe", exe)
        self.assertEqual((out / "parity-restored.7z").read_bytes(), self.original, n)
        self.assertEqual(self.arc.read_bytes(), corrupted)

    def test_donor(self):
        donor = self.d / "reference.7z"
        donor.write_bytes(self.original)
        self.arc.write_bytes(b"wrong version")
        _, n, out = self.call("--yes", "--donor", str(donor), "--sha256", digest(donor))
        self.assertEqual((out / "archive-candidate.7z").read_bytes(), self.original)

    def test_encryption(self):
        p = self.make("secret.7z", "-ptest-only", "-mhe=on", self.source.name)
        _, n, _ = self.call("--simulate", archive=p)
        self.assertTrue(any("Password" in s for s in n["findings"]))
        _, n, _ = self.call("--simulate", archive=p, pwd="test-only")
        self.assertEqual(n["members"][0]["condition"], "CRC verified")

    def test_interactive_backup_and_aggressive_decline(self):
        self.arc.write_bytes(self.original + b"TRAILER")
        cfg = parser().parse_args(
            [str(self.arc), "--seven-zip", BIN, "--output", str(self.d / "interactive")]
        )
        prompts = []

        def ask(msg, default):
            prompts.append(msg)
            return "aggressive" not in msg

        execute(cfg, ask, lambda _: None, gui=True)
        self.assertIn("backup", prompts[1].lower())
        self.assertTrue(any("aggressive" in m for m in prompts))
        self.assertFalse((self.d / "interactive" / "archive-candidate.7z").exists())

    def test_not_authorized_batch(self):
        doc, n, out = self.call()
        self.assertFalse(out.exists())
        self.assertIn("Diagnosis only", n["actions"][0])

    def test_refuse_existing_report(self):
        cfg = parser().parse_args(
            [str(self.arc), "--simulate", "--report", str(self.arc)]
        )
        self.assertEqual(execute(cfg, lambda *_: False, lambda _: None), 2)
        self.assertEqual(self.arc.read_bytes(), self.original)

    def test_simulation_matches_live_result(self):
        damaged = bytearray(self.original)
        damaged[-2] ^= 2
        self.arc.write_bytes(damaged)
        mock, m, first_out = self.call("--simulate", "--aggressive")
        live, n, second_out = self.call("--yes", "--aggressive")
        self.assertFalse(first_out.exists())
        self.assertEqual(m["members"], n["members"])
        self.assertEqual(mock["member_totals"], live["member_totals"])
        self.assertEqual(m["products"], n["products"])
        self.assertEqual(self.arc.read_bytes(), damaged)

    def test_unicode_text_and_empty_input(self):
        self.arc.write_bytes(
            bytes([255]) + "測定記録：温度と光量".encode() + bytes([255])
        )
        _, _, out = self.call("--yes", "--recover-fragments")
        rows = [
            json.loads(s)
            for s in (out / "text-volume-001.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        self.assertTrue(
            any(
                r["encoding"] == "UTF-8" and r["offset"] == 1 and "光量" in r["text"]
                for r in rows
            )
        )
        self.arc.write_bytes(b"")
        doc, n, _ = self.call("--simulate")
        self.assertEqual(doc["exit_code"], 1)
        self.assertFalse(n["products"])
        self.assertTrue(any("32" in s for s in n["findings"]))

    def test_wrong_password(self):
        p = self.make("locked.7z", "-pknown", "-mhe=on", self.source.name)
        doc, n, _ = self.call("--simulate", archive=p, pwd="wrong")
        self.assertEqual(doc["exit_code"], 1)
        self.assertFalse(n["members"])
        self.assertTrue(any("Password" in s for s in n["findings"]))

    def test_solid_loss_of_metadata(self):
        other = self.d / "second.txt"
        other.write_bytes(b"Distinct second observation." * 100)
        solid = self.make("solid.7z", "-ms=on", self.source.name, other.name)
        data = solid.read_bytes()
        off = struct.unpack_from("<Q", data, 12)[0]
        solid.write_bytes(data[: 32 + off])
        _, n, out = self.call(
            "--yes", "--aggressive", archive=solid, answer=lambda *_: True
        )
        payload = (out / "raw-stream.fragment").read_bytes()
        self.assertIn(self.source.read_bytes(), payload)
        self.assertIn(other.read_bytes(), payload)
        self.assertFalse(n["members"])

    def test_trailing_archive(self):
        self.arc.write_bytes(self.original + self.original)
        doc, n, out = self.call("--yes", "--aggressive")
        self.assertEqual(len(doc["archives"]), 2)
        self.assertEqual(
            (out / "trailing-archive.fragment").read_bytes(), self.original
        )
        self.assertEqual(doc["archives"][1]["members"][0]["condition"], "CRC verified")

    def test_unicode_filename(self):
        p = self.d / "étude 測定.txt"
        p.write_bytes(b"test")
        arc = self.make("unicode.7z", p.name)
        _, n, out = self.call("--yes", archive=arc)
        self.assertEqual(n["members"][0]["name"], p.name)
        self.assertEqual((out / n["members"][0]["file"]).read_bytes(), b"test")

    def test_missing_donor_still_salvages(self):
        _, n, out = self.call(
            "--yes", "--sha256", "0" * 64, "--donor", str(self.d / "absent.7z")
        )
        self.assertTrue(
            any("Cannot read the supplied donor" in f for f in n["findings"])
        )
        self.assertEqual(n["members"][0]["condition"], "CRC verified")

    def test_default_directory_collision(self):
        for i in range(2):
            cfg = parser().parse_args(
                [str(self.arc), "--seven-zip", BIN, "--non-interactive", "--yes"]
            )
            self.assertEqual(execute(cfg, lambda *_: False, lambda _: None), 0)
        self.assertTrue((self.d / "obs.7z.recovery" / "inventory.json").exists())
        self.assertTrue((self.d / "obs.7z.recovery-1" / "inventory.json").exists())

    def test_parity_insufficient(self):
        exe = os.environ.get("SEVENRESCUE_PAR2") or shutil.which("par2")
        if not exe:
            self.skipTest("Optional par2cmdline unavailable")
        index = self.d / "obs.7z.par2"
        subprocess.run(
            [exe, "c", "-q", "-t1", "-b16", "-r10", str(index), str(self.arc)],
            cwd=self.d,
            check=True,
            capture_output=True,
        )
        for vol in self.d.glob("*.vol*.par2"):
            vol.unlink()
        self.arc.write_bytes(b"junk")
        _, n, out = self.call("--yes", "--par2", str(index), "--par2-exe", exe)
        self.assertFalse((out / "parity-restored.7z").exists())
        self.assertTrue(any("PAR2 repair unsuccessful" in s for s in n["findings"]))

    def test_initial_member_accounting_and_origin(self):
        other = self.d / "logic.py"
        other.write_text("def important_function():\n    return 42\n" * 15)
        arc = self.make("pair.7z", "-ms=off", "-mx=0", self.source.name, other.name)
        b = bytearray(arc.read_bytes())
        b[40] ^= 16
        arc.write_bytes(b)
        doc, node, out = self.call("--yes", "--recover-fragments", archive=arc)
        d = doc["initial_diagnosis"]
        self.assertEqual(d["category"], "Archive data corrupted")
        self.assertEqual(
            (d["listed_files"], d["tested_good_files"], d["tested_bad_files"]),
            (2, 1, 1),
        )
        self.assertEqual(node["outcomes"]["Partially recovered / suspect"]["files"], 1)
        streams = json.loads((out / "fragment-index.json").read_text())["streams"]
        stream = next(x for x in streams if x["origin"] == "logic.py")
        rows = [json.loads(s) for s in (out / stream["file"]).read_text().splitlines()]
        self.assertTrue(
            any(
                r["kind"] == "code-like"
                and r["coordinate"] == "decoded member"
                and r["length_bytes"] > 0
                for r in rows
            )
        )
        self.assertEqual(node["checks"]["repeat_read"]["changed_segments"], 0)

    def test_manifest_checked_absence(self):
        inv = self.d / "expected.json"
        inv.write_text(
            json.dumps(
                [
                    {"Path": self.source.name, "Size": str(self.source.stat().st_size)},
                    {"Path": "lost.csv", "Size": "831"},
                ]
            )
        )
        doc, n, out = self.call("--yes", "--expected-inventory", str(inv))
        self.assertEqual(
            doc["initial_diagnosis"]["category"],
            "Expected files missing from directory",
        )
        self.assertEqual(
            n["outcomes"]["Missing from recovered directory"],
            {"files": 1, "declared_bytes": 831, "output_bytes": 0},
        )
        self.arc.write_bytes(b"")
        doc, n, out = self.call("--simulate", "--expected-inventory", str(inv))
        self.assertEqual(n["outcomes"]["Missing packed content"]["files"], 2)
        self.assertIn("zero bytes", n["verdict"])

    def test_missing_block_not_synthetic_output(self):
        volume_size = 1024
        for name, length in [
            ("aa.bin", volume_size - 32),
            ("bb.bin", volume_size),
            ("cc.bin", volume_size),
        ]:
            (self.d / name).write_bytes(bytes([ord(name[0])]) * length)
        self.make(
            "g.7z",
            "-mx=0",
            "-ms=off",
            "-mhc=off",
            "-v1024b",
            "aa.bin",
            "bb.bin",
            "cc.bin",
        )
        (self.d / "g.7z.002").unlink()
        _, n, _ = self.call("--yes", "--aggressive", archive=self.d / "g.7z.001")
        self.assertEqual(
            n["outcomes"]["Missing packed content"],
            {"files": 1, "declared_bytes": 1024, "output_bytes": 0},
        )
        row = next(m for m in n["members"] if m["name"] == "bb.bin")
        self.assertEqual(row["missing_extent"]["start"], 1024)
        self.assertNotIn("file", row)

    def test_no_batch_decoder_and_decline(self):
        off = struct.unpack_from("<Q", self.original, 12)[0]
        self.arc.write_bytes(self.original[: 32 + off])
        for args, answer in [
            (("--simulate", "--aggressive"), None),
            (("--yes", "--aggressive", "--recover-fragments"), None),
            (("--yes",), lambda msg, _: "neighboring LZMA2" not in msg),
        ]:
            _, n, out = self.call(*args, answer=answer)
            self.assertFalse(any(p["kind"] == "raw fragment" for p in n["products"]))
        self.assertIn("declined", " ".join(n["actions"]))

    def test_neighbor_property_repair(self):
        import lzma

        def frame(text):
            return lzma.compress(
                text,
                format=lzma.FORMAT_RAW,
                filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1048576}],
            )

        a = b"Alpha sample. " * 500
        b = b"Beta sample. " * 500
        first = bytearray(frame(a)[:-1])
        first[5] = 255
        joined = first + frame(b)
        h = bytearray(self.original[:32])
        fields = struct.pack("<QQI", len(joined), 25, 0x12456789)
        h[12:] = fields
        import zlib

        h[8:12] = struct.pack("<I", zlib.crc32(fields))
        self.arc.write_bytes(h + joined)
        _, n, out = self.call("--yes", answer=lambda *_: True)
        p = next(
            x for x in n["products"] if x.get("donor_frame_offset") == 32 + len(first)
        )
        self.assertEqual((out / p["file"]).read_bytes(), a + b)
        self.assertIn("unverified", p["condition"])

    def test_verdict_and_plain_output(self):
        self.arc.write_bytes(bytes(4096))
        doc, n, _ = self.call("--simulate")
        self.assertEqual(
            doc["initial_diagnosis"]["category"], "Whole file contains zeros"
        )
        self.assertIn("Every supplied byte is zero", n["verdict"])
        from rescue.interface import summary

        report = summary(doc)
        self.assertTrue(report.startswith("Whole file contains zeros"))
        self.assertIn("FINAL VERDICT", report.splitlines()[-1])
        self.assertNotIn("\x1b", report)

    def test_no_content_decoder_failure(self):
        b = bytearray(self.original)
        b[32] = 255
        b[37] = 255
        self.arc.write_bytes(b)
        _, n, _ = self.call("--yes")
        self.assertEqual(
            n["outcomes"]["Content unavailable after data error"]["files"],
            1,
            n["members"],
        )

    def test_segment_difference_localized(self):
        from rescue.checks import read_segments
        from rescue.evidence import MIB, Source

        self.arc.write_bytes(b"a" * (MIB + 3))
        _, hashes = read_segments(Source(self.arc), {})
        with self.arc.open("r+b") as f:
            f.seek(MIB + 1)
            f.write(b"b")
        report = {}
        read_segments(Source(self.arc), report, hashes)
        self.assertEqual(report["changed_segments"], 1)
        self.assertEqual(
            report["first_changed"], [{"volume": 1, "offset": MIB, "length": 3}]
        )

    def test_colored_console_plain_report(self):
        report = self.d / "output.txt"
        base = [
            sys.executable,
            str(ROOT / "sevenrescue.py"),
            str(self.arc),
            "--simulate",
            "--seven-zip",
            BIN,
        ]
        colored = subprocess.run(
            [*base, "--color", "always", "--report", str(report)],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("\x1b[1;96mInitial analysis", colored.stdout)
        clean = report.read_text(encoding="utf-8")
        self.assertNotIn("\x1b", clean)
        self.assertTrue(clean.startswith("Initial analysis shows no errors"))
        self.assertTrue(clean.splitlines()[-1].startswith("FINAL VERDICT"))
        automatic = subprocess.run(base, capture_output=True, text=True, check=True)
        self.assertNotIn("\x1b", automatic.stdout)

    def test_volume_check_result_in_report(self):
        from unittest.mock import patch

        with patch(
            "rescue.engine.disk_check",
            return_value={
                "status": "attention required",
                "detail": "Fixture volume diagnostic",
                "exit_code": 3,
            },
        ) as run:
            doc, n, _ = self.call("--simulate", "--disk-check")
        run.assert_called_once()
        self.assertEqual(n["checks"]["volume_status"]["exit_code"], 3)
        self.assertIn("Fixture volume diagnostic", " ".join(n["findings"]))

    def test_claimed_payload_entirely_absent(self):
        self.arc.write_bytes(self.original[:32])
        doc, n, _ = self.call("--simulate")
        self.assertEqual(doc["initial_diagnosis"]["shortfall"], len(self.original) - 32)
        self.assertEqual(doc["initial_diagnosis"]["payload_region_present"], 0)
        self.assertIn("none of that region is present", n["verdict"])

    def test_cli_subprocess(self):
        p = subprocess.run(
            [
                sys.executable,
                str(ROOT / "sevenrescue.py"),
                str(self.arc),
                "--simulate",
                "--seven-zip",
                BIN,
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("Member totals", p.stdout)

    def test_native_time_limit(self):
        cfg = SimpleNamespace(exe=sys.executable, timeout=0.2)
        r = invoke(cfg, ["-c", "import time; time.sleep(3)"])
        self.assertEqual(r.stopped, "time limit")

    def test_classic_lzma_lost_directory_and_parser(self):
        """A directory-free classic solid stream contains unnamed intact archive bytes."""
        import bz2
        import gzip

        outer = gzip.compress(b"first member", mtime=0)
        second = bz2.compress(b"second member")
        data = b"preamble" + outer + second + b"postscript"
        (self.d / "pair.dat").write_bytes(data)
        archive = self.make("classic.7z", "-m0=LZMA", "pair.dat")
        original = archive.read_bytes()
        end = 32 + int.from_bytes(original[12:20], "little")
        archive.write_bytes(original[:end])
        _, n, out = self.call(
            "--carve-embedded", "--norecurse", archive=archive, answer=lambda *_: True
        )
        raw = next(
            p for p in n["products"] if p.get("provider") == "LZMA1 default properties"
        )
        self.assertEqual((out / raw["file"]).read_bytes(), data)
        found = [
            p
            for p in n["products"]
            if p["kind"] == "embedded object" and p["coordinate"] == "decoded trial"
        ]
        self.assertEqual(
            [(p["offset"], (out / p["file"]).read_bytes()) for p in found],
            [(8, outer), (8 + len(outer), second)],
        )
        self.assertTrue(all("unverified" in p["condition"] for p in found))
        _, batch, _ = self.call("--simulate", "--aggressive", archive=archive)
        self.assertFalse(any(p["kind"] == "raw fragment" for p in batch["products"]))

    def test_range_donor_gate_and_digest(self):
        import hashlib

        digest = hashlib.sha256(self.original).hexdigest()
        donor = self.d / "fragment.bin"
        donor.write_bytes(b"PREFIX" + self.original[45:51] + b"tail")
        damaged = self.original[:45] + self.original[51:]
        self.arc.write_bytes(damaged)
        args = (
            "--yes",
            "--donor",
            str(donor),
            "--sha256",
            digest,
            "--donor-range",
            "45:0:6:6",
        )
        _, node, _ = self.call(*args)
        self.assertFalse(any(p.get("sha256") == digest for p in node["products"]))
        _, node, out = self.call(*args, "--aggressive")
        candidate = next(p for p in node["products"] if p.get("sha256") == digest)
        self.assertEqual((out / candidate["file"]).read_bytes(), self.original)
        self.assertEqual(self.arc.read_bytes(), damaged)
        donor.write_bytes(b"X" * 20)
        _, node, _ = self.call(*args, "--aggressive")
        self.assertTrue(any("Range donor rejected" in s for s in node["actions"]))

    def test_displaced_directory_exposes_names(self):
        archive = self.make("plain.7z", "-m0=Copy", "-mhc=off", self.source.name)
        raw = archive.read_bytes()
        archive.write_bytes(raw[:41] + raw[44:])
        _, n, out = self.call("--yes", "--aggressive", archive=archive)
        self.assertEqual(n["diagnosis"]["directory_displacement"], -3)
        self.assertTrue((out / "inventory.json").is_file())
        self.assertIn(self.source.name, (out / "inventory.json").read_text())
        self.assertFalse(any(m["condition"] == "CRC verified" for m in n["members"]))

    def test_duplicate_tail_is_a_trailer(self):
        off = 32 + int.from_bytes(self.original[12:20], "little")
        self.arc.write_bytes(self.original + self.original[off:])
        _, n, _ = self.call("--simulate")
        self.assertNotIn("directory_displacement", n["diagnosis"])
        self.assertGreater(n["diagnosis"]["surplus"], 0)

    def test_git_lfs_pointer_and_false_positive(self):
        self.arc.write_bytes(
            b"version https://git-lfs.github.com/spec/v1\noid sha256:"
            + b"3" * 64
            + b"\nsize 98765\n"
        )
        _, n, _ = self.call("--simulate")
        self.assertEqual(n["diagnosis"]["lfs_object_bytes"], 98765)
        self.assertEqual(n["diagnosis"]["lfs_object_sha256"], "3" * 64)
        self.assertIn("external", n["verdict"])
        self.arc.write_bytes(b"example\n" + self.arc.read_bytes())
        _, n, _ = self.call("--simulate")
        self.assertNotIn("lfs_object_bytes", n["diagnosis"])

    def test_png_chunks_and_offsets(self):
        import zlib

        from rescue.embedded import PNG, png_spans

        def chunk(t, d):
            return (
                struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
            )

        image = (
            PNG
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"\0\x55"))
            + chunk(b"IEND", b"")
        )
        broken = image[:-1] + bytes([image[-1] ^ 1])
        self.assertFalse(list(png_spans(broken)))
        self.assertFalse(list(png_spans(image[:-9])))
        self.arc.write_bytes(b"junk" + image + broken)
        _, n, out = self.call("--yes", "--carve-embedded", "--norecurse")
        png = [
            p
            for p in n["products"]
            if p["kind"] == "embedded object" and p["file"].endswith(".png")
        ]
        self.assertEqual(len(png), 1)
        self.assertEqual(png[0]["offset"], 4)
        self.assertEqual((out / png[0]["file"]).read_bytes(), image)
        self.assertEqual(n["outcomes"]["Fully recovered"]["files"], 0)

    def test_parity_ignores_packet_with_bad_checksum(self):
        exe = os.environ.get("SEVENRESCUE_PAR2") or shutil.which("par2")
        if not exe:
            self.skipTest("par2 required")
        index = self.d / "obs.7z.par2"
        subprocess.run(
            [exe, "c", "-q", "-t1", "-b16", "-r50", str(index), str(self.arc)],
            cwd=self.d,
            check=True,
            capture_output=True,
        )
        original = index.read_bytes()
        length = int.from_bytes(original[8:16], "little")
        corrupt = bytearray(original[:length])
        corrupt[16] ^= 1
        index.write_bytes(corrupt + original)
        self.arc.write_bytes(self.original[:41] + b"!" + self.original[42:])
        _, n, out = self.call("--yes", "--par2", str(index), "--par2-exe", exe)
        self.assertEqual((out / "parity-restored.7z").read_bytes(), self.original)
        self.assertIn("1 bad packet checksum", str(n["findings"]))

    def test_encoded_directory_and_block_layout(self):
        (self.d / "other.txt").write_bytes(b"other" * 900)
        arc = self.make("multi.7z", "-mhc=on", "-ms=off", self.source.name, "other.txt")
        _, n, _ = self.call("--simulate", archive=arc)
        d = n["diagnosis"]
        self.assertGreater(d["encoded_directory_at"], 32)
        self.assertGreater(d["encoded_directory_packed_bytes"], 0)
        self.assertEqual(d["listed_blocks"], 2)
        self.assertTrue(
            any("26." in line or "Decoder version:" in line for line in n["findings"])
        )

    def test_embedded_xz_uses_its_container_test(self):
        import lzma

        payload = b"one independently testable XZ stream" * 128
        xz = lzma.compress(payload, format=lzma.FORMAT_XZ)
        self.arc.write_bytes(b"not a directory" + xz + b"end")
        doc, node, out = self.call("--yes", "--carve-embedded")
        item = next(
            p
            for p in node["products"]
            if p["kind"] == "embedded object" and p["file"].endswith(".xz")
        )
        self.assertEqual(item["offset"], len(b"not a directory"))
        self.assertEqual((out / item["file"]).read_bytes(), xz)
        child = next(
            a for a in doc["archives"] if a["depth"] and item["file"] in a["archive"]
        )
        self.assertTrue(
            any(
                (out / m["file"]).read_bytes() == payload
                for m in child["members"]
                if m.get("file")
            )
        )

    def test_out_of_bounds_range_donor_is_excluded(self):
        donor = self.d / "short.bin"
        donor.write_bytes(b"X")
        self.arc.write_bytes(self.original[:-1])
        _, node, _ = self.call(
            "--yes",
            "--aggressive",
            "--donor",
            str(donor),
            "--donor-range",
            "0:0:1:200",
            "--sha256",
            hashlib.sha256(self.original).hexdigest(),
        )
        self.assertTrue(
            any("in-bounds byte ranges" in action for action in node["actions"])
        )
        self.assertEqual(self.arc.read_bytes(), self.original[:-1])
