from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import sys
import unittest

from security_log_normalizer import normalize, convert, MAX_LINE

ROOT = Path(__file__).resolve().parent


class NormalizeTest(unittest.TestCase):
    def fixture(self, name):
        return json.loads((ROOT/(name+".jsonl")).read_text())

    def test_journal_microseconds_and_minimal_fields(self):
        result = normalize(self.fixture("journal"), "journal")
        self.assertEqual(result["timestamp"], "2026-01-01T00:00:00.000001Z")
        self.assertEqual(result["asset"], "demo-edge")
        self.assertEqual(set(result), {"source", "timestamp", "asset", "event_id", "action"})

    def test_cloudtrail_and_override(self):
        result = normalize(self.fixture("cloudtrail"), "cloudtrail", "aws-audit", "demo-edge")
        self.assertEqual(result["event_id"], "demo-ct-01")
        self.assertEqual(result["source"], "aws-audit")
        self.assertEqual(result["asset"], "demo-edge")
        self.assertNotIn("userIdentity", result)

    def test_offset_and_naive_timestamp(self):
        row = self.fixture("app")
        self.assertEqual(normalize(row, "app")["timestamp"], "2026-01-01T00:03:00Z")
        row["time"] = "2026-01-01T00:00:00"
        with self.assertRaisesRegex(ValueError, "UTC offset"):
            normalize(row, "app")

    def test_stream_resumes_after_invalid_record(self):
        row = (ROOT/"app.jsonl").read_bytes()
        out, err = StringIO(), StringIO()
        result = convert(BytesIO(b"x" * (MAX_LINE + 50) + b"\nno-json\n" + row),
                         out, err, "app", None, None)
        self.assertEqual(result, 1)
        self.assertEqual(json.loads(out.getvalue())["event_id"], "demo-app-01")
        self.assertIn("skipped 2", err.getvalue())

    def test_cli_all_adapters_and_stdin(self):
        for name in ("journal", "cloudtrail", "app"):
            with self.subTest(name=name):
                cmd = [sys.executable, str(ROOT/"security_log_normalizer.py"),
                       "-", "--format", name]
                raw = (ROOT/(name+".jsonl")).read_text()
                run = subprocess.run(cmd, input=raw, text=True, capture_output=True, check=True)
                self.assertEqual(json.loads(run.stdout)["source"], name)
                self.assertIn("Normalized 1", run.stderr)
