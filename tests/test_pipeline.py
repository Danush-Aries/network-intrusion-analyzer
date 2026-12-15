"""Regression coverage for mixed EVE streams and offline reporting."""
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from main import load_demo_data, run_analysis
from parser.eve_parser import parse_file, parse_record


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.alert = dict(load_demo_data()[0], timestamp="2025-04-01T01:00:00-04:00")

    def test_offset_preserved(self):
        self.assertEqual(parse_record(self.alert).timestamp,
                         datetime(2025, 4, 1, 5, tzinfo=timezone.utc))

    def test_bad_records_do_not_discard_valid_neighbors(self):
        bad = [None, 42, {}, dict(self.alert, timestamp=""),
               dict(self.alert, timestamp="invalid"), dict(self.alert, alert=True),
               dict(self.alert, flow_id="nan"), dict(self.alert, src_ip=[])]
        earlier = dict(self.alert, timestamp="2025-04-01T04:00:00Z")
        rows = [self.alert, *bad, earlier]
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "events.json"
            for text in [json.dumps(rows), "\n".join(map(json.dumps, rows))]:
                with self.subTest(format=text[0]):
                    log.write_text(text, encoding="utf-8")
                    self.assertEqual([r.raw for r in parse_file(log)], [earlier, self.alert])

    def test_no_ai_reports_without_provider(self):
        with tempfile.TemporaryDirectory() as folder, patch(
            "analyzer.claude_analyzer.anthropic.Anthropic",
            side_effect=AssertionError("offline mode initialized provider")
        ), patch.dict("os.environ", ANTHROPIC_API_KEY="unused"):
            run_analysis(None, True, False, folder, 1)
            report = json.loads((Path(folder) / "intrusion_report.json").read_text())
            self.assertGreater(len(report["incidents"]), 0)
            self.assertEqual(report["summary"]["total_incidents"], len(report["incidents"]))
            self.assertTrue((Path(folder) / "intrusion_report.md").stat().st_size)
