"""Regression coverage for mixed EVE streams and offline reporting."""

import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from analyzer.claude_analyzer import MODEL, ClaudeAnalyzer
from correlator.incident_correlator import correlate
from main import load_demo_data, run_analysis
from parser.eve_parser import parse_file, parse_json_list, parse_record
from ui.dashboard import console


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.alert = dict(load_demo_data()[0], timestamp="2025-04-01T01:00:00-04:00")

    def test_offset_preserved(self):
        self.assertEqual(
            parse_record(self.alert).timestamp, datetime(2025, 4, 1, 5, tzinfo=UTC)
        )

    def test_naive_time_defaults_to_utc(self):
        record = parse_record(dict(self.alert, timestamp="2025-04-01T05:00:00"))
        self.assertIs(record.timestamp.tzinfo, UTC)
        self.assertEqual(record.timestamp, parse_record(self.alert).timestamp)

    def test_bad_records_do_not_discard_valid_neighbors(self):
        bad = [
            None,
            42,
            {},
            dict(self.alert, timestamp=""),
            dict(self.alert, timestamp="invalid"),
            dict(self.alert, alert=True),
            dict(self.alert, flow_id="nan"),
            dict(self.alert, src_ip=[]),
            dict(self.alert, alert={"severity": 9}),
        ]
        earlier = dict(self.alert, timestamp="2025-04-01T04:00:00Z")
        rows = [self.alert, *bad, earlier]
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "events.json"
            for text in [json.dumps(rows), "\n".join(map(json.dumps, rows))]:
                with self.subTest(format=text[0]):
                    log.write_text(text, encoding="utf-8")
                    self.assertEqual(
                        [r.raw for r in parse_file(log)], [earlier, self.alert]
                    )

    def test_no_ai_reports_without_provider(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch(
                "analyzer.claude_analyzer.anthropic.Anthropic",
                side_effect=AssertionError("offline mode initialized provider"),
            ),
            patch.dict("os.environ", ANTHROPIC_API_KEY="unused"),
        ):
            run_analysis(None, True, False, folder, 1)
            report = json.loads((Path(folder) / "intrusion_report.json").read_text())
            self.assertEqual(report["summary"]["total_raw_alerts"], 20)
            self.assertEqual(len(report["incidents"]), 11)
            self.assertEqual(
                report["summary"]["total_incidents"], len(report["incidents"])
            )
            self.assertIsNone(report["report_metadata"]["model"])
            self.assertTrue(
                all(
                    i["ai_triage"].startswith("[Local triage]")
                    for i in report["incidents"]
                )
            )
            markdown = (Path(folder) / "intrusion_report.md").read_text()
            self.assertIn("Triage Assessment (local)", markdown)
            self.assertNotIn(MODEL, markdown)

    def test_file_report_converts_offset_and_displays_literal_markup(self):
        alert = dict(self.alert, http={"url": "/search?q=[/red]"})
        with tempfile.TemporaryDirectory() as folder, console.capture() as capture:
            log = Path(folder) / "events.json"
            log.write_text(json.dumps(alert), encoding="utf-8")
            run_analysis(str(log), False, False, folder, 1)
            markdown = (Path(folder) / "intrusion_report.md").read_text()
            self.assertIn("2025-04-01 05:00:00 UTC", markdown)
        self.assertIn("/search?q=[/red]", capture.get())

    @patch("analyzer.claude_analyzer.anthropic.Anthropic")
    def test_partial_provider_response_falls_back_per_incident(self, provider):
        incidents = correlate(parse_json_list(load_demo_data()))[:3]
        response = provider.return_value.messages.create.return_value
        response.content[0].text = json.dumps(
            [
                {"incident_id": incidents[0].incident_id, "triage_summary": "Reviewed"},
                {
                    "incident_id": incidents[1].incident_id,
                    "triage_summary": "Invalid",
                    "remediation": None,
                },
            ]
        )
        ClaudeAnalyzer(api_key="unused").analyze_incidents(incidents)
        self.assertEqual(incidents[0].triage_model, MODEL)
        self.assertEqual(incidents[0].ai_triage, "Reviewed")
        for incident in incidents[1:]:
            self.assertIsNone(incident.triage_model)
            self.assertTrue(incident.ai_triage.startswith("[Local triage]"))
