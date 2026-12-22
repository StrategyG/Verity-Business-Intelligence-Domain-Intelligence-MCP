"""Penjaga human error: konfigurasi, periode, kesegaran, label PARTIAL."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts"))

from verity.mcp_server.p0_common import (  # noqa: E402
    partial_narrative_prefix, period_warnings, validate_period)
import validate_config  # noqa: E402

GOOD_ENV = {
    "VERITY_API_KEYS_JSON": '{"tenant-a": "kunci-rahasia-uji"}',
    "VERITY_PRINCIPALS_JSON": json.dumps(
        {"tenant-a": [{"api_key": "kunci-rahasia-uji",
                       "principal_id": "operator", "roles": ["approver"]}]}),
    "VERITY_STRICT_PII": "1",
    "VERITY_RETENTION_DAYS": "90",
    "VERITY_VALIDATE_NOW": "2026-12-22T00:00:00+00:00",
}


class ValidateConfigTest(unittest.TestCase):
    def _dirs(self, tmp, backup_name="verity_bi_20261221T000000Z.sql.gz",
              purge_at="2026-12-21T00:00:00+00:00", mode=0o700):
        data = Path(tmp) / "data"; data.mkdir(); os.chmod(data, mode)
        backup = Path(tmp) / "backups"; backup.mkdir()
        if backup_name:
            (backup / backup_name).write_bytes(b"x")
        if purge_at:
            (data / "purge_log.jsonl").write_text(
                json.dumps({"purged_at": purge_at}) + "\n")
        return str(data), str(backup)

    def test_good_config_passes_without_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            data, backup = self._dirs(tmp)
            errors, warnings = validate_config.validate(
                GOOD_ENV, pilot=True, backup_dir=backup, data_dir=data)
            self.assertEqual(errors, [])
            self.assertEqual(warnings, [])
            self.assertNotIn("kunci-rahasia-uji", " ".join(errors + warnings))

    def test_missing_approver_and_strict_pilot_fail(self):
        env = {"VERITY_TENANT_ID": "t", "VERITY_API_KEY": "x"}
        with tempfile.TemporaryDirectory() as tmp:
            data, backup = self._dirs(tmp)
            errors, _ = validate_config.validate(
                env, pilot=True, backup_dir=backup, data_dir=data)
            self.assertTrue(any("approver" in e for e in errors))
            self.assertTrue(any("STRICT_PII" in e for e in errors))

    def test_retention_over_90_and_loose_perms_fail(self):
        env = dict(GOOD_ENV, VERITY_RETENTION_DAYS="365")
        with tempfile.TemporaryDirectory() as tmp:
            data, backup = self._dirs(tmp, mode=0o755)
            errors, _ = validate_config.validate(
                env, pilot=True, backup_dir=backup, data_dir=data)
            self.assertTrue(any("1..90" in e for e in errors))
            self.assertTrue(any("terlalu longgar" in e for e in errors))

    def test_stale_backup_and_purge_warn(self):
        with tempfile.TemporaryDirectory() as tmp:
            data, backup = self._dirs(
                tmp, backup_name="verity_bi_20261201T000000Z.sql.gz",
                purge_at="2026-12-01T00:00:00+00:00")
            errors, warnings = validate_config.validate(
                GOOD_ENV, pilot=True, backup_dir=backup, data_dir=data)
            self.assertEqual(errors, [])
            self.assertTrue(any("backup terakhir" in w for w in warnings))
            self.assertTrue(any("purge terakhir" in w for w in warnings))

    def test_cli_exit_nonzero(self):
        proc = subprocess.run(
            [sys.executable, str(REPO / "scripts/validate_config.py"), "--pilot"],
            env={"PATH": os.environ.get("PATH", "")},
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("ERROR:", proc.stdout)


class PeriodGuardTest(unittest.TestCase):
    TODAY = date(2026, 12, 22)

    def test_reversed_long_future_rejected(self):
        for start, end in (("2026-02-01", "2026-01-01"),
                           ("2026-01-01", "2026-12-31"),
                           ("2027-06-01", "2027-06-30")):
            with self.assertRaises(ValueError):
                validate_period(start, end, today=self.TODAY)

    def test_golden_month_ok(self):
        self.assertEqual(
            validate_period("2026-01-01", "2026-01-31", today=self.TODAY),
            (date(2026, 1, 1), date(2026, 1, 31)))

    def test_warnings_empty_and_outside(self):
        start, end = date(2026, 1, 1), date(2026, 1, 31)
        self.assertTrue(period_warnings(0, [], start, end))
        self.assertTrue(period_warnings(2, [date(2025, 5, 1)], start, end))
        self.assertEqual(period_warnings(2, [date(2026, 1, 10)], start, end), [])


class PartialLabelTest(unittest.TestCase):
    def test_partial_prefix_lists_missing(self):
        prefix = partial_narrative_prefix(
            {"completeness_status": "PARTIAL",
             "missing_pillars": ["finance", "inventory"]})
        self.assertTrue(prefix.startswith("[PARTIAL"))
        self.assertIn("finance", prefix)
        self.assertIn("bukan bukti bersih", prefix)

    def test_complete_no_prefix(self):
        self.assertEqual(partial_narrative_prefix(
            {"completeness_status": "COMPLETE"}), "")

    def test_gateway_briefing_starts_partial(self):
        from verity.api.auth import ApiKeyAuthenticator
        from verity_gateway.transport.mcp_gateway import ExecutiveGatewayService
        with tempfile.TemporaryDirectory() as tmp:
            svc = ExecutiveGatewayService(
                ApiKeyAuthenticator.from_env(environ={
                    "VERITY_API_KEYS_JSON": '{"tenant-a": "k"}'}),
                data_dir=tmp, environ={})
            pulse = svc.get_executive_business_pulse("tenant-a")
            self.assertEqual(pulse["completeness_status"], "EMPTY")
            self.assertTrue(pulse["voice_briefing_60s"].startswith("[EMPTY"))


if __name__ == "__main__":
    unittest.main()
