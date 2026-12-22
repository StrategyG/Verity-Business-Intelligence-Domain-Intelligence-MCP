"""Artefak deploy persisten: compose prod, systemd, proxy, cron."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PILLARS = ["marketplace", "finance", "inventory", "gateway", "compliance",
           "lead_risk", "marketing", "swarm", "dot_os"]


class DeployArtifactsTest(unittest.TestCase):
    def test_compose_prod_nine_pillars_postgres(self):
        text = (ROOT / "docker-compose.prod.yml").read_text()
        for pillar in PILLARS:
            self.assertIn(f"  {pillar}:", text)
            self.assertIn(f"verity_{pillar}_mcp", text)
        self.assertIn("postgres:16-alpine", text)
        self.assertIn("restart: unless-stopped", text)
        self.assertIn("127.0.0.1:8000:8000", text)
        self.assertIn("127.0.0.1:8080:8080", text)
        self.assertNotIn('"0.0.0.0:', text)
        # Migrasi init 0001-0015 semua terpasang.
        for n in range(1, 16):
            self.assertIn(f"/{n:02d}_", text)
        # Env wajib tanpa default rahasia.
        for env in ["VERITY_API_KEYS_JSON:?", "VERITY_PRINCIPALS_JSON:?",
                    "POSTGRES_PASSWORD:?", "VERITY_APP_DB_PASSWORD:?",
                    "VERITY_REVERSE_MCP_WEBHOOK_SECRET:?"]:
            self.assertIn(env, text)
        self.assertIn("APP_ENV: production", text)
        self.assertIn("healthcheck:", text)

    def test_systemd_units(self):
        base = ROOT / "deploy" / "systemd"
        unit = (base / "verity-pillar@.service").read_text()
        self.assertIn("Restart=on-failure", unit)
        target = (base / "verity-stack.target").read_text()
        for pillar in PILLARS:
            self.assertIn(f"verity-pillar@{pillar}.service", target)
        for name in ["verity-backup.timer", "verity-purge.timer",
                     "verity-watcher.service", "verity-watcher.timer",
                     "install-systemd.sh"]:
            self.assertTrue((base / name).exists(), name)
        purge = (base / "verity-purge.service").read_text()
        exec_lines = [ln for ln in purge.splitlines()
                      if ln.startswith("ExecStart=")]
        self.assertTrue(exec_lines)
        self.assertNotIn("--confirm", exec_lines[0])  # timer hanya dry-run

    def test_proxy_and_cron_examples_not_active(self):
        self.assertTrue((ROOT / "deploy/proxy/Caddyfile.example").exists())
        self.assertTrue(
            (ROOT / "deploy/proxy/nginx-verity.conf.example").exists())
        cron = (ROOT / "deploy/cron/verity.cron.example").read_text()
        self.assertIn("backup_postgres.sh", cron)
        self.assertIn("retention_purge.py", cron)

    def test_runbook_honest_status(self):
        text = (ROOT / "docs/DEPLOY-PERSISTEN.md").read_text()
        self.assertIn("pilot-ready, bukan", text)
        self.assertIn("Checklist go-live", text)


if __name__ == "__main__":
    unittest.main()
