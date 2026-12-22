"""Test server MCP overlay: Compliance/Lead Risk/Marketing/Swarm nyata.

Auth 401/200, tools/list + schema bersih, alur tool hasil diketahui dari
golden domain, isolasi tenant, healthz, smoke HTTP+stdio instance
terisolasi (tenant sintetis).
"""
import asyncio
import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from verity import __version__ as VERITY_VERSION
from verity.api.auth import ApiKeyAuthenticator, AuthenticatedPrincipal
from verity_compliance.mcp_server.server import (
    ComplianceService, create_server as create_compliance)
from verity_lead_risk.mcp_server.server import (
    LeadRiskService, create_server as create_lead)
from verity_marketing.mcp_server.server import (
    MarketingService, create_server as create_marketing)
from verity_swarm.mcp_server.server import (
    SwarmService, create_server as create_swarm)

TENANT_A, TENANT_B = "tenant-a", "tenant-b"
KEY_A = "test-key-a-bukan-kredensial-asli"
KEY_B = "test-key-b-bukan-kredensial-asli"
REPO = Path(__file__).resolve().parents[1]

SERVERS = [
    ("compliance", "verity_compliance.mcp_server.server",
     "verity-compliance-mcp", 3),
    ("lead_risk", "verity_lead_risk.mcp_server.server",
     "verity-lead-risk-mcp", 3),
    ("marketing", "verity_marketing.mcp_server.server",
     "verity-marketing-mcp", 3),
    ("swarm", "verity_swarm.mcp_server.server", "verity-swarm-mcp", 17),
]


def _auth():
    return ApiKeyAuthenticator(static_key_map={KEY_A: TENANT_A, KEY_B: TENANT_B})


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _rpc(port, key, method, params=None, session=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                       "params": params or {}}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", data=body,
                                 method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json, text/event-stream")
    if key:
        req.add_header("Authorization", f"Bearer {key}")
    if session:
        req.add_header("Mcp-Session-Id", session)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, dict(resp.headers), resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read().decode()


def _parse(raw):
    for line in raw.splitlines():
        if line.startswith("data:"):
            return json.loads(line[5:].strip())
    return json.loads(raw) if raw.strip() else {}


class TestSchemaDanAlurDomain(unittest.TestCase):
    def _tools(self, create, service):
        mcp = create(service)
        tools = asyncio.run(mcp.list_tools())
        return mcp, tools

    def test_schema_bersih_semua_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"VERITY_DATA_DIR": tmp}
            cases = [
                (create_compliance, ComplianceService(_auth(), environ=env), 3),
                (create_lead, LeadRiskService(_auth(), environ=env), 3),
                (create_marketing, MarketingService(_auth(), environ=env), 3),
                (create_swarm, SwarmService(_auth(), environ=env), 17),
            ]
            for create, service, expected in cases:
                mcp, tools = self._tools(create, service)
                self.assertEqual(len(tools), expected)
                self.assertEqual(mcp._mcp_server.version, VERITY_VERSION)
                blob = json.dumps([t.inputSchema for t in tools])
                for forbidden in ("api_key", "file_uri", "raw_account_no",
                                  "bank_account_number", "npwp_number",
                                  "permit_number\"", "counterparty_npwp\""):
                    self.assertNotIn(forbidden, blob)

    def test_compliance_golden_dan_isolasi(self):
        with tempfile.TemporaryDirectory() as tmp:
            svc = ComplianceService(_auth(), environ={"VERITY_DATA_DIR": tmp})
            r = svc.audit_compliance(TENANT_A, "2026-12-21", sla_snapshots=[{
                "store_code": "ST-1", "seller_tier": "MALL", "lsr_pct": "6.20",
                "nfr_pct": "2.00", "quarterly_penalty_points": 1,
                "estimated_penalty_exposure": "2800000"}])
            self.assertTrue(r["advisory_only"])
            self.assertEqual(r["total_penalty_takedown_exposure"], "2800000.00")
            self.assertEqual(r["findings"][0]["category"],
                             "SLA_PENALTY_THRESHOLD_BREACH")
            again = svc.get_report(TENANT_A, r["audit_run_id"])
            self.assertEqual(again["audit_run_id"], r["audit_run_id"])
            with self.assertRaises(ValueError):
                svc.get_report(TENANT_B, r["audit_run_id"])
            briefing = svc.render_briefing(
                TENANT_A, r["audit_run_id"], "Eksposur Rp2.800.000")
            self.assertIn("ADVISORY-ONLY", briefing["briefing"])
            with self.assertRaises(ValueError):  # NPWP penuh ditolak
                svc.audit_compliance(TENANT_A, "2026-12-21", tax_items=[{
                    "invoice_ref": "INV-1", "counterparty_npwp_last4": "01.234.567",
                    "gross_amount": "10000000", "withheld_tax": "100000",
                    "tax_scheme": "PPH23"}])

    def test_lead_risk_golden_masking_dan_isolasi(self):
        with tempfile.TemporaryDirectory() as tmp:
            svc = LeadRiskService(_auth(), environ={"VERITY_DATA_DIR": tmp})
            r = svc.evaluate_lead_risk(TENANT_A, {
                "prospect_code": "PR-001", "entity_type": "PT",
                "entity_legal_name": "PT Nusantara Distribusi",
                "bank_account_holder_name": "PT Nusantara Distribusi",
                "bank_account_last4": "7890", "npwp_last4": "0000",
                "npwp_present": True, "has_nib": True,
                "has_uu_pdp_consent": True,
                "requested_credit_limit": "50000000",
                "monthly_net_cashflows": ["40000000", "42000000",
                                          "44000000", "41000000"],
                "monthly_debt_service": "20000000", "mutations": []})
            self.assertEqual(r["advisory_decision"], "APPROVE_ADVISORY")
            self.assertEqual(r["recommended_top_days"], 30)
            self.assertEqual(r["bank_account_masked"], "ACCT_****7890")
            self.assertNotIn("PT Nusantara", json.dumps(r))
            with self.assertRaises(ValueError):
                svc.get_report(TENANT_B, r["scorecard_id"])

    def test_marketing_golden_10jt_waste(self):
        campaigns = [
            {"campaign_id": "C-OK-1", "channel": "shopee_ads", "sku_code": "SKU-HERO",
             "ad_spend": "21600000", "attributed_gmv": "160000000",
             "cogs_and_packaging": "65000000", "platform_fee": "12000000"},
            {"campaign_id": "C-OK-2", "channel": "tiktok_ads", "sku_code": "SKU-HERO",
             "ad_spend": "10150000", "attributed_gmv": "85000000",
             "cogs_and_packaging": "35000000", "platform_fee": "6000000"},
            {"campaign_id": "C-OK-3", "channel": "meta_ads", "sku_code": "SKU-HERO",
             "ad_spend": "7500000", "attributed_gmv": "60000000",
             "cogs_and_packaging": "25000000", "platform_fee": "4000000"},
            {"campaign_id": "C-OK-4", "channel": "affiliate", "sku_code": "SKU-HERO",
             "ad_spend": "0", "attributed_gmv": "25000000",
             "cogs_and_packaging": "10000000", "platform_fee": "1500000",
             "affiliate_commission": "3250000"},
            {"campaign_id": "C-OOS", "channel": "shopee_ads", "sku_code": "SKU-GLOW-01",
             "ad_spend": "3400000", "attributed_gmv": "5000000",
             "cogs_and_packaging": "2500000", "platform_fee": "400000",
             "days_of_stock_cover": "1.50"},
            {"campaign_id": "C-NEG", "channel": "tiktok_ads", "sku_code": "SKU-SERUM-02",
             "ad_spend": "4850000", "attributed_gmv": "20370000",
             "cogs_and_packaging": "12000000", "platform_fee": "2500000",
             "voucher_subsidy": "2650000"},
            {"campaign_id": "C-AFF", "channel": "affiliate", "sku_code": "SKU-THIN-03",
             "ad_spend": "0", "attributed_gmv": "17500000",
             "cogs_and_packaging": "14500000", "platform_fee": "1500000",
             "voucher_subsidy": "1500000", "affiliate_commission": "1750000"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            svc = MarketingService(_auth(), environ={"VERITY_DATA_DIR": tmp})
            r = svc.audit_marketing_profit(TENANT_A, "350000000", campaigns)
            self.assertEqual(r["total_ad_waste"], "10000000.00")
            self.assertEqual(r["total_ad_spend"], "52500000.00")
            empty = svc.audit_marketing_profit(TENANT_A, "0", [])
            self.assertEqual(empty["total_ad_waste"], "0.00")
            self.assertEqual(empty["input_counts"], {"campaigns": 0})
            with self.assertRaises(ValueError):
                svc.get_report(TENANT_B, r["audit_run_id"])

    def test_swarm_state_persisten_isolasi_dan_kalkulasi(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"VERITY_DATA_DIR": tmp}
            svc = SwarmService(_auth(), environ=env)
            agents = svc.list_swarm_agents(TENANT_A)
            self.assertEqual(agents["agent_count"], 14)
            self.assertEqual(agents["unique_tools"], 44)
            entry = svc.enqueue_hitl_action(
                TENANT_A, "hitl-1", "HITL-Approval-Dispatcher",
                "dispatch_hitl_action", "1000000")
            replay = svc.enqueue_hitl_action(
                TENANT_A, "hitl-1", "HITL-Approval-Dispatcher",
                "dispatch_hitl_action", "1000000")
            self.assertTrue(replay["idempotent_replay"])
            # restart service: state tetap ada
            svc2 = SwarmService(_auth(), environ=env)
            done = svc2.approve_hitl_action(
                TENANT_A, "hitl-1", entry["fencing_token"],
                principal=AuthenticatedPrincipal(TENANT_A, "pemilik", frozenset({"approver"})))
            self.assertEqual(done["status"], "DISPATCHED")
            with self.assertRaises(Exception):  # tenant B tidak melihat antrean A
                svc2.approve_hitl_action(TENANT_B, "hitl-1",
                                         entry["fencing_token"],
                                         principal=AuthenticatedPrincipal(TENANT_B, "pemilik", frozenset({"approver"})))
            ticket = svc.register_recovery_ticket(TENANT_A, "CLM-1", "5000000")
            again = svc.register_recovery_ticket(TENANT_A, "CLM-1", "5000000")
            self.assertTrue(again["idempotent_replay"])
            moved = svc.transition_recovery_ticket(
                TENANT_A, "CLM-1", "APPROVED", ticket["fencing_token"])
            self.assertEqual(moved["state"], "APPROVED")
            telemetry = svc.recovery_telemetry(TENANT_B)
            self.assertEqual(telemetry["total_claimed_idr"], "0.00")
            alert = svc.validate_schema_headers(
                TENANT_A, "shopee", ["kolom_asing"], "job-1")
            self.assertEqual(alert["status"], "QUARANTINED")
            reloaded = svc.hot_reload_rule_pack(TENANT_A, "shopee", ["kolom_asing"])
            self.assertEqual(reloaded["replayed_job_ids"], ["job-1"])
            sim = svc.simulate_what_if(TENANT_A, {
                "monthly_gmv": "100000000", "cogs_pct": "50.00",
                "admin_fee_pct": "8.50", "voucher_pct": "11.50",
                "fixed_ad_spend": "10000000", "fixed_ops_cost": "5000000"},
                "1.00", "0.00")
            self.assertEqual(sim["additional_cost"], "1000000.00")
            meta = svc.ingest_attachment_metadata(
                TENANT_A, "/Marketplace", "orders.csv",
                base64.b64encode(b"a,b\n1,2\n3,4\n").decode(), True, True)
            self.assertEqual(meta["row_count"], 2)
            self.assertFalse(meta["raw_file_persisted"])


class TestSmokeOverlayHttpStdio(unittest.TestCase):
    def _env(self, tmp):
        env = dict(os.environ)
        env.update({
            "PYTHONPATH": str(REPO / "src"),
            "VERITY_API_KEYS_JSON": json.dumps({TENANT_A: KEY_A, TENANT_B: KEY_B}),
            "VERITY_DATA_DIR": tmp,
            "VERITY_STDIO_API_KEY": KEY_A,
            "VERITY_STDIO_TENANT_ID": TENANT_A,
        })
        return env

    def test_smoke_http_semua_server(self):
        init = {"protocolVersion": "2025-03-26", "capabilities": {},
                "clientInfo": {"name": "overlay-test", "version": "1.0"}}
        for pillar, module, server_name, tool_count in SERVERS:
            with self.subTest(pillar=pillar), \
                    tempfile.TemporaryDirectory() as tmp:
                port = _free_port()
                proc = subprocess.Popen(
                    [sys.executable, "-m", module,
                     "--transport", "streamable-http",
                     "--host", "127.0.0.1", "--port", str(port)],
                    cwd=REPO, env=self._env(tmp),
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    status = 0
                    deadline = time.time() + 30
                    while time.time() < deadline:
                        try:
                            status, _, _ = _rpc(port, None, "initialize", init)
                            break
                        except Exception:
                            time.sleep(0.25)
                    self.assertEqual(status, 401)
                    status, _, _ = _rpc(port, "key-salah", "initialize", init)
                    self.assertEqual(status, 401)
                    with urllib.request.urlopen(
                            f"http://127.0.0.1:{port}/healthz", timeout=10) as resp:
                        health = json.loads(resp.read().decode())
                    self.assertEqual(health, {"status": "ok", "pillar": pillar,
                                              "version": VERITY_VERSION})
                    status, headers, raw = _rpc(port, KEY_A, "initialize", init)
                    self.assertEqual(status, 200)
                    info = _parse(raw)["result"]["serverInfo"]
                    self.assertEqual(info["name"], server_name)
                    self.assertEqual(info["version"], VERITY_VERSION)
                    session = (headers.get("Mcp-Session-Id")
                               or headers.get("mcp-session-id"))
                    status, _, raw = _rpc(port, KEY_A, "tools/list", {},
                                          session=session)
                    self.assertEqual(status, 200)
                    self.assertEqual(len(_parse(raw)["result"]["tools"]), tool_count)
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except Exception:
                        proc.kill()

    def test_smoke_stdio_semua_server(self):
        for pillar, module, server_name, _ in SERVERS:
            with self.subTest(pillar=pillar), \
                    tempfile.TemporaryDirectory() as tmp:
                proc = subprocess.Popen(
                    [sys.executable, "-m", module, "--transport", "stdio"],
                    cwd=REPO, env=self._env(tmp), stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                try:
                    proc.stdin.write(json.dumps({
                        "jsonrpc": "2.0", "id": 1, "method": "initialize",
                        "params": {"protocolVersion": "2025-03-26",
                                   "capabilities": {},
                                   "clientInfo": {"name": "overlay-test",
                                                  "version": "1.0"}}}) + "\n")
                    proc.stdin.flush()
                    result = json.loads(proc.stdout.readline())["result"]
                    self.assertEqual(result["serverInfo"]["name"], server_name)
                    self.assertEqual(result["serverInfo"]["version"], VERITY_VERSION)
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except Exception:
                        proc.kill()

    def test_tanpa_kredensial_menolak_start(self):
        for pillar, module, _, _ in SERVERS:
            with self.subTest(pillar=pillar):
                env = dict(os.environ)
                env["PYTHONPATH"] = str(REPO / "src")
                for var in ("VERITY_API_KEYS_JSON", "VERITY_TENANT_ID",
                            "VERITY_API_KEY", "VERITY_STDIO_API_KEY"):
                    env.pop(var, None)
                proc = subprocess.run(
                    [sys.executable, "-m", module,
                     "--transport", "streamable-http",
                     "--port", str(_free_port())],
                    cwd=REPO, env=env, capture_output=True, text=True, timeout=30)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("ERR_CONFIG", proc.stderr + proc.stdout)


if __name__ == "__main__":
    unittest.main()
