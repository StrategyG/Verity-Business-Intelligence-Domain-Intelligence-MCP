"""Test Executive Gateway MCP modern: setara tiga pilar, data persisten nyata.

Auth header, schema bersih, pulse/queue/briefing dari audit run persisten
Marketplace+Finance+Inventory yang di-ingest+reconcile dulu (hasil
diketahui), keadaan kosong/PARTIAL jujur, isolasi tenant, healthz, smoke
HTTP 401/200 + stdio (instance terisolasi, tenant sintetis).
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

from verity.api.auth import ApiKeyAuthenticator, UnauthorizedTenantError
from verity.mcp_server.local_store import FileAuditStore
from verity.mcp_server.p0_common import FilePillarStore
from verity.mcp_server.server import VerityMcpService
from verity_finance.mcp_server.server import SOURCE_TYPES as FINANCE_TYPES
from verity_finance.mcp_server.server import VerityFinanceMcpService
from verity_gateway.mcp_server.server import build_default_service, create_server
from verity_gateway.transport.mcp_gateway import ExecutiveGatewayService
from verity_inventory.mcp_server.server import REPORT_TYPES as INVENTORY_TYPES
from verity_inventory.mcp_server.server import InventoryMcpService

TENANT_A, TENANT_B = "tenant-a", "tenant-b"
KEY_A = "test-key-a-bukan-kredensial-asli"
KEY_B = "test-key-b-bukan-kredensial-asli"
REPO = Path(__file__).resolve().parents[1]
GOLDEN = Path(__file__).resolve().parent / "golden_datasets"

BANK_CSV = (
    "Tanggal,Keterangan,Debit,Kredit,Saldo\n"
    "2026-10-10,SETTLEMENT QRIS BATCH-QR1,0,9930000,9930000\n"
    "2026-10-12,BAYAR AP-992 SUP_KABEL,3500000,0,6430000\n"
).encode()
SETTLE_CSV = (
    "provider_code,payment_method,settlement_date,batch_ref,gross_amount,mdr_fee_actual,net_settlement_amount\n"
    "QRIS_BCA,QRIS,2026-10-10,BATCH-QR1,10000000.00,70000.00,9930000.00\n"
).encode()
MOVEMENTS_CSV = (
    "sku_code,movement_type,qty,unit_cost_idr,warehouse_code,order_sn\n"
    "SKU-1,OPENING,100,50000,WH-01,OP-1\n"
    "SKU-1,OUTBOUND_ORDER,30,50000,WH-01,ORD-1\n"
).encode()
OPNAME_CSV = b"SKU,Qty,HPP\nSKU-1,60,50000\n"


def _auth():
    return ApiKeyAuthenticator(static_key_map={KEY_A: TENANT_A, KEY_B: TENANT_B})


def seed_pillars(data_dir: Path, tenant: str = TENANT_A) -> dict:
    """Ingest+reconcile ketiga pilar ke store persisten bersama.

    Hasil diketahui: Marketplace leakage Rp16.000, Finance Rp3.500.000,
    Inventory Rp500.000 -> total Gateway Rp4.016.000, 4 tindakan.
    """
    auth = _auth()
    mp = VerityMcpService(authenticator=auth, store=FileAuditStore(data_dir))
    for report_type, fname in (("orders", "golden_orders.csv"),
                               ("settlements", "golden_settlements.csv"),
                               ("sku_cogs", "golden_sku_cogs.csv")):
        mp.ingest_marketplace_report(
            tenant, "shopee_id", report_type, (GOLDEN / fname).read_bytes(),
            fname, "2026-01-01", "2026-01-31")
    mp_run = mp.reconcile_settlement_and_fees(tenant, "2026-01-01", "2026-01-31")

    fin = VerityFinanceMcpService(
        authenticator=auth,
        store=FilePillarStore("finance", FINANCE_TYPES, data_dir=data_dir))
    fin.ingest_finance_statement(
        tenant, "bank_mutation", BANK_CSV, "mutasi.csv",
        "2026-10-01", "2026-10-31", bank_code="BCA", account_last4="7890")
    fin.ingest_finance_statement(
        tenant, "qris_pos_settlement", SETTLE_CSV, "qris.csv",
        "2026-10-01", "2026-10-31")
    fin_run = fin.reconcile_cash_and_invoices(tenant, "2026-10-01", "2026-10-31")

    inv = InventoryMcpService(
        authenticator=auth,
        store=FilePillarStore("inventory", INVENTORY_TYPES, data_dir=data_dir))
    inv.ingest_inventory_report(
        tenant, "stock_movements", "WH-01", MOVEMENTS_CSV, "movements.csv",
        "2026-05-01", "2026-05-31")
    inv.ingest_inventory_report(
        tenant, "stock_opname", "WH-01", OPNAME_CSV, "opname.csv",
        "2026-05-01", "2026-05-31")
    inv_run = inv.reconcile_inventory_and_returns(tenant, "2026-05-01", "2026-05-31")
    return {"marketplace": mp_run["audit_run_id"],
            "finance": fin_run["audit_run_id"],
            "inventory": inv_run["audit_run_id"]}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestGatewayModern(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data_dir = Path(self.tmp.name) / "data"
        self.svc = ExecutiveGatewayService(
            authenticator=_auth(), data_dir=self.data_dir, environ={})

    def test_schema_bersih_tiga_tool(self):
        tools = asyncio.run(create_server(self.svc).list_tools())
        self.assertEqual({t.name for t in tools}, {
            "get_executive_business_pulse", "get_urgent_action_queue",
            "verify_and_format_voice_briefing"})
        for tool in tools:
            props = set(tool.inputSchema.get("properties", {}))
            for banned in ("api_key", "file_uri", "raw_account_no", "tenant_id"):
                self.assertNotIn(banned, props, tool.name)

    def test_pulse_queue_briefing_dari_data_persisten(self):
        run_ids = seed_pillars(self.data_dir)
        # Service baru (restart): data dibaca dari disk, bukan memori injeksi.
        svc = ExecutiveGatewayService(
            authenticator=_auth(), data_dir=self.data_dir, environ={})
        pulse = svc.get_executive_business_pulse(TENANT_A)
        self.assertEqual(pulse["completeness_status"], "COMPLETE")
        self.assertEqual(pulse["active_modules"],
                         ["MCP1_MARKETPLACE", "MCP2_FINANCE", "MCP3_INVENTORY"])
        m = pulse["executive_metrics_locked"]
        self.assertEqual(m["marketplace_leakage_idr"], "16000.00")
        self.assertEqual(m["finance_leakage_idr"], "3500000.00")
        self.assertEqual(m["inventory_leakage_idr"], "500000.00")
        self.assertEqual(m["total_direct_leakage_idr"], "4016000.00")
        self.assertEqual(m["urgent_actions_count"], 4)
        self.assertIn("Rp4.016.000", pulse["voice_briefing_60s"])
        for pillar, run_id in run_ids.items():
            prov = pulse["provenance"]["pillars"][pillar]
            self.assertEqual(prov["status"], "AVAILABLE")
            self.assertEqual(prov["audit_run_id"], run_id)
            self.assertTrue(prov["stored_at"])

        queue = svc.get_urgent_action_queue(TENANT_A, limit=5)
        self.assertEqual(queue["completeness_status"], "COMPLETE")
        self.assertEqual([a["impact_idr"] for a in queue["actions"]],
                         ["3500000.00", "500000.00", "12000.00", "4000.00"])
        self.assertTrue(all(a["human_approval_required"] for a in queue["actions"]))

        ok = svc.verify_and_format_voice_briefing(
            TENANT_A, "Kebocoran bersih Rp4.016.000 dari 3 modul aktif.",
            pulse["pulse_id"])
        self.assertTrue(ok["verified"])
        bad = svc.verify_and_format_voice_briefing(
            TENANT_A, "Kebocoran mencapai Rp99.000.000.", pulse["pulse_id"])
        self.assertFalse(bad["verified"])
        self.assertTrue(bad["used_fallback"])
        self.assertEqual(bad["safe_text"], pulse["voice_briefing_60s"])

        # Pulse persisten: service baru sesudah restart tetap bisa verifikasi.
        svc2 = ExecutiveGatewayService(
            authenticator=_auth(), data_dir=self.data_dir, environ={})
        self.assertTrue(svc2.verify_and_format_voice_briefing(
            TENANT_A, pulse["voice_briefing_60s"], pulse["pulse_id"])["verified"])

    def test_kosong_dan_partial_jujur_tanpa_angka_karangan(self):
        pulse = self.svc.get_executive_business_pulse(TENANT_A)
        self.assertEqual(pulse["completeness_status"], "EMPTY")
        self.assertEqual(pulse["active_modules"], [])
        self.assertEqual(pulse["completeness"]["missing_pillars"],
                         ["marketplace", "finance", "inventory"])
        for pillar in ("marketplace", "finance", "inventory"):
            self.assertEqual(pulse["provenance"]["pillars"][pillar]["status"], "MISSING")
        self.assertEqual(
            pulse["executive_metrics_locked"]["total_direct_leakage_idr"], "0.00")
        queue = self.svc.get_urgent_action_queue(TENANT_A)
        self.assertEqual(queue["actions"], [])
        self.assertEqual(queue["completeness_status"], "EMPTY")

        # Hanya Marketplace terisi -> PARTIAL, pilar lain dinyatakan hilang.
        auth = _auth()
        mp = VerityMcpService(authenticator=auth, store=FileAuditStore(self.data_dir))
        for report_type, fname in (("orders", "golden_orders.csv"),
                                   ("settlements", "golden_settlements.csv"),
                                   ("sku_cogs", "golden_sku_cogs.csv")):
            mp.ingest_marketplace_report(
                TENANT_A, "shopee_id", report_type, (GOLDEN / fname).read_bytes(),
                fname, "2026-01-01", "2026-01-31")
        mp.reconcile_settlement_and_fees(TENANT_A, "2026-01-01", "2026-01-31")
        pulse = self.svc.get_executive_business_pulse(TENANT_A)
        self.assertEqual(pulse["completeness_status"], "PARTIAL")
        self.assertEqual(pulse["active_modules"], ["MCP1_MARKETPLACE"])
        self.assertEqual(pulse["completeness"]["missing_pillars"],
                         ["finance", "inventory"])
        self.assertEqual(
            pulse["executive_metrics_locked"]["total_direct_leakage_idr"], "16000.00")

        # Filter periode yang tidak cocok: jujur kosong untuk periode itu.
        pulse = self.svc.get_executive_business_pulse(TENANT_A, "2025-12")
        self.assertEqual(pulse["completeness_status"], "EMPTY")
        with self.assertRaises(ValueError):
            self.svc.get_executive_business_pulse(TENANT_A, "2026-13")
        with self.assertRaises(ValueError):
            self.svc.get_urgent_action_queue(TENANT_A, limit=0)

    def test_isolasi_tenant(self):
        seed_pillars(self.data_dir, TENANT_A)
        pulse_a = self.svc.get_executive_business_pulse(TENANT_A)
        pulse_b = self.svc.get_executive_business_pulse(TENANT_B)
        self.assertEqual(pulse_b["completeness_status"], "EMPTY")
        self.assertEqual(self.svc.get_urgent_action_queue(TENANT_B)["actions"], [])
        with self.assertRaises(UnauthorizedTenantError):
            self.svc.verify_and_format_voice_briefing(
                TENANT_B, "Test", pulse_a["pulse_id"])

    def test_tanpa_kredensial_tidak_ada_fallback(self):
        svc = build_default_service(environ={"VERITY_DATA_DIR": str(self.data_dir)})
        self.assertFalse(svc.auth.has_credentials)
        with self.assertRaises(UnauthorizedTenantError):
            svc.auth.authenticate_headers({"X-API-Key": "verity-gateway-dev-key"})


def _rpc(port, key, method, params=None, session=None, path="/mcp"):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                       "params": params or {}}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body, method="POST")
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


class TestSmokeGatewayHttpStdio(unittest.TestCase):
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

    def test_smoke_http_healthz_auth_tools_dan_pulse(self):
        port = _free_port()
        with tempfile.TemporaryDirectory() as tmp:
            seed_pillars(Path(tmp), TENANT_A)
            proc = subprocess.Popen(
                [sys.executable, "-m", "verity_gateway.mcp_server.server",
                 "--transport", "streamable-http",
                 "--host", "127.0.0.1", "--port", str(port)],
                cwd=REPO, env=self._env(tmp),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                init = {"protocolVersion": "2025-03-26", "capabilities": {},
                        "clientInfo": {"name": "gateway-test", "version": "1.0"}}
                deadline = time.time() + 30
                status = 0
                while time.time() < deadline:
                    try:
                        status, _, _ = _rpc(port, None, "initialize", init)
                        break
                    except Exception:
                        time.sleep(0.25)
                self.assertEqual(status, 401)  # tanpa auth ditolak sebelum initialize
                status, _, _ = _rpc(port, "key-salah", "initialize", init)
                self.assertEqual(status, 401)

                with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/healthz", timeout=10) as resp:
                    health = json.loads(resp.read().decode())
                self.assertEqual(health["status"], "ok")
                self.assertEqual(health["pillar"], "gateway")
                from verity import __version__ as verity_version
                self.assertEqual(health["version"], verity_version)

                status, headers, raw = _rpc(port, KEY_A, "initialize", init)
                self.assertEqual(status, 200)
                info = _parse(raw)["result"]["serverInfo"]
                self.assertEqual(info["name"], "verity-executive-gateway")
                self.assertEqual(info["version"], verity_version)
                session = headers.get("Mcp-Session-Id") or headers.get("mcp-session-id")
                status, _, raw = _rpc(port, KEY_A, "tools/list", {}, session=session)
                self.assertEqual(status, 200)
                tools = _parse(raw)["result"]["tools"]
                self.assertEqual(len(tools), 3)
                status, _, raw = _rpc(
                    port, KEY_A, "tools/call",
                    {"name": "get_executive_business_pulse", "arguments": {}},
                    session=session)
                self.assertEqual(status, 200)
                self.assertIn("4016000.00", raw)
                self.assertIn("COMPLETE", raw)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except Exception:
                    proc.kill()

    def test_smoke_stdio(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.Popen(
                [sys.executable, "-m", "verity_gateway.mcp_server.server",
                 "--transport", "stdio"],
                cwd=REPO, env=self._env(tmp), stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            try:
                proc.stdin.write(json.dumps({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                               "clientInfo": {"name": "gateway-test", "version": "1.0"}}}) + "\n")
                proc.stdin.flush()
                line = proc.stdout.readline()
                result = json.loads(line)["result"]
                self.assertEqual(result["serverInfo"]["name"], "verity-executive-gateway")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except Exception:
                    proc.kill()

    def test_tanpa_kredensial_menolak_start(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO / "src")
        for var in ("VERITY_API_KEYS_JSON", "VERITY_TENANT_ID", "VERITY_API_KEY",
                    "VERITY_STDIO_API_KEY"):
            env.pop(var, None)
        proc = subprocess.run(
            [sys.executable, "-m", "verity_gateway.mcp_server.server",
             "--transport", "streamable-http", "--port", str(_free_port())],
            cwd=REPO, env=env, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("ERR_CONFIG", proc.stderr + proc.stdout)


if __name__ == "__main__":
    unittest.main()
