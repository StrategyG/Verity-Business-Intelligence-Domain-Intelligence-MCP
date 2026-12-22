"""Test P0 pilar Finance + Inventory: kontrak setara Marketplace.

Auth header, schema bersih, ingest base64 aman + idempotent, persistensi
restart, isolasi tenant, completeness gate, alur tool penuh, smoke HTTP
401/200 dan stdio kedua server (instance terisolasi, tenant sintetis).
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
from verity.mcp_server.p0_common import FilePillarStore, decode_upload_base64
from verity_finance.mcp_server.server import (
    SOURCE_TYPES as FINANCE_TYPES,
    VerityFinanceMcpService,
    build_default_service as build_finance,
    create_server as create_finance_server,
)
from verity_inventory.mcp_server.server import (
    REPORT_TYPES as INVENTORY_TYPES,
    InventoryMcpService,
    build_default_service as build_inventory,
    create_server as create_inventory_server,
)

TENANT_A, TENANT_B = "tenant-a", "tenant-b"
KEY_A = "test-key-a-bukan-kredensial-asli"
KEY_B = "test-key-b-bukan-kredensial-asli"
REPO = Path(__file__).resolve().parents[1]

BANK_CSV = (
    "Tanggal,Keterangan,Debit,Kredit,Saldo\n"
    "2026-10-10,SETTLEMENT QRIS BATCH-QR1 NIK 3174010101900001,0,9930000,9930000\n"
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


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestFinanceP0(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data_dir = Path(self.tmp.name) / "data"
        self.svc = VerityFinanceMcpService(
            authenticator=_auth(),
            store=FilePillarStore("finance", FINANCE_TYPES, data_dir=self.data_dir))

    def _ingest_bank(self, svc=None, tenant=TENANT_A):
        return (svc or self.svc).ingest_finance_statement(
            tenant, "bank_mutation", BANK_CSV, "mutasi.csv",
            "2026-10-01", "2026-10-31", bank_code="BCA", account_last4="7890")

    def test_schema_bersih(self):
        tools = asyncio.run(create_finance_server(self.svc).list_tools())
        self.assertEqual({t.name for t in tools}, {
            "ingest_finance_statement", "reconcile_cash_and_invoices",
            "analyze_cashflow_and_anomalies", "generate_finance_audit_pack",
            "list_finance_audit_runs"})
        for tool in tools:
            props = set(tool.inputSchema.get("properties", {}))
            for banned in ("api_key", "file_uri", "raw_account_no"):
                self.assertNotIn(banned, props, tool.name)
        ingest = next(t for t in tools if t.name == "ingest_finance_statement")
        self.assertIn("file_content_base64", ingest.inputSchema["properties"])
        self.assertIn("account_last4", ingest.inputSchema["properties"])

    def test_ingest_idempotent_validasi_dan_pii(self):
        first = self._ingest_bank()
        self.assertEqual(first["status"], "INGESTED")
        self.assertEqual(first["rows_parsed"], 2)
        dup = self._ingest_bank()
        self.assertEqual(dup["status"], "DUPLICATE_SKIPPED")
        self.assertEqual(first["upload_id"], dup["upload_id"])
        with self.assertRaises(ValueError):  # nomor rekening penuh ditolak
            self.svc.ingest_finance_statement(
                TENANT_A, "bank_mutation", BANK_CSV, "mutasi.csv",
                "2026-10-01", "2026-10-31", account_last4="1234567890")
        with self.assertRaises(ValueError):  # source_type
            self.svc.ingest_finance_statement(
                TENANT_A, "tabungan", BANK_CSV, "mutasi.csv", "2026-10-01", "2026-10-31")
        with self.assertRaises(ValueError):  # periode terbalik
            self.svc.ingest_finance_statement(
                TENANT_A, "bank_mutation", BANK_CSV, "mutasi.csv", "2026-10-31", "2026-10-01")
        with self.assertRaises(ValueError):  # ekstensi via decode base64
            decode_upload_base64(base64.b64encode(BANK_CSV).decode(), "mutasi.txt")
        stored = b"".join(p.read_bytes() for p in self.data_dir.rglob("*") if p.is_file())
        self.assertNotIn(b"3174010101900001", stored)  # NIK teredaksi parser
        self.assertNotIn(KEY_A.encode(), stored)

    def test_alur_penuh_completeness_restart_isolasi(self):
        with self.assertRaises(ValueError) as ctx:
            self.svc.reconcile_cash_and_invoices(TENANT_A, "2026-10-01", "2026-10-31")
        self.assertIn("ERR_MISSING_REQUIRED_DATASET", str(ctx.exception))
        self._ingest_bank()
        rec = self.svc.reconcile_cash_and_invoices(TENANT_A, "2026-10-01", "2026-10-31")
        self.assertEqual(rec["completeness_status"], "PARTIAL")
        self.assertEqual(rec["completeness"]["missing_datasets"],
                         ["qris_pos_settlement", "ap_ar_ledger"])
        self.svc.ingest_finance_statement(
            TENANT_A, "qris_pos_settlement", SETTLE_CSV, "qris.csv",
            "2026-10-01", "2026-10-31")
        rec2 = self.svc.reconcile_cash_and_invoices(TENANT_A, "2026-10-01", "2026-10-31")
        self.assertEqual(rec2["matched_inflow_count"], 1)
        run_id = rec2["audit_run_id"]

        # Restart: service + store baru, data dir sama.
        svc2 = VerityFinanceMcpService(
            authenticator=_auth(),
            store=FilePillarStore("finance", FINANCE_TYPES, data_dir=self.data_dir))
        analysis = svc2.analyze_cashflow_and_anomalies(TENANT_A, run_id)
        self.assertEqual(analysis["cashflow_summary"]["actual_bank_inflow"], "9930000.00")
        self.assertEqual(analysis["cashflow_summary"]["total_outflow"], "3500000.00")
        pack = svc2.generate_finance_audit_pack(TENANT_A, run_id)
        self.assertEqual(len(pack["evidence_bundle_hash"]), 64)
        self.assertEqual(self._ingest_bank(svc2)["status"], "DUPLICATE_SKIPPED")

        with self.assertRaises(UnauthorizedTenantError):
            svc2.analyze_cashflow_and_anomalies(TENANT_B, run_id)
        with self.assertRaises(UnauthorizedTenantError):
            svc2.generate_finance_audit_pack(TENANT_B, run_id)
        with self.assertRaises(ValueError):
            svc2.reconcile_cash_and_invoices(TENANT_B, "2026-10-01", "2026-10-31")

    def test_tanpa_kredensial_tidak_ada_fallback(self):
        svc = build_finance(environ={"VERITY_DATA_DIR": str(self.data_dir),
                                     "VERITY_FINANCE_DEV_API_KEY": "verity-finance-dev-key"})
        self.assertFalse(svc.auth.has_credentials)
        with self.assertRaises(UnauthorizedTenantError):
            svc.auth.authenticate_headers({"X-API-Key": "verity-finance-dev-key"})


class TestInventoryP0(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data_dir = Path(self.tmp.name) / "data"
        self.svc = InventoryMcpService(
            authenticator=_auth(),
            store=FilePillarStore("inventory", INVENTORY_TYPES, data_dir=self.data_dir))

    def _ingest_all(self, svc=None, tenant=TENANT_A):
        svc = svc or self.svc
        r1 = svc.ingest_inventory_report(
            tenant, "stock_movements", "WH-01", MOVEMENTS_CSV, "movements.csv",
            "2026-05-01", "2026-05-31")
        r2 = svc.ingest_inventory_report(
            tenant, "stock_opname", "WH-01", OPNAME_CSV, "opname.csv",
            "2026-05-01", "2026-05-31")
        return r1, r2

    def test_schema_bersih(self):
        tools = asyncio.run(create_inventory_server(self.svc).list_tools())
        self.assertEqual({t.name for t in tools}, {
            "ingest_inventory_report", "reconcile_inventory_and_returns",
            "analyze_stock_health_and_claims", "generate_inventory_audit_pack",
            "list_inventory_audit_runs"})
        for tool in tools:
            props = set(tool.inputSchema.get("properties", {}))
            for banned in ("api_key", "file_uri", "raw_account_no"):
                self.assertNotIn(banned, props, tool.name)
        ingest = next(t for t in tools if t.name == "ingest_inventory_report")
        self.assertIn("file_content_base64", ingest.inputSchema["properties"])

    def test_ingest_idempotent_dan_validasi(self):
        r1, _ = self._ingest_all()
        self.assertEqual(r1["status"], "INGESTED")
        dup = self.svc.ingest_inventory_report(
            TENANT_A, "stock_movements", "WH-01", MOVEMENTS_CSV, "movements.csv",
            "2026-05-01", "2026-05-31")
        self.assertEqual(dup["status"], "DUPLICATE_SKIPPED")
        with self.assertRaises(ValueError):
            self.svc.ingest_inventory_report(
                TENANT_A, "bom_mapping", "WH-01", MOVEMENTS_CSV, "x.csv",
                "2026-05-01", "2026-05-31")
        with self.assertRaises(ValueError):
            decode_upload_base64(base64.b64encode(MOVEMENTS_CSV).decode(), "x.txt")

    def test_alur_penuh_restart_isolasi(self):
        with self.assertRaises(ValueError) as ctx:
            self.svc.reconcile_inventory_and_returns(TENANT_A, "2026-05-01", "2026-05-31")
        self.assertIn("ERR_MISSING_REQUIRED_DATASET", str(ctx.exception))
        self._ingest_all()
        rec = self.svc.reconcile_inventory_and_returns(TENANT_A, "2026-05-01", "2026-05-31")
        # Teoretis 100-30=70, fisik 60 -> shrinkage 10 x Rp50.000 = Rp500.000.
        self.assertEqual(rec["total_direct_leakage_idr"], "500000.00")
        self.assertEqual(rec["completeness"]["missing_datasets"], ["return_logistics"])
        run_id = rec["audit_run_id"]

        svc2 = InventoryMcpService(
            authenticator=_auth(),
            store=FilePillarStore("inventory", INVENTORY_TYPES, data_dir=self.data_dir))
        health = svc2.analyze_stock_health_and_claims(TENANT_A, run_id)
        self.assertEqual(health["inventory_summary"]["direct_leakage_idr"], "500000.00")
        pack = svc2.generate_inventory_audit_pack(TENANT_A, run_id)
        self.assertEqual(len(pack["evidence_bundle_hash"]), 64)
        dup = svc2.ingest_inventory_report(
            TENANT_A, "stock_opname", "WH-01", OPNAME_CSV, "opname.csv",
            "2026-05-01", "2026-05-31")
        self.assertEqual(dup["status"], "DUPLICATE_SKIPPED")

        with self.assertRaises(UnauthorizedTenantError):
            svc2.analyze_stock_health_and_claims(TENANT_B, run_id)
        with self.assertRaises(UnauthorizedTenantError):
            svc2.generate_inventory_audit_pack(TENANT_B, run_id)
        with self.assertRaises(ValueError):
            svc2.reconcile_inventory_and_returns(TENANT_B, "2026-05-01", "2026-05-31")
        stored = b"".join(p.read_bytes() for p in self.data_dir.rglob("*") if p.is_file())
        self.assertNotIn(KEY_A.encode(), stored)

    def test_tanpa_kredensial_tidak_ada_fallback(self):
        svc = build_inventory(environ={"VERITY_DATA_DIR": str(self.data_dir)})
        self.assertFalse(svc.auth.has_credentials)


def _rpc(port, key, method, params=None, session=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                       "params": params or {}}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", data=body, method="POST")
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


class TestSmokeHttpStdio(unittest.TestCase):
    """Smoke nyata: kedua server subprocess, HTTP 401/200 + tools/list + stdio."""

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

    def _smoke_http(self, module, ingest_args):
        port = _free_port()
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.Popen(
                [sys.executable, "-m", module, "--transport", "streamable-http",
                 "--host", "127.0.0.1", "--port", str(port)],
                cwd=REPO, env=self._env(tmp),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                init = {"protocolVersion": "2025-03-26", "capabilities": {},
                        "clientInfo": {"name": "p0-test", "version": "1.0"}}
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
                status, headers, _ = _rpc(port, KEY_A, "initialize", init)
                self.assertEqual(status, 200)
                session = headers.get("Mcp-Session-Id") or headers.get("mcp-session-id")
                status, _, raw = _rpc(port, KEY_A, "tools/list", {}, session=session)
                self.assertEqual(status, 200)
                tools = _parse(raw)["result"]["tools"]
                self.assertEqual(len(tools), 5)
                name, args = ingest_args
                status, _, raw = _rpc(port, KEY_A, "tools/call",
                                      {"name": name, "arguments": args}, session=session)
                self.assertEqual(status, 200)
                self.assertIn("INGESTED", raw)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except Exception:
                    proc.kill()

    def test_smoke_http_finance(self):
        self._smoke_http("verity_finance.mcp_server.server", (
            "ingest_finance_statement", {
                "source_type": "bank_mutation", "filename": "mutasi.csv",
                "file_content_base64": base64.b64encode(BANK_CSV).decode(),
                "period_start": "2026-10-01", "period_end": "2026-10-31",
                "account_last4": "7890",
            }))

    def test_smoke_http_inventory(self):
        self._smoke_http("verity_inventory.mcp_server.server", (
            "ingest_inventory_report", {
                "report_type": "stock_movements", "warehouse_code": "WH-01",
                "filename": "movements.csv",
                "file_content_base64": base64.b64encode(MOVEMENTS_CSV).decode(),
                "period_start": "2026-05-01", "period_end": "2026-05-31",
            }))

    def _smoke_stdio(self, module):
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.Popen(
                [sys.executable, "-m", module, "--transport", "stdio"],
                cwd=REPO, env=self._env(tmp), stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            try:
                proc.stdin.write(json.dumps({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                               "clientInfo": {"name": "p0-test", "version": "1.0"}}}) + "\n")
                proc.stdin.flush()
                line = proc.stdout.readline()
                self.assertIn("result", json.loads(line))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except Exception:
                    proc.kill()

    def test_smoke_stdio_kedua_pilar(self):
        self._smoke_stdio("verity_finance.mcp_server.server")
        self._smoke_stdio("verity_inventory.mcp_server.server")

    def test_tanpa_kredensial_menolak_start(self):
        for module in ("verity_finance.mcp_server.server",
                       "verity_inventory.mcp_server.server"):
            env = dict(os.environ)
            env["PYTHONPATH"] = str(REPO / "src")
            for var in ("VERITY_API_KEYS_JSON", "VERITY_TENANT_ID", "VERITY_API_KEY",
                        "VERITY_STDIO_API_KEY"):
                env.pop(var, None)
            proc = subprocess.run(
                [sys.executable, "-m", module, "--transport", "streamable-http",
                 "--port", str(_free_port())],
                cwd=REPO, env=env, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(proc.returncode, 0, module)
            self.assertIn("ERR_CONFIG", proc.stderr + proc.stdout)


if __name__ == "__main__":
    unittest.main()
