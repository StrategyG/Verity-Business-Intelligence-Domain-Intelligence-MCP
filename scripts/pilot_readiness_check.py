#!/usr/bin/env python3
"""Pilot deploy lokal 9 server MCP + validasi ekspor sintetis end-to-end.

Port uji terisolasi (tidak menyentuh 8791), tenant sintetis, data dir
sementara. Keluar 0 hanya bila semua cek PASS. Bukti dicetak JSON ringkas.
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from decimal import Decimal
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TENANT_A, TENANT_B = "pilot-tenant-a", "pilot-tenant-b"
KEY_A, KEY_B = "pilot-key-a-sintetis", "pilot-key-b-sintetis"
BASE_PORT = int(os.environ.get("PILOT_BASE_PORT", "18900"))
SERVERS = [
    ("marketplace", "verity.mcp_server.server", 4),
    ("finance", "verity_finance.mcp_server.server", 4),
    ("inventory", "verity_inventory.mcp_server.server", 4),
    ("gateway", "verity_gateway.mcp_server.server", 3),
    ("compliance", "verity_compliance.mcp_server.server", 3),
    ("lead_risk", "verity_lead_risk.mcp_server.server", 3),
    ("marketing", "verity_marketing.mcp_server.server", 3),
    ("swarm", "verity_swarm.mcp_server.server", 17),
    ("dot_os", "verity_dot_os.mcp_server.server", 9),
]
N_ORDERS = 2000
# Hitung independen per order pola golden ORD-001:
# omzet 200000-10000=190000; escrow 169750; HPP 2*(55000+1500)=113000;
# net profit 56750. Setiap order ke-100 memakai pola settlement golden
# ORD-002 (admin +4000, penyesuaian ongkir 12000) -> leakage 16000/order,
# escrow turun 4000/order.
LEAK_EVERY, LEAK_EACH = 100, Decimal("16000")


def rpc(port, key, method, params=None, session=None):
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
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.status, dict(resp.headers), resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read().decode()


def parse(raw):
    for line in raw.splitlines():
        if line.startswith("data:"):
            return json.loads(line[5:].strip())
    return json.loads(raw) if raw.strip() else {}


class Client:
    def __init__(self, port, key):
        self.port, self.key, self.session = port, key, None

    def call(self, name, arguments):
        status, _, raw = rpc(self.port, self.key, "tools/call",
                             {"name": name, "arguments": arguments},
                             session=self.session)
        assert status == 200, (name, status, raw[:400])
        result = parse(raw)["result"]
        text = result["content"][0]["text"]
        assert not result.get("isError"), (name, text[:400])
        return json.loads(text)


def gen_marketplace(n):
    orders = ["No. Pesanan,Status Pesanan,Waktu Pesanan Dibuat,"
              "Nomor Referensi SKU,Nama Variasi,Jumlah,Harga Awal,"
              "Voucher Ditanggung Penjual,Ongkir Dibayar Pembeli,"
              "Perkiraan Ongkos Kirim,Tier Penjual,No. Resi,Nama Penerima,"
              "No. Telepon,Alamat Pengiriman"]
    settles = ["No. Pesanan,Urutan Penyesuaian,Tanggal Dana Dilepaskan,"
               "ID Pembayaran,Total Penghasilan,Biaya Administrasi,"
               "Biaya Layanan,Biaya Transaksi,"
               "Ongkos Kirim Diteruskan ke Penjual,Subsidi Ongkir Shopee,"
               "Penyesuaian Ongkos Kirim Penjual,"
               "Ongkos Kirim Pengembalian Barang,Jumlah Pengembalian Dana,"
               "PPN Biaya Layanan"]
    for i in range(1, n + 1):
        orders.append(
            f"ORD-{i:05d},Selesai,10-01-2026 10:00,SKU-001,Hitam,2,200000,"
            f"10000,0,10000,star,SPX{i},Penerima Sintetis,081200000000,Jl Uji")
        if i % LEAK_EVERY == 0:
            settles.append(
                f"ORD-{i:05d},1,12-01-2026,BATCH-01,165750,15400,7600,1250,"
                "22000,10000,12000,0,0,0")
        else:
            settles.append(
                f"ORD-{i:05d},1,12-01-2026,BATCH-01,169750,11400,7600,1250,"
                "10000,10000,0,0,0,0")
    return ("\n".join(orders) + "\n").encode(), ("\n".join(settles) + "\n").encode()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def main() -> int:
    evidence = {"servers": {}, "e2e": {}}
    with tempfile.TemporaryDirectory(prefix="verity-pilot-") as tmp:
        env = dict(os.environ)
        env.update({
            "PYTHONPATH": str(REPO / "src"),
            "VERITY_API_KEYS_JSON": json.dumps({TENANT_A: KEY_A, TENANT_B: KEY_B}),
            "VERITY_DATA_DIR": tmp,
            "APP_ENV": "production",
            # Wajib fail-closed Dot-OS production; nilai sintetis pilot saja.
            "VERITY_REVERSE_MCP_WEBHOOK_SECRET": "pilot-secret-sintetis-0123456789",
        })
        procs, clients = [], {}
        try:
            for idx, (name, module, expected_tools) in enumerate(SERVERS):
                port = BASE_PORT + idx * 10
                proc = subprocess.Popen(
                    [sys.executable, "-m", module, "--transport",
                     "streamable-http", "--host", "127.0.0.1",
                     "--port", str(port)],
                    cwd=REPO, env=env, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL)
                procs.append(proc)
                init = {"protocolVersion": "2025-03-26", "capabilities": {},
                        "clientInfo": {"name": "pilot-check", "version": "1"}}
                deadline, status = time.time() + 60, 0
                while time.time() < deadline:
                    try:
                        status, _, _ = rpc(port, None, "initialize", init)
                        break
                    except Exception:
                        time.sleep(0.3)
                assert status == 401, (name, "tanpa auth", status)
                status, _, _ = rpc(port, "key-salah", "initialize", init)
                assert status == 401, (name, "key salah", status)
                with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/healthz", timeout=10) as r:
                    health = json.loads(r.read().decode())
                assert health["status"] == "ok" and health["pillar"] == name, health
                status, headers, raw = rpc(port, KEY_A, "initialize", init)
                assert status == 200, (name, status)
                session = (headers.get("Mcp-Session-Id")
                           or headers.get("mcp-session-id"))
                status, _, raw = rpc(port, KEY_A, "tools/list", {},
                                     session=session)
                tools = parse(raw)["result"]["tools"]
                assert status == 200 and len(tools) == expected_tools, (
                    name, len(tools))
                client = Client(port, KEY_A)
                client.session = session
                clients[name] = client
                evidence["servers"][name] = {
                    "port": port, "healthz": health, "no_auth": 401,
                    "wrong_key": 401, "initialize": 200,
                    "tools": len(tools)}

            # --- E2E Marketplace ribuan baris ---
            mp = clients["marketplace"]
            orders, settles = gen_marketplace(N_ORDERS)
            cogs = (REPO / "tests/golden_datasets/golden_sku_cogs.csv").read_bytes()
            for report_type, data, fname in (
                    ("orders", orders, "orders.csv"),
                    ("settlements", settles, "settlements.csv"),
                    ("sku_cogs", cogs, "cogs.csv")):
                r = mp.call("ingest_marketplace_report", {
                    "marketplace": "shopee_id", "report_type": report_type,
                    "filename": fname, "file_content_base64": b64(data),
                    "period_start": "2026-01-01", "period_end": "2026-01-31"})
                assert r["status"] == "INGESTED", r
            rec = mp.call("reconcile_settlement_and_fees", {
                "audit_period_start": "2026-01-01",
                "audit_period_end": "2026-01-31"})
            expected_leak = LEAK_EACH * (N_ORDERS // LEAK_EVERY)
            assert Decimal(rec["total_leakage_idr"]) == expected_leak, rec
            run_id = rec["audit_run_id"]
            pnl = mp.call("calculate_sku_profit_and_margin",
                          {"audit_run_id": run_id})
            summary = pnl["summary_pnl"]
            assert Decimal(summary["omzet_idr"]) == Decimal(190000 * N_ORDERS)
            assert Decimal(summary["hpp_idr"]) == Decimal(113000 * N_ORDERS)
            expected_net = (Decimal(56750 * N_ORDERS)
                            - Decimal(4000 * (N_ORDERS // LEAK_EVERY)))
            assert Decimal(summary["net_profit_idr"]) == expected_net, summary
            report = mp.call("generate_audit_leakage_report",
                             {"audit_run_id": run_id})
            assert len(report["evidence_bundle_hash"]) == 64
            evidence["e2e"]["marketplace"] = {
                "orders": N_ORDERS, "leakage_idr": rec["total_leakage_idr"],
                "omzet_idr": summary["omzet_idr"],
                "net_profit_idr": summary["net_profit_idr"],
                "expected_leakage_idr": str(expected_leak),
                "expected_net_idr": str(expected_net)}

            # Isolasi tenant B atas run A (tools/call harus error).
            client_b = Client(clients["marketplace"].port, KEY_B)
            _, headers, _ = rpc(client_b.port, KEY_B, "initialize",
                                {"protocolVersion": "2025-03-26",
                                 "capabilities": {},
                                 "clientInfo": {"name": "pilot-b", "version": "1"}})
            client_b.session = (headers.get("Mcp-Session-Id")
                                or headers.get("mcp-session-id"))
            status, _, raw = rpc(
                client_b.port, KEY_B, "tools/call",
                {"name": "generate_audit_leakage_report",
                 "arguments": {"audit_run_id": run_id}},
                session=client_b.session)
            assert "evidence_bundle_hash" not in raw, raw[:300]
            evidence["e2e"]["tenant_isolation"] = "tenant B ditolak membaca run A"

            # --- Finance + Inventory (pola golden hasil diketahui) ---
            fin = clients["finance"]
            bank = ("Tanggal,Keterangan,Debit,Kredit,Saldo\n"
                    "2026-10-10,SETTLEMENT QRIS BATCH-QR1,0,9930000,9930000\n"
                    "2026-10-12,BAYAR AP-992 SUP_KABEL,3500000,0,6430000\n").encode()
            qris = ("provider_code,payment_method,settlement_date,batch_ref,"
                    "gross_amount,mdr_fee_actual,net_settlement_amount\n"
                    "QRIS_BCA,QRIS,2026-10-10,BATCH-QR1,10000000.00,"
                    "70000.00,9930000.00\n").encode()
            fin.call("ingest_finance_statement", {
                "source_type": "bank_mutation", "filename": "mutasi.csv",
                "file_content_base64": b64(bank),
                "period_start": "2026-10-01", "period_end": "2026-10-31",
                "bank_code": "BCA", "account_last4": "7890"})
            fin.call("ingest_finance_statement", {
                "source_type": "qris_pos_settlement", "filename": "qris.csv",
                "file_content_base64": b64(qris),
                "period_start": "2026-10-01", "period_end": "2026-10-31"})
            fin_run = fin.call("reconcile_cash_and_invoices", {
                "audit_period_start": "2026-10-01",
                "audit_period_end": "2026-10-31"})
            evidence["e2e"]["finance_run"] = fin_run["audit_run_id"]

            inv = clients["inventory"]
            movements = ("sku_code,movement_type,qty,unit_cost_idr,"
                         "warehouse_code,order_sn\n"
                         "SKU-1,OPENING,100,50000,WH-01,OP-1\n"
                         "SKU-1,OUTBOUND_ORDER,30,50000,WH-01,ORD-1\n").encode()
            inv.call("ingest_inventory_report", {
                "report_type": "stock_movements", "warehouse_code": "WH-01",
                "filename": "movements.csv",
                "file_content_base64": b64(movements),
                "period_start": "2026-05-01", "period_end": "2026-05-31"})
            inv.call("ingest_inventory_report", {
                "report_type": "stock_opname", "warehouse_code": "WH-01",
                "filename": "opname.csv",
                "file_content_base64": b64(b"SKU,Qty,HPP\nSKU-1,60,50000\n"),
                "period_start": "2026-05-01", "period_end": "2026-05-31"})
            inv_run = inv.call("reconcile_inventory_and_returns", {
                "audit_period_start": "2026-05-01",
                "audit_period_end": "2026-05-31"})
            evidence["e2e"]["inventory_run"] = inv_run["audit_run_id"]

            pulse = clients["gateway"].call("get_executive_business_pulse", {})
            assert pulse["completeness_status"] == "COMPLETE", pulse
            metrics = pulse["executive_metrics_locked"]
            assert Decimal(metrics["marketplace_leakage_idr"]) == expected_leak
            assert Decimal(metrics["finance_leakage_idr"]) == Decimal("3500000")
            assert Decimal(metrics["inventory_leakage_idr"]) == Decimal("500000")
            evidence["e2e"]["gateway_pulse"] = metrics

            # --- Overlay satu alur tiap server ---
            comp = clients["compliance"].call("audit_compliance", {
                "as_of_date": "2026-12-21",
                "sla_snapshots": [{
                    "store_code": "ST-1", "seller_tier": "MALL",
                    "lsr_pct": "6.20", "nfr_pct": "2.00",
                    "quarterly_penalty_points": 1,
                    "estimated_penalty_exposure": "2800000"}]})
            assert comp["total_penalty_takedown_exposure"] == "2800000.00"
            lead = clients["lead_risk"].call("evaluate_lead_risk", {
                "application": {
                    "prospect_code": "PR-001", "entity_type": "PT",
                    "entity_legal_name": "PT Sintetis Distribusi",
                    "bank_account_holder_name": "PT Sintetis Distribusi",
                    "bank_account_last4": "7890", "npwp_last4": "0000",
                    "npwp_present": True, "has_nib": True,
                    "has_uu_pdp_consent": True,
                    "requested_credit_limit": "50000000",
                    "monthly_net_cashflows": ["40000000", "42000000",
                                              "44000000", "41000000"],
                    "monthly_debt_service": "20000000", "mutations": []}})
            assert lead["advisory_decision"] == "APPROVE_ADVISORY", lead
            mkt = clients["marketing"].call("audit_marketing_profit", {
                "total_store_gmv": "0", "campaigns": []})
            assert mkt["total_ad_waste"] == "0.00"
            swarm = clients["swarm"].call("list_swarm_agents", {})
            assert swarm["agent_count"] == 14 and swarm["unique_tools"] == 44
            dot = clients["dot_os"].call("evaluate_reverse_mcp_trigger", {
                "trigger_code": "TRIG_STOCKOUT_AD_BURN",
                "domain_source": "MARKETING", "entity_ref": "SKU-PILOT",
                "impact_idr": "3400000", "proposed_action": "Jeda kampanye",
                "min_impact_idr": "500000"})
            assert "NOT_SENT_PERSISTENT_ONLY" in json.dumps(dot), dot
            evidence["e2e"]["overlay"] = {
                "compliance_exposure": comp["total_penalty_takedown_exposure"],
                "lead_decision": lead["advisory_decision"],
                "marketing_empty_waste": mkt["total_ad_waste"],
                "swarm_agents": swarm["agent_count"],
                "dot_os_dispatch": "NOT_SENT_PERSISTENT_ONLY"}
        finally:
            for proc in procs:
                proc.terminate()
            for proc in procs:
                try:
                    proc.wait(timeout=10)
                except Exception:
                    proc.kill()
    evidence["result"] = "PASS"
    print(json.dumps(evidence, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
