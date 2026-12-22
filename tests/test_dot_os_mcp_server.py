"""Test server MCP Dot-OS + Reverse-MCP (8080) nyata.

Schema bersih 9 tool kemampuan baru, alur trigger -> HITL approve
fencing sekali pakai, idempotency, persistensi tahan restart, isolasi
tenant, HMAC anti-replay, secret-arg block, fail-closed produksi,
smoke HTTP+stdio, tanpa kredensial menolak start.
"""
import asyncio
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

def _principal(tenant):
    return AuthenticatedPrincipal(tenant, "pemilik", frozenset({"approver"}))
from verity_dot_os.mcp_server.server import (
    DotOSService, build_default_service, create_server,
)
from verity_dot_os.platform.b2b_trust_and_registry import (
    DotToDotB2BTrustLayer,
)
from verity_dot_os.platform.reverse_mcp import (
    StaleFencingTokenError, WebhookSignatureError,
)

TENANT_A, TENANT_B = "tenant-a", "tenant-b"
KEY_A = "test-key-a-bukan-kredensial-asli"
KEY_B = "test-key-b-bukan-kredensial-asli"
WEBHOOK_SECRET = "test-webhook-secret-bukan-asli-0123456789"
REPO = Path(__file__).resolve().parents[1]
BASELINE = {"gmv_idr": "50000000", "hpp_rate": "0.60",
            "admin_fee_rate": "0.09", "shipping_rate": "0.05",
            "return_rate": "0.036", "fixed_ad_spend_idr": "3200000"}


def _auth():
    return ApiKeyAuthenticator(static_key_map={KEY_A: TENANT_A, KEY_B: TENANT_B})


def _svc(tmp):
    return DotOSService(_auth(), environ={
        "VERITY_DATA_DIR": tmp,
        "VERITY_REVERSE_MCP_WEBHOOK_SECRET": WEBHOOK_SECRET})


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


class TestDotOSService(unittest.TestCase):
    def test_schema_bersih_9_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            mcp = create_server(_svc(tmp))
            tools = asyncio.run(mcp.list_tools())
            self.assertEqual(len(tools), 9)
            self.assertEqual(mcp._mcp_server.version, VERITY_VERSION)
            blob = json.dumps([t.inputSchema for t in tools])
            for forbidden in ("api_key", "tenant_id", "webhook_secret",
                              "password", "npwp", "raw_account"):
                self.assertNotIn(forbidden, blob)

    def test_capability_map_jujur_duplikasi(self):
        with tempfile.TemporaryDirectory() as tmp:
            m = _svc(tmp).get_capability_map(TENANT_A)
            self.assertEqual(m["registry_v2_legacy_counts"]["unique_tools"], 35)
            self.assertIn("44 tool unik",
                          m["registry_v2_legacy_counts"]["canonical_catalog"])
            self.assertTrue(m["outbound_delivery"].startswith("NOT_PERFORMED"))
            existing = " ".join(
                d["existing"] for d in
                m["duplicate_capabilities_mapped_to_existing"])
            for port in ("8030", "8060", "8070"):
                self.assertIn(port, existing)

    def test_what_if_briefing_golden_dan_float_ditolak(self):
        with tempfile.TemporaryDirectory() as tmp:
            svc = _svc(tmp)
            r = svc.run_what_if_briefing(TENANT_A, BASELINE, "0.015", "0.05")
            self.assertEqual(r["executive_metrics_locked"]
                             ["baseline_net_profit_idr"], "8000000.00")
            self.assertEqual(r["executive_metrics_locked"]
                             ["projected_net_profit_idr"], "4750000.00")
            self.assertIn("Rp4.750.000", r["voice_briefing_60s"])
            hallu = svc.run_what_if_briefing(
                TENANT_A, BASELINE, "0.015", "0.05",
                draft_voice_script="Laba naik jadi Rp99.000.000!")
            self.assertTrue(hallu["used_fallback"])
            with self.assertRaises(ValueError):  # float ditolak
                svc.run_what_if_briefing(TENANT_A, BASELINE, 0.015, "0.05")
            with self.assertRaises(ValueError):  # baseline float ditolak
                svc.run_what_if_briefing(
                    TENANT_A, {**BASELINE, "gmv_idr": 50000000.0},
                    "0.015", "0.05")

    def test_trigger_hitl_fencing_sekali_pakai_restart_isolasi(self):
        with tempfile.TemporaryDirectory() as tmp:
            svc = _svc(tmp)
            r = svc.evaluate_trigger(
                TENANT_A, "TRIG_STOCKOUT_AD_BURN", "MARKETING", "SKU-HERO-01",
                "3400000", "Jeda kampanye SKU-HERO-01",
                min_impact_idr="500000", idempotency_key="trig-1")
            self.assertTrue(r["dispatched"])
            self.assertEqual(r["hitl_status"], "PENDING_APPROVAL")
            self.assertEqual(r["delivery_status"], "NOT_SENT_PERSISTENT_ONLY")
            self.assertEqual(r["signing_status"], "SIGNED_HMAC_SHA256")
            self.assertTrue(int(r["fencing_token"]) > 10**12)  # acak, bukan 1001
            replay = svc.evaluate_trigger(
                TENANT_A, "TRIG_STOCKOUT_AD_BURN", "MARKETING", "SKU-HERO-01",
                "3400000", "Jeda kampanye SKU-HERO-01",
                min_impact_idr="500000", idempotency_key="trig-1")
            self.assertTrue(replay["idempotent_replay"])
            self.assertEqual(replay["fencing_token"], r["fencing_token"])
            cooled = svc.evaluate_trigger(
                TENANT_A, "TRIG_STOCKOUT_AD_BURN", "MARKETING", "SKU-HERO-01",
                "3400000", "Jeda kampanye SKU-HERO-01",
                min_impact_idr="500000")
            self.assertFalse(cooled["dispatched"])
            self.assertEqual(cooled["reason"], "COOLDOWN_SUPPRESSED")
            # tenant B tidak melihat alert A dan tidak bisa approve
            self.assertEqual(svc.list_alerts(TENANT_B)["total"], 0)
            with self.assertRaises(ValueError):
                svc.approve_hitl(TENANT_B, r["canonical_incident_key"],
                                 r["fencing_token"], principal=_principal(TENANT_B))
            # restart service: tiket tetap ada, approve sekali saja
            svc2 = _svc(tmp)
            self.assertEqual(
                svc2.list_alerts(TENANT_A, status="PENDING_APPROVAL")["total"], 1)
            done = svc2.approve_hitl(TENANT_A, r["canonical_incident_key"],
                                     r["fencing_token"], principal=_principal(TENANT_A))
            self.assertEqual(done["hitl_status"], "APPROVED")
            with self.assertRaises(StaleFencingTokenError):
                svc2.approve_hitl(TENANT_A, r["canonical_incident_key"],
                                  r["fencing_token"], principal=_principal(TENANT_A))
            self.assertEqual(
                svc2.list_alerts(TENANT_A, status="PENDING_APPROVAL")["total"], 0)

    def test_hmac_verify_dan_replay_ditolak(self):
        with tempfile.TemporaryDirectory() as tmp:
            svc = _svc(tmp)
            r = svc.evaluate_trigger(
                TENANT_A, "TRIG_DUPLICATE_INVOICE", "FINANCE", "INV-1",
                "5000000", "Tahan transfer", min_impact_idr="100000")
            payload = json.dumps(r["payload"], sort_keys=True,
                                 ensure_ascii=False)
            headers = r["signature_headers"]
            ok = svc.verify_signature(
                TENANT_A, payload, headers["X-Verity-Timestamp"],
                headers["X-Verity-Signature"], headers["X-Verity-Nonce"])
            self.assertTrue(ok["valid"])
            with self.assertRaises(WebhookSignatureError):  # tamper
                svc.verify_signature(
                    TENANT_A, payload + " ", headers["X-Verity-Timestamp"],
                    headers["X-Verity-Signature"], headers["X-Verity-Nonce"])
            stale_ts = str(int(headers["X-Verity-Timestamp"]) - 10000)
            with self.assertRaises(WebhookSignatureError):  # replay window
                svc.verify_signature(
                    TENANT_A, payload, stale_ts, headers["X-Verity-Signature"],
                    headers["X-Verity-Nonce"])

    def test_secret_arg_dan_pii_ditolak(self):
        with tempfile.TemporaryDirectory() as tmp:
            svc = _svc(tmp)
            with self.assertRaises(ValueError):
                svc.evaluate_trigger(
                    TENANT_A, "TRIG_DUPLICATE_INVOICE", "FINANCE", "INV-2",
                    "5000000", "Tahan", extra_metadata={"nested": [
                        {"api_key": "bocor"}]})
            with self.assertRaises(Exception):  # PII di draft
                svc.evaluate_trigger(
                    TENANT_A, "TRIG_DUPLICATE_INVOICE", "FINANCE", "INV-3",
                    "5000000", "Tahan",
                    draft_message="Hubungi 081234567890 soal Rp5.000.000")

    def test_b2b_trust_dan_registry_atestasi_mandiri(self):
        with tempfile.TemporaryDirectory() as tmp:
            svc = _svc(tmp)
            cp = DotToDotB2BTrustLayer.hash_counterparty_id(
                "PT-MITRA-001", salt="garam-uji")
            r = svc.verify_b2b_trust(TENANT_A, cp, "CREDIT", "1.65",
                                     "96.50", "1.20")
            self.assertEqual(r["trust_score"], "100.00")
            self.assertTrue(r["advisory_disclaimer_attached"])
            with self.assertRaises(Exception):  # hash non-hex ditolak
                svc.verify_b2b_trust(TENANT_A, "CP_HASH_zzzzzzzzzzzzzzzz",
                                     "CREDIT", "1.65", "96.50", "1.20")
            cert = svc.evaluate_certification(
                TENANT_A, "partner_modul", "Partner Uji", "1.0.0",
                True, True, True, True, True, gross_fee_idr="10000000")
            self.assertEqual(cert["certification_basis"],
                             "SELF_ATTESTED_GATES_NOT_INDEPENDENT_AUDIT")
            self.assertEqual(cert["revenue_split"]["creator_share_idr"],
                             "7000000.00")
            again = svc.evaluate_certification(
                TENANT_A, "partner_modul", "Partner Uji", "1.0.0",
                True, True, True, True, True)
            self.assertTrue(again["idempotent_replay"])
            self.assertEqual(svc.list_certifications(TENANT_B)["count"], 0)
            with self.assertRaises(Exception):  # gerbang kurang ditolak
                svc.evaluate_certification(
                    TENANT_A, "modul_gagal", "Partner", "0.1.0",
                    True, True, False, True, True)

    def test_production_fail_closed(self):
        base = {"VERITY_API_KEYS_JSON": json.dumps({TENANT_A: KEY_A}),
                "APP_ENV": "production"}
        with self.assertRaises(SystemExit):  # tanpa webhook secret
            build_default_service(environ=dict(base))
        with self.assertRaises(SystemExit):  # key demo dilarang
            build_default_service(environ={
                "APP_ENV": "production",
                "VERITY_REVERSE_MCP_WEBHOOK_SECRET": WEBHOOK_SECRET,
                "VERITY_API_KEYS_JSON": json.dumps({TENANT_A: "demo"})})
        svc = build_default_service(environ={
            **base, "VERITY_REVERSE_MCP_WEBHOOK_SECRET": WEBHOOK_SECRET,
            "VERITY_DATA_DIR": tempfile.mkdtemp()})
        self.assertIsInstance(svc, DotOSService)


class TestSmokeDotOSHttpStdio(unittest.TestCase):
    def _env(self, tmp):
        env = dict(os.environ)
        env.update({
            "PYTHONPATH": str(REPO / "src"),
            "VERITY_API_KEYS_JSON": json.dumps({TENANT_A: KEY_A,
                                                TENANT_B: KEY_B}),
            "VERITY_DATA_DIR": tmp,
            "VERITY_STDIO_API_KEY": KEY_A,
            "VERITY_STDIO_TENANT_ID": TENANT_A,
            "VERITY_REVERSE_MCP_WEBHOOK_SECRET": WEBHOOK_SECRET,
        })
        env.pop("DATABASE_URL", None)
        return env

    def test_smoke_http_auth_tools_list_dan_call(self):
        init = {"protocolVersion": "2025-03-26", "capabilities": {},
                "clientInfo": {"name": "dot-os-test", "version": "1.0"}}
        with tempfile.TemporaryDirectory() as tmp:
            port = _free_port()
            proc = subprocess.Popen(
                [sys.executable, "-m", "verity_dot_os.mcp_server.server",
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
                self.assertEqual(health, {"status": "ok", "pillar": "dot_os",
                                          "version": VERITY_VERSION})
                status, headers, raw = _rpc(port, KEY_A, "initialize", init)
                self.assertEqual(status, 200)
                info = _parse(raw)["result"]["serverInfo"]
                self.assertEqual(info["name"], "verity-dot-os-mcp")
                self.assertEqual(info["version"], VERITY_VERSION)
                session = (headers.get("Mcp-Session-Id")
                           or headers.get("mcp-session-id"))
                status, _, raw = _rpc(port, KEY_A, "tools/list", {},
                                      session=session)
                self.assertEqual(status, 200)
                self.assertEqual(len(_parse(raw)["result"]["tools"]), 9)
                status, _, raw = _rpc(
                    port, KEY_A, "tools/call",
                    {"name": "evaluate_reverse_mcp_trigger",
                     "arguments": {
                         "trigger_code": "TRIG_STOCKOUT_AD_BURN",
                         "domain_source": "MARKETING",
                         "entity_ref": "SKU-SMOKE",
                         "impact_idr": "3400000",
                         "proposed_action": "Jeda kampanye",
                         "min_impact_idr": "500000"}},
                    session=session)
                self.assertEqual(status, 200)
                result = _parse(raw)["result"]
                self.assertFalse(result.get("isError", False))
                text = result["content"][0]["text"]
                self.assertIn("NOT_SENT_PERSISTENT_ONLY", text)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except Exception:
                    proc.kill()

    def test_smoke_stdio(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.Popen(
                [sys.executable, "-m", "verity_dot_os.mcp_server",
                 "--transport", "stdio"],
                cwd=REPO, env=self._env(tmp), stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            try:
                proc.stdin.write(json.dumps({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26",
                               "capabilities": {},
                               "clientInfo": {"name": "dot-os-test",
                                              "version": "1.0"}}}) + "\n")
                proc.stdin.flush()
                result = json.loads(proc.stdout.readline())["result"]
                self.assertEqual(result["serverInfo"]["name"],
                                 "verity-dot-os-mcp")
                self.assertEqual(result["serverInfo"]["version"],
                                 VERITY_VERSION)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except Exception:
                    proc.kill()

    def test_tanpa_kredensial_menolak_start(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO / "src")
        for var in ("VERITY_API_KEYS_JSON", "VERITY_TENANT_ID",
                    "VERITY_API_KEY", "VERITY_STDIO_API_KEY", "DATABASE_URL"):
            env.pop(var, None)
        proc = subprocess.run(
            [sys.executable, "-m", "verity_dot_os.mcp_server.server",
             "--transport", "streamable-http", "--port", str(_free_port())],
            cwd=REPO, env=env, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("ERR_CONFIG", proc.stderr + proc.stdout)


if __name__ == "__main__":
    unittest.main()
