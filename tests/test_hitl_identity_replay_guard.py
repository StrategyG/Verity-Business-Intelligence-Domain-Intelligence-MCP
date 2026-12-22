"""Acceptance HITL approver identity + anti-replay webhook (10 poin).

1 tanpa principal ditolak; 2 principal tenant lain ditolak; 3 tanpa role
approver ditolak; 4 transisi tepat sekali; 5 reuse token + race paralel
tepat satu; 6 webhook nonce baru diterima; 7 replay nonce (termasuk
bersamaan) tepat satu; 8 timestamp >300 detik ditolak; 9 audit log
principal/tenant/keputusan/waktu; 10 tanpa pengiriman keluar.
"""
import json
import tempfile
import threading
import unittest
from decimal import Decimal
from pathlib import Path

from verity.api.auth import ApiKeyAuthenticator, AuthenticatedPrincipal
from verity_dot_os.mcp_server.server import DotOSService
from verity_dot_os.platform.reverse_mcp import (
    ReverseMCPTriggerEngine, ReverseMCPTriggerRule, WebhookSignatureError,
)
from verity_swarm.domain.orchestrator import SwarmOrchestrator, SwarmSecurityError
from verity_swarm.mcp_server.server import SwarmService

A, B = "tenant-a", "tenant-b"
SECRET = "test-webhook-secret-bukan-asli-1234"


def approver(tenant, pid="pemilik"):
    return AuthenticatedPrincipal(tenant, pid, frozenset({"approver"}))


def auth():
    return ApiKeyAuthenticator.from_env(environ={
        "VERITY_PRINCIPALS_JSON": json.dumps({
            A: [{"api_key": "key-a", "principal_id": "pemilik-a",
                 "roles": ["approver"]},
                {"api_key": "key-a-viewer", "principal_id": "viewer-a",
                 "roles": ["viewer"]}],
            B: [{"api_key": "key-b", "principal_id": "pemilik-b",
                 "roles": ["approver"]}],
        })})


class TestHitlIdentity(unittest.TestCase):
    def _orch_with_ticket(self):
        orch = SwarmOrchestrator()
        entry = orch.enqueue_hitl_action(
            A, "k1", "HITL-Approval-Dispatcher", "dispatch", Decimal("1000"))
        return orch, entry

    def test_1_tanpa_principal_dan_string_bebas_ditolak(self):
        orch, e = self._orch_with_ticket()
        for bad in (None, "CFO", ""):
            with self.assertRaises(SwarmSecurityError):
                orch.approve_and_dispatch_hitl(A, "k1", e["fencing_token"],
                                               principal=bad)

    def test_2_principal_tenant_lain_ditolak(self):
        orch, e = self._orch_with_ticket()
        with self.assertRaises(SwarmSecurityError):
            orch.approve_and_dispatch_hitl(A, "k1", e["fencing_token"],
                                           principal=approver(B))

    def test_3_tanpa_role_approver_ditolak(self):
        orch, e = self._orch_with_ticket()
        viewer = AuthenticatedPrincipal(A, "viewer", frozenset({"viewer"}))
        with self.assertRaises(SwarmSecurityError):
            orch.approve_and_dispatch_hitl(A, "k1", e["fencing_token"],
                                           principal=viewer)
        # key tenant lama tanpa pemetaan principal = tanpa role
        legacy = ApiKeyAuthenticator(static_key_map={"k": A})
        principal = legacy.authenticate_principal_sync("k")
        self.assertEqual(principal.roles, frozenset())
        with self.assertRaises(SwarmSecurityError):
            orch.approve_and_dispatch_hitl(A, "k1", e["fencing_token"],
                                           principal=principal)

    def test_4_5_9_transisi_sekali_reuse_dan_audit(self):
        orch, e = self._orch_with_ticket()
        done = orch.approve_and_dispatch_hitl(
            A, "k1", e["fencing_token"], principal=approver(A, "pemilik-a"))
        self.assertEqual(done["status"], "DISPATCHED")
        self.assertEqual(done["approved_by"], "pemilik-a")
        with self.assertRaises(SwarmSecurityError):  # reuse token
            orch.approve_and_dispatch_hitl(
                A, "k1", e["fencing_token"], principal=approver(A))
        log = [x for x in orch.immutable_audit_log
               if x["event"] == "HITL_DISPATCHED"]
        self.assertEqual(len(log), 1)
        self.assertEqual(log[0]["principal_id"], "pemilik-a")
        self.assertEqual(log[0]["tenant_id"], A)
        self.assertEqual(log[0]["decision"], "APPROVED")
        self.assertTrue(log[0]["timestamp_utc"])

    def test_5_race_dua_approval_paralel_tepat_satu(self):
        orch, e = self._orch_with_ticket()
        results = []

        def attempt():
            try:
                orch.approve_and_dispatch_hitl(
                    A, "k1", e["fencing_token"], principal=approver(A))
                results.append("ok")
            except SwarmSecurityError:
                results.append("reject")

        threads = [threading.Thread(target=attempt) for _ in range(8)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(results.count("ok"), 1)
        self.assertEqual(results.count("reject"), 7)

    def test_principal_dari_env_mapping(self):
        principal = auth().authenticate_principal_sync("key-a")
        self.assertEqual((principal.tenant_id, principal.principal_id),
                         (A, "pemilik-a"))
        self.assertTrue(principal.has_role("approver"))
        viewer = auth().authenticate_principal_sync("key-a-viewer")
        self.assertFalse(viewer.has_role("approver"))

    def test_service_persisten_race_dan_isolasi(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"VERITY_DATA_DIR": tmp}
            svc = SwarmService(auth(), environ=env)
            entry = svc.enqueue_hitl_action(
                A, "hitl-race", "HITL-Approval-Dispatcher", "dispatch", "1000")
            results = []

            def attempt():
                try:
                    SwarmService(auth(), environ=env).approve_hitl_action(
                        A, "hitl-race", entry["fencing_token"],
                        principal=approver(A, "pemilik-a"))
                    results.append("ok")
                except Exception:
                    results.append("reject")

            threads = [threading.Thread(target=attempt) for _ in range(6)]
            for th in threads:
                th.start()
            for th in threads:
                th.join()
            self.assertEqual(results.count("ok"), 1)


class TestWebhookAntiReplay(unittest.TestCase):
    def _signed(self, eng, ts=1700000000):
        rule = ReverseMCPTriggerRule(
            A, "TRIG_DUPLICATE_INVOICE", "FINANCE", Decimal("100000"))
        res = eng.evaluate_and_dispatch(
            rule, "INV-1", Decimal("5000000"), "Tahan", now_epoch=ts)
        raw = json.dumps(res.payload, sort_keys=True,
                         ensure_ascii=False).encode()
        return res, raw

    def test_6_7_8_nonce_sekali_replay_dan_timestamp(self):
        eng = ReverseMCPTriggerEngine(webhook_secret=SECRET)
        res, raw = self._signed(eng)
        self.assertIn("X-Verity-Nonce", res.headers)
        self.assertTrue(eng.verify_webhook_signature(
            raw, res.headers, now_epoch=1700000010))
        with self.assertRaises(WebhookSignatureError):  # replay nonce sama
            eng.verify_webhook_signature(raw, res.headers, now_epoch=1700000020)
        # timestamp >300 detik ditolak walau nonce baru
        headers = eng.sign_payload(raw, 1700000000)
        with self.assertRaises(WebhookSignatureError):
            eng.verify_webhook_signature(raw, headers, now_epoch=1700000500)
        # tanpa nonce ditolak
        no_nonce = {k: v for k, v in eng.sign_payload(raw, 1700000100).items()
                    if k != "X-Verity-Nonce"}
        with self.assertRaises(WebhookSignatureError):
            eng.verify_webhook_signature(raw, no_nonce, now_epoch=1700000110)

    def test_7_replay_bersamaan_tepat_satu(self):
        eng = ReverseMCPTriggerEngine(webhook_secret=SECRET)
        res, raw = self._signed(eng)
        results = []

        def attempt():
            try:
                eng.verify_webhook_signature(raw, res.headers,
                                             now_epoch=1700000010)
                results.append("ok")
            except WebhookSignatureError:
                results.append("reject")

        threads = [threading.Thread(target=attempt) for _ in range(8)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(results.count("ok"), 1)

    def test_10_service_nonce_persisten_tanpa_kirim_keluar(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"VERITY_DATA_DIR": tmp,
                   "VERITY_REVERSE_MCP_WEBHOOK_SECRET": SECRET}
            svc = DotOSService(auth(), environ=env)
            r = svc.evaluate_trigger(
                A, "TRIG_DUPLICATE_INVOICE", "FINANCE", "INV-9", "5000000",
                "Tahan transfer", min_impact_idr="100000")
            self.assertEqual(r["delivery_status"], "NOT_SENT_PERSISTENT_ONLY")
            payload = json.dumps(r["payload"], sort_keys=True,
                                 ensure_ascii=False)
            h = r["signature_headers"]
            ok = svc.verify_signature(A, payload, h["X-Verity-Timestamp"],
                                      h["X-Verity-Signature"],
                                      h["X-Verity-Nonce"])
            self.assertTrue(ok["valid"])
            self.assertEqual(ok["delivery_status"],
                             "NOT_SENT_PERSISTENT_ONLY")
            # restart: nonce tetap terpakai
            svc2 = DotOSService(auth(), environ=env)
            with self.assertRaises(WebhookSignatureError):
                svc2.verify_signature(A, payload, h["X-Verity-Timestamp"],
                                      h["X-Verity-Signature"],
                                      h["X-Verity-Nonce"])
            # approve tanpa role / tenant lain ditolak di service
            viewer = AuthenticatedPrincipal(A, "viewer-a", frozenset({"viewer"}))
            with self.assertRaises(Exception):
                svc2.approve_hitl(A, r["canonical_incident_key"],
                                  r["fencing_token"], principal=viewer)
            with self.assertRaises(Exception):
                svc2.approve_hitl(A, r["canonical_incident_key"],
                                  r["fencing_token"], principal=approver(B))
            done = svc2.approve_hitl(A, r["canonical_incident_key"],
                                     r["fencing_token"],
                                     principal=approver(A, "pemilik-a"))
            self.assertEqual(done["approved_by"], "pemilik-a")
            self.assertEqual(done["delivery_status"],
                             "NOT_SENT_PERSISTENT_ONLY")

    def test_migrasi_0014_nonce_unik_rls(self):
        sql = Path(
            "alembic/versions/0014_hitl_identity_and_replay_guard.sql"
        ).read_text(encoding="utf-8")
        self.assertIn("UNIQUE (tenant_id, nonce)", sql)
        self.assertIn("FORCE ROW LEVEL SECURITY", sql)
        self.assertIn("hitl_approval_audit", sql)
        self.assertIn("uq_hitl_decision_once", sql)


if __name__ == "__main__":
    unittest.main()
