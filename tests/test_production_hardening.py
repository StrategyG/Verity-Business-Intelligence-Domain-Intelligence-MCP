"""Keras produksi: rate limit, konkurensi, health/metrics, log, versi."""
import asyncio
import json
import tempfile
import unittest

from verity.api.auth import ApiKeyAuthenticator
from verity.mcp_server.p0_common import (
    ConcurrencyLimitExceededError,
    HardeningConfig,
    ProductionGuard,
    ProductionMiddleware,
    RateLimitExceededError,
    VERITY_VERSION,
    tenant_hash,
)

TENANT_A, KEY_A = "tenant-rahasia-a", "key-rahasia-a-1234567890"
TENANT_B, KEY_B = "tenant-rahasia-b", "key-rahasia-b-1234567890"


def _auth():
    return ApiKeyAuthenticator(static_key_map={KEY_A: TENANT_A, KEY_B: TENANT_B})


async def _ok_app(scope, receive, send):
    body = b'{"ok":true}'
    await send({"type": "http.response.start", "status": 200,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


def _call(middleware, method="POST", path="/mcp", key=None):
    headers = []
    if key:
        headers.append((b"authorization", f"Bearer {key}".encode()))
    scope = {"type": "http", "method": method, "path": path, "headers": headers}
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"{}", "more_body": False}

    async def send(message):
        sent.append(message)

    asyncio.run(middleware(scope, receive, send))
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    hdrs = dict(next(m["headers"] for m in sent if m["type"] == "http.response.start"))
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, hdrs, json.loads(body) if body else {}


class TestRateLimit(unittest.TestCase):
    def test_batas_per_tenant_tenant_lain_tidak_terblokir(self):
        now = [1000.0]
        guard = ProductionGuard("marketplace", HardeningConfig(2, 2),
                                log_sink=lambda r: None, clock=lambda: now[0])
        guard.check_rate_limit(TENANT_A)
        guard.check_rate_limit(TENANT_A)
        with self.assertRaises(RateLimitExceededError) as ctx:
            guard.check_rate_limit(TENANT_A)
        self.assertIn("ERR_RATE_LIMITED", str(ctx.exception))
        self.assertGreaterEqual(ctx.exception.retry_after_seconds, 1)
        guard.check_rate_limit(TENANT_B)  # tenant lain bebas
        now[0] += 61.0
        guard.check_rate_limit(TENANT_A)  # jendela bergeser

    def test_nol_menonaktifkan_dan_env_override(self):
        guard = ProductionGuard("finance", HardeningConfig(0, 0),
                                log_sink=lambda r: None)
        for _ in range(50):
            guard.check_rate_limit(TENANT_A)
        cfg = HardeningConfig.from_env(
            "VERITY_FINANCE_MCP",
            environ={"VERITY_RATE_LIMIT_PER_MINUTE": "10",
                     "VERITY_FINANCE_MCP_RATE_LIMIT_PER_MINUTE": "3",
                     "VERITY_MAX_CONCURRENT_HEAVY_TOOLS": "4"})
        self.assertEqual(cfg.rate_limit_per_minute, 3)
        self.assertEqual(cfg.max_concurrent_heavy_tools, 4)
        with self.assertRaises(SystemExit):
            HardeningConfig.from_env(environ={"VERITY_RATE_LIMIT_PER_MINUTE": "-1"})


class TestConcurrencyGate(unittest.TestCase):
    def test_tool_berat_melebihi_batas_ditolak_bukan_antre(self):
        async def scenario():
            guard = ProductionGuard("inventory", HardeningConfig(0, 1),
                                    log_sink=lambda r: None)
            started = asyncio.Event()
            release = asyncio.Event()

            async def heavy():
                started.set()
                await release.wait()
                return "selesai"

            task = asyncio.create_task(
                guard.run_tool(TENANT_A, "reconcile", heavy))
            await started.wait()
            with self.assertRaises(ConcurrencyLimitExceededError) as ctx:
                await guard.run_tool(TENANT_A, "reconcile",
                                     lambda: asyncio.sleep(0))
            self.assertIn("ERR_CONCURRENCY_LIMIT", str(ctx.exception))
            # tenant lain tidak ikut terblokir
            self.assertIsNone(await guard.run_tool(
                TENANT_B, "reconcile", lambda: asyncio.sleep(0)))
            release.set()
            self.assertEqual(await task, "selesai")
            # sesudah selesai slot bebas lagi
            self.assertIsNone(await guard.run_tool(
                TENANT_A, "reconcile", lambda: asyncio.sleep(0)))
            self.assertEqual(guard.metrics["concurrency_rejected_total"], 1)

        asyncio.run(scenario())


class TestMiddleware(unittest.TestCase):
    def _middleware(self, rate=2):
        logs = []
        guard = ProductionGuard("marketplace", HardeningConfig(rate, 2),
                                log_sink=logs.append)
        return ProductionMiddleware(_ok_app, _auth(), "marketplace", guard), guard, logs

    def test_healthz_tanpa_auth_tanpa_data_tenant(self):
        mw, _, _ = self._middleware()
        status, _, body = _call(mw, method="GET", path="/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(body, {"status": "ok", "pillar": "marketplace",
                                "version": VERITY_VERSION})

    def test_tanpa_auth_tetap_401_bukan_429(self):
        mw, guard, _ = self._middleware(rate=1)
        for _ in range(3):
            status, _, body = _call(mw)
            self.assertEqual(status, 401)
            self.assertIn("error", body)
        self.assertEqual(guard.metrics["auth_rejected_total"], 3)

    def test_429_sesudah_batas_dengan_retry_after(self):
        mw, guard, logs = self._middleware(rate=2)
        self.assertEqual(_call(mw, key=KEY_A)[0], 200)
        self.assertEqual(_call(mw, key=KEY_A)[0], 200)
        status, hdrs, body = _call(mw, key=KEY_A)
        self.assertEqual(status, 429)
        self.assertIn(b"retry-after", hdrs)
        self.assertIn("ERR_RATE_LIMITED", body["error"]["message"])
        self.assertNotIn(TENANT_B, json.dumps(body))
        self.assertEqual(_call(mw, key=KEY_B)[0], 200)  # tenant lain bebas
        self.assertEqual(guard.metrics["rate_limited_total"], 1)

    def test_metrics_wajib_auth_dan_counter_benar(self):
        mw, _, _ = self._middleware()
        self.assertEqual(_call(mw, method="GET", path="/metrics")[0], 401)
        _call(mw, key=KEY_A)
        status, _, body = _call(mw, method="GET", path="/metrics", key=KEY_A)
        self.assertEqual(status, 200)
        self.assertEqual(body["pillar"], "marketplace")
        self.assertEqual(body["version"], VERITY_VERSION)
        self.assertGreaterEqual(body["requests_total"], 1)
        self.assertNotIn(TENANT_A, json.dumps(body))

    def test_log_json_tanpa_key_tenant_mentah_pii(self):
        mw, _, logs = self._middleware()
        _call(mw, key=KEY_A)
        _call(mw)  # 401
        blob = json.dumps(logs)
        self.assertNotIn(KEY_A, blob)
        self.assertNotIn(TENANT_A, blob)
        authed = [r for r in logs if r.get("status") == 200][0]
        self.assertEqual(authed["tenant"], tenant_hash(TENANT_A))
        self.assertEqual(authed["pillar"], "marketplace")
        self.assertIn("ts", authed)
        self.assertIn("duration_ms", authed)


class TestServerInfoVersion(unittest.TestCase):
    def test_ketiga_pilar_versi_verity_bukan_library(self):
        from verity.mcp_server.server import VerityMcpService, create_server as mk_market
        from verity_finance.mcp_server.server import (
            build_default_service as build_finance, create_server as mk_finance)
        from verity_inventory.mcp_server.server import (
            build_default_service as build_inventory, create_server as mk_inventory)

        env = {"VERITY_API_KEYS_JSON": json.dumps({TENANT_A: KEY_A})}
        with tempfile.TemporaryDirectory() as tmp:
            env["VERITY_DATA_DIR"] = tmp
            servers = [
                mk_market(VerityMcpService(authenticator=_auth(), data_dir=tmp)),
                mk_finance(build_finance(environ=env)),
                mk_inventory(build_inventory(environ=env)),
            ]
        self.assertEqual(VERITY_VERSION, __import__("verity").__version__)
        for mcp in servers:
            self.assertEqual(mcp._mcp_server.version, VERITY_VERSION)
            self.assertNotEqual(mcp._mcp_server.version, "1.30.0")


if __name__ == "__main__":
    unittest.main()
