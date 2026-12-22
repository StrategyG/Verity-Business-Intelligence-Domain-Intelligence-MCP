#!/usr/bin/env python3
"""Gate G4: matriks 9 server MCP — healthz, auth 401/200, tools/list persis."""
import json, os, subprocess, sys, tempfile, time, urllib.request, urllib.error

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
BASE_PORT = int(os.getenv("CI_MATRIX_BASE_PORT", "18900"))
TENANT, KEY = "ci-tenant", "ci-matrix-key-not-a-secret"

def req(port, path, body=None, auth=False, session=None):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}",
        data=json.dumps(body).encode() if body else None,
        headers={"Content-Type": "application/json",
                 "Accept": "application/json, text/event-stream",
                 **({"Authorization": f"Bearer {KEY}"} if auth else {}),
                 **({"Mcp-Session-Id": session} if session else {})},
        method="POST" if body else "GET")
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, resp.headers.get("Mcp-Session-Id"), resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, None, e.read().decode()

def parse_tools(text):
    for line in text.splitlines():
        if line.startswith("data:"):
            d = json.loads(line[5:])
            return d["result"]["tools"]
    return json.loads(text)["result"]["tools"]

def main():
    env = {**os.environ, "PYTHONPATH": "src",
           "VERITY_API_KEYS_JSON": json.dumps({TENANT: KEY}),
           "VERITY_DATA_DIR": tempfile.mkdtemp(prefix="verity-ci-matrix-")}
    procs, failures = [], []
    try:
        for i, (name, mod, _n) in enumerate(SERVERS):
            procs.append(subprocess.Popen(
                [sys.executable, "-m", mod, "--transport", "streamable-http",
                 "--host", "127.0.0.1", "--port", str(BASE_PORT + i * 10)],
                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        for i, (name, _mod, expected) in enumerate(SERVERS):
            port = BASE_PORT + i * 10
            health = None
            for _ in range(50):
                try:
                    s, _h, body = req(port, "/healthz")
                    if s == 200:
                        health = json.loads(body); break
                except Exception:
                    pass
                time.sleep(0.3)
            init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-03-26", "capabilities": {},
                "clientInfo": {"name": "ci-matrix", "version": "1"}}}
            s_noauth, _h, _b = req(port, "/mcp", init)
            s_auth, session, _b = req(port, "/mcp", init, auth=True)
            tools = []
            if session:
                req(port, "/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, auth=True, session=session)
                _s, _h, body = req(port, "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, auth=True, session=session)
                tools = parse_tools(body)
            ok = bool(health) and s_noauth == 401 and s_auth == 200 and len(tools) == expected
            print(f"{'PASS' if ok else 'FAIL'} {name}: healthz={health} noauth={s_noauth} auth={s_auth} tools={len(tools)}/{expected}")
            if not ok:
                failures.append(name)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try: p.wait(timeout=5)
            except subprocess.TimeoutExpired: p.kill()
    if failures:
        print("GATE G4 FAIL:", ", ".join(failures)); return 1
    print("GATE G4 PASS: 9 server MCP"); return 0

if __name__ == "__main__":
    raise SystemExit(main())
