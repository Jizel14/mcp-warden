import http.client
import json
import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path

import support  # noqa: F401

from mcp_warden import admin
from mcp_warden.store import Store

TOKEN = "test-token-not-a-secret-000"


class AdminTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.store = Store(self.dir)
        self.server = admin.AdminServer("127.0.0.1", 0, self.store, TOKEN)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]
        _, self.id = self.store.request(
            session_id="s", server="email", tool="send", digest="abc", arguments={"to": "a@b.test"}, risk="high",
            reasons=["r"], taint_sources=["web__fetch"], ttl=60,
        )

    def call(self, method, path, body=None, token=TOKEN, host=None, content_type="application/json"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        conn.putrequest(method, path, skip_host=True)
        conn.putheader("Host", host or f"127.0.0.1:{self.port}")
        if token is not None:
            conn.putheader("Authorization", f"Bearer {token}")
        data = json.dumps(body).encode() if isinstance(body, dict) else body
        if data is not None:
            conn.putheader("Content-Type", content_type)
            conn.putheader("Content-Length", str(len(data)))
        conn.endheaders(data)
        response = conn.getresponse()
        self.headers = response.headers
        return response.status, json.loads(response.read())

    def test_missing_or_wrong_token(self):
        for token in (None, "wrong", TOKEN + "x", ""):
            for method, path in (("GET", "/v1/health"), ("GET", "/v1/approvals"), ("GET", "/v1/audit")):
                self.assertEqual(self.call(method, path, token=token)[0], 401)
        status, _ = self.call("POST", f"/v1/approvals/{self.id}/decision", {"decision": "approve"}, token="no")
        self.assertEqual(status, 401)
        self.assertEqual(self.store.get(self.id)["status"], "pending")

    def test_bad_host_header(self):
        for host in ("evil.test", f"evil.test:{self.port}", "127.0.0.1", f"127.0.0.1.evil.test:{self.port}"):
            self.assertEqual(self.call("GET", "/v1/health", host=host)[0], 403, host)
        self.assertEqual(self.call("GET", "/v1/health", host=f"localhost:{self.port}")[0], 200)

    def test_no_cors(self):
        self.call("GET", "/v1/health")
        self.assertIsNone(self.headers.get("Access-Control-Allow-Origin"))

    def test_read_and_decide_then_409(self):
        status, body = self.call("GET", "/v1/approvals?status=pending")
        self.assertEqual(status, 200)
        fields = {"id", "session_id", "server", "tool", "arguments", "risk", "reasons", "taint_sources", "status",
                  "created_at", "expires_at", "decided_at", "note", "args_hash"}
        self.assertEqual(set(body["approvals"][0]), fields)
        self.assertEqual(self.call("GET", f"/v1/approvals/{self.id}")[1]["id"], self.id)
        path = f"/v1/approvals/{self.id}/decision"
        status, body = self.call("POST", path, {"decision": "approve", "note": "ok"})
        self.assertEqual((status, body["status"], body["note"]), (200, "approved", "ok"))
        self.assertEqual(self.call("POST", path, {"decision": "reject"})[0], 409)
        self.assertEqual(self.store.get(self.id)["status"], "approved")
        events = self.call("GET", "/v1/audit?after=0&limit=1")[1]
        self.assertEqual(len(events["events"]), 1)
        self.assertGreater(len(self.call("GET", f"/v1/audit?after={events['next_after']}")[1]["events"]), 0)

    def test_bad_requests(self):
        path = f"/v1/approvals/{self.id}/decision"
        self.assertEqual(self.call("POST", path, {"decision": "maybe"})[0], 400)
        self.assertEqual(self.call("POST", path, b"[1]")[0], 400)
        self.assertEqual(self.call("POST", path, {"decision": "approve"}, content_type="text/plain")[0], 415)
        self.assertEqual(self.call("POST", "/v1/approvals/nope/decision", {"decision": "approve"})[0], 404)
        self.assertEqual(self.call("GET", "/v1/approvals/nope")[0], 404)
        self.assertEqual(self.call("GET", "/v1/approvals?status=x")[0], 400)
        self.assertEqual(self.call("GET", "/v1/audit?limit=100000")[0], 400)
        self.assertEqual(self.store.get(self.id)["status"], "pending")

    def test_token_file_is_private_and_stable(self):
        os.environ.pop("MCP_WARDEN_TOKEN", None)
        token = admin.load_token(self.dir / "state")
        self.assertEqual(admin.load_token(self.dir / "state"), token)
        self.assertEqual(stat.S_IMODE((self.dir / "state" / "admin.token").stat().st_mode), 0o600)


class RunStartsAdminTest(support.GatewayCase):
    def test_run_serves_the_admin_api_on_loopback(self):
        self.start(gateway={"admin_enabled": True, "admin_port": 0}).tool_names()
        log = (self.dir / "stderr.log").read_text()
        port = int(log.split("admin API on 127.0.0.1:")[1].split()[0])
        token = (self.dir / ".warden" / "admin.token").read_text().strip()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        self.addCleanup(conn.close)
        conn.request("GET", "/v1/health", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(conn.getresponse().status, 200)


if __name__ == "__main__":
    unittest.main()
