import os
import time
import unittest

from support import DEFAULT_TOOLS, GatewayCase, text_of


class ProtocolTest(GatewayCase):
    def test_passthrough_with_real_subprocess_servers(self):
        agent = self.start(servers=("one", "two"))
        names = agent.tool_names()
        self.assertIn("one__echo", names)
        self.assertIn("two__echo", names)
        result = agent.call("two__echo", a=1, b=["x"])
        self.assertEqual(result, {"content": [{"type": "text", "text": '{"a": 1, "b": ["x"]}'}], "isError": False})

    def test_initialize_negotiation_and_unknown_methods(self):
        agent = self.start()
        self.assertEqual(agent.request("server/discover")["error"]["code"], -32601)  # newer clients fall back
        self.assertEqual(agent.request("resources/list")["error"]["code"], -32601)
        self.assertEqual(agent.request("ping")["result"], {})
        self.assertIn("error", agent.request("initialize", {"protocolVersion": "2025-11-25"}))

    def test_default_deny(self):
        agent = self.start(tools={"echo": {"action": "allow"}})
        self.assertEqual(agent.tool_names(), ["fake__echo"])
        for name in ("fake__slow", "fake__nope", "nope__echo", "echo"):
            self.assertTrue(agent.call(name)["isError"], name)
        self.assertEqual(self.server_calls(), [])

    def test_hidden_tool_is_still_blocked_when_called(self):
        agent = self.start()
        self.assertNotIn("fake__hidden", agent.tool_names())
        result = agent.call("fake__hidden")
        self.assertTrue(result["isError"])
        self.assertIn("not allowed by policy", text_of(result))
        self.assertEqual(self.calls_of("hidden"), 0)

    def test_concurrent_calls_keep_their_ids(self):
        agent = self.start()
        agent.start_request("tools/call", {"name": "fake__slow", "arguments": {"seconds": 1, "tag": "A"}}, "one")
        agent.start_request("tools/call", {"name": "fake__echo", "arguments": {"tag": "B"}}, 1000)
        first, second = agent.read(), agent.read()
        self.assertEqual(first["id"], 1000)  # the fast call overtakes the slow one
        self.assertEqual(second["id"], "one")
        self.assertIn('"B"', text_of(first["result"]))
        self.assertIn('"A"', text_of(second["result"]))

    def test_many_parallel_calls(self):
        agent = self.start()
        ids = {
            agent.start_request("tools/call", {"name": "fake__slow", "arguments": {"seconds": 0.5, "n": n}}): n
            for n in range(20)
        }
        started = time.time()
        for request_id, n in ids.items():
            self.assertIn(f'"n": {n}', text_of(agent.wait(request_id)["result"]))
        self.assertLess(time.time() - started, 8)

    def test_timeout_then_server_still_usable(self):
        agent = self.start(gateway={"call_timeout_seconds": 1})
        result = agent.call("fake__slow", seconds=5)
        self.assertTrue(result["isError"])
        self.assertIn("did not answer", text_of(result))
        self.assertFalse(agent.call("fake__echo")["isError"])

    def test_server_crash_is_reported_and_others_continue(self):
        agent = self.start(servers=("one", "two"))
        result = agent.call("one__crash")
        self.assertTrue(result["isError"])
        self.assertTrue(agent.call("one__echo")["isError"])
        self.assertFalse(agent.call("two__echo")["isError"])
        self.assertNotIn("one__echo", agent.tool_names())

    def test_message_size_cap_both_directions(self):
        agent = self.start(gateway={"max_message_bytes": 20_000})
        agent.send_raw(b'{"jsonrpc":"2.0","id":5,"method":"' + b"x" * 50_000 + b'"}\n')
        self.assertIn("size limit", agent.read()["error"]["message"])
        result = agent.call("fake__big", size=100_000)
        self.assertTrue(result["isError"])
        self.assertIn("size limit", text_of(result))
        self.assertFalse(agent.call("fake__echo")["isError"])

    def test_bad_input_does_not_stop_the_gateway(self):
        agent = self.start()
        for line, code in ((b"nonsense\n", -32700), (b"[1,2]\n", -32600), (b'{"jsonrpc":"2.0","id":NaN}\n', -32700)):
            agent.send_raw(line)
            self.assertEqual(agent.read()["error"]["code"], code)
        self.assertFalse(agent.call("fake__echo")["isError"])

    def test_server_environment_does_not_get_the_admin_token(self):
        os.environ["MCP_WARDEN_TOKEN"] = "0123456789abcdef-test"
        os.environ["SOME_API_KEY"] = "test-value"
        self.addCleanup(os.environ.pop, "MCP_WARDEN_TOKEN")
        self.addCleanup(os.environ.pop, "SOME_API_KEY")
        names = text_of(self.start().call("fake__env"))
        self.assertNotIn("MCP_WARDEN_TOKEN", names)
        self.assertNotIn("SOME_API_KEY", names)

    def test_protocol_error_is_sanitised(self):
        agent = self.start()
        error = agent.request("tools/call", {"name": "fake__rpc_error", "arguments": {}})["error"]
        self.assertEqual(error["code"], -32602)
        self.assertNotIn("data", error)

    def test_forwarded_path_is_the_checked_path(self):
        (self.dir / "root").mkdir()
        tools = {**DEFAULT_TOOLS, "echo": {"action": "allow", "args": {"path": {"under": "root"}}}}
        agent = self.start(tools=tools)
        self.assertFalse(agent.call("fake__echo", path="sub/../a.txt")["isError"])
        self.assertEqual(self.server_calls()[-1]["arguments"]["path"], os.path.realpath(self.dir / "root" / "a.txt"))
        self.assertTrue(agent.call("fake__echo", path="../policy.toml")["isError"])
        self.assertTrue(agent.call("fake__echo", path="a.txt", extra="1")["isError"])
        self.assertEqual(self.calls_of("echo"), 1)


if __name__ == "__main__":
    unittest.main()
