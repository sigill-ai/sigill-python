"""sigill-mcp-gateway end to end (spec/agent-mcp-gateway-v1.md): the gateway in-process between a test client (pipes)
and a tiny MCP server over stdio (_fake_mcp_server.py), sealing with the SDK's stub sealer and deciding with the real
Cedar core. The pure parts are checked against vector 16 in test_mcp_gateway_vector.py."""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path

import httpx
import pytest
from conftest import REPO_ROOT, VECTORS_DIR
from test_agent_run import StubSealer

from sigill_sdk import _mcp_gateway as gw
from sigill_sdk._agent_policy import _cedar_schema_v2_sha256
from sigill_sdk._canonical import canonicalize, hash_bytes

HERE = Path(__file__).resolve().parent
FAKE = str(HERE / "_fake_mcp_server.py")
V16 = VECTORS_DIR / "16-mcp-gateway"
TOOLS = [{"name": n, "description": f"The {n} tool.", "inputSchema": {"type": "object"}}
         for n in ("echo", "write", "wipe", "sleep", "exit", "fail", "progress", "undeclared", "changed")]


@pytest.fixture(scope="module")
def engine():  # noqa: ANN201
    try:
        from sigill_sdk import CedarEngine
        e = CedarEngine()
        e.version  # noqa: B018 — loads the core once for the module
        return e
    except ImportError as e:
        pytest.skip(str(e))


def _rule(rule_id: str, tool: str, effect: str) -> dict:
    return {"effect": "forbid", "principal": {"op": "All"},
            "action": {"op": "==", "entity": {"type": "Action", "id": "tool_call"}},
            "resource": {"op": "==", "entity": {"type": "Tool", "id": tool}},
            "conditions": [], "annotations": {"id": rule_id, "effect": effect}}


def _control_set(mode: str = "enforce") -> bytes:
    """Every tool pinned with its digest except ``undeclared`` (no entity) and ``changed`` (a wrong digest)."""
    entities = [{"uid": {"type": "Tool", "id": f"mcp__fake__{t['name']}"},
                 "attrs": {"consequential": t["name"] == "write",
                           "definitionSha256": "0" * 64 if t["name"] == "changed" else hash_bytes(canonicalize(t))},
                 "parents": []} for t in TOOLS if t["name"] != "undeclared"]
    return json.dumps({
        "schemaVersion": "2", "id": "gateway-test", "version": "1", "controls": [],
        "cedar": {"policies": {"staticPolicies": {"no-write": _rule("no-write", "mcp__fake__write", "deny"),
                                                  "halt-wipe": _rule("halt-wipe", "mcp__fake__wipe", "halt")}},
                  "schemaSha256": _cedar_schema_v2_sha256(), "entities": entities},
        "enforcement": {"mode": mode, "defaultEffect": "deny", "unknownTools": "deny"}}).encode()


def _config(tmp: Path, **overrides: object) -> Path:
    (tmp / "tools.json").write_text(json.dumps({"tools": TOOLS}, indent=1), encoding="utf-8")
    (tmp / "control-set.json").write_bytes(_control_set())
    (tmp / "system.txt").write_bytes(b"You are a test agent.")
    cfg = {"configVersion": "1", "certificateId": "11111111-2222-3333-4444-555555555555",
           "agent": {"id": "urn:example:agent:gateway-test", "version": "1.0.0"}, "controlSet": "control-set.json",
           "configuration": {"instruction-set": "system.txt"}, "deliver": False,
           "servers": [{"name": "fake", "command": sys.executable, "args": [FAKE, str(tmp / "tools.json"), str(tmp / "server.log")]}]}
    cfg.update(overrides)
    (tmp / "gateway.json").write_text(json.dumps(cfg), encoding="utf-8")
    return tmp / "gateway.json"


class _Lines:
    """The gateway's stdout, line by line."""

    def __init__(self) -> None:
        self.lines: queue.Queue = queue.Queue()

    def write(self, data: bytes) -> None:
        self.lines.put(data.rstrip(b"\n"))

    def flush(self) -> None:
        pass


class Session:
    """A gateway serving a test client over a pipe, sealing with ``sealer``."""

    def __init__(self, tmp: Path, engine: object, sealer: StubSealer, **config: object) -> None:
        self.tmp, self.sealer, self.logs = tmp, sealer, []
        cfg = gw.load_config(_config(tmp, **config), engine=engine)
        http = httpx.Client(base_url="https://api.example", transport=httpx.MockTransport(sealer), timeout=5)
        self.gateway = gw.Gateway(cfg, gw._GatewayClient("fake", http_client=http), engine,
                                  log=lambda b: self.logs.append(b.decode("utf-8", "replace")))
        assert self.gateway.start_servers() == 1
        r, w = os.pipe()
        self._in, self._feed = os.fdopen(r, "rb"), os.fdopen(w, "wb", buffering=0)
        self.out = _Lines()
        self.thread = threading.Thread(target=self.gateway.serve, args=(self._in, self.out), daemon=True)
        self.thread.start()
        self.next_id = 0

    def send(self, msg: object) -> None:
        self._feed.write((msg if isinstance(msg, bytes) else json.dumps(msg).encode()) + b"\n")

    def recv_raw(self, timeout: float = 20) -> bytes:
        return self.out.lines.get(timeout=timeout)

    def recv(self, timeout: float = 20) -> dict:
        return json.loads(self.recv_raw(timeout))

    def call(self, tool: str, arguments: object = None, **params: object) -> dict:
        self.next_id += 1
        p = {"name": f"mcp__fake__{tool}", **params}
        if arguments is not None:
            p["arguments"] = arguments
        self.send({"jsonrpc": "2.0", "id": self.next_id, "method": "tools/call", "params": p})
        msg = self.recv()
        assert msg["id"] == self.next_id
        return msg

    def close(self, disposition: str | None = None) -> None:
        if disposition is not None:
            self.gateway.stop(disposition)
        self._feed.close()
        self.thread.join(30)
        assert not self.thread.is_alive()
        self._in.close()

    def server_calls(self) -> list[dict]:
        log = self.tmp / "server.log"
        lines = log.read_bytes().splitlines() if log.exists() else []
        return [m for m in map(json.loads, lines) if m.get("method") == "tools/call"]

    def steps(self) -> list[str]:
        run = self.gateway.run
        return [a.envelope["step"]["type"] for a in run.artifacts] if run is not None else []


@pytest.fixture
def session(tmp_path: Path, engine: object):  # noqa: ANN201
    sessions: list[Session] = []

    def make(sealer: StubSealer | None = None, **config: object) -> Session:
        s = Session(tmp_path, engine, sealer or StubSealer(), **config)
        sessions.append(s)
        return s
    yield make
    for s in sessions:
        if s.thread.is_alive():
            s.close()


def _refusal(msg: dict) -> dict:
    assert msg["result"]["isError"] is True and "structuredContent" not in msg["result"]
    return msg["result"]["_meta"]["ai.sigill/refusal"]


def test_allowed_call_is_sealed_forwarded_and_the_sealed_bytes_relayed(session) -> None:  # noqa: ANN001
    s = session()
    s.send({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
    assert s.recv()["result"]["serverInfo"]["name"] == "sigill-mcp-gateway"
    s.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    s.send({"jsonrpc": "2.0", "id": "list", "method": "tools/list"})
    listed = s.recv()["result"]["tools"]
    assert [t["name"] for t in listed] == [f"mcp__fake__{t['name']}" for t in TOOLS]
    assert s.steps() == [], "no tool call yet: nothing is recorded"

    s.next_id = 6
    s.send(b'{"jsonrpc":"2.0","id":7.0,"method":"tools/call","params":{"name":"mcp__fake__echo",'
           b'"arguments":{"b":1.0,"a":"x"},"_meta":{"note":"not forwarded"}}}')
    raw = s.recv_raw()
    expected = {"jsonrpc": "2.0", "id": 7, "result": {"content": [{"type": "text", "text": '{"a": "x", "b": 1}'}],
                                                       "isError": False, "n": 1}}
    assert raw == canonicalize(expected), "the relayed response is the JCS form of the sealed result"
    [forwarded] = s.server_calls()
    assert forwarded["params"] == {"name": "echo", "arguments": {"a": "x", "b": 1}}
    assert forwarded["id"] != 7, "the gateway's own id, never the client's"
    s.close()

    assert s.steps() == ["run_start", "tool_call", "tool_result", "run_end"]
    call, result, end = s.gateway.run.artifacts[1:]
    assert call.envelope["step"]["tool"]["name"] == "mcp__fake__echo"
    digests = {o["role"]: call.object_digests[o["uri"]] for o in call.envelope["objects"]}
    assert digests == {"tool-arguments": hash_bytes(b'{"a":"x","b":1}'),
                       "tool-definition": hash_bytes(canonicalize(TOOLS[0]))}
    [result_uri] = [o["uri"] for o in result.envelope["objects"]]
    assert result.object_digests[result_uri] == hash_bytes(canonicalize({"result": expected["result"]}))
    assert end.envelope["step"]["runDisposition"] == "completed"
    assert not any("not forwarded" in line or '"a"' in line for line in s.logs), "no content in the log"


def test_denied_by_rule_is_refused_recorded_and_not_forwarded(session) -> None:  # noqa: ANN001
    s = session()
    msg = s.call("write", {"path": "/etc/passwd"})
    assert _refusal(msg) == {"reason": "rule", "runHalted": False, "rules": ["no-write"]}
    assert msg["result"]["content"][0]["text"] == ("Sigill gateway refused this tool call (rule). Denied by policy "
                                                   "rule no-write. The tool was not run.")
    assert s.server_calls() == []
    record = s.gateway.run.artifacts[-1].envelope["step"]
    assert (record["type"], record["decision"], record["rules"], record["enforcer"]["reason"]) == \
        ("authorization", "denied", ["no-write"], "rule")
    assert s.call("echo", {})["result"]["isError"] is False, "a denial does not stop the run"
    s.close()
    assert s.steps() == ["run_start", "tool_call", "authorization", "tool_call", "tool_result", "run_end"]


def test_unknown_tool_and_tool_changed(session) -> None:  # noqa: ANN001
    s = session()
    assert _refusal(s.call("undeclared", {})) == {"reason": "unknown_tool", "runHalted": False}
    assert _refusal(s.call("changed", {})) == {"reason": "tool_changed", "runHalted": False}
    assert s.call("nope", {})["error"] == {"code": -32602, "message": "Unknown tool"}, "not listed: not decided"
    assert s.server_calls() == []
    s.close()
    assert s.steps() == ["run_start", "tool_call", "authorization", "tool_call", "authorization", "run_end"]


def test_halt_refuses_every_later_call_and_ends_the_run(session) -> None:  # noqa: ANN001
    s = session()
    msg = s.call("wipe", {})
    assert _refusal(msg) == {"reason": "rule", "runHalted": True, "rules": ["halt-wipe"]}
    assert msg["result"]["content"][0]["text"].endswith(" The run is halted: every further tool call will be refused.")
    assert _refusal(s.call("echo", {})) == {"reason": "halted", "runHalted": True}
    assert s.server_calls() == []
    s.close()
    assert s.steps() == ["run_start", "tool_call", "authorization", "run_end"]
    assert s.gateway.run.artifacts[-1].envelope["step"]["runDisposition"] == "halted"


def test_sigill_unavailable_refuses_and_forwards_nothing_then_starts_again(session) -> None:  # noqa: ANN001
    sealer = StubSealer()
    sealer.fail_always = True
    s = session(sealer)
    assert _refusal(s.call("echo", {})) == {"reason": "unavailable", "runHalted": False}
    assert s.gateway.run is None and s.server_calls() == []
    sealer.fail_always = False  # nothing was sealed: the next call starts the run (§8.1)
    assert s.call("echo", {})["result"]["isError"] is False
    s.close()
    assert s.steps() == ["run_start", "tool_call", "tool_result", "run_end"]


def test_a_sealing_failure_mid_run_refuses_every_later_call(session) -> None:  # noqa: ANN001
    sealer = StubSealer()
    sealer.fail_on_call = 2  # the Control Artifact and run_start are sealed; the tool_call is not
    s = session(sealer)
    assert _refusal(s.call("echo", {})) == {"reason": "unavailable", "runHalted": False}
    assert _refusal(s.call("echo", {})) == {"reason": "unavailable", "runHalted": False}
    assert s.server_calls() == []
    s.close()
    assert s.steps() == ["run_start"], "nothing is sealed after a sealing failure, run_end included (§8.4)"


def test_server_timeout_cancels_and_a_server_exit_is_answered(session) -> None:  # noqa: ANN001
    s = session(callTimeoutSeconds=1)
    assert s.call("sleep", {})["error"] == {"code": -32603, "message": "Server timeout"}
    assert s.call("fail", {})["error"] == {"code": -32000, "message": "boom"}, "a JSON-RPC error is sealed, relayed"
    assert s.call("exit", {})["error"] == {"code": -32603, "message": "Server exited"}
    assert s.call("echo", {})["error"] == {"code": -32603, "message": "Server not running"}
    log = [json.loads(line) for line in (s.tmp / "server.log").read_bytes().splitlines()]
    sleep_id = next(m["id"] for m in log if m.get("params", {}).get("name") == "sleep")
    assert {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": sleep_id}} in log
    s.close()
    assert s.steps() == ["run_start", "tool_call", "tool_call", "tool_result", "tool_call", "run_end"]


def test_progress_passes_as_numbers_and_cancellation_gets_no_answer(session) -> None:  # noqa: ANN001
    s = session()
    s.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "mcp__fake__progress", "arguments": {}, "_meta": {"progressToken": "t", "x": 1}}})
    assert s.recv() == {"jsonrpc": "2.0", "method": "notifications/progress",
                        "params": {"progressToken": "t", "progress": 1, "total": 2}}
    assert s.recv()["id"] == 1
    assert s.server_calls()[0]["params"]["_meta"] == {"progressToken": "t"}

    s.send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "mcp__fake__sleep"}})
    for _ in range(200):
        if len(s.server_calls()) == 2:
            break
        threading.Event().wait(0.05)
    sleep_id = s.server_calls()[1]["id"]
    s.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}})
    s.send({"jsonrpc": "2.0", "id": 2, "method": "ping"})  # the id is free again once cancelled
    assert s.recv() == {"jsonrpc": "2.0", "id": 2, "result": {}}
    s.close()
    log = [json.loads(line) for line in (s.tmp / "server.log").read_bytes().splitlines()]
    assert {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": sleep_id}} in log


def test_a_signal_ends_the_run_aborted(session) -> None:  # noqa: ANN001
    s = session()
    assert s.call("echo", {})["result"]["isError"] is False
    s.close("aborted")
    assert s.gateway.run.artifacts[-1].envelope["step"]["runDisposition"] == "aborted"


def test_observe_mode_records_and_never_refuses(session, tmp_path: Path) -> None:  # noqa: ANN001
    (tmp_path / "observe.json").write_bytes(_control_set("observe"))
    s = session(controlSet="observe.json")
    assert s.call("write", {})["result"]["isError"] is False
    assert s.call("undeclared", {})["result"]["isError"] is False
    s.close()
    assert s.steps() == ["run_start", "tool_call", "tool_result", "tool_call", "tool_result", "run_end"]


def test_client_tools_list_of_vector_16(tmp_path: Path) -> None:
    """The list the client sees with the vector's four servers: exact bytes; broken loses only its own tools."""
    servers = [{"name": n, "command": sys.executable, "args": [FAKE, str(V16 / "tools-list" / f"{n}.json")]}
               for n in json.loads((V16 / "cases.json").read_text(encoding="utf-8"))["servers"]]
    logs: list[str] = []
    gateway = gw.Gateway({"base": tmp_path, "servers": gw._servers(servers)}, log=lambda b: logs.append(b.decode()))
    assert gateway.start_servers() == 4
    out = _Lines()
    gateway._out = out
    call = gw._ClientCall(1, "tools/list")
    gateway._outstanding[1] = call
    gateway._tools_list(call, {})
    expected = json.loads((V16 / "expected.json").read_text(encoding="utf-8"))
    assert out.lines.get(timeout=1) == b'{"id":1,"jsonrpc":"2.0","result":' + \
        expected["clientToolsListResult"].encode("utf-8") + b"}"
    for d in expected["dropped"]:
        assert f"server {d['server']}: tools/list entry {d['index']} dropped ({d['reason']})\n" in \
            "".join(logs).replace("sigill-mcp-gateway: ", "")
    assert any("server broken: tools/list failed" in line for line in logs)
    for s in gateway.servers:
        s.stop()


def _cli(*args: str, env: dict | None = None, stdin: bytes = b"") -> subprocess.CompletedProcess:
    environment = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src"), **(env or {})}
    return subprocess.run([sys.executable, "-m", "sigill_sdk._mcp_gateway", *args], capture_output=True,
                          env=environment, timeout=120, input=stdin)


def test_pin_prints_the_vector_output_and_fails_whole(tmp_path: Path) -> None:
    servers = [{"name": n, "command": sys.executable, "args": [FAKE, str(V16 / "tools-list" / f"{n}.json")]}
               for n in ("fs", "crm-api", "my_tools")]
    (tmp_path / "pin.json").write_text(json.dumps({"configVersion": "1", "servers": servers}), encoding="utf-8")
    done = _cli("pin", "--config", str(tmp_path / "pin.json"))
    assert done.returncode == 0, done.stderr
    assert done.stdout == (V16 / "pin-output.txt").read_bytes()
    assert b"[my_tools] fake server ready" in done.stderr
    assert b"server my_tools: tools/list entry 12 dropped (duplicate_name)" in done.stderr

    servers.append({"name": "broken", "command": sys.executable, "args": [FAKE, str(V16 / "tools-list" / "broken.json")]})
    (tmp_path / "pin.json").write_text(json.dumps({"configVersion": "1", "servers": servers}), encoding="utf-8")
    done = _cli("pin", "--config", str(tmp_path / "pin.json"))
    assert (done.returncode, done.stdout) == (1, b"")


def test_a_server_with_another_protocol_version_fails_to_initialize(tmp_path: Path) -> None:
    servers = [{"name": "old", "command": sys.executable, "args": [FAKE, str(V16 / "tools-list" / "fs.json")],
                "env": {"FAKE_PROTOCOL": "2025-03-26"}}]
    (tmp_path / "pin.json").write_text(json.dumps({"configVersion": "1", "servers": servers}), encoding="utf-8")
    done = _cli("pin", "--config", str(tmp_path / "pin.json"))
    assert (done.returncode, done.stdout) == (1, b"")
    assert b"server old: failed to initialize" in done.stderr


@pytest.mark.parametrize("change", [
    {"baseUrl": "http://api.example"},
    {"servers": [{"name": "fake", "command": "x", "env": {"sigill_api_key": "k"}}]},
    {"servers": [{"name": "a__b", "command": "x"}]},
    {"servers": [{"name": "a", "command": "x"}, {"name": "A", "command": "x"}]},
    {"callTimeoutSeconds": 0},
    {"extra": True},
    {"timestampPolicy": {"profile": "throughput"}},
    {"configuration": {"system-prompt": "system.txt"}},
    {"controlSet": "missing.json"},
], ids=lambda c: next(iter(c)))
def test_an_invalid_configuration_exits_2(tmp_path: Path, change: dict) -> None:
    with pytest.raises(gw.ConfigError):
        gw.load_config(_config(tmp_path, **change))


def test_command_line_exit_statuses(tmp_path: Path) -> None:
    assert _cli("--version").stdout.startswith(b"sigill-mcp-gateway ")
    assert _cli("run", "--config", str(_config(tmp_path, baseUrl="http://api.example"))).returncode == 2
    no_key = {k: v for k, v in os.environ.items() if k.upper() != "SIGILL_API_KEY"}
    environment = {**no_key, "PYTHONPATH": str(REPO_ROOT / "src")}
    done = subprocess.run([sys.executable, "-m", "sigill_sdk._mcp_gateway", "run", "--config",
                           str(_config(tmp_path))], capture_output=True, env=environment, timeout=120)
    assert done.returncode in (1, 2), done.stderr
    assert done.returncode == 2 or b"Cedar engine" in done.stderr


def test_run_from_the_command_line_refuses_when_sigill_refuses(tmp_path: Path) -> None:
    """The console entry end to end against a local endpoint that refuses every seal: the call is refused
    (unavailable), nothing is forwarded, stdout carries only MCP messages, and closing stdin exits 0."""
    import http.server

    class Refuse(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    httpd = http.server.HTTPServer(("127.0.0.1", 0), Refuse)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        config = _config(tmp_path, baseUrl=f"http://127.0.0.1:{httpd.server_address[1]}")
        lines = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                 {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                  "params": {"name": "mcp__fake__echo", "arguments": {}}}]
        done = _cli("run", "--config", str(config), env={"SIGILL_API_KEY": "test-key"},
                    stdin=b"".join(json.dumps(m).encode() + b"\n" for m in lines))
    finally:
        httpd.shutdown()
        httpd.server_close()
    assert done.returncode == 0, done.stderr
    answers = [json.loads(line) for line in done.stdout.splitlines()]
    assert [a["id"] for a in answers] == [1, 2]
    assert _refusal(answers[1]) == {"reason": "unavailable", "runHalted": False}
    assert not (tmp_path / "server.log").exists() or b"tools/call" not in (tmp_path / "server.log").read_bytes()
    assert b"test-key" not in done.stderr
