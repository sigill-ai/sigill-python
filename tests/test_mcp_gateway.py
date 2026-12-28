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
         for n in ("echo", "write", "wipe", "sleep", "exit", "fail", "progress", "undeclared", "changed", "deep", "bigint",
                   "methodresult", "long")]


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


def _config(tmp: Path, server_env: dict | None = None, **overrides: object) -> Path:
    (tmp / "tools.json").write_text(json.dumps({"tools": TOOLS}, indent=1), encoding="utf-8")
    (tmp / "control-set.json").write_bytes(_control_set())
    (tmp / "system.txt").write_bytes(b"You are a test agent.")
    cfg = {"configVersion": "1", "certificateId": "11111111-2222-3333-4444-555555555555",
           "agent": {"id": "urn:example:agent:gateway-test", "version": "1.0.0"}, "controlSet": "control-set.json",
           "configuration": {"instruction-set": "system.txt"}, "deliver": False,
           "servers": [{"name": "fake", "command": sys.executable, "env": server_env or {},
                        "args": [FAKE, str(tmp / "tools.json"), str(tmp / "server.log")]}]}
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

    def __init__(self, tmp: Path, engine: object, sealer: object, **config: object) -> None:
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

    def make(sealer: object = None, **config: object) -> Session:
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
    {"servers": [{"name": "fake", "command": "x", "env": {"Sigill_Key": "k"}}]},
    {"servers": [{"name": "a__b", "command": "x"}]},
    {"servers": [{"name": "a", "command": "x"}, {"name": "A", "command": "x"}]},
    {"callTimeoutSeconds": 0},
    {"certificateId": "not-a-uuid"},
    {"extra": True},
    {"timestampPolicy": {"profile": "throughput"}},
    {"configuration": {"system-prompt": "system.txt"}},
    {"controlSet": "missing.json"},
], ids=lambda c: next(iter(c)))
def test_an_invalid_configuration_exits_2(tmp_path: Path, change: dict) -> None:
    with pytest.raises(gw.ConfigError):
        gw.load_config(_config(tmp_path, **change))


def test_command_line_exit_statuses(tmp_path: Path) -> None:
    assert _cli("--version").stdout.strip() == gw._version().encode()
    assert _cli("run", "--config", str(_config(tmp_path, baseUrl="http://api.example"))).returncode == 2
    no_key = {k: v for k, v in os.environ.items() if k.upper() not in ("SIGILL_KEY", "SIGILL_API_KEY")}
    environment = {**no_key, "PYTHONPATH": str(REPO_ROOT / "src")}
    command = [sys.executable, "-m", "sigill_sdk._mcp_gateway", "run", "--config", str(_config(tmp_path))]
    wrong = subprocess.run(command, capture_output=True, env={**environment, "SIGILL_KEY": "x" * 64}, timeout=120)
    assert wrong.returncode in (1, 2) and b"x" * 9 not in wrong.stderr
    done = subprocess.run(command, capture_output=True, env=environment, timeout=120)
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


# ── review round 1 ────────────────────────────────────────────────────────────────────────────────────────────────


class GatedSealer(StubSealer):
    """Holds the seal request number ``gate_on`` until :attr:`gate` is set; :attr:`entered` says it is held."""

    def __init__(self, gate_on: int) -> None:
        super().__init__()
        self.gate_on, self.entered, self.gate = gate_on, threading.Event(), threading.Event()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if len(self.requests) == self.gate_on:
            self.entered.set()
            assert self.gate.wait(30)
        return super().__call__(request)


class WatchedLock:
    """The run lock, counting the threads waiting for it."""

    def __init__(self) -> None:
        self._lock, self._count, self.waiting = threading.Lock(), threading.Lock(), 0

    def __enter__(self) -> None:
        with self._count:
            self.waiting += 1
        self._lock.acquire()
        with self._count:
            self.waiting -= 1

    def __exit__(self, *exc: object) -> None:
        self._lock.release()


def _until(condition, timeout: float = 20) -> None:  # noqa: ANN001
    event = threading.Event()
    for _ in range(int(timeout / 0.02)):
        if condition():
            return
        event.wait(0.02)
    raise AssertionError("condition not reached")


def _forwarded(s: Session) -> int:
    return sum("forwarded (use id" in line for line in s.logs)


def test_a_bare_command_is_looked_up_in_path_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    name = "gw-test-tool" + (".exe" if os.name == "nt" else "")
    here, on_path = tmp_path / "cwd", tmp_path / "bin"
    here.mkdir()
    on_path.mkdir()
    (here / name).write_bytes(b"#!/bin/sh\n")
    os.chmod(here / name, 0o755)
    monkeypatch.chdir(here)
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", str(on_path)]))  # empty and relative entries: never cwd
    monkeypatch.setenv("PATHEXT", ".EXE")
    assert gw.find_in_path("gw-test-tool") is None
    (on_path / name).write_bytes(b"#!/bin/sh\n")
    os.chmod(on_path / name, 0o755)
    assert os.path.normcase(gw.find_in_path("gw-test-tool")) == os.path.normcase(str(on_path / name))


@pytest.mark.skipif(os.name != "nt", reason="PATHEXT and .cmd scripts are Windows")
def test_a_cmd_script_is_never_found_by_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "gw-script.cmd").write_bytes(b"@echo off\r\n")
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("PATHEXT", ".COM;.EXE;.BAT;.CMD")
    assert gw.find_in_path("gw-script") is None and gw.find_in_path("gw-script.cmd") is None


@pytest.mark.skipif(os.name == "nt", reason="a shell script as the server")
def test_a_server_started_by_bare_name_from_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "bin").mkdir()
    launcher = tmp_path / "bin" / "gw-fake-server"
    launcher.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE}" "{V16 / "tools-list" / "fs.json"}"\n')
    os.chmod(launcher, 0o755)
    (tmp_path / "pin.json").write_text(json.dumps({"configVersion": "1", "servers": [
        {"name": "fs", "command": "gw-fake-server"}]}), encoding="utf-8")
    on_path = _cli("pin", "--config", str(tmp_path / "pin.json"), env={"PATH": str(tmp_path / "bin")})
    assert on_path.returncode == 0, on_path.stderr
    in_cwd = subprocess.run([sys.executable, "-m", "sigill_sdk._mcp_gateway", "pin", "--config", "../pin.json"],
                            cwd=tmp_path / "bin", capture_output=True, timeout=120,
                            env={**os.environ, "PYTHONPATH": str(REPO_ROOT / "src"), "PATH": "/nonexistent"})
    assert in_cwd.returncode == 1 and b"server fs: command not found in PATH" in in_cwd.stderr


def test_json_but_not_strict_lines_are_invalid_requests_however_deep_or_long() -> None:
    deep = b'{"jsonrpc":"2.0","id":9,"x":' + b"[" * 200000 + b"]" * 200000 + b"}"
    assert gw.read_client_line(deep, [])[0] == gw.error(9, -32600, "Invalid Request")
    long_int = b'{"jsonrpc":"2.0","id":10,"n":' + b"1" * 5000 + b"}"
    assert gw.read_client_line(long_int, [])[0] == gw.error(10, -32600, "Invalid Request")
    long_id = b'{"jsonrpc":"2.0","id":' + b"1" * 5000 + b',"x":' + b"[" * 100 + b"]" * 100 + b"}"
    assert gw.read_client_line(long_id, [])[0] == gw.error(None, -32600, "Invalid Request")
    deep_two_ids = b'{"id":1,"id":2,"x":' + b"[" * 200000 + b"]" * 200000 + b"}"
    assert gw.read_client_line(deep_two_ids, [])[0] == gw.error(None, -32600, "Invalid Request")
    for not_json in (b'{"id":9,"x":' + b"[" * 200000 + b"]" * 199999 + b"}", b'{"id":9,"x":' + b"[" * 200000,
                     b'[1,2,]', b'{"a" 1}', b"01", b'{"id":9} x', b'"\x01"'):
        assert gw.read_client_line(not_json, [])[0] == gw.error(None, -32700, "Parse error"), not_json[:40]
    assert gw._scan('{"id":[1],"y":{"id":2},"id":"x"}') == (True, [None, '"x"'])
    assert gw._scan(' [ ] ') == (True, []) and gw._scan("{}") == (True, [])


def test_lines_over_the_limit_are_discarded_in_chunks(monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    monkeypatch.setattr(gw, "_MAX_LINE", 10)
    stream = io.BytesIO(b"ab\n" + b"x" * 11 + b"\n" + b"y" * 10 + b"\r\n" + b"q" * 11 + b"\r\n" + b"z" * 25 + b"\n"
                        + b"w" * 10)
    assert list(gw._lines(stream)) == [b"ab", None, b"y" * 10, None, None, b"w" * 10], "a \\r is not counted"
    assert list(gw._lines(io.BytesIO(b"v" * 11))) == [None]


def test_line_limit_end_to_end(session, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(gw, "_MAX_LINE", 5000)  # above the tools/list answer
    s = session(server_env={"FAKE_LONG": "8000"})
    s.send(b'{"jsonrpc":"2.0","id":1,"method":"ping","pad":"' + b"x" * 6000 + b'"}')
    assert s.recv() == gw.error(None, -32700, "Parse error")
    assert s.call("long", {})["result"]["isError"] is False, "a long server line does not fail the call it names"
    assert any("line dropped (longer than 16 MiB)" in line for line in s.logs)
    s.close()


def test_server_lines_that_name_a_call_fail_it_at_once(session) -> None:  # noqa: ANN001
    s = session()
    for tool in ("deep", "bigint", "methodresult"):
        assert s.call(tool, {})["error"] == {"code": -32603, "message": "Invalid server response"}, tool
    s.close()
    assert s.steps().count("tool_result") == 0


def test_the_api_key_never_reaches_a_server(session, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    monkeypatch.setenv("SIGILL_API_KEY", "secret-a")
    monkeypatch.setenv("SIGILL_KEY", "secret-c")
    if os.name != "nt":
        monkeypatch.setenv("Sigill_Api_Key", "secret-b")
    s = session(server_env={"FAKE_MARK": "kept"})
    s.close()
    stderr = "".join(s.logs)
    assert "[fake] env:\n" in stderr and "[fake] mark:kept\n" in stderr


def test_a_call_cancelled_while_waiting_for_the_run_lock_is_not_sealed(session) -> None:  # noqa: ANN001
    s = session()
    assert s.call("echo", {})["result"]["isError"] is False
    before = len(s.gateway.run.artifacts)
    lock = WatchedLock()
    s.gateway._lock = lock
    with lock:
        s.send({"jsonrpc": "2.0", "id": 50, "method": "tools/call", "params": {"name": "mcp__fake__write"}})
        _until(lambda: lock.waiting == 1)
        s.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 50}})
        _until(lambda: any("cancelled by the client" in line for line in s.logs))
    _until(lambda: not any(t.is_alive() for t in s.gateway._workers))
    assert len(s.gateway.run.artifacts) == before, "not sealed, so not denied either"
    s.send({"jsonrpc": "2.0", "id": 51, "method": "ping"})
    assert s.recv()["id"] == 51, "the cancelled call got no answer"
    s.close()


def test_concurrent_first_calls_start_once_and_share_a_failed_start(session) -> None:  # noqa: ANN001
    sealer = GatedSealer(gate_on=0)
    sealer.fail_on_call = 0  # the first start attempt fails before anything is sealed
    s = session(sealer)
    lock = WatchedLock()
    s.gateway._lock = lock
    s.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "mcp__fake__echo"}})
    assert sealer.entered.wait(20)
    s.send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "mcp__fake__echo"}})
    _until(lambda: lock.waiting == 1)
    sealer.gate.set()
    answers = {m["id"]: m for m in (s.recv(), s.recv())}
    assert {i: _refusal(m) for i, m in answers.items()} == {i: {"reason": "unavailable", "runHalted": False}
                                                            for i in (1, 2)}
    assert len(sealer.requests) == 1, "one start attempt"
    assert s.call("echo", {})["result"]["isError"] is False, "a later call starts again"
    s.close()


def test_a_halt_drops_an_allowed_call_still_queued_for_its_server(session, tmp_path: Path) -> None:  # noqa: ANN001
    gate = tmp_path / "go"
    s = session(server_env={"FAKE_GATE": str(gate)})
    big = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": "mcp__fake__echo", "arguments": {"pad": "x" * (1 << 20)}}}
    s.send(big)  # its server does not read: the writer blocks on it
    _until(lambda: _forwarded(s) == 1)
    s.send({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "mcp__fake__echo", "arguments": {"which": "queued"}}})
    _until(lambda: _forwarded(s) == 2)
    s.next_id = 2
    halt = s.call("wipe", {})
    assert _refusal(halt) == {"reason": "rule", "runHalted": True, "rules": ["halt-wipe"]}
    gate.write_bytes(b"")
    answers = {m["id"]: m for m in (s.recv(), s.recv())}
    assert _refusal(answers[2]) == {"reason": "halted", "runHalted": True}, "dropped by the writer"
    assert _refusal(answers[1]) == {"reason": "halted", "runHalted": True}, "forwarded before the halt; not relayed"
    s.close()
    calls = s.server_calls()
    assert [c["params"]["arguments"].get("which") for c in calls] == [None], "the queued call never reached it"
    assert s.steps()[-1] == "run_end" and "tool_result" not in s.steps()


def test_a_call_decided_after_the_end_wait_is_not_forwarded(session, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(gw, "_END_WAIT", 0.2)
    sealer = GatedSealer(gate_on=2)  # the Control Artifact and run_start pass; the tool_call is held
    s = session(sealer)
    s.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "mcp__fake__echo"}})
    assert sealer.entered.wait(20)
    s._feed.close()  # the client closes stdin while the call is being sealed
    _until(lambda: s.gateway._ending)
    sealer.gate.set()
    assert s.recv() == gw.error(1, -32603, "Server timeout")
    s.thread.join(30)
    s._in.close()
    assert s.server_calls() == []
    assert s.steps() == ["run_start", "tool_call", "run_end"]


def test_a_forwarded_call_still_open_at_the_end_fails_as_a_timeout(session, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(gw, "_END_WAIT", 0.2)
    s = session()
    s.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "mcp__fake__sleep"}})
    _until(lambda: _forwarded(s) == 1)
    s.close()
    assert s.recv() == gw.error(1, -32603, "Server timeout")
    log = [json.loads(line) for line in (s.tmp / "server.log").read_bytes().splitlines()]
    assert any(m.get("method") == "notifications/cancelled" for m in log)
    assert s.gateway.run.artifacts[-1].envelope["step"]["runDisposition"] == "completed"


class FlakyIndex:
    """The evidence index failing its first two uploads (temporarily), then accepting each."""

    def __init__(self) -> None:
        self.sealer, self.posts, self.delivered = StubSealer(), 0, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/agent-evidence/artifacts":
            return self.sealer(request)
        self.posts += 1
        if self.posts <= 2:
            return httpx.Response(503)
        self.delivered.append(json.loads(request.content)["envelope"].get("step", {}).get("type", "control"))
        return httpx.Response(201, json={"status": "indexed", "runId": "0e0e0e0e-0000-0000-0000-000000000001"})


def test_a_halted_run_gets_its_last_delivery_attempt_at_the_end(session) -> None:  # noqa: ANN001
    index = FlakyIndex()
    s = session(index, deliver=True)
    assert _refusal(s.call("wipe", {}))["runHalted"] is True
    assert index.delivered == [], "the uploads so far failed"
    s.close()
    assert index.delivered == ["control", "run_start", "tool_call", "authorization", "run_end"]
    assert s.gateway.run.delivery.status == "delivered"


@pytest.mark.skipif(os.name == "nt", reason="process groups; Windows kills the process tree with taskkill")
def test_a_server_that_does_not_exit_is_terminated_with_its_children(session, tmp_path: Path,  # noqa: ANN001
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gw, "_STOP_WAIT", 0.5)
    s = session(server_env={"FAKE_LINGER": "1", "FAKE_CHILD_PID": str(tmp_path / "child.pid")})
    _until(lambda: (tmp_path / "child.pid").exists() and (tmp_path / "child.pid").read_text())
    child = int((tmp_path / "child.pid").read_text())
    s.close()

    def gone() -> bool:
        try:
            os.kill(child, 0)
            return False
        except ProcessLookupError:
            return True
    _until(gone, 10)
