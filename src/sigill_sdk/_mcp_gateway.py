# Licensed to Sigill under the Apache License, Version 2.0.
# SPDX-License-Identifier: Apache-2.0
"""``sigill-mcp-gateway`` (``spec/agent-mcp-gateway-v1.md``): the SDK guard between an MCP client and its MCP servers,
MCP 2025-06-18 over stdio on both sides. Every tool call is sealed and decided by the guard of the run
(:class:`AgentRun`, Control Set v2 §7) and, only when allowed, forwarded; every response the client receives from a
server is sealed first and is the sealed bytes.

Threads: one reader per peer (the client's stdin, each server's stdout and stderr), one writer per server, and one
worker per client ``tools/list`` or ``tools/call``. The run lock (§6.1) covers each seal with its decision and the
check-and-enqueue of a forwarded call; it never waits on a peer.

Log lines name tool ids, server names, entry indexes, reasons and rule ids — never arguments, results, definitions,
message contents or the API key (§11).
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Optional, Union

from sigill_sdk._agent_guard import Enforcement, PolicyDenied, RunHalted, StartRefused
from sigill_sdk._agent_policy import AgentPolicy, _strict_json
from sigill_sdk._agent_run import AgentRun
from sigill_sdk._agent_types import AgentConfiguration, AgentDefinition, AgentTimestampPolicy
from sigill_sdk._canonical import canonicalize
from sigill_sdk._client import DEFAULT_BASE_URL, SigillClient

NAME = "sigill-mcp-gateway"
PROTOCOL_VERSION = "2025-06-18"
REFUSAL_META = "ai.sigill/refusal"
API_KEY_VARIABLE = "SIGILL_API_KEY"
_MAX_SAFE = 2**53 - 1
_SERVER = r"[A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*"
_TOOL = r"[A-Za-z0-9_.-]{1,128}"
_TOOL_ID = re.compile(rf"mcp__({_SERVER})__({_TOOL})")
_CALL_PARAMS = {"name", "arguments", "_meta"}
_INIT_TIMEOUT = _LIST_TIMEOUT = 30.0  # §3.6
_END_WAIT, _STOP_WAIT = 10.0, 5.0     # §8.2
_MAX_PAGES = 100                       # §4.4
_ROLES = ("instruction-set", "tool-manifest", "execution-policy", "model-config")
_FAILED_CALL = {"timeout": "Server timeout", "exited": "Server exited", "invalid": "Invalid server response"}


def _version() -> str:
    from sigill_sdk import __version__  # here: the package imports nothing of this module
    return __version__


# ── pure parts (checked against test vector 16) ─────────────────────────────────────────────────────────────────


def valid_id(v: Any) -> bool:
    """§3.3: a string without lone surrogates, or a number whose value is an integer within ±(2^53 − 1)."""
    if isinstance(v, bool):
        return False
    if isinstance(v, str):
        return not any(0xD800 <= ord(c) <= 0xDFFF for c in v)
    if isinstance(v, int):
        return abs(v) <= _MAX_SAFE
    return isinstance(v, float) and v.is_integer() and abs(v) <= _MAX_SAFE


def valid_server_name(name: Any) -> bool:
    return isinstance(name, str) and len(name) <= 64 and re.fullmatch(_SERVER, name) is not None


def valid_tool_name(name: Any) -> bool:
    return isinstance(name, str) and re.fullmatch(_TOOL, name) is not None


def tool_id(server: str, tool: str) -> str:
    """§4.3."""
    return f"mcp__{server}__{tool}"


def parse_tool_id(value: Any) -> Optional[tuple[str, str]]:
    """§4.3: (server, tool) of a whole-string tool id, else None."""
    m = _TOOL_ID.fullmatch(value) if isinstance(value, str) else None
    if m is None or len(m.group(1)) > 64 or tool_id(m.group(1), m.group(2)) != value:
        return None
    return m.group(1), m.group(2)


def list_entries(result: Any) -> tuple[list[tuple[int, dict]], list[tuple[int, str]]]:
    """§4.4 for one server's joined ``tools/list`` result: (kept (index, entry), dropped (index, reason)), each in
    index order. Raises ValueError when ``tools`` is absent or not an array (the list fails)."""
    tools = result.get("tools") if isinstance(result, dict) else None
    if not isinstance(tools, list):
        raise ValueError("tools is not an array")
    dropped: list[tuple[int, str]] = []
    named: list[tuple[int, dict]] = []
    for i, e in enumerate(tools):
        if not isinstance(e, dict):
            dropped.append((i, "not_object"))
        elif not valid_tool_name(e.get("name")):
            dropped.append((i, "invalid_name"))
        else:
            named.append((i, e))
    counts: dict[str, int] = {}
    for _, e in named:
        counts[e["name"]] = counts.get(e["name"], 0) + 1
    kept = [(i, e) for i, e in named if counts[e["name"]] == 1]
    dropped += [(i, "duplicate_name") for i, e in named if counts[e["name"]] > 1]
    return kept, sorted(dropped)


def argument_bytes(params: dict) -> bytes:
    """§6.2."""
    return canonicalize(params.get("arguments", {}))


def result_bytes(response: dict) -> Optional[bytes]:
    """§6.3; None for a malformed response (§3.6)."""
    has_result, has_error = "result" in response, "error" in response
    member = "result" if has_result else "error"
    if has_result == has_error or not isinstance(response[member], dict):
        return None
    return canonicalize({member: response[member]})


def error(msg_id: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


_SENTENCES = {
    "rule": "Denied by policy {rules}. The tool was not run.",
    "rule_error": "Policy {rules} could not be evaluated. The tool was not run.",
    "unknown_tool": "The tool is not declared in the control set. The tool was not run.",
    "tool_changed": "The tool's definition differs from the one pinned in the control set. The tool was not run.",
    "unavailable": "The call could not be evaluated or recorded. No result is returned.",
    "configuration_locked": "The agent's configuration differs from the one locked in the control set. "
                            "The tool was not run.",
    "halted": "The run was halted. No result is returned.",
}


def refusal(msg_id: Any, reason: str, rules: Any = (), run_halted: bool = False) -> dict:
    """§7: the JSON-RPC result of a refused ``tools/call``."""
    rules = list(rules or ())
    words = ("rule " if len(rules) == 1 else "rules ") + ", ".join(rules)
    text = f"Sigill gateway refused this tool call ({reason}). " + _SENTENCES[reason].format(rules=words)
    if run_halted and reason != "halted":
        text += " The run is halted: every further tool call will be refused."
    meta: dict = {"reason": reason, "runHalted": run_halted}
    if rules:
        meta["rules"] = rules
    return {"jsonrpc": "2.0", "id": msg_id, "result": {
        "content": [{"type": "text", "text": text}], "isError": True, "_meta": {REFUSAL_META: meta}}}


def _no_constant(c: str) -> Any:
    raise ValueError(c)  # NaN, Infinity and -Infinity are not JSON (RFC 8259)


def _is_json(raw: bytes) -> bool:
    try:
        json.loads(raw.decode("utf-8"), parse_constant=_no_constant)  # a str with a BOM is refused by json
        return True
    except (ValueError, RecursionError):
        return False


class _Pairs(list):
    """An object as its member list, for the lenient read of §3.2."""


def _lenient_id(raw: bytes) -> Any:
    """§3.2: the id of a line that is JSON but not strict, when its top-level value is an object with exactly one
    ``id`` member and that is a valid id; else None."""
    try:
        top = json.loads(raw.decode("utf-8"), object_pairs_hook=_Pairs, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        return None
    ids = [v for k, v in top if k == "id"] if isinstance(top, _Pairs) else []
    return ids[0] if len(ids) == 1 and valid_id(ids[0]) else None


def read_client_line(raw: bytes, outstanding: Any) -> tuple[Optional[dict], Optional[dict]]:
    """§3.2–§3.3 for one client line (without its ``\\n``): (the gateway's answer, None), (None, a request or
    notification to handle under §3.4–§3.5), or (None, None) when it is dropped without an answer. ``outstanding``:
    the ids of the client requests outstanding (anything supporting ``in``)."""
    def free(v: Any) -> bool:
        return valid_id(v) and v not in outstanding

    try:
        msg = _strict_json(raw)
    except ValueError:
        if not _is_json(raw):
            return error(None, -32700, "Parse error"), None
        i = _lenient_id(raw)
        return error(i if i is not None and free(i) else None, -32600, "Invalid Request"), None
    if not isinstance(msg, dict):
        return error(None, -32600, "Invalid Request"), None
    has_id = "id" in msg
    if has_id and not free(msg["id"]):
        return error(None, -32600, "Invalid Request"), None
    invalid = error(msg["id"], -32600, "Invalid Request") if has_id else None
    has_method, has_response = "method" in msg, "result" in msg or "error" in msg
    if msg.get("jsonrpc") != "2.0" or has_method == has_response:
        return invalid, None
    if not has_method:
        return None, None  # a response: the gateway sends the client no requests
    if not isinstance(msg["method"], str) or ("params" in msg and not isinstance(msg["params"], dict)):
        return invalid, None
    return None, msg


def own_answer(msg: dict, version: str) -> Optional[dict]:
    """§3.4 for a client request, as far as it needs no server: the answer, or None for a ``tools/list`` without a
    cursor (§4.4) and a ``tools/call`` whose params have no other member (``call_answer``, then §6)."""
    method, params, i = msg["method"], msg.get("params", {}), msg["id"]
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": i, "result": {"protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": True}}, "serverInfo": {"name": NAME, "version": version}}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": i, "result": {}}
    if method == "tools/list":
        return error(i, -32602, "Invalid cursor") if "cursor" in params else None
    if method != "tools/call":
        return error(i, -32601, "Method not found")
    if set(params) - _CALL_PARAMS:
        return error(i, -32602, "Invalid params")
    return None


def call_answer(msg: dict, lookup: Callable[[str, str], Union[str, dict]]) -> tuple[Optional[dict], Optional[dict]]:
    """The rest of §3.4 for a ``tools/call``: (the answer, None), or (None, the kept entry the call reaches).
    ``lookup(server, tool)`` returns ``"not_running"`` for a configured server that is not running, ``"unknown"``,
    or the kept entry (after relisting the server when §5.2 says so)."""
    params, i = msg.get("params", {}), msg["id"]
    parsed = parse_tool_id(params.get("name"))
    found = lookup(*parsed) if parsed is not None else "unknown"
    if found == "not_running":
        return error(i, -32603, "Server not running"), None
    if not isinstance(found, dict):
        return error(i, -32602, "Unknown tool"), None
    if "arguments" in params and not isinstance(params["arguments"], dict):
        return error(i, -32602, "Invalid arguments"), None
    return None, found


def pin_output(tools: list[tuple[str, dict]]) -> bytes:
    """§10.2: the Tool entities of (tool id, entry) pairs, sorted by tool id (ASCII, so code-unit order)."""
    lines = [b"  " + canonicalize({"uid": {"type": "Tool", "id": tid},
                                   "attrs": {"definitionSha256": _sha256(canonicalize(entry))}, "parents": []})
             for tid, entry in sorted(tools, key=lambda t: t[0])]
    return b"[\n" + b",\n".join(lines) + b"\n]\n"


def _sha256(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


# ── configuration (§9) ──────────────────────────────────────────────────────────────────────────────────────────


class ConfigError(ValueError):
    """An invalid configuration (exit status 2)."""


_TOP = {"configVersion", "baseUrl", "certificateId", "agent", "activity", "controlSet", "configuration",
        "timestampPolicy", "qualified", "deliver", "disclosePolicy", "callTimeoutSeconds", "servers"}


def _is_api_key_name(name: str) -> bool:
    return name.isascii() and name.upper() == API_KEY_VARIABLE  # ASCII case only (§9)


def _text(v: Any) -> bool:
    return isinstance(v, str) and len(v) > 0


def load_config(path: Union[str, Path], *, pin: bool = False, engine: Any = None) -> dict:
    """Reads and validates the configuration file (§9). For ``pin`` only ``configVersion`` and ``servers``. With
    ``engine`` the control set is also validated strictly. Raises :class:`ConfigError`."""
    path = Path(path)
    try:
        doc = _strict_json(path.read_bytes())
    except OSError as e:
        raise ConfigError(f"cannot read the configuration: {type(e).__name__}") from None
    except ValueError as e:
        raise ConfigError(f"the configuration is not strict JSON: {e}") from None
    if not isinstance(doc, dict):
        raise ConfigError("the configuration is not a JSON object")
    base = path.resolve().parent
    if doc.get("configVersion") != "1":
        raise ConfigError('configVersion must be "1"')
    cfg: dict = {"base": base, "servers": _servers(doc.get("servers"))}
    if pin:
        return cfg
    unknown = sorted(set(doc) - _TOP)
    if unknown:
        raise ConfigError(f"unknown member(s): {', '.join(unknown)}")
    base_url = doc.get("baseUrl", DEFAULT_BASE_URL)
    url = urllib.parse.urlsplit(base_url) if isinstance(base_url, str) else None
    if url is None or not (url.scheme == "https" and url.hostname or
                           url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1")):
        raise ConfigError("baseUrl must be https (http only to localhost, 127.0.0.1 or [::1])")
    if not _text(doc.get("certificateId")):
        raise ConfigError("certificateId is required")
    agent = doc.get("agent")
    if not isinstance(agent, dict) or set(agent) != {"id", "version"} or not all(map(_text, agent.values())):
        raise ConfigError("agent must be {id, version}, both non-empty strings")
    activity = doc.get("activity", "mcp-session")
    if not _text(activity):
        raise ConfigError("activity must be a non-empty string")
    for flag in ("qualified", "deliver", "disclosePolicy"):
        if not isinstance(doc.get(flag, False), bool):
            raise ConfigError(f"{flag} must be true or false")
    timeout = doc.get("callTimeoutSeconds", 300)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout != int(timeout) \
            or not 1 <= timeout <= 86400:
        raise ConfigError("callTimeoutSeconds must be an integer 1-86400")
    policy = None
    if "timestampPolicy" in doc:
        policy = AgentTimestampPolicy._from_json(doc["timestampPolicy"])
        if policy is None:
            raise ConfigError("timestampPolicy must be {profile, everyEvents, everySeconds, consequential}")
    configuration = doc.get("configuration", {})
    if not isinstance(configuration, dict) or not set(configuration) <= set(_ROLES) \
            or not all(map(_text, configuration.values())):
        raise ConfigError(f"configuration allows only the roles {', '.join(_ROLES)}, each a path")
    objects = {role.replace("-", "_"): _read(base, p, f"configuration {role}") for role, p in configuration.items()}
    if not _text(doc.get("controlSet")):
        raise ConfigError("controlSet is required")
    control = _read(base, doc["controlSet"], "the control set")
    problems = AgentPolicy.validate(control)
    if not problems and json.loads(control).get("schemaVersion") != "2":
        problems = ["it is not a Control Set v2 document"]
    if not problems and engine is not None:
        problems = AgentPolicy.validate_strict(control, engine)
    if problems:
        raise ConfigError("invalid control set: " + "; ".join(problems))
    cfg.update(base_url=base_url, certificate_id=doc["certificateId"], agent=AgentDefinition(
        agent["id"], agent["version"], AgentConfiguration(**objects)), activity=activity,
        control_set=AgentPolicy.control_set_from_document(control), timestamp_policy=policy,
        qualified=doc.get("qualified", False), deliver=doc.get("deliver", True),
        disclose_policy=doc.get("disclosePolicy", False), call_timeout=float(timeout))
    return cfg


def _read(base: Path, rel: str, what: str) -> bytes:
    try:
        return (base / rel).read_bytes()
    except OSError as e:
        raise ConfigError(f"cannot read {what}: {type(e).__name__}") from None


def _servers(servers: Any) -> list[dict]:
    if not isinstance(servers, list) or not 1 <= len(servers) <= 32:
        raise ConfigError("servers must be an array of 1-32 servers")
    seen: set[str] = set()
    out = []
    for i, s in enumerate(servers):
        if not isinstance(s, dict) or not {"name", "command"} <= set(s) <= {"name", "command", "args", "env"}:
            raise ConfigError(f"servers[{i}] must have name and command, and only args and env besides")
        if not valid_server_name(s["name"]) or s["name"].lower() in seen:
            raise ConfigError(f"servers[{i}]: the name is invalid or not unique (§4.1)")
        seen.add(s["name"].lower())
        args, env = s.get("args", []), s.get("env", {})
        if not _text(s["command"]) or not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise ConfigError(f"servers[{i}]: command must be a string and args an array of strings")
        if not isinstance(env, dict) or not all(isinstance(v, str) for v in env.values()) \
                or any(map(_is_api_key_name, env)):
            raise ConfigError(f"servers[{i}]: env must map names to strings, and never set {API_KEY_VARIABLE}")
        out.append({"name": s["name"], "command": s["command"], "args": args, "env": env})
    return out


# ── servers ─────────────────────────────────────────────────────────────────────────────────────────────────────


class _Pending:
    __slots__ = ("event", "outcome", "message", "token")

    def __init__(self, token: Any = None) -> None:
        self.event = threading.Event()
        self.outcome: Optional[str] = None  # ok | timeout | exited | invalid | halted | unavailable | cancelled
        self.message: Optional[dict] = None
        self.token = token  # the progress token forwarded with a tools/call


class _Server:
    """One configured MCP server, a child process: its routing table of the gateway's own ids (§3.3), its writer
    queue (§6.1) and its most recent successful list (§5.2)."""

    def __init__(self, gateway: Gateway, cfg: dict) -> None:
        self.gw, self.name, self.cfg = gateway, cfg["name"], cfg
        self.proc: Optional[subprocess.Popen] = None
        self.running = False
        self.lock = threading.Lock()
        self.pending: dict[int, _Pending] = {}
        self.next_id = 1
        self.queue: queue.Queue = queue.Queue()
        self.list_lock = threading.Lock()
        self.kept: Optional[dict[str, dict]] = None  # tool name → entry, of the last list that succeeded
        self.changed = self.listed = 0  # list_changed notifications received; the count the kept list was taken at

    # lifecycle

    def start(self) -> bool:
        """Starts and initializes the server (§3.7); False when it fails to initialize (it is stopped then)."""
        command = self.cfg["command"]
        if "/" in command or (os.name == "nt" and "\\" in command):
            command = str(self.gw.base / command)  # a relative path is relative to the configuration's directory
        else:
            command = shutil.which(command) or ""
        env = {k: v for k, v in os.environ.items() if not _is_api_key_name(k)}
        env.update(self.cfg["env"])
        try:
            if not command:
                raise FileNotFoundError(self.cfg["command"])
            self.proc = subprocess.Popen([command, *self.cfg["args"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, env=env)
        except OSError as e:
            self.gw.log(f"server {self.name}: cannot be started ({type(e).__name__})")
            return False
        self.running = True
        for target in (self._read, self._copy_stderr, self._write):
            threading.Thread(target=target, daemon=True, name=f"{NAME}-{self.name}").start()
        outcome, msg = self.request("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                                   "clientInfo": {"name": NAME, "version": _version()}},
                                    _INIT_TIMEOUT)
        if outcome != "ok" or "result" not in msg or msg["result"].get("protocolVersion") != PROTOCOL_VERSION:
            self.gw.log(f"server {self.name}: failed to initialize ({outcome if outcome != 'ok' else 'answer'})")
            self.stop()
            return False
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return True

    def stop(self) -> None:
        """§8.2: close its stdin, wait up to 5 seconds, terminate it if it is still running."""
        self.running = False
        self.queue.put(None)
        proc = self.proc
        if proc is None:
            return
        try:
            proc.wait(_STOP_WAIT)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(_STOP_WAIT)
            except subprocess.TimeoutExpired:
                proc.kill()

    # requests

    def send(self, msg: dict) -> None:
        self.queue.put((canonicalize(msg) + b"\n", None, None))

    def begin(self, method: str, params: Optional[dict], check: Optional[Callable[[], Optional[str]]] = None,
              token: Any = None) -> tuple[int, _Pending]:
        """Enqueues a request with an id of the gateway's own. ``check`` runs when the writer would write it: a
        reason it returns drops the request, which then fails with that reason."""
        p = _Pending(token)
        with self.lock:
            rid = self.next_id
            self.next_id += 1
            if not self.running:
                p.outcome = "exited"
                p.event.set()
                return rid, p
            self.pending[rid] = p
        msg: dict = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        self.queue.put((canonicalize(msg) + b"\n", check, rid))
        return rid, p

    def wait(self, rid: int, p: _Pending, timeout: float) -> tuple[str, Optional[dict]]:
        if not p.event.wait(timeout):
            self.fail(rid, "timeout")
        return p.outcome, p.message  # type: ignore[return-value]

    def request(self, method: str, params: Optional[dict], timeout: float) -> tuple[str, Optional[dict]]:
        return self.wait(*self.begin(method, params), timeout)

    def fail(self, rid: Any, outcome: str) -> None:
        """Takes a request out of the routing table with ``outcome``; after a timeout or a cancellation the server is
        sent ``notifications/cancelled`` with its id."""
        with self.lock:
            p = self.pending.pop(rid, None)
        if p is None:
            return
        p.outcome = outcome
        p.event.set()
        if outcome in ("timeout", "cancelled"):
            self.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": rid}})

    def fail_all(self, outcome: str) -> None:
        with self.lock:
            ids = list(self.pending)
        for rid in ids:
            self.fail(rid, outcome)

    # listing (§4.4, §5.2)

    def list_tools(self) -> Optional[list[tuple[str, dict]]]:
        """Lists the server; its kept (tool id, entry) pairs, or None when the list fails."""
        with self.list_lock:
            at = self.changed
            tools: list = []
            cursor, cursors = None, set()
            for _ in range(_MAX_PAGES):
                outcome, msg = self.request("tools/list", None if cursor is None else {"cursor": cursor},
                                            _LIST_TIMEOUT)
                result = msg.get("result") if outcome == "ok" else None
                if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                    return self._list_failed(outcome if outcome != "ok" else "page")
                tools += result["tools"]
                if "nextCursor" not in result:
                    break
                cursor = result["nextCursor"]
                if not isinstance(cursor, str) or cursor in cursors:
                    return self._list_failed("cursor")
                cursors.add(cursor)
            else:
                return self._list_failed("more than 100 pages")
            kept, dropped = list_entries({"tools": tools})
            for i, reason in dropped:
                self.gw.log(f"server {self.name}: tools/list entry {i} dropped ({reason})")
            self.kept = {e["name"]: e for _, e in kept}
            self.listed = at
            return [(tool_id(self.name, e["name"]), e) for _, e in kept]

    def _list_failed(self, why: str) -> None:
        self.kept = None
        self.gw.log(f"server {self.name}: tools/list failed ({why})")
        return None

    def lookup(self, tool: str) -> Union[str, dict]:
        if not self.running:
            return "not_running"
        if self.kept is None or self.changed != self.listed:
            self.list_tools()
        entry = (self.kept or {}).get(tool)
        return entry if entry is not None else "unknown"

    # threads

    def _write(self) -> None:
        stdin = self.proc.stdin  # type: ignore[union-attr]
        while True:
            item = self.queue.get()
            if item is None:
                break
            data, check, rid = item
            reason = check() if check is not None else None
            if reason is not None:
                self.fail(rid, reason)
                continue
            try:
                stdin.write(data)
                stdin.flush()
            except (OSError, ValueError):
                pass  # the server is gone: its reader fails what is outstanding
        try:
            stdin.close()
        except OSError:
            pass

    def _read(self) -> None:
        for raw in iter(self.proc.stdout.readline, b""):  # type: ignore[union-attr]
            try:
                self._line(_strip(raw))
            except Exception as e:  # noqa: BLE001 — one bad line never stops the reader
                self.gw.log(f"server {self.name}: line not handled ({type(e).__name__})")
        self.proc.stdout.close()  # type: ignore[union-attr]
        with self.lock:  # begin() checks it under the lock: no request is registered after this
            self.running = False
        self.fail_all("exited")
        self.gw.log(f"server {self.name}: exited")

    def _copy_stderr(self) -> None:
        for raw in iter(self.proc.stderr.readline, b""):  # type: ignore[union-attr]
            self.gw.log_raw(f"[{self.name}] ".encode() + _strip(raw) + b"\n")
        self.proc.stderr.close()  # type: ignore[union-attr]

    def _line(self, line: bytes) -> None:
        try:
            msg = _strict_json(line)
        except ValueError:
            rid = _lenient_id(line)
            self.gw.log(f"server {self.name}: line dropped (not strict JSON)")
            if rid is not None:
                self.fail(rid, "invalid")
            return
        if not isinstance(msg, dict):
            self.gw.log(f"server {self.name}: line dropped (not an object)")
            return
        if "method" in msg:
            if "id" in msg:  # a request from the server
                if valid_id(msg["id"]):
                    self.send({"jsonrpc": "2.0", "id": msg["id"], "result": {}} if msg["method"] == "ping"
                              else error(msg["id"], -32601, "Method not found"))
            elif msg["method"] == "notifications/tools/list_changed":
                self.changed += 1
                self.gw.client_send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
            elif msg["method"] == "notifications/progress":
                self._progress(msg.get("params"))
            return
        rid = msg.get("id")
        with self.lock:
            p = self.pending.pop(rid, None) if valid_id(rid) else None
        if p is None:
            self.gw.log(f"server {self.name}: response dropped (no such request)")
            return
        p.outcome = "invalid" if result_bytes(msg) is None else "ok"
        p.message = msg
        p.event.set()

    def _progress(self, params: Any) -> None:
        """§3.5: numbers only, for a call still in the routing table, while the run may go on."""
        if not isinstance(params, dict) or not valid_id(params.get("progressToken")):
            return
        if not _number(params.get("progress")) or ("total" in params and not _number(params["total"])):
            return
        with self.lock:
            token = next((p.token for p in self.pending.values()
                          if p.token is not None and p.token == params["progressToken"]), None)
        if token is None or self.gw.run_state() is not None:
            return
        out = {"progressToken": token, "progress": params["progress"]}
        if "total" in params:
            out["total"] = params["total"]
        self.gw.client_send({"jsonrpc": "2.0", "method": "notifications/progress", "params": out})


def _number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _strip(raw: bytes) -> bytes:
    raw = raw[:-1] if raw.endswith(b"\n") else raw
    return raw[:-1] if raw.endswith(b"\r") else raw


# ── the gateway ─────────────────────────────────────────────────────────────────────────────────────────────────


class _GatewayClient(SigillClient):
    """The SDK's client, noting whether anything was sealed: a start that fails before that is tried again (§8.1)."""

    sealed_any = False

    def sign_object_hashes(self, *args: Any, **kwargs: Any) -> Any:
        result = super().sign_object_hashes(*args, **kwargs)
        self.sealed_any = True
        return result


class _ClientCall:
    __slots__ = ("id", "method", "cancelled", "forwarded")

    def __init__(self, msg_id: Any, method: str) -> None:
        self.id, self.method = msg_id, method
        self.cancelled = False
        self.forwarded: Optional[tuple[_Server, int]] = None


class Gateway:
    """One gateway process: its servers, the client side and at most one run (§8)."""

    def __init__(self, config: dict, client: Optional[_GatewayClient] = None, engine: Any = None, *,
                 log: Optional[Callable[[bytes], None]] = None) -> None:
        self.cfg = config
        self.base: Path = config["base"]
        self.client, self.engine = client, engine
        self.servers = [_Server(self, s) for s in config["servers"]]
        self._by_name = {s.name: s for s in self.servers}
        self._log_raw = log
        self._log_lock = threading.Lock()
        self._out: Any = None
        self._out_lock = threading.Lock()
        self._outstanding: dict[Any, _ClientCall] = {}
        self._olock = threading.Lock()
        self._workers: list[threading.Thread] = []
        self._stop = threading.Event()
        self._disposition = "completed"
        # The run (§6.1, §8): the lock, the run once started, the count of starts that failed before anything was
        # sealed, and whether the run can no longer be recorded (§8.4).
        self._lock = threading.Lock()
        self.run: Optional[AgentRun] = None
        self._start_failures = 0
        self._unrecordable = False
        self._closed = False
        self._consequential: set[str] = set()
        if "control_set" in config:
            doc = json.loads(config["control_set"].content)
            self._consequential = {e["uid"]["id"] for e in doc.get("cedar", {}).get("entities", [])
                                   if e["uid"]["type"] == "Tool" and e["attrs"].get("consequential") is True}

    # logging and the client's stdout

    def log(self, text: str) -> None:
        self.log_raw(f"{NAME}: {text}\n".encode())

    def log_raw(self, data: bytes) -> None:
        with self._log_lock:
            if self._log_raw is not None:
                self._log_raw(data)
                return
            try:
                sys.stderr.buffer.write(data)
                sys.stderr.buffer.flush()
            except (OSError, ValueError, AttributeError):
                pass

    def client_send(self, msg: dict) -> None:
        with self._out_lock:
            if self._out is None:
                return
            try:
                self._out.write(canonicalize(msg) + b"\n")
                self._out.flush()
            except (OSError, ValueError):
                pass

    def _answer(self, call: _ClientCall, msg: dict) -> None:
        """Answers an outstanding request; a cancelled one gets no answer (§6.5)."""
        with self._olock:
            if self._outstanding.get(call.id) is not call:
                return
            del self._outstanding[call.id]
        self.client_send(msg)

    # run and pin

    def start_servers(self) -> int:
        """Starts and initializes every server in parallel (§3.7); the number that initialized."""
        results: dict[str, bool] = {}
        threads = [threading.Thread(target=lambda s=s: results.__setitem__(s.name, s.start()), daemon=True)
                   for s in self.servers]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return sum(results.values())

    def pin(self) -> Optional[bytes]:
        """§10.2: the pin output, or None when a server cannot be started, initialized or listed."""
        tools: list[tuple[str, dict]] = []
        for s in self.servers:
            listed = s.list_tools() if s.start() else None
            s.stop()
            if listed is None:
                return None
            tools += listed
        return pin_output(tools)

    def serve(self, reader: Any, writer: Any) -> int:
        """Serves the client until it closes ``reader`` or :meth:`stop` is called, then ends the run (§8.2)."""
        self._out = writer
        threading.Thread(target=self._read_client, args=(reader,), daemon=True, name=f"{NAME}-client").start()
        while not self._stop.wait(0.2):
            pass
        self._shutdown()
        return 0

    def stop(self, disposition: str = "aborted") -> None:
        if not self._stop.is_set():
            self._disposition = disposition
            self._stop.set()

    def _shutdown(self) -> None:
        deadline = time.monotonic() + _END_WAIT
        for t in list(self._workers):
            t.join(max(0.0, deadline - time.monotonic()))
        for s in self.servers:
            s.fail_all("timeout")  # what is still outstanding fails (§8.2, §3.6)
        for t in list(self._workers):
            t.join(_STOP_WAIT)
        with self._lock:
            self._closed = True
            run = self.run
            if run is not None and not run.halted and not run.is_broken and not run.is_finished \
                    and not self._unrecordable:
                try:
                    run.finish(self._disposition)
                    self.log(f"run_end sealed ({self._disposition})")
                except Exception as e:  # noqa: BLE001
                    self.log(f"run_end could not be sealed ({type(e).__name__})")
        for s in self.servers:
            s.stop()

    # the client

    def _read_client(self, reader: Any) -> None:
        try:
            for raw in iter(reader.readline, b""):
                try:
                    self._client_line(_strip(raw))
                except Exception as e:  # noqa: BLE001 — one bad line never stops the gateway
                    self.log(f"client line not handled ({type(e).__name__})")
        except (OSError, ValueError):
            pass
        self.stop("completed")

    def _client_line(self, line: bytes) -> None:
        if self._stop.is_set():  # ending (§8.2): nothing new is taken on
            return
        with self._olock:
            answer, msg = read_client_line(line, self._outstanding)
        if answer is not None:
            self.client_send(answer)
            return
        if msg is None:
            self.log("client message dropped")
            return
        if "id" not in msg:
            if msg["method"] == "notifications/cancelled":
                params = msg.get("params", {})
                self._cancel(params.get("requestId"))
            elif msg["method"] != "notifications/initialized":
                self.log("client notification dropped")
            return
        answer = own_answer(msg, _version())
        if answer is not None:
            self.client_send(answer)
            return
        call = _ClientCall(msg["id"], msg["method"])
        with self._olock:
            self._outstanding[msg["id"]] = call
        target = self._tools_list if msg["method"] == "tools/list" else self._tools_call
        worker = threading.Thread(target=target, args=(call, msg), daemon=True, name=f"{NAME}-call")
        self._workers = [t for t in self._workers if t.is_alive()] + [worker]
        worker.start()

    def _cancel(self, request_id: Any) -> None:
        """§6.5."""
        if not valid_id(request_id):
            return
        with self._olock:
            call = self._outstanding.get(request_id)
            if call is None or call.method != "tools/call":
                return
            del self._outstanding[request_id]
            call.cancelled = True
            forwarded = call.forwarded
        if forwarded is not None:
            forwarded[0].fail(forwarded[1], "cancelled")
        self.log("tools/call cancelled by the client")

    def _tools_list(self, call: _ClientCall, msg: dict) -> None:
        tools = []
        for s in self.servers:
            for tid, entry in (s.list_tools() or []) if s.running else []:
                tools.append({**entry, "name": tid})
        self._answer(call, {"jsonrpc": "2.0", "id": call.id, "result": {"tools": tools}})

    def _lookup(self, server: str, tool: str) -> Union[str, dict]:
        s = self._by_name.get(server)
        return s.lookup(tool) if s is not None else "unknown"

    # §6

    def run_state(self) -> Optional[str]:
        """``halted`` or ``unavailable`` when no call may be decided, forwarded or answered with a result; else None."""
        run = self.run
        if run is not None and run.halted:
            return "halted"
        if self._unrecordable or self._closed or (run is not None and run.is_broken):
            return "unavailable"
        return None

    def _refuse(self, call: _ClientCall, reason: str, rules: Any = (), halted: Optional[bool] = None) -> None:
        if halted is None:
            halted = self.run is not None and self.run.halted
        self.log(f"tools/call refused ({reason}{', rules ' + ', '.join(rules) if rules else ''})")
        self._answer(call, refusal(call.id, reason, rules, halted))

    def _tools_call(self, call: _ClientCall, msg: dict) -> None:
        answer, entry = call_answer(msg, self._lookup)
        if answer is not None:
            self._answer(call, answer)
            return
        params = msg.get("params", {})
        server_name, tool = parse_tool_id(params["name"])  # type: ignore[misc]
        server, tid = self._by_name[server_name], params["name"]
        arguments = argument_bytes(params)
        meta = params.get("_meta")
        token = meta.get("progressToken") if isinstance(meta, dict) and valid_id(meta.get("progressToken")) else None
        forward: dict = {"name": tool}
        if "arguments" in params:
            forward["arguments"] = params["arguments"]  # written in JCS form: the argument bytes
        if token is not None:
            forward["_meta"] = {"progressToken": token}
        failures = self._start_failures
        with self._lock:
            reason = self.run_state()  # step 1
            if reason is not None:
                return self._refuse(call, reason)
            if self.run is None:  # step 2
                if failures != self._start_failures:  # a concurrent first call's start failed: take its outcome
                    return self._refuse(call, "unavailable")
                refused = self._start()
                if refused is not None:
                    return self._refuse(call, *refused)
            try:  # step 3
                sealed = self.run.begin_tool_call(tid, arguments, consequential=tid in self._consequential,  # type: ignore[union-attr]
                                                  definition=canonicalize(entry))
            except PolicyDenied as e:
                return self._refuse(call, e.reason, e.rules, e.halted)
            except RunHalted:
                return self._refuse(call, "halted", halted=True)
            except Exception as e:  # noqa: BLE001 — a sealing failure (§8.4)
                return self._unrecordable_now(call, e)
            with self._olock:  # step 4; under this lock too, so a cancellation sees the call as forwarded or not
                cancelled = call.cancelled
                reason = None if cancelled else self.run_state()
                if not cancelled and reason is None:
                    rid, pending = server.begin("tools/call", forward, check=self.run_state, token=token)
                    call.forwarded = (server, rid)
            if cancelled:
                return None
            if reason is not None:
                return self._refuse(call, reason)
        self.log(f"tools/call {tid} forwarded (use id {sealed.use_id})")
        outcome, response = server.wait(rid, pending, self.cfg["call_timeout"])
        if outcome == "cancelled":
            return None
        if outcome in ("halted", "unavailable"):  # dropped by the writer
            return self._refuse(call, outcome)
        if outcome != "ok":
            self.log(f"tools/call {tid} failed ({outcome})")
            return self._answer(call, error(call.id, -32603, _FAILED_CALL[outcome]))
        member = "result" if "result" in response else "error"  # type: ignore[operator]
        with self._lock:  # step 5
            if call.cancelled:
                return None
            reason = self.run_state()
            if reason is not None:
                return self._refuse(call, reason)
            try:
                sealed.complete(result_bytes(response))  # type: ignore[arg-type]
            except RunHalted:
                if sealed._result is None:  # halted before its result was sealed
                    return self._refuse(call, "halted", halted=True)
            except Exception as e:  # noqa: BLE001
                return self._unrecordable_now(call, e)
        self._answer(call, {"jsonrpc": "2.0", "id": call.id, member: response[member]})  # type: ignore[index]
        return None

    def _unrecordable_now(self, call: _ClientCall, e: BaseException) -> None:
        self._unrecordable = True
        self.log(f"sealing failed ({type(e).__name__}): the run can no longer be recorded")
        self._refuse(call, "unavailable")

    def _start(self) -> Optional[tuple[str, list, bool]]:
        """§8.1, under the run lock: None when the run started, else the refusal (reason, rules, runHalted)."""
        c = self.cfg
        try:
            self.run = AgentRun.start(
                self.client, c["agent"], certificate_id=c["certificate_id"], activity=c["activity"],
                control_set=c["control_set"], timestamp_policy=c["timestamp_policy"], qualified=c["qualified"],
                deliver_run=c["deliver"], disclose_policy=c["disclose_policy"], enforcement=Enforcement(self.engine))
        except StartRefused as e:
            self.run = e.run
            records = [a.envelope["step"] for a in e.run.artifacts if a.step_type == "authorization"]
            rules = records[-1].get("rules", []) if records else []
            self.log(f"run start refused ({e.reason})")
            return e.reason, rules, True
        except Exception as e:  # noqa: BLE001
            if self.client is not None and self.client.sealed_any:
                self._unrecordable = True
            else:
                self._start_failures += 1
            self.log(f"run could not be started ({type(e).__name__})")
            return "unavailable", [], False
        self.log(f"run started ({self.run.correlation_id})")
        return None


# ── command line (§10) ──────────────────────────────────────────────────────────────────────────────────────────


def _say(text: str) -> None:
    sys.stderr.write(f"{NAME}: {text}\n")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog=NAME, description="Guard an agent's MCP tool calls with a Sigill policy.")
    parser.add_argument("--version", action="version", version=f"{NAME} {_version()}")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in (("run", "serve the MCP client on stdin/stdout"), ("pin", "print the Tool entities to pin")):
        sub.add_parser(name, help=text).add_argument("--config", required=True, help="the configuration file")
    args = parser.parse_args(argv)

    if args.command == "pin":
        try:
            gateway = Gateway(load_config(args.config, pin=True))
        except ConfigError as e:
            _say(f"invalid configuration: {e}")
            return 2
        out = gateway.pin()
        if out is None:
            return 1
        sys.stdout.buffer.write(out)
        sys.stdout.buffer.flush()
        return 0

    try:
        from sigill_sdk._policy_engine import CedarEngine
        engine = CedarEngine()
    except ImportError:
        _say("run needs the Cedar engine: pip install 'sigill-sdk[policy]'")
        return 1
    try:
        config = load_config(args.config, engine=engine)
    except ConfigError as e:
        _say(f"invalid configuration: {e}")
        return 2
    except Exception as e:  # noqa: BLE001 — e.g. the policy engine failed
        _say(f"cannot validate the configuration ({type(e).__name__})")
        return 1
    api_key = os.environ.get(API_KEY_VARIABLE)
    if not api_key:
        _say(f"the API key is missing: set {API_KEY_VARIABLE}")
        return 2
    gateway = Gateway(config, _GatewayClient(api_key, base_url=config["base_url"]), engine)
    for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: gateway.stop("aborted"))
    if gateway.start_servers() == 0:
        _say("no server initialized")
        return 1
    return gateway.serve(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    sys.exit(main())
