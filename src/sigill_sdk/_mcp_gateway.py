# Licensed to Sigill under the Apache License, Version 2.0.
# SPDX-License-Identifier: Apache-2.0
"""``sigill-mcp-gateway`` (``spec/agent-mcp-gateway-v1.md``): the SDK guard between an MCP client and its MCP servers,
MCP 2025-06-18 over stdio on both sides. Every tool call is sealed and decided by the guard of the run
(:class:`AgentRun`, Control Set v2 §7) and, only when allowed, forwarded; every response the client receives from a
server is sealed first and is the sealed bytes.

Threads: one reader per peer (the client's stdin, each server's stdout and stderr), one writer per server, and one
worker per client ``tools/list`` or ``tools/call``. The run lock (§6.1) covers each seal with its decision and the
check-and-enqueue of a forwarded call; it never waits on a peer: nothing is written to the client under it.

Log lines name tool ids, server names, entry indexes, reasons and rule ids — never arguments, results, definitions,
message contents or the API key (§11).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import queue
import re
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
from sigill_sdk._connection import SystemKey

NAME = "sigill-mcp-gateway"
PROTOCOL_VERSION = "2025-06-18"
REFUSAL_META = "ai.sigill/refusal"
KEY_VARIABLE = "SIGILL_KEY"
API_KEY_VARIABLE = "SIGILL_API_KEY"
_MAX_SAFE = 2**53 - 1
_MAX_LINE = 16 * 1024 * 1024  # §3.2: bytes before the "\n"
_SERVER = r"[A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*"
_TOOL = r"[A-Za-z0-9_.-]{1,128}"
_TOOL_ID = re.compile(rf"mcp__({_SERVER})__({_TOOL})")
_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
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


def refusal_result(reason: str, rules: Any = (), run_halted: bool = False, *, who: str = "gateway") -> dict:
    """§7: the tool result of a refused ``tools/call``. ``who`` names what refused: the gateway, or the guard of
    the server middleware (agent-mcp-server-middleware-v1.md §6), which answers with the same reasons and sentences."""
    rules = list(rules or ())
    words = ("rule " if len(rules) == 1 else "rules ") + ", ".join(rules)
    text = f"Sigill {who} refused this tool call ({reason}). " + _SENTENCES[reason].format(rules=words)
    if run_halted and reason != "halted":
        text += " The run is halted: every further tool call will be refused."
    meta: dict = {"reason": reason, "runHalted": run_halted}
    if rules:
        meta["rules"] = rules
    return {"content": [{"type": "text", "text": text}], "isError": True, "_meta": {REFUSAL_META: meta}}


def refusal(msg_id: Any, reason: str, rules: Any = (), run_halted: bool = False) -> dict:
    """§7: the JSON-RPC result of a refused ``tools/call``."""
    return {"jsonrpc": "2.0", "id": msg_id, "result": refusal_result(reason, rules, run_halted)}


# ── the lenient read of a line that is not strict (§3.2) ────────────────────────────────────────────────────────


def _no_constant(c: str) -> Any:
    raise ValueError(c)  # NaN, Infinity and -Infinity are not JSON (RFC 8259)


class _Pairs(list):
    """An object as its member list."""


_LONG = object()  # an integer literal too long to be a valid id


def _int(text: str) -> Any:
    return int(text) if len(text) <= 20 else _LONG  # never int() of thousands of digits (Python's digit limit)


_TOKEN = re.compile(r'[ \t\n\r]*(?:("(?:[^"\\\x00-\x1f]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*")'
                    r'|(-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)|(true|false|null)|([{}\[\]:,]))')


def _scan(text: str) -> tuple[bool, list]:
    """An iterative RFC 8259 syntax check, for a line nested too deep for the json module: (whether it is JSON, the
    tokens of the top-level object's ``id`` members, None for a member that is an object or array)."""
    stack: list[str] = []
    ids: list = []
    state, key, pos = "value", None, 0
    while True:
        m = _TOKEN.match(text, pos)
        if m is None:
            return state == "done" and not text[pos:].strip(" \t\n\r"), ids
        pos = m.end()
        string, _number, _literal, punct = m.groups()
        top = len(stack) == 1 and stack[0] == "{"
        if state in ("value", "item"):  # item: an array's first value, or its end
            if punct == "]" and state == "item":
                stack.pop()
            elif punct in ("{", "["):
                if top and key == "id":
                    ids.append(None)
                stack.append(punct)
                state = "key" if punct == "{" else "item"
                continue
            elif punct is None:
                if top and key == "id":
                    ids.append(m.group(0).lstrip(" \t\n\r"))
            else:
                return False, ids
        elif state in ("key", "member"):  # key: an object's first key, or its end; member: a key after a comma
            if punct == "}" and state == "key":
                stack.pop()
            elif string is not None:
                if len(stack) == 1:
                    key = json.loads(string)
                state = "colon"
                continue
            else:
                return False, ids
        elif state == "colon":
            if punct != ":":
                return False, ids
            state = "value"
            continue
        elif state == "comma":
            if punct == ",":
                state = "member" if stack[-1] == "{" else "value"
                continue
            if punct != ("}" if stack[-1] == "{" else "]"):
                return False, ids
            stack.pop()
        else:  # done: a second value
            return False, ids
        state = "comma" if stack else "done"


def _token_value(token: Optional[str]) -> Any:
    if token is None:
        return _LONG
    if re.fullmatch(r"-?[0-9]+", token):
        return _int(token)
    if token[0] in '"tfn':
        return json.loads(token)
    return float(token)


def _lenient(raw: bytes) -> tuple[bool, Any]:
    """§3.2 for a line that is not strict: (whether it is JSON (RFC 8259), its id when its top-level value is an object
    with exactly one ``id`` member and that is a valid id, else None)."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, None
    try:  # a str with a byte-order mark is refused by json
        top = json.loads(text, object_pairs_hook=_Pairs, parse_constant=_no_constant, parse_int=_int)
        ids = [v for k, v in top if k == "id"] if isinstance(top, _Pairs) else []
    except RecursionError:
        ok, tokens = _scan(text)
        if not ok:
            return False, None
        ids = [_token_value(t) for t in tokens]
    except ValueError:
        return False, None
    return True, (ids[0] if len(ids) == 1 and valid_id(ids[0]) else None)


def read_client_line(raw: bytes, outstanding: Any) -> tuple[Optional[dict], Optional[dict]]:
    """§3.2–§3.3 for one client line (without its ``\\n``): (the gateway's answer, None), (None, a request or
    notification to handle under §3.4–§3.5), or (None, None) when it is dropped without an answer. ``outstanding``:
    the ids of the client requests outstanding (anything supporting ``in``)."""
    def free(v: Any) -> bool:
        return valid_id(v) and v not in outstanding

    try:
        msg = _strict_json(raw)
    except ValueError:
        is_json, i = _lenient(raw)
        if not is_json:
            return error(None, -32700, "Parse error"), None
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
                                   "attrs": {"definitionSha256": hashlib.sha256(canonicalize(entry)).hexdigest()},
                                   "parents": []})
             for tid, entry in sorted(tools, key=lambda t: t[0])]
    return b"[\n" + b",\n".join(lines) + b"\n]\n"


def _lines(stream: Any) -> Any:
    """The lines of a byte stream without their ``\\n`` (and a ``\\r`` before it); None for a line longer than
    16 MiB — counted without the ``\\r`` before the ``\\n``, as §3.1 — whose rest is read and discarded in chunks
    (§3.2). Never holds more than the limit plus two bytes of a line."""
    while True:
        chunk = stream.readline(_MAX_LINE + 2)
        if not chunk:
            return
        if chunk.endswith(b"\n") or len(chunk) < _MAX_LINE + 2:  # a whole line, or the last one without "\n"
            line = _strip(chunk)
            yield line if len(line) <= _MAX_LINE else None
            continue
        rest = chunk
        while rest and not rest.endswith(b"\n"):
            rest = stream.readline(1 << 16)
        yield None


def _strip(raw: bytes) -> bytes:
    raw = raw[:-1] if raw.endswith(b"\n") else raw
    return raw[:-1] if raw.endswith(b"\r") else raw


def _number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


# ── configuration (§9) ──────────────────────────────────────────────────────────────────────────────────────────


class ConfigError(ValueError):
    """An invalid configuration (exit status 2)."""


_TOP = {"configVersion", "baseUrl", "certificateId", "agent", "activity", "controlSet", "configuration",
        "timestampPolicy", "qualified", "deliver", "disclosePolicy", "callTimeoutSeconds", "servers"}


def _is_api_key_name(name: str) -> bool:
    return name.isascii() and name.upper() in (KEY_VARIABLE, API_KEY_VARIABLE)  # ASCII case only (§9)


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
    if not isinstance(doc.get("certificateId"), str) or not _UUID.fullmatch(doc["certificateId"]):
        raise ConfigError("certificateId must be a UUID (8-4-4-4-12 hex digits)")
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
            raise ConfigError(f"servers[{i}]: env must map names to strings, and never set {KEY_VARIABLE} or {API_KEY_VARIABLE}")
        out.append({"name": s["name"], "command": s["command"], "args": args, "env": env})
    return out


def find_in_path(command: str) -> Optional[str]:
    """§9: a bare command name, looked up in the absolute directories of ``PATH`` only — never the working directory
    (an empty or relative entry is skipped). On Unix the file must be executable; on Windows the extensions of
    ``PATHEXT`` are tried when the name has none, and a ``.bat`` or ``.cmd`` file is never found by name (give
    ``cmd /c …`` or a full path). The absolute path, or None."""
    names = [command]
    if os.name == "nt":
        scripts = (".bat", ".cmd")
        if os.path.splitext(command)[1]:
            names = [] if os.path.splitext(command)[1].lower() in scripts else [command]
        else:
            exts = os.environ.get("PATHEXT", ".COM;.EXE").split(os.pathsep)
            names = [command + e for e in exts if e and e.lower() not in scripts]
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        if not directory or not os.path.isabs(directory):
            continue
        for name in names:
            candidate = os.path.join(directory, name)
            if os.path.isfile(candidate) and (os.name == "nt" or os.access(candidate, os.X_OK)):
                return candidate
    return None


# ── servers ─────────────────────────────────────────────────────────────────────────────────────────────────────


class _Pending:
    __slots__ = ("event", "outcome", "message", "token")

    def __init__(self, token: Any = None) -> None:
        self.event = threading.Event()
        self.outcome: Optional[str] = None  # ok | timeout | exited | invalid | halted | unavailable | cancelled
        self.message: Optional[dict] = None
        self.token = token  # the progress token forwarded with a tools/call


class _Server:
    """One configured MCP server, a child process in its own process group: its routing table of the gateway's own
    ids (§3.3), its writer queue (§6.1) and its most recent successful list (§5.2)."""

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
            command = find_in_path(command) or ""
            if not command:
                self.gw.log(f"server {self.name}: command not found in PATH")
                return False
        env = {k: v for k, v in os.environ.items() if not _is_api_key_name(k)}
        env.update(self.cfg["env"])
        group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" \
            else {"start_new_session": True}  # type: ignore[attr-defined]
        try:
            self.proc = subprocess.Popen([command, *self.cfg["args"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, env=env, **group)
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
        """§8.2: close its stdin, wait up to 5 seconds, then terminate its process group if it is still running."""
        with self.lock:
            self.running = False
        self.queue.put(None)
        proc = self.proc
        if proc is None:
            return
        for hard in (False, True):
            try:
                proc.wait(_STOP_WAIT)
                return
            except subprocess.TimeoutExpired:
                self._kill(hard)
        proc.wait()

    def _kill(self, hard: bool) -> None:
        """The server and what it started (``npx`` → ``node``): its process group, or on Windows its process tree."""
        proc = self.proc
        try:
            if os.name == "nt":
                taskkill = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
                subprocess.run([taskkill, "/T", "/F", "/PID", str(proc.pid)], capture_output=True, timeout=30)  # type: ignore[union-attr]
            else:
                os.killpg(proc.pid, signal.SIGKILL if hard else signal.SIGTERM)  # type: ignore[union-attr,attr-defined]
        except (OSError, subprocess.SubprocessError):
            pass
        if hard and proc.poll() is None:  # type: ignore[union-attr]
            proc.kill()  # type: ignore[union-attr]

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
            if rid is not None:
                with self.lock:
                    live = rid in self.pending
                if not live:  # cancelled or timed out while queued
                    continue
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
        stdout = self.proc.stdout  # type: ignore[union-attr]
        try:
            for line in _lines(stdout):
                if line is None:
                    self.gw.log(f"server {self.name}: line dropped (longer than 16 MiB)")
                    continue
                try:
                    self._line(line)
                except Exception as e:  # noqa: BLE001 — one bad line never stops the reader (MemoryError included)
                    self.gw.log(f"server {self.name}: line not handled ({type(e).__name__})")
        except Exception as e:  # noqa: BLE001 — never silent: the server is treated as gone
            self.gw.log(f"server {self.name}: reading stopped ({type(e).__name__})")
        finally:
            stdout.close()
            with self.lock:  # begin() checks it under the lock: no request is registered after this
                self.running = False
            self.fail_all("exited")
            self.gw.log(f"server {self.name}: exited")

    def _copy_stderr(self) -> None:
        stderr = self.proc.stderr  # type: ignore[union-attr]
        try:
            for line in _lines(stderr):
                self.gw.log_raw(f"[{self.name}] ".encode() + (b"(a line longer than 16 MiB)" if line is None else line)
                                + b"\n")
        except Exception as e:  # noqa: BLE001
            self.gw.log(f"server {self.name}: copying stderr stopped ({type(e).__name__})")
        finally:
            stderr.close()

    def _line(self, line: bytes) -> None:
        try:
            msg = _strict_json(line)
        except ValueError:
            rid = _lenient(line)[1]
            self.gw.log(f"server {self.name}: line dropped (not strict JSON)")
            if rid is not None:
                self.fail(rid, "invalid")
            return
        if not isinstance(msg, dict):
            self.gw.log(f"server {self.name}: line dropped (not an object)")
            return
        if "result" in msg or "error" in msg or "method" not in msg:  # a response; with a method, malformed (§3.6)
            rid = msg.get("id")
            with self.lock:
                p = self.pending.pop(rid, None) if valid_id(rid) else None
            if p is None:
                self.gw.log(f"server {self.name}: response dropped (no such request)")
                return
            p.outcome = "invalid" if "method" in msg or result_bytes(msg) is None else "ok"
            p.message = msg
            p.event.set()
        elif "id" in msg:  # a request from the server
            if valid_id(msg["id"]):
                self.send({"jsonrpc": "2.0", "id": msg["id"], "result": {}} if msg["method"] == "ping"
                          else error(msg["id"], -32601, "Method not found"))
        elif msg["method"] == "notifications/tools/list_changed":
            self.changed += 1
            self.gw.client_send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
        elif msg["method"] == "notifications/progress":
            self._progress(msg.get("params"))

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


def _stop_all(servers: list[_Server]) -> None:
    threads = [threading.Thread(target=s.stop, daemon=True) for s in servers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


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
        self._ending = False  # §8.2: past the wait for forwarded calls, nothing more is forwarded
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

    def _answer(self, call: _ClientCall, msg: Optional[dict]) -> None:
        """Answers an outstanding request (never under the run lock); a cancelled one gets no answer (§6.5)."""
        if msg is None:
            return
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
        with self._olock:  # under the lock step 4 checks it with: a call is forwarded before this, or never
            self._ending = True
        for s in self.servers:
            s.fail_all("timeout")  # what is still outstanding fails (§8.2, §3.6)
        for t in list(self._workers):
            t.join(_STOP_WAIT)
        with self._lock:
            self._closed = True
            run = self.run
            try:
                if run is not None and run.halted:
                    run.finish()  # seals nothing: the last delivery attempt of the halt's evidence
                elif run is not None and not run.is_broken and not run.is_finished and not self._unrecordable:
                    run.finish(self._disposition)
                    self.log(f"run_end sealed ({self._disposition})")
            except Exception as e:  # noqa: BLE001
                self.log(f"run_end could not be sealed ({type(e).__name__})")
        _stop_all(self.servers)

    # the client

    def _read_client(self, reader: Any) -> None:
        disposition = "completed"
        try:
            for line in _lines(reader):
                try:
                    self._client_line(line)
                except Exception as e:  # noqa: BLE001 — one bad line never stops the gateway (MemoryError included)
                    self.log(f"client line not handled ({type(e).__name__})")
        except (OSError, ValueError):
            pass  # stdin closed
        except Exception as e:  # noqa: BLE001 — never silent
            self.log(f"reading the client stopped ({type(e).__name__})")
            disposition = "aborted"
        self.stop(disposition)

    def _client_line(self, line: Optional[bytes]) -> None:
        if self._stop.is_set():  # ending (§8.2): nothing new is taken on
            return
        if line is None:
            self.log("client line dropped (longer than 16 MiB)")
            self.client_send(error(None, -32700, "Parse error"))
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
        worker = threading.Thread(target=self._work, args=(call, msg), daemon=True, name=f"{NAME}-call")
        self._workers = [t for t in self._workers if t.is_alive()] + [worker]
        worker.start()

    def _work(self, call: _ClientCall, msg: dict) -> None:
        try:
            (self._tools_list if call.method == "tools/list" else self._tools_call)(call, msg)
        except Exception as e:  # noqa: BLE001 — fail closed: an unexpected failure still answers, with no result
            self.log(f"{call.method} failed ({type(e).__name__})")
            self._answer(call, self._refusal(call, "unavailable") if call.method == "tools/call"
                         else error(call.id, -32603, "Internal error"))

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

    def _refusal(self, call: _ClientCall, reason: str, rules: Any = (), halted: Optional[bool] = None) -> dict:
        if halted is None:
            halted = self.run is not None and self.run.halted
        self.log(f"tools/call refused ({reason}{', rules ' + ', '.join(rules) if rules else ''})")
        return refusal(call.id, reason, rules, halted)

    def _tools_call(self, call: _ClientCall, msg: dict) -> None:
        answer, entry = call_answer(msg, self._lookup)
        if answer is not None:
            return self._answer(call, answer)
        params = msg.get("params", {})
        server = self._by_name[parse_tool_id(params["name"])[0]]  # type: ignore[index]
        failures = self._start_failures
        with self._lock:  # steps 1-4; the answer is sent after the lock is released
            step = self._decide(call, params, entry, server, failures)  # type: ignore[arg-type]
        if not isinstance(step, tuple):
            return self._answer(call, step)
        sealed, rid, pending = step
        self.log(f"tools/call {params['name']} forwarded (use id {sealed.use_id})")
        outcome, response = server.wait(rid, pending, self.cfg["call_timeout"])
        if outcome == "cancelled":
            return None
        if outcome in ("halted", "unavailable"):  # dropped by the writer
            return self._answer(call, self._refusal(call, outcome))
        if outcome != "ok":
            self.log(f"tools/call {params['name']} failed ({outcome})")
            return self._answer(call, error(call.id, -32603, _FAILED_CALL[outcome]))
        with self._lock:  # step 5
            reply = self._seal_result(call, sealed, response)  # type: ignore[arg-type]
        return self._answer(call, reply)

    def _decide(self, call: _ClientCall, params: dict, entry: dict, server: _Server,
                failures: int) -> Union[None, dict, tuple]:
        """Steps 1-4 under the run lock: None (cancelled: no answer), the answer, or (the sealed call, the gateway's
        id, its pending request) once forwarded."""
        if call.cancelled:  # §6.5: nothing is sealed for a call cancelled before it was decided
            return None
        reason = self.run_state()  # step 1
        if reason is not None:
            return self._refusal(call, reason)
        if self.run is None:  # step 2
            if failures != self._start_failures:  # a concurrent first call's start failed: take its outcome
                return self._refusal(call, "unavailable")
            refused = self._start()
            if refused is not None:
                return self._refusal(call, *refused)
        tid = params["name"]
        try:  # step 3
            sealed = self.run.begin_tool_call(tid, argument_bytes(params),  # type: ignore[union-attr]
                                              consequential=tid in self._consequential, definition=canonicalize(entry))
        except PolicyDenied as e:
            return self._refusal(call, e.reason, e.rules, e.halted)
        except RunHalted:
            return self._refusal(call, "halted", halted=True)
        except Exception as e:  # noqa: BLE001 — a sealing failure (§8.4)
            return self._unrecordable_now(call, e)
        forward: dict = {"name": parse_tool_id(tid)[1]}  # type: ignore[index]
        if "arguments" in params:
            forward["arguments"] = params["arguments"]  # written in JCS form: the argument bytes
        meta = params.get("_meta")
        token = meta.get("progressToken") if isinstance(meta, dict) and valid_id(meta.get("progressToken")) else None
        if token is not None:
            forward["_meta"] = {"progressToken": token}
        with self._olock:  # step 4; under this lock too, so a cancellation and the end see it forwarded or not
            if call.cancelled:
                return None
            if self._ending:
                self.log(f"tools/call {tid} not forwarded (the gateway is ending)")
                return error(call.id, -32603, "Server timeout")
            reason = self.run_state()
            if reason is None:
                rid, pending = server.begin("tools/call", forward, check=self.run_state, token=token)
                call.forwarded = (server, rid)
                return sealed, rid, pending
        return self._refusal(call, reason)

    def _seal_result(self, call: _ClientCall, sealed: Any, response: dict) -> Optional[dict]:
        """Step 5 under the run lock: the answer to relay (the sealed bytes), a refusal, or None (cancelled)."""
        if call.cancelled:
            return None
        reason = self.run_state()
        if reason is not None:
            return self._refusal(call, reason)
        try:
            sealed.complete(result_bytes(response))
        except RunHalted:
            if sealed._result is None:  # halted before its result was sealed
                return self._refusal(call, "halted", halted=True)
        except Exception as e:  # noqa: BLE001
            return self._unrecordable_now(call, e)
        member = "result" if "result" in response else "error"
        return {"jsonrpc": "2.0", "id": call.id, member: response[member]}

    def _unrecordable_now(self, call: _ClientCall, e: BaseException) -> dict:
        self._unrecordable = True
        self.log(f"sealing failed ({type(e).__name__}): the run can no longer be recorded")
        return self._refusal(call, "unavailable")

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
    parser.add_argument("--version", action="version", version=_version())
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
    key = os.environ.get(KEY_VARIABLE)
    if key:
        try:
            SystemKey(key)  # never sent as if it were an API key
        except ValueError as e:
            _say(str(e))
            return 2
    key = key or os.environ.get(API_KEY_VARIABLE)
    if not key:
        _say(f"the key is missing: set {KEY_VARIABLE}")
        return 2
    try:
        client = _GatewayClient(key, base_url=config["base_url"])
    except ValueError as e:
        _say(str(e))
        return 2
    gateway = Gateway(config, client, engine)
    for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: gateway.stop("aborted"))
    if gateway.start_servers() == 0:
        _say("no server initialized")
        return 1
    return gateway.serve(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    sys.exit(main())
