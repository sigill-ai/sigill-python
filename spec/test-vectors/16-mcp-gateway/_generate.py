"""Expected outputs for test vector 16 (Agent MCP Gateway v1).

Reads cases.json and tools-list/<server>.json and writes expected.json and pin-output.txt. This is the
reference computation of agent-mcp-gateway-v1.md: strict parsing (§3.2), the gateway's own answers (§3.4),
tool ids (§4), the tools/list the client sees (§4.4), definition digests (§5.1), argument and result bytes
(§6.2, §6.3), refusals (§7) and the pin output (§10.2). Deterministic: a second run produces the same bytes.

    pip install "jcs==0.2.1" && python spec/test-vectors/16-mcp-gateway/_generate.py
"""
import hashlib
import json
import re
from decimal import Decimal
from pathlib import Path

import jcs  # RFC 8785 reference implementation

HERE = Path(__file__).parent
SERVER = r"[A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*"
TOOL = r"[A-Za-z0-9_.-]{1,128}"
TOOL_ID = re.compile(rf"mcp__({SERVER})__({TOOL})")
MAX_SAFE = 2**53 - 1
PROTOCOL_VERSION = "2025-06-18"
REFUSAL_META = "ai.sigill/refusal"
CALL_PARAMS = {"name", "arguments", "_meta"}


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def canonical(v) -> str:
    return jcs.canonicalize(v).decode("utf-8")


# ---- §4 tool ids (re.fullmatch: the whole string, never before a trailing newline) -----------------------
def valid_server(name) -> bool:
    return isinstance(name, str) and len(name) <= 64 and re.fullmatch(SERVER, name) is not None


def valid_tool(name) -> bool:
    return isinstance(name, str) and re.fullmatch(TOOL, name) is not None


def tool_id(server: str, tool: str) -> str:
    assert valid_server(server) and valid_tool(tool), (server, tool)
    return f"mcp__{server}__{tool}"


def parse_tool_id(value):
    m = TOOL_ID.fullmatch(value) if isinstance(value, str) else None
    if m is None or len(m.group(1)) > 64 or tool_id(m.group(1), m.group(2)) != value:
        return None
    return m.group(1), m.group(2)


# ---- §3.2 strict parsing ----------------------------------------------------------------------------------
class NotStrict(ValueError):
    pass


class Pairs(list):
    """An object as its member list, for the lenient read of §3.2."""


def strict_parse(text: str):
    """I-JSON (RFC 7493) and at most 64 levels of objects and arrays; raises NotStrict."""
    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            raise NotStrict("repeated member name")
        return dict(items)

    def number(s: str):
        d = Decimal(s)  # the exact decimal value as written
        if d == d.to_integral_value() and abs(d) > MAX_SAFE:
            raise NotStrict("integral value beyond 2^53 - 1")
        if abs(float(s)) == float("inf"):
            raise NotStrict("not finite as a double")
        return int(s) if re.fullmatch(r"-?\d+", s) else float(s)

    def constant(c: str):
        raise NotStrict(c)

    def walk(v, depth: int):
        if isinstance(v, str):
            if any(0xD800 <= ord(c) <= 0xDFFF for c in v):
                raise NotStrict("lone surrogate")
        elif isinstance(v, (list, dict)):
            if depth > 64:
                raise NotStrict("nested deeper than 64 levels")
            for k in v if isinstance(v, dict) else ():
                walk(k, depth)
            for x in (v.values() if isinstance(v, dict) else v):
                walk(x, depth + 1)

    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_float=number, parse_int=number, parse_constant=constant)
    except (json.JSONDecodeError, RecursionError) as e:
        raise NotStrict(str(e)) from e
    walk(value, 1)
    return value


def no_constant(c: str):
    raise ValueError(c)  # NaN, Infinity and -Infinity are not JSON (RFC 8259)


def is_json(text: str) -> bool:
    try:
        json.loads(text, parse_constant=no_constant)
        return True
    except (ValueError, RecursionError):  # JSONDecodeError is a ValueError
        return False


def valid_id(v) -> bool:
    """§3.3: a string without lone surrogates, or a number whose value is an integer within ±(2^53 - 1)."""
    if isinstance(v, bool):
        return False
    if isinstance(v, str):
        return not any(0xD800 <= ord(c) <= 0xDFFF for c in v)
    if isinstance(v, int):
        return abs(v) <= MAX_SAFE
    return isinstance(v, float) and v.is_integer() and abs(v) <= MAX_SAFE


def lenient_id(text: str):
    """§3.2: the id of a line that is JSON but not strict, when its top-level object has exactly one id member and
    that is a valid id; else None."""
    try:
        top = json.loads(text, object_pairs_hook=Pairs, parse_constant=no_constant)
    except (ValueError, RecursionError):
        return None
    if not isinstance(top, Pairs):
        return None
    ids = [v for k, v in top if k == "id"]
    return ids[0] if len(ids) == 1 and valid_id(ids[0]) else None


# ---- §4.4 tools/list --------------------------------------------------------------------------------------
def list_entries(server: str, result):
    """(kept, dropped) of one server's joined tools/list results: kept = (index, entry, tool id). Raises NotStrict
    when the result has no tools array (the server's list fails)."""
    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
        raise NotStrict("tools is not an array")
    dropped, candidates = [], []
    for i, e in enumerate(result["tools"]):
        if not isinstance(e, dict):
            dropped.append({"server": server, "index": i, "reason": "not_object"})
        elif not valid_tool(e.get("name")):
            dropped.append({"server": server, "index": i, "reason": "invalid_name"})
        else:
            candidates.append((i, e))
    names = [e["name"] for _, e in candidates]
    kept = []
    for i, e in candidates:
        if names.count(e["name"]) > 1:
            dropped.append({"server": server, "index": i, "reason": "duplicate_name"})
        else:
            kept.append((i, e, tool_id(server, e["name"])))
    dropped.sort(key=lambda d: d["index"])
    return kept, dropped


# ---- §7 refusals and §3.4 answers -------------------------------------------------------------------------
SENTENCES = {
    "rule": "Denied by policy {rules}. The tool was not run.",
    "rule_error": "Policy {rules} could not be evaluated. The tool was not run.",
    "unknown_tool": "The tool is not declared in the control set. The tool was not run.",
    "tool_changed": "The tool's definition differs from the one pinned in the control set. The tool was not run.",
    "unavailable": "The call could not be evaluated or recorded. No result is returned.",
    "configuration_locked": "The agent's configuration differs from the one locked in the control set. The tool was not run.",
    "halted": "The run was halted. No result is returned.",
}
HALTED_SUFFIX = " The run is halted: every further tool call will be refused."


def refusal(msg_id, reason: str, rules, run_halted: bool) -> dict:
    words = ("rule " if len(rules) == 1 else "rules ") + ", ".join(rules) if rules else None
    text = f"Sigill gateway refused this tool call ({reason}). " + SENTENCES[reason].format(rules=words)
    if run_halted and reason != "halted":
        text += HALTED_SUFFIX
    meta = {"reason": reason, "runHalted": run_halted}
    if rules:
        meta["rules"] = rules
    return {"jsonrpc": "2.0", "id": msg_id, "result": {
        "content": [{"type": "text", "text": text}], "isError": True, "_meta": {REFUSAL_META: meta}}}


def error(msg_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def gateway_answer(line: str, outstanding: list, known: set, version: str):
    """What the gateway answers to a client line it does not hand to §6 (§3.2-§3.4); None = no answer."""
    def free(v):
        return valid_id(v) and v not in outstanding

    try:
        msg = strict_parse(line)
    except NotStrict:
        if not is_json(line):
            return error(None, -32700, "Parse error")
        i = lenient_id(line)
        return error(i if i is not None and free(i) else None, -32600, "Invalid Request")
    if not isinstance(msg, dict):
        return error(None, -32600, "Invalid Request")
    has_id = "id" in msg
    if has_id and not free(msg["id"]):
        return error(None, -32600, "Invalid Request")
    invalid = error(msg["id"], -32600, "Invalid Request") if has_id else None
    has_method, has_response = "method" in msg, "result" in msg or "error" in msg
    if msg.get("jsonrpc") != "2.0" or has_method and has_response or not has_method and not has_response:
        return invalid
    if not has_method:
        return None  # a response: the gateway sends the client no requests
    if not isinstance(msg["method"], str) or "params" in msg and not isinstance(msg["params"], dict):
        return invalid
    if not has_id:
        return None  # notifications/initialized and notifications/cancelled are handled; any other is dropped
    method, params, i = msg["method"], msg.get("params", {}), msg["id"]
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": i, "result": {"protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": True}}, "serverInfo": {"name": "sigill-mcp-gateway", "version": version}}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": i, "result": {}}
    if method == "tools/list":
        if "cursor" in params:
            return error(i, -32602, "Invalid cursor")
        raise AssertionError(f"answered under §4.4: {line}")
    if method != "tools/call":
        return error(i, -32601, "Method not found")
    if set(params) - CALL_PARAMS:
        return error(i, -32602, "Invalid params")
    if parse_tool_id(params.get("name")) is None or params["name"] not in known:
        return error(i, -32602, "Unknown tool")
    if "arguments" in params and not isinstance(params["arguments"], dict):
        return error(i, -32602, "Invalid arguments")
    raise AssertionError(f"line goes to §6: {line}")


# ---- expected.json, numbers in JCS form -------------------------------------------------------------------
def dump(v, indent: int = 0) -> str:
    pad, inner = " " * indent, " " * (indent + 1)
    if isinstance(v, dict) and v:
        return "{\n" + ",\n".join(f"{inner}{canonical(k)}: {dump(x, indent + 1)}" for k, x in v.items()) + f"\n{pad}}}"
    if isinstance(v, list) and v:
        return "[\n" + ",\n".join(f"{inner}{dump(x, indent + 1)}" for x in v) + f"\n{pad}]"
    return canonical(v) if isinstance(v, (dict, list)) else canonical([v])[1:-1]


def main() -> None:
    cases = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    out: dict = {}

    t = cases["toolIds"]
    assert not any(valid_server(s) for s in t["invalidServers"])
    assert not any(valid_tool(n) for n in t["invalidTools"])
    out["toolIds"] = {
        "pairs": [{"server": s, "tool": n, "toolId": tool_id(s, n)} for s, n in t["pairs"]],
        "parse": [{"toolId": v, "server": p[0], "tool": p[1]} if p else {"toolId": v, "invalid": True}
                  for v, p in ((v, parse_tool_id(v)) for v in t["parse"])]}

    strict = {"accepted": [], "rejected": []}
    for kind in ("accept", "reject"):
        for c in cases["strictJson"][kind]:
            try:
                strict_parse(c["text"])
                strict["accepted"].append(c["name"])
            except NotStrict:
                strict["rejected"].append(c["name"])
    assert strict["accepted"] == [c["name"] for c in cases["strictJson"]["accept"]], strict
    out["strictJson"] = strict

    definitions, dropped, failed, client_tools = [], [], [], []
    for server in cases["servers"]:
        try:
            text = (HERE / "tools-list" / f"{server}.json").read_text(encoding="utf-8")
            kept, gone = list_entries(server, strict_parse(text))
        except NotStrict:
            failed.append(server)
            continue
        dropped += gone
        for i, entry, tid in kept:
            c = jcs.canonicalize(entry)
            definitions.append({"server": server, "index": i, "toolId": tid, "canonical": c.decode("utf-8"),
                                "definitionSha256": sha256(c)})
            client_tools.append({**entry, "name": tid})
    out["definitions"], out["dropped"], out["failedServers"] = definitions, dropped, failed
    out["clientToolsListResult"] = canonical({"tools": client_tools})
    known = {d["toolId"] for d in definitions}
    assert len(known) == len(definitions)

    for c in cases["invalidLists"]:
        try:
            list_entries("x", strict_parse(c["text"]))
        except NotStrict:
            continue
        raise AssertionError(c["name"])
    out["invalidLists"] = [c["name"] for c in cases["invalidLists"]]

    out["arguments"] = []
    for c in cases["arguments"]:
        b = jcs.canonicalize({} if c["text"] is None else strict_parse(c["text"]))
        out["arguments"].append({"name": c["name"], "canonical": b.decode("utf-8"), "argumentsSha256": sha256(b)})
    assert not any(isinstance(strict_parse(c["text"]), dict) for c in cases["invalidArguments"])

    out["results"] = []
    for c in cases["results"]:
        msg = strict_parse(c["text"])
        if ("result" in msg) == ("error" in msg) or not isinstance(msg.get("result", msg.get("error")), dict):
            out["results"].append({"name": c["name"], "invalid": True})
            continue
        member = "result" if "result" in msg else "error"
        b = jcs.canonicalize({member: msg[member]})
        out["results"].append({"name": c["name"], "canonical": b.decode("utf-8"), "resultSha256": sha256(b)})

    out["refusals"] = [{"name": c["name"], "message": refusal(c["id"], c["reason"], c.get("rules"), c["runHalted"])}
                       for c in cases["refusals"]]
    g = cases["gatewayAnswers"]
    out["gatewayAnswers"] = [{"name": c["name"], "message": gateway_answer(c["line"], g["outstanding"], known,
                                                                          cases["gatewayVersion"])} for c in g["lines"]]

    (HERE / "expected.json").write_text(dump(out) + "\n", encoding="utf-8")

    entities = sorted(({"uid": {"type": "Tool", "id": d["toolId"]}, "attrs": {"definitionSha256": d["definitionSha256"]},
                        "parents": []} for d in definitions), key=lambda e: e["uid"]["id"].encode("utf-16-be"))
    lines = ",\n".join("  " + canonical(e) for e in entities)
    (HERE / "pin-output.txt").write_bytes(f"[\n{lines}\n]\n".encode("utf-8"))


if __name__ == "__main__":
    main()
