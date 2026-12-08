"""Expected outputs for test vector 16 (Agent MCP Gateway v1).

Reads cases.json and tools-list/<server>.json and writes expected.json and pin-output.txt. This is the
reference computation of agent-mcp-gateway-v1.md §3-§8: tool ids, strict message parsing, tool definition
digests, the tools/list the client sees, argument and result digests, refusals and protocol errors.
Deterministic: a second run produces the same bytes.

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
REFUSAL_META = "ai.sigill/refusal"


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def valid_server(name) -> bool:
    return isinstance(name, str) and len(name) <= 64 and re.fullmatch(SERVER, name) is not None


def valid_tool(name) -> bool:
    return isinstance(name, str) and re.fullmatch(TOOL, name) is not None


def tool_id(server: str, tool: str) -> str:
    assert valid_server(server) and valid_tool(tool), (server, tool)
    return f"mcp__{server}__{tool}"


def parse_tool_id(value: str):
    m = TOOL_ID.fullmatch(value)
    return None if m is None or len(m.group(1)) > 64 else (m.group(1), m.group(2))


class NotIJson(ValueError):
    pass


def strict_parse(text: str):
    """§3.2: I-JSON (RFC 7493) and at most 64 levels; raises NotIJson."""
    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            raise NotIJson("repeated member name")
        return dict(items)

    def number(s: str):
        d = Decimal(s)
        if not d.is_finite() or abs(float(d)) == float("inf"):
            raise NotIJson("non-finite number")
        if d == d.to_integral_value() and abs(d) > MAX_SAFE:
            raise NotIJson("integer beyond 2^53 - 1")
        return int(s) if re.fullmatch(r"-?\d+", s) else float(s)

    def walk(v, depth: int):
        if depth > 64:
            raise NotIJson("nested deeper than 64 levels")
        if isinstance(v, str):
            if any(0xD800 <= ord(c) <= 0xDFFF for c in v):
                raise NotIJson("lone surrogate")
        elif isinstance(v, list):
            for x in v:
                walk(x, depth + 1)
        elif isinstance(v, dict):
            for k, x in v.items():
                walk(k, depth)
                walk(x, depth + 1)

    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_float=number, parse_int=number,
                           parse_constant=lambda c: (_ for _ in ()).throw(NotIJson(c)))
    except json.JSONDecodeError as e:
        raise NotIJson(str(e)) from e
    walk(value, 1)
    return value


# ---- tools/list (§4, §5) ----------------------------------------------------------------------------------
def list_entries(server: str, result: dict):
    """(kept, dropped) of one server's tools/list result: kept = (index, entry, tool id), §4.3."""
    tools = result.get("tools")
    if not isinstance(tools, list):
        raise NotIJson("tools is not an array")
    dropped, candidates = [], []
    for i, e in enumerate(tools):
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


def utf16_key(s: str):
    return s.encode("utf-16-be")


# ---- refusals and protocol errors (§7, §3.4) ---------------------------------------------------------------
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
    words = None
    if rules:
        words = ("rule " if len(rules) == 1 else "rules ") + ", ".join(rules)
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


def client_line(line: str, servers: list):
    """What the gateway answers to a client line it does not forward (§3.4); None = no answer."""
    try:
        msg = strict_parse(line)
    except NotIJson:
        return error(None, -32700, "Parse error")
    if not isinstance(msg, dict):
        return error(None, -32600, "Invalid Request")
    method, params = msg.get("method"), msg.get("params") or {}
    if "id" not in msg:
        assert method == "tools/call"
        return None
    if method == "tools/list" and "cursor" in params:
        return error(msg["id"], -32602, "Invalid cursor")
    if method == "tools/call":
        parsed = parse_tool_id(params.get("name")) if isinstance(params.get("name"), str) else None
        if parsed is None or parsed[0] not in servers:
            return error(msg["id"], -32602, "Unknown tool")
        if "arguments" in params and not isinstance(params["arguments"], dict):
            return error(msg["id"], -32602, "Invalid arguments")
    raise AssertionError(f"line would be forwarded: {line}")


def canonical_case(name: str, value, key: str) -> dict:
    c = jcs.canonicalize(value)
    return {"name": name, "canonical": c.decode("utf-8"), key: sha256(c)}


def main() -> None:
    cases = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    servers = cases["servers"]
    out: dict = {}

    t = cases["toolIds"]
    for s in t["invalidServers"]:
        assert not valid_server(s), s
    for n in t["invalidTools"]:
        assert not valid_tool(n), n
    parse = []
    for v in t["parse"]:
        p = parse_tool_id(v)
        parse.append({"toolId": v, "server": p[0], "tool": p[1]} if p else {"toolId": v, "invalid": True})
        assert p is None or tool_id(*p) == v
    out["toolIds"] = {"pairs": [{"server": s, "tool": n, "toolId": tool_id(s, n)} for s, n in t["pairs"]],
                      "parse": parse}

    definitions, dropped, client_tools = [], [], []
    for server in servers:
        result = strict_parse((HERE / "tools-list" / f"{server}.json").read_text(encoding="utf-8"))
        kept, gone = list_entries(server, result)
        dropped += gone
        for i, entry, tid in kept:
            c = jcs.canonicalize(entry)
            definitions.append({"server": server, "index": i, "toolId": tid, "canonical": c.decode("utf-8"),
                                "definitionSha256": sha256(c)})
            client_tools.append({**entry, "name": tid})
    out["definitions"] = definitions
    out["dropped"] = dropped
    out["clientToolsList"] = {"tools": client_tools}
    assert len({d["toolId"] for d in definitions}) == len(definitions)

    invalid = []
    for c in cases["invalidResponses"]:
        try:
            list_entries("x", strict_parse(c["text"]))
        except NotIJson:
            invalid.append(c["name"])
        else:
            raise AssertionError(c["name"])
    out["invalidResponses"] = invalid

    out["arguments"] = [canonical_case(c["name"], {} if c["text"] is None else strict_parse(c["text"]),
                                       "argumentsSha256") for c in cases["arguments"]]
    for c in cases["invalidArguments"]:
        assert not isinstance(strict_parse(c["text"]), dict), c["name"]

    results = []
    for c in cases["results"]:
        msg = strict_parse(c["text"])
        member = "result" if "result" in msg else "error"
        results.append(canonical_case(c["name"], {member: msg[member]}, "resultSha256"))
    out["results"] = results

    out["refusals"] = [{"name": c["name"], "message": refusal(c["id"], c["reason"], c.get("rules"), c["runHalted"])}
                       for c in cases["refusals"]]
    out["protocolErrors"] = [{"name": c["name"], "message": client_line(c["line"], servers)}
                             for c in cases["protocolErrors"]]

    (HERE / "expected.json").write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    entities = sorted(({"uid": {"type": "Tool", "id": d["toolId"]}, "attrs": {"definitionSha256": d["definitionSha256"]},
                        "parents": []} for d in definitions), key=lambda e: utf16_key(e["uid"]["id"]))
    lines = ",\n".join("  " + jcs.canonicalize(e).decode("utf-8") for e in entities)
    (HERE / "pin-output.txt").write_bytes(f"[\n{lines}\n]\n".encode("utf-8"))


if __name__ == "__main__":
    main()
