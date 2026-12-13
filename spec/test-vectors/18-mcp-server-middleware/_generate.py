"""Expected outputs for test vector 18 (Agent MCP Server Middleware v1).

Writes the three fallback control sets of agent-mcp-server-middleware-v1.md §8 as exact bytes, their digests,
and the refusal results of §6 (those of vector 16, said by the guard). Deterministic.

    pip install "jcs==0.2.1" && python spec/test-vectors/18-mcp-server-middleware/_generate.py
"""
import hashlib
import json
from pathlib import Path

import jcs  # RFC 8785 reference implementation

HERE = Path(__file__).parent
SPEC = HERE.parent.parent
SCHEMA_SHA256 = hashlib.sha256(jcs.canonicalize(json.loads(
    (SPEC / "agent-policy-cedar-schema-v2.json").read_text(encoding="utf-8")))).hexdigest()
ENFORCE = {"mode": "enforce", "defaultEffect": "deny"}


def no_mandate(conditions: list) -> dict:
    return {"no-mandate": {
        "effect": "forbid", "principal": {"op": "All"},
        "action": {"op": "==", "entity": {"type": "Action", "id": "tool_call"}},
        "resource": {"op": "All"}, "conditions": conditions,
        "annotations": {"id": "no-mandate", "effect": "deny"}}}


def control_set(name: str, policies: dict, enforcement) -> bytes:
    doc = {"schemaVersion": "2", "id": name, "version": "1", "controls": []}
    if policies:
        doc["cedar"] = {"policies": {"staticPolicies": policies}, "schemaSha256": SCHEMA_SHA256}
    if enforcement:
        doc["enforcement"] = enforcement
    return jcs.canonicalize(doc)


FALLBACKS = {
    "deny": control_set("sigill-no-mandate", no_mandate([]), ENFORCE),
    "deny_consequential": control_set("sigill-no-mandate-consequential", no_mandate([
        {"kind": "when", "body": {".": {"left": {"Var": "context"}, "attr": "consequential"}}}]), ENFORCE),
    "observe": control_set("sigill-no-mandate-observe", {}, {"mode": "observe"}),
}


def main() -> None:
    expected = {"fallbackControlSets": {}, "refusals": []}
    for mode, content in FALLBACKS.items():
        (HERE / f"fallback-{mode}.json").write_bytes(content)
        doc = json.loads(content)
        expected["fallbackControlSets"][mode] = {
            "file": f"fallback-{mode}.json", "id": doc["id"], "version": doc["version"],
            "sha256": hashlib.sha256(content).hexdigest()}
    gateway = json.loads((HERE.parent / "16-mcp-gateway" / "expected.json").read_text(encoding="utf-8"))["refusals"]
    for case in gateway:  # §6: the result of Gateway v1 §7 with one word changed
        result = case["message"]["result"]
        text = result["content"][0]["text"]
        assert text.startswith("Sigill gateway refused this tool call (")
        expected["refusals"].append({"name": case["name"], "result": {
            **result, "content": [{"type": "text", "text": text.replace("Sigill gateway", "Sigill guard", 1)}]}})
    (HERE / "expected.json").write_text(json.dumps(expected, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
                                        newline="\n")


if __name__ == "__main__":
    main()
