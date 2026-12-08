"""Vector 16 (spec/agent-mcp-gateway-v1.md): what the SDK can already check — strict parsing with the SDK's own
strict parser, tool-id reading with the spec's pattern, and the digests the gateway hands the guard with the SDK's
canonicalizer; and (phase 2) the gateway's own functions: tool ids, kept and dropped entries, the client's tools/list,
the pin output, argument and result bytes, refusals and the gateway's own answers. The end-to-end behaviour is in
test_mcp_gateway.py."""
from __future__ import annotations

import json
import re

import pytest
from conftest import VECTORS_DIR

from sigill_sdk import _mcp_gateway as gw
from sigill_sdk._agent_policy import _strict_json
from sigill_sdk._canonical import canonicalize, hash_bytes

V16 = VECTORS_DIR / "16-mcp-gateway"
CASES = json.loads((V16 / "cases.json").read_text(encoding="utf-8"))
EXPECTED = json.loads((V16 / "expected.json").read_text(encoding="utf-8"))
TOOL_ID = re.compile(r"mcp__([A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*)__([A-Za-z0-9_.-]{1,128})")


def _tools(server: str) -> list:
    return json.loads((V16 / "tools-list" / f"{server}.json").read_text(encoding="utf-8"))["tools"]


def _accepts(text: str) -> bool:
    try:
        _strict_json(text.encode("utf-8"))
        return True
    except ValueError:
        return False


@pytest.mark.parametrize("kind", ["accept", "reject"])
def test_strict_parsing_matches_the_sdk_strict_parser(kind: str) -> None:
    got = [c["name"] for c in CASES["strictJson"][kind] if _accepts(c["text"]) == (kind == "accept")]
    assert got == EXPECTED["strictJson"]["accepted" if kind == "accept" else "rejected"] \
        == [c["name"] for c in CASES["strictJson"][kind]]


def test_a_server_whose_list_is_not_strict_fails() -> None:
    for server in CASES["servers"]:
        text = (V16 / "tools-list" / f"{server}.json").read_text(encoding="utf-8")
        assert _accepts(text) == (server not in EXPECTED["failedServers"]), server


def test_tool_ids_are_read_as_whole_strings() -> None:
    for p in EXPECTED["toolIds"]["pairs"]:
        assert f"mcp__{p['server']}__{p['tool']}" == p["toolId"]
    for p in EXPECTED["toolIds"]["parse"]:
        m = TOOL_ID.fullmatch(p["toolId"])
        ok = m is not None and len(m.group(1)) <= 64
        assert ok != p.get("invalid", False), p["toolId"]
        if ok:
            assert (m.group(1), m.group(2)) == (p["server"], p["tool"])


@pytest.mark.parametrize("d", EXPECTED["definitions"], ids=lambda d: d["toolId"])
def test_definition_digest_is_sha256_of_jcs_of_the_entry_as_received(d: dict) -> None:
    canonical = canonicalize(_tools(d["server"])[d["index"]])
    assert canonical == d["canonical"].encode("utf-8")
    assert hash_bytes(canonical) == d["definitionSha256"]


def test_pin_output_digests_are_the_definition_digests() -> None:
    lines = (V16 / "pin-output.txt").read_bytes().decode("utf-8").split("\n")
    entities = [json.loads(line.strip().rstrip(",")) for line in lines[1:-2]]
    assert {e["uid"]["id"]: e["attrs"]["definitionSha256"] for e in entities} == \
        {d["toolId"]: d["definitionSha256"] for d in EXPECTED["definitions"]}


@pytest.mark.parametrize("case", CASES["arguments"], ids=lambda c: c["name"])
def test_argument_bytes_are_jcs_of_params_arguments(case: dict) -> None:
    want = next(a for a in EXPECTED["arguments"] if a["name"] == case["name"])
    canonical = canonicalize({} if case["text"] is None else json.loads(case["text"]))
    assert canonical == want["canonical"].encode("utf-8")
    assert hash_bytes(canonical) == want["argumentsSha256"]


@pytest.mark.parametrize("case", CASES["results"], ids=lambda c: c["name"])
def test_result_bytes_are_jcs_of_the_result_or_error_member(case: dict) -> None:
    want = next(r for r in EXPECTED["results"] if r["name"] == case["name"])
    msg = json.loads(case["text"])
    if want.get("invalid"):
        assert ("result" in msg) == ("error" in msg) or not isinstance(msg.get("result", msg.get("error")), dict)
        return
    member = "result" if "result" in msg else "error"
    canonical = canonicalize({member: msg[member]})
    assert canonical == want["canonical"].encode("utf-8")
    assert hash_bytes(canonical) == want["resultSha256"]


# ── Phase 2: the gateway's own functions ──────────────────────────────────────────────────────────────────────


def test_tool_ids_with_the_gateway_functions() -> None:
    for p in EXPECTED["toolIds"]["pairs"]:
        assert gw.tool_id(p["server"], p["tool"]) == p["toolId"]
    for p in EXPECTED["toolIds"]["parse"]:
        want = None if p.get("invalid") else (p["server"], p["tool"])
        assert gw.parse_tool_id(p["toolId"]) == want, p["toolId"]
    assert not any(gw.valid_server_name(s) for s in CASES["toolIds"]["invalidServers"])
    assert not any(gw.valid_tool_name(n) for n in CASES["toolIds"]["invalidTools"])


def _lists() -> tuple[list, list, list]:
    """(definitions, dropped, failed servers) as the gateway computes them from each server's tools/list."""
    definitions, dropped, failed = [], [], []
    for server in CASES["servers"]:
        try:
            kept, gone = gw.list_entries(_strict_json((V16 / "tools-list" / f"{server}.json").read_bytes()))
        except ValueError:
            failed.append(server)
            continue
        dropped += [{"server": server, "index": i, "reason": r} for i, r in gone]
        definitions += [{"server": server, "index": i, "toolId": gw.tool_id(server, e["name"]),
                         "canonical": canonicalize(e).decode("utf-8"), "definitionSha256": hash_bytes(canonicalize(e))}
                        for i, e in kept]
    return definitions, dropped, failed


def test_kept_and_dropped_entries_failed_lists_and_the_client_list() -> None:
    definitions, dropped, failed = _lists()
    assert (definitions, dropped, failed) == (EXPECTED["definitions"], EXPECTED["dropped"], EXPECTED["failedServers"])
    tools = [{**e, "name": gw.tool_id(s, e["name"])} for s in CASES["servers"] if s not in failed
             for _, e in gw.list_entries(json.loads((V16 / "tools-list" / f"{s}.json").read_bytes()))[0]]
    assert canonicalize({"tools": tools}) == EXPECTED["clientToolsListResult"].encode("utf-8")
    for case in CASES["invalidLists"]:
        with pytest.raises(ValueError):
            gw.list_entries(_strict_json(case["text"].encode("utf-8")))


def test_pin_output_is_exact() -> None:
    tools = [(d["toolId"], _tools(d["server"])[d["index"]]) for d in EXPECTED["definitions"]]
    assert gw.pin_output(tools) == (V16 / "pin-output.txt").read_bytes()
    assert gw.pin_output([]) == b"[\n\n]\n"


@pytest.mark.parametrize("case", CASES["arguments"], ids=lambda c: c["name"])
def test_argument_bytes_with_the_gateway_function(case: dict) -> None:
    want = next(a for a in EXPECTED["arguments"] if a["name"] == case["name"])
    params = {} if case["text"] is None else {"arguments": _strict_json(case["text"].encode("utf-8"))}
    assert gw.argument_bytes(params) == want["canonical"].encode("utf-8")


@pytest.mark.parametrize("case", CASES["results"], ids=lambda c: c["name"])
def test_result_bytes_with_the_gateway_function(case: dict) -> None:
    want = next(r for r in EXPECTED["results"] if r["name"] == case["name"])
    got = gw.result_bytes(_strict_json(case["text"].encode("utf-8")))
    assert got == (None if want.get("invalid") else want["canonical"].encode("utf-8"))


@pytest.mark.parametrize("case", CASES["refusals"], ids=lambda c: c["name"])
def test_refusals(case: dict) -> None:
    want = next(r for r in EXPECTED["refusals"] if r["name"] == case["name"])["message"]
    got = gw.refusal(case["id"], case["reason"], case.get("rules"), case["runHalted"])
    assert canonicalize(got) == canonicalize(want)


@pytest.mark.parametrize("case", CASES["gatewayAnswers"]["lines"], ids=lambda c: c["name"])
def test_gateway_answers(case: dict) -> None:
    """§3.2–§3.4 in the gateway's order: the line, then the answers that need no server, then the tools/call
    checks against the kept entries (every configured server running)."""
    want = next(a for a in EXPECTED["gatewayAnswers"] if a["name"] == case["name"])["message"]
    known = {d["toolId"]: d for d in EXPECTED["definitions"]}
    answer, msg = gw.read_client_line(case["line"].encode("utf-8"), CASES["gatewayAnswers"]["outstanding"])
    if msg is not None and "id" in msg:
        answer = gw.own_answer(msg, CASES["gatewayVersion"])
        if answer is None:
            assert msg["method"] == "tools/call", "tools/list without a cursor is answered under §4.4"
            answer, entry = gw.call_answer(msg, lambda s, t: known.get(gw.tool_id(s, t), "unknown"))
            assert answer is not None, "every tools/call line of the vector is answered by the gateway itself"
    assert (None if answer is None else canonicalize(answer)) == (None if want is None else canonicalize(want))
