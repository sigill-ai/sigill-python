"""Vector 16 (spec/agent-mcp-gateway-v1.md): what the SDK can already check — strict parsing with the SDK's own
strict parser, tool-id reading with the spec's pattern, and the digests the gateway hands the guard with the SDK's
canonicalizer. Checks that need the gateway itself are pending until it exists (phase 2)."""
from __future__ import annotations

import json
import re

import pytest

from sigill_sdk._agent_policy import _strict_json
from sigill_sdk._canonical import canonicalize, hash_bytes

from conftest import VECTORS_DIR

V16 = VECTORS_DIR / "16-mcp-gateway"
CASES = json.loads((V16 / "cases.json").read_text(encoding="utf-8"))
EXPECTED = json.loads((V16 / "expected.json").read_text(encoding="utf-8"))
PENDING = "pending phase 2: needs the gateway (spec/agent-mcp-gateway-v1.md)"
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


@pytest.mark.skip(reason=PENDING)
def test_dropped_entries_client_list_pin_format_refusals_and_gateway_answers() -> None:
    """The client's tools/list (§4.4), pin formatting (§10.2), refusals (§7) and the gateway's own answers (§3.4)
    are checked against expected.json once the gateway is implemented."""
