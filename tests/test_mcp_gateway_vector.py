"""Vector 16 (spec/agent-mcp-gateway-v1.md): the digests the gateway hands the guard, checked with the SDK's own
canonicalizer. Checks that need the gateway itself are pending until it exists (phase 2)."""
from __future__ import annotations

import json

import pytest

from sigill_sdk._canonical import canonicalize, hash_bytes

from conftest import VECTORS_DIR

V16 = VECTORS_DIR / "16-mcp-gateway"
CASES = json.loads((V16 / "cases.json").read_text(encoding="utf-8"))
EXPECTED = json.loads((V16 / "expected.json").read_text(encoding="utf-8"))
PENDING = "pending phase 2: needs the gateway (spec/agent-mcp-gateway-v1.md)"


def _tools(server: str) -> list:
    return json.loads((V16 / "tools-list" / f"{server}.json").read_text(encoding="utf-8"))["tools"]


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
    member = "result" if "result" in msg else "error"
    canonical = canonicalize({member: msg[member]})
    assert canonical == want["canonical"].encode("utf-8")
    assert hash_bytes(canonical) == want["resultSha256"]


@pytest.mark.skip(reason=PENDING)
def test_tool_ids_dropped_entries_client_list_refusals_and_protocol_errors() -> None:
    """Tool ids (§4), strict parsing (§3.2), the client's tools/list (§4.4), pin formatting (§10.2), refusals (§7) and
    the gateway's own answers (§3.4) are checked against expected.json once the gateway is implemented."""
