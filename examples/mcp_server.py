"""An MCP server with the guard inside: an accounting firm's ledger offered to agents.

ACME AS keeps the books for two clients. The bakery has let agents post vouchers and send invoices; the plumber
has only let them read. One server process serves both. The three tools below contain no Sigill code: the
middleware seals and decides every call before its tool runs, under the control set of the client the call
concerns, and a refused call never reaches the tool (spec/agent-mcp-server-middleware-v1.md).

    pip install "sigill-sdk[mcp,policy]"          # Python 3.10+
    python examples/mcp_server.py                  # plays the story below against the server, in this process

Environment: as the other examples (see _shared.py).

To serve it for real, run the server over your transport (``server.run(transport="streamable-http")``), take
the caller from the authenticated request in ``who_is_calling`` — never from what the caller sends — and call
``await guard.close()`` when the server shuts down.
"""

from __future__ import annotations

import asyncio
import json
import sys

from _shared import client_from_env, report

from mcp import Client
from mcp.server.mcpserver import MCPServer
from sigill_sdk import AgentConfiguration, AgentDefinition, AgentPolicy, CedarEngine, SigillClient
from sigill_sdk.mcp_server import CachedResolver, RunContext, SigillMiddleware, ToolClass, definitions_of

WRITES = ("post_voucher", "send_invoice")
AGENT = AgentDefinition("urn:example:agent:bookkeeper", "1.0.0", AgentConfiguration(
    instruction_set=b"You keep the books for the clients of ACME AS.",
    tool_manifest=json.dumps({"tools": ["read_ledger", *WRITES]}).encode()))


def mandate(may_write: bool) -> bytes:
    """What a client has let agents do, as a control set. The host owns these: here they are built on the spot,
    a real platform stores the document each client approved. The control set's id is sealed and sent: it names
    the kind of mandate, never the client."""
    tool_call = {"op": "==", "entity": {"type": "Action", "id": "tool_call"}}
    policies = {"no-year-end": {  # nobody's mandate covers closing the year
        "effect": "forbid", "principal": {"op": "All"}, "action": tool_call,
        "resource": {"op": "==", "entity": {"type": "Tool", "id": "close_year"}}, "conditions": [],
        "annotations": {"id": "no-year-end", "effect": "deny"}}}
    if not may_write:
        policies["read-only"] = {
            "effect": "forbid", "principal": {"op": "All"}, "action": tool_call,
            "resource": {"op": "in", "entity": {"type": "ToolGroup", "id": "writes"}}, "conditions": [],
            "annotations": {"id": "read-only", "effect": "deny"}}
    tools = [{"uid": {"type": "Tool", "id": name}, "attrs": {"consequential": name in WRITES},
              "parents": [{"type": "ToolGroup", "id": "writes"}] if name in WRITES else []}
             for name in ("read_ledger", *WRITES)]
    return json.dumps({
        "schemaVersion": "2", "id": "mandate-full" if may_write else "mandate-read-only", "version": "1", "controls": [],
        "cedar": {"policies": {"staticPolicies": policies},
                  "schemaSha256": "69b76d3d758c0850b0a549c246f15e6d4602e3d349f2384e35bda13b1a389825",
                  "entities": [*tools, {"uid": {"type": "ToolGroup", "id": "writes"}, "attrs": {}, "parents": []},
                               {"uid": {"type": "Tool", "id": "close_year"}, "attrs": {"consequential": True},
                                "parents": []}]},
        "enforcement": {"mode": "enforce", "unknownTools": "deny"}}).encode()


MANDATES = {"bakery": mandate(may_write=True), "plumber": mandate(may_write=False)}


def who_is_calling(ctx: object) -> RunContext:
    """The host's own knowledge of the call. This example reads the client from the tool's arguments; a real
    platform takes the tenant, the user and the session from the authenticated request (``ctx.request``)."""
    client = str((ctx.params.get("arguments") or {}).get("client", ""))  # type: ignore[attr-defined]
    return RunContext(session=f"demo:{client}", agent=AGENT, tenant="acme", client=client, user="accountant-7",
                      activity="bookkeeping")


def control_set_for(ctx: RunContext):  # noqa: ANN201 — None: this client has given agents no mandate
    return AgentPolicy.control_set_from_document(MANDATES[ctx.client]) if ctx.client in MANDATES else None


def build(client: SigillClient, certificate_id: str, bundles: dict) -> tuple[MCPServer, SigillMiddleware]:
    """The server and its guard. ``bundles`` receives each session's finished run: a real platform stores it with
    its own records, which is also where a run is found again by client or voucher."""
    guard = SigillMiddleware(
        client, certificate_id=certificate_id, resolve_run_context=who_is_calling,
        control_sets=CachedResolver(control_set_for), on_missing="deny",
        classify_tool=lambda name: ToolClass("write" if name in WRITES else "read", name in WRITES),
        on_run_end=bundles.__setitem__,
        on_error=lambda stage, error: print(f"guard: {stage} failed ({type(error).__name__}: {error})", file=sys.stderr))
    server = MCPServer("acme-ledger", middleware=[guard])  # the guard last: nothing between it and the tools
    guard.definitions = definitions_of(server)

    # ── the tools: no Sigill code ──
    @server.tool()
    def read_ledger(client: str) -> str:
        """Read a client's ledger."""
        return f"{client}: 3 vouchers this month"

    @server.tool()
    def post_voucher(client: str, voucher: int, amount: str) -> str:
        """Post a voucher to a client's ledger."""
        return f"voucher {voucher} posted for {client}"

    @server.tool()
    def send_invoice(client: str, invoice: int, amount: str) -> str:
        """Send an invoice on a client's behalf."""
        return f"invoice {invoice} sent for {client}"

    return server, guard


async def story(client: SigillClient, certificate_id: str, say=print) -> dict:  # noqa: ANN001
    """Plays four calls against the server and returns the runs they produced, by session."""
    bundles: dict = {}
    server, guard = build(client, certificate_id, bundles)
    async with Client(server) as agent:
        for tool, arguments in (
                ("post_voucher", {"client": "bakery", "voucher": 4471, "amount": "1250.00"}),   # the bakery allows it
                ("read_ledger", {"client": "plumber"}),                                          # reading is fine
                ("send_invoice", {"client": "plumber", "invoice": 4471, "amount": "1250.00"}),  # the plumber does not
                ("read_ledger", {"client": "florist"})):                                         # no mandate at all
            result = await agent.call_tool(tool, arguments)
            say(f"{tool}({arguments['client']}): {'REFUSED' if result.is_error else 'ok'} — {result.content[0].text}")
    await guard.close()  # the server shuts down: every open run is ended (a quiet session ends by itself, completed)
    return bundles


if __name__ == "__main__":
    sigill, certificate = client_from_env()
    engine = CedarEngine()
    for bundle in asyncio.run(story(sigill, certificate)).values():
        print(f"control set: {bundle.control_artifact.envelope['controlSet']['id']}")
        report(sigill, bundle, engine)
