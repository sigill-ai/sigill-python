# Licensed to Sigill under the Apache License, Version 2.0.
# SPDX-License-Identifier: Apache-2.0
"""Guard and evidence inside an MCP server (``spec/agent-mcp-server-middleware-v1.md``).

One middleware wraps every ``tools/call`` of a server built with the official MCP Python SDK (``mcp`` 2.x): the
call is sealed and decided by the SDK's guard before the tool's handler runs, a refused call never reaches the
handler, and the result is sealed after it. The tools themselves contain no Sigill code.

    from mcp.server.mcpserver import MCPServer
    from sigill_sdk.mcp_server import RunContext, SigillMiddleware, definitions_of

    guard = SigillMiddleware(client, certificate_id=..., resolve_run_context=who_is_calling, control_sets=mandates)
    server = MCPServer("ledger", middleware=[guard])
    guard.definitions = definitions_of(server)

Needs the ``mcp`` and ``policy`` extras (``pip install "sigill-sdk[mcp,policy]"``); ``mcp`` 2.x needs Python 3.10+.
Only digests and step metadata leave the process: tool names, times, decisions, rule ids."""

from __future__ import annotations

import hashlib
import inspect
import threading
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Mapping, Optional

from sigill_sdk._agent_guard import Enforcement, PolicyDenied, RunHalted, StartRefused
from sigill_sdk._agent_policy import POLICY_CONTROL_SET_CONTENT_TYPE, _cedar_schema_v2_sha256
from sigill_sdk._agent_run import AgentRun, ToolCall
from sigill_sdk._agent_types import AgentControlSet, AgentDefinition, AgentTimestampPolicy
from sigill_sdk._canonical import canonicalize
from sigill_sdk._mcp_gateway import refusal_result

__all__ = ["CachedResolver", "FALLBACK_CONTROL_SETS", "RunContext", "SigillMiddleware", "ToolClass", "definitions_of",
           "pin_entities"]


@dataclass(frozen=True)
class RunContext:
    """Who a ``tools/call`` is for, as the host knows it (§3). Only ``agent`` and ``activity`` are sealed. The other
    identifiers choose the session's run and its control set and never leave the process: pass opaque ids."""

    session: str
    """The agent session this call belongs to: one run per session. Any stable, opaque key of the host's."""
    agent: AgentDefinition
    tenant: Optional[str] = None
    client: Optional[str] = None
    user: Optional[str] = None
    activity: str = "mcp-session"
    authority: Optional[bytes] = None
    """What the agent acts under, e.g. the access token's claims: sealed as a digest only (role ``authority``)."""
    authority_content_type: str = "application/json"


@dataclass(frozen=True)
class ToolClass:
    """How the host classifies a tool. A tool the host does not classify is consequential."""

    operation: Optional[str] = None
    consequential: bool = True


def _policy(policies: dict, enforcement: Optional[dict], name: str) -> AgentControlSet:
    doc: dict = {"schemaVersion": "2", "id": name, "version": "1", "controls": []}
    if policies:
        doc["cedar"] = {"policies": {"staticPolicies": policies}, "schemaSha256": _cedar_schema_v2_sha256()}
    if enforcement:
        doc["enforcement"] = enforcement
    return AgentControlSet(name, "1", canonicalize(doc), POLICY_CONTROL_SET_CONTENT_TYPE)


def _no_mandate(conditions: list) -> dict:
    return {"no-mandate": {"effect": "forbid", "principal": {"op": "All"},
                           "action": {"op": "==", "entity": {"type": "Action", "id": "tool_call"}},
                           "resource": {"op": "All"}, "conditions": conditions,
                           "annotations": {"id": "no-mandate", "effect": "deny"}}}


_ENFORCE = {"mode": "enforce", "defaultEffect": "deny"}
FALLBACK_CONTROL_SETS: Mapping[str, AgentControlSet] = {
    "deny": _policy(_no_mandate([]), _ENFORCE, "sigill-no-mandate"),
    "deny_consequential": _policy(_no_mandate([{"kind": "when", "body": {
        ".": {"left": {"Var": "context"}, "attr": "consequential"}}}]), _ENFORCE, "sigill-no-mandate-consequential"),
    "observe": _policy({}, None, "sigill-no-mandate-observe"),
}
"""The control set a run starts with when the resolver has none (§8): fixed documents, the same bytes in every SDK.
``deny`` refuses every tool call with rule ``no-mandate``, ``deny_consequential`` only consequential ones, ``observe``
none. Each is sealed like any control set, so the run states that no mandate applied."""


class CachedResolver:
    """A resolver in front of another: one answer per (tenant, client, agent, user) for ``ttl`` seconds, "none"
    included. A run keeps the control set it started with; a changed mandate applies to the next run."""

    def __init__(self, inner: Any, *, ttl: float = 300.0, max_entries: int = 10_000,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._inner, self._ttl, self._max, self._clock = inner, ttl, max_entries, clock
        self._entries: dict = {}
        self._lock = threading.Lock()

    async def resolve(self, ctx: RunContext) -> Optional[AgentControlSet]:
        key, now = (ctx.tenant, ctx.client, ctx.agent.agent_id, ctx.user), self._clock()
        with self._lock:
            hit = self._entries.get(key)
            if hit is not None and now - hit[0] < self._ttl:
                return hit[1]
        value = await _maybe(_resolver(self._inner)(ctx))
        with self._lock:
            if len(self._entries) >= self._max:
                self._entries.pop(next(iter(self._entries)))  # the oldest entry
            self._entries.pop(key, None)
            self._entries[key] = (now, value)
        return value


def _resolver(control_sets: Any) -> Callable[[RunContext], Any]:
    return control_sets.resolve if hasattr(control_sets, "resolve") else control_sets


async def _maybe(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


async def _in_thread(fn: Callable[[], Any]) -> Any:
    """The recorder is synchronous (it seals over the network): never on the event loop."""
    try:
        import anyio.to_thread
    except ImportError:  # pragma: no cover - mcp brings anyio
        import asyncio
        return await asyncio.get_running_loop().run_in_executor(None, fn)
    return await anyio.to_thread.run_sync(fn)


def _jsonable(value: Any) -> Any:
    """A handler's result or error as the JSON the transport writes."""
    dump = getattr(value, "model_dump", None)
    return dump(mode="json", by_alias=True, exclude_none=True) if callable(dump) else value


def _refuse(reason: str, rules: Any = (), run_halted: bool = False) -> Any:
    """The refusal of Gateway v1 §7, said by the guard. With the MCP SDK present it is that library's own result
    type, so that whatever else the negotiated protocol version requires of a tool result is there."""
    result = refusal_result(reason, rules, run_halted, who="guard")
    try:
        from mcp.types import CallToolResult
    except ImportError:
        return result
    return CallToolResult.model_validate(result)


def definitions_of(server: Any) -> Callable[[], Awaitable[Mapping[str, Any]]]:
    """The tool definitions of an ``MCPServer``: each tool's ``tools/list`` entry by name, as §5 pins it."""
    async def definitions() -> Mapping[str, Any]:
        return {t.name: _jsonable(t) for t in await server.list_tools()}
    return definitions


def pin_entities(definitions: Mapping[str, Any], consequential: Callable[[str], bool] = lambda name: True) -> list:
    """The ``Tool`` entities for ``cedar.entities`` of a control set, with each tool's ``definitionSha256``."""
    return [{"uid": {"type": "Tool", "id": name},
             "attrs": {"consequential": bool(consequential(name)),
                       "definitionSha256": hashlib.sha256(canonicalize(dict(entry))).hexdigest()},
             "parents": []} for name, entry in sorted(definitions.items())]


class _Session:
    def __init__(self, now: float) -> None:
        self.lock = threading.Lock()
        self.run: Optional[AgentRun] = None
        self.last = now
        self.active = 0  # calls in flight: a session whose tool is still running is not idle


class SigillMiddleware:
    """An ``mcp.server.context.ServerMiddleware``: ``(ctx, call_next) -> result`` (§2).

    :param client: the Sigill client the runs are sealed with.
    :param certificate_id: the seal certificate of every run.
    :param resolve_run_context: ``(ctx) -> RunContext`` for a ``tools/call``, sync or async. It fails closed: an
        exception, or anything but a ``RunContext``, refuses the call.
    :param control_sets: ``(RunContext) -> AgentControlSet | None``, or an object with such a ``resolve`` method,
        sync or async (§8). Asked once per run. Wrap it in :class:`CachedResolver` when it is not cheap.
    :param on_missing: what a run starts with when the resolver has none: ``deny`` (default),
        ``deny_consequential`` or ``observe`` (:data:`FALLBACK_CONTROL_SETS`).
    :param classify_tool: ``(name) -> ToolClass``. Default: every tool is consequential.
    :param definitions: ``() -> {tool name: tools/list entry}``, sync or async (:func:`definitions_of`). Without
        it no definition is sealed, and a tool whose definition the control set pins is refused (``tool_changed``).
    :param engine: the Cedar core. Default: :class:`sigill_sdk.CedarEngine` (the ``policy`` extra).
    :param idle_seconds: a session without a tool call for this long is ended (``completed``).
    :param retain_payloads: keep argument and result bytes in memory so the bundle handed to ``on_run_end`` holds
        them (they never leave the process; store them with your own records to show them to an auditor later).
    :param on_run_end: ``(session, bundle)`` when a session's run ends.
    :param on_error: ``(stage, exception)`` for every failure the guard answers with ``unavailable`` — the caller
        is told nothing more. ``stage``: context, control_set, start, tool_call, tool_result or run_end."""

    def __init__(self, client: Any, *, certificate_id: str, resolve_run_context: Callable[[Any], Any],
                 control_sets: Any, on_missing: str = "deny", classify_tool: Optional[Callable[[str], ToolClass]] = None,
                 definitions: Optional[Callable[[], Any]] = None, engine: Any = None, idle_seconds: float = 1800.0,
                 timestamp_policy: Optional[AgentTimestampPolicy] = None, qualified: bool = False,
                 deliver_run: bool = False, disclose_policy: bool = False,
                 retain_payloads: bool = False, on_run_end: Optional[Callable[[str, Any], None]] = None,
                 on_error: Optional[Callable[[str, BaseException], None]] = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if on_missing not in FALLBACK_CONTROL_SETS:
            raise ValueError(f"on_missing must be one of {sorted(FALLBACK_CONTROL_SETS)}")
        if engine is None:
            from sigill_sdk._policy_engine import CedarEngine
            engine = CedarEngine()
        self._client, self._certificate_id, self._resolve, self._control_sets = client, certificate_id, \
            resolve_run_context, control_sets
        self._on_missing, self._classify, self.definitions, self._engine = on_missing, classify_tool, definitions, engine
        self._idle, self._clock, self._on_run_end, self._on_error = idle_seconds, clock, on_run_end, on_error
        self._start_options = {"timestamp_policy": timestamp_policy, "qualified": qualified, "deliver_run": deliver_run,
                               "disclose_policy": disclose_policy, "retain_payloads": retain_payloads}
        self._sessions: dict[str, _Session] = {}
        self._lock = threading.Lock()

    def _failed(self, stage: str, error: BaseException) -> Any:
        """Fail closed, and tell the host why: the caller only learns ``unavailable``."""
        if self._on_error is not None:
            try:
                self._on_error(stage, error)
            except Exception:  # noqa: BLE001 — the host's callback never breaks the server
                pass
        return _refuse("unavailable")

    # ── the middleware ──────────────────────────────────────────────────────

    async def __call__(self, ctx: Any, call_next: Callable[[Any], Awaitable[Any]]) -> Any:
        params = getattr(ctx, "params", None)
        if getattr(ctx, "method", None) != "tools/call" or getattr(ctx, "request_id", None) is None \
                or not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return await call_next(ctx)  # not a tool call, or one the server itself will reject as malformed
        name = params["name"]
        try:
            arguments = params.get("arguments")
            arguments = canonicalize({} if arguments is None else arguments)  # the bytes of Gateway v1 §6.2
            run_ctx = await _maybe(self._resolve(ctx))
            if not isinstance(run_ctx, RunContext) or not isinstance(run_ctx.session, str) or not run_ctx.session:
                raise TypeError("resolve_run_context must return a RunContext with a session")
            cls = self._classify(name) if self._classify else ToolClass()
            entry = (await _maybe(self.definitions())).get(name) if self.definitions else None
        except Exception as e:  # noqa: BLE001 — who is calling, or what is called, is not known: fail closed (§5 step 1)
            return self._failed("context", e)

        await self._sweep()
        session = self._session(run_ctx.session)
        try:
            return await self._call(ctx, call_next, session, run_ctx, name, arguments, cls, entry)
        finally:
            self._done(session)

    async def _call(self, ctx: Any, call_next: Callable[[Any], Awaitable[Any]], session: "_Session",
                    run_ctx: RunContext, name: str, arguments: bytes, cls: ToolClass, entry: Any) -> Any:
        control_set = None
        if session.run is None:
            try:
                control_set = await _maybe(_resolver(self._control_sets)(run_ctx)) or FALLBACK_CONTROL_SETS[self._on_missing]
            except Exception as e:  # noqa: BLE001 — the mandate is not known: no run, and the tool does not run
                return self._failed("control_set", e)
        decided = await _in_thread(lambda: self._decide(session, run_ctx, control_set, name, arguments, cls, entry))
        if not isinstance(decided, ToolCall):
            return decided
        try:
            result = await call_next(ctx)
        except Exception as error:  # an MCP error is the call's result (Gateway v1 §6.3); anything else seals none
            data = getattr(error, "error", None)
            if data is not None:
                refused = await _in_thread(lambda: self._seal(session, decided, canonicalize({"error": _jsonable(data)})))
                if refused is not None:
                    return refused
            raise
        refused = await _in_thread(lambda: self._seal(session, decided, canonicalize({"result": _jsonable(result)})))
        return result if refused is None else refused

    async def end_session(self, session: str, disposition: str = "completed") -> Any:
        """Ends the session's run and returns its bundle (None without a run). The next call starts a new run."""
        with self._lock:
            state = self._sessions.pop(session, None)
        return await _in_thread(lambda: self._finish(session, state, disposition)) if state else None

    async def close(self) -> None:
        """Ends every open run as ``aborted``: call it when the server shuts down."""
        with self._lock:
            sessions, self._sessions = self._sessions, {}
        for key, state in sessions.items():
            await _in_thread(lambda k=key, s=state: self._finish(k, s, "aborted"))

    # ── per session ─────────────────────────────────────────────────────────

    def _session(self, key: str) -> _Session:
        with self._lock:
            state = self._sessions.get(key)
            if state is None:
                state = self._sessions[key] = _Session(self._clock())
            state.last = self._clock()
            state.active += 1
            return state

    def _done(self, state: _Session) -> None:
        with self._lock:
            state.active -= 1
            state.last = self._clock()

    async def _sweep(self) -> None:
        now = self._clock()
        with self._lock:
            idle = [k for k, s in self._sessions.items() if not s.active and now - s.last >= self._idle]
            ended = [(k, self._sessions.pop(k)) for k in idle]
        for key, state in ended:
            await _in_thread(lambda k=key, s=state: self._finish(k, s, "completed"))

    def _finish(self, key: str, state: _Session, disposition: str) -> Any:
        with state.lock:
            run = state.run
            if run is None:
                return None
            try:
                bundle = run.finish(disposition)  # a halted run is closed already: this only completes its delivery
            except Exception as e:  # noqa: BLE001 — a run that cannot be closed stays open; its evidence is what was sealed
                self._failed("run_end", e)
                bundle = run.to_bundle()
        if self._on_run_end is not None:
            try:
                self._on_run_end(key, bundle)
            except Exception:  # noqa: BLE001 — the host's callback never breaks the server
                pass
        return bundle

    def _decide(self, state: _Session, ctx: RunContext, control_set: Optional[AgentControlSet], name: str,
                arguments: bytes, cls: ToolClass, entry: Any) -> Any:
        """§5 steps 2–4 under the session's lock: the sealed call when it is allowed, else the refusal."""
        with state.lock:
            if state.run is None:
                if control_set is None:  # another call of this session started, and lost, the run meanwhile
                    return _refuse("unavailable")
                try:
                    state.run = AgentRun.start(
                        self._client, ctx.agent, certificate_id=self._certificate_id, activity=ctx.activity,
                        control_set=control_set, authority=ctx.authority,
                        authority_content_type=ctx.authority_content_type, enforcement=Enforcement(self._engine),
                        **{k: v for k, v in self._start_options.items() if v is not None})
                except StartRefused as refused:
                    state.run = refused.run
                    records = [a.envelope["step"] for a in refused.run.artifacts if a.step_type == "authorization"]
                    return _refuse(refused.reason, records[-1].get("rules", []) if records else [], True)
                except Exception as e:  # noqa: BLE001 — nothing to continue: the next call starts again
                    return self._failed("start", e)
            run = state.run
            if run.is_broken:
                return _refuse("unavailable")
            if run.halted or run.is_finished:
                return _refuse("halted", run_halted=True)
            pinned = entry is not None and run.schema_version == "4"  # a tool-definition object needs a v4 run
            try:
                return run.begin_tool_call(name, arguments, operation=cls.operation, consequential=cls.consequential,
                                           definition=canonicalize(dict(entry)) if pinned else None)
            except PolicyDenied as denied:
                return _refuse(denied.reason, denied.rules, denied.halted)
            except RunHalted:
                return _refuse("halted", run_halted=True)
            except Exception as e:  # noqa: BLE001 — not sealed, so not run; a sealing failure also stops the chain (§7.2)
                return self._failed("tool_call", e)

    def _seal(self, state: _Session, call: ToolCall, result: bytes) -> Any:
        """§5 step 6: None when the result is sealed, else the refusal that replaces it."""
        with state.lock:
            try:
                call.complete(result)
            except RunHalted:
                return _refuse("halted", run_halted=True)
            except Exception as e:  # noqa: BLE001 — a result that cannot be sealed is not relayed
                return self._failed("tool_result", e)
        return None

