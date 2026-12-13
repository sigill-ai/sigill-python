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

import copy
import dataclasses
import hashlib
import inspect
import json
import math
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Mapping, Optional

import anyio
import anyio.to_thread

from sigill_sdk._agent_guard import Enforcement, PolicyDenied, RunHalted, StartRefused
from sigill_sdk._agent_policy import POLICY_CONTROL_SET_CONTENT_TYPE, _cedar_schema_v2_sha256, _parse
from sigill_sdk._agent_run import AgentRun, ToolCall
from sigill_sdk._agent_types import AgentControlSet, AgentDefinition, AgentTimestampPolicy
from sigill_sdk._canonical import canonicalize
from sigill_sdk._mcp_gateway import _TOOL, REFUSAL_META, refusal_result

try:  # the protocol's own error: a handler that raises it has answered the call (§5 step 6)
    from mcp import MCPError as _McpError
except ImportError:  # without the MCP SDK no exception is one
    _McpError = None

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
    "observe": _policy({}, {"mode": "observe"}, "sigill-no-mandate-observe"),
}
"""The control set a run starts with when the resolver has none (§8): fixed documents, the same bytes in every SDK.
``deny`` refuses every tool call with rule ``no-mandate``, ``deny_consequential`` only consequential ones, ``observe``
none. Each is sealed like any control set, so the run states that no mandate applied."""


class CachedResolver:
    """A resolver in front of another: one answer per (tenant, client, agent id, user) for ``ttl`` seconds, "none"
    included. A run keeps the control set it started with; a changed mandate applies to the next run. Do not cache
    a resolver that reads anything else of the run context (the agent's version, ``authority``, ``activity``)."""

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


def _says_what_the_guard_does(control_set: Any) -> bool:
    """§8: a Control Set v2 that states its enforcement. Without the member the guard only observes — the host
    says so (``"mode": "observe"``) or it is an omission, and an omission does not start a run."""
    if not isinstance(control_set, AgentControlSet) or control_set.content_type != POLICY_CONTROL_SET_CONTENT_TYPE:
        return False
    doc = _parse(control_set.content)
    return doc is not None and doc.get("schemaVersion") == "2" and isinstance(doc.get("enforcement"), dict)


def _resolver(control_sets: Any) -> Callable[[RunContext], Any]:
    return control_sets.resolve if hasattr(control_sets, "resolve") else control_sets


async def _maybe(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


async def _in_thread(fn: Callable[[], Any]) -> Any:
    """The recorder is synchronous (it seals over the network): never on the event loop. Not interrupted by a
    cancelled request: a seal that was started is finished."""
    return await anyio.to_thread.run_sync(fn)


_MAX_SAFE_INTEGER = 2**53 - 1


def _bytes(value: Any) -> bytes:
    """The JCS bytes of a value (§4). A number that is an integer beyond ±(2^53 − 1), however it was written, or
    that is not finite, has none: the rule of Control Set v2 §2, so that every SDK seals the same bytes or none."""
    data = canonicalize(value)  # first: it refuses what is not a finite tree of JSON values, a container in itself included
    stack = [value]
    while stack:
        x = stack.pop()
        if x is None or isinstance(x, (bool, str)):
            continue
        if isinstance(x, int):
            ok = abs(x) <= _MAX_SAFE_INTEGER
        elif isinstance(x, float):
            ok = math.isfinite(x) and not (x.is_integer() and abs(x) > _MAX_SAFE_INTEGER)
        elif isinstance(x, (list, tuple)):
            ok = True
            stack.extend(x)
        elif isinstance(x, Mapping):
            ok = all(isinstance(k, str) for k in x)
            stack.extend(x.values())
        else:
            ok = False
        if not ok:
            raise ValueError("a value without canonical bytes: a number beyond ±(2^53 − 1) or not finite, "
                             "or something that is not JSON")
    return data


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
    """The tool definitions of an ``MCPServer``: each tool's ``tools/list`` entry by name, as §4 pins it."""
    async def definitions() -> Mapping[str, Any]:
        return {t.name: _jsonable(t) for t in await server.list_tools()}
    return definitions


def pin_entities(definitions: Mapping[str, Any], consequential: Callable[[str], bool] = lambda name: True) -> list:
    """The ``Tool`` entities for ``cedar.entities`` of a control set, with each tool's ``definitionSha256``."""
    return [{"uid": {"type": "Tool", "id": name},
             "attrs": {"consequential": bool(consequential(name)),
                       "definitionSha256": hashlib.sha256(_bytes(dict(entry))).hexdigest()},
             "parents": []} for name, entry in sorted(definitions.items())]


class _Session:
    def __init__(self, owner: tuple, now: float) -> None:
        self.owner = owner  # (tenant, client, agent id, user) of the call that opened it: the run is theirs alone
        self.lock = anyio.Lock()  # taken on the event loop, so only the holder occupies a worker thread
        # The recorder's work runs on a worker thread, which a cancelled request leaves behind still working: this
        # lock, not the one above, is what keeps two of them off the same run.
        self.working = threading.Lock()
        self.done = False  # its run was ended and handed to the host
        self.bundle: Any = None
        self.run: Optional[AgentRun] = None
        self.last = now
        self.active = 0  # calls in flight: a session whose tool is still running is not idle
        self.ended = False  # taken out of the table (ended, idle or shut down): nothing more starts on it


class SigillMiddleware:
    """An ``mcp.server.context.ServerMiddleware``: ``(ctx, call_next) -> result`` (§2). List it last in the
    server's middleware, so that nothing changes a call between its decision and its tool.

    :param client: the Sigill client the runs are sealed with.
    :param certificate_id: the seal certificate of every run.
    :param resolve_run_context: ``(ctx) -> RunContext`` for a ``tools/call``, sync or async. It fails closed: an
        exception, or anything but a ``RunContext``, refuses the call.
    :param control_sets: ``(RunContext) -> AgentControlSet | None``, or an object with such a ``resolve`` method,
        sync or async (§8): a Control Set v2 (``AgentPolicy.control_set_from_document``), or None when the host has
        none. Anything else refuses the call. Asked once per run; wrap it in :class:`CachedResolver` when it is
        not cheap.
    :param on_missing: what a run starts with when the resolver has none: ``deny`` (default),
        ``deny_consequential`` or ``observe`` (:data:`FALLBACK_CONTROL_SETS`).
    :param classify_tool: ``(name) -> ToolClass``. Default: every tool is consequential.
    :param definitions: ``() -> {tool name: tools/list entry}``, sync or async: what the server lists now
        (:func:`definitions_of`). Without it no definition is sealed, and a tool whose definition the control set
        pins is refused (``tool_changed``).
    :param engine: the Cedar core. Default: :class:`sigill_sdk.CedarEngine` (the ``policy`` extra).
    :param idle_seconds: a session without a tool call for this long is ended (``completed``).
    :param retain_payloads: keep argument and result bytes in memory so the bundle handed to ``on_run_end`` holds
        them (they never leave the process; store them with your own records to show them to an auditor later).
    :param on_run_end: ``(session, bundle)`` when a session's run ends.
    :param on_error: ``(stage, exception)`` for every failure the guard answers with ``unavailable`` — the caller
        is told nothing more. ``stage``: context, control_set, start, tool_call, tool, tool_result or run_end. The
        exception can quote the call (a number that has no canonical form): keep it in your own logs."""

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
        self._ending: list = []  # sessions taken out of the table whose run is not ended yet
        self._sweeper: Optional[threading.Thread] = None  # ends the runs of idle sessions, off every request's path
        self._closed = False
        self._lock = threading.Lock()

    def _notify(self, stage: str, error: BaseException) -> None:
        if self._on_error is not None:
            try:
                self._on_error(stage, error)
            except Exception:  # noqa: BLE001 — the host's callback never breaks the server
                pass

    def _failed(self, stage: str, error: BaseException) -> Any:
        """Fail closed, and tell the host why: the caller only learns ``unavailable``."""
        self._notify(stage, error)
        return _refuse("unavailable")

    # ── the middleware ──────────────────────────────────────────────────────

    async def __call__(self, ctx: Any, call_next: Callable[[Any], Awaitable[Any]]) -> Any:
        if getattr(ctx, "method", None) != "tools/call":
            return await call_next(ctx)
        if getattr(ctx, "request_id", None) is None:
            return None  # a tools/call is a request: sent as a notification it is dropped, and nothing runs (§5)
        params = getattr(ctx, "params", None)
        try:
            if not isinstance(params, Mapping) or not isinstance(params.get("name"), str) \
                    or not re.fullmatch(_TOOL, params["name"]):
                raise ValueError("tools/call without a tool name of 1-128 characters A-Z a-z 0-9 _ . -")
            name, arguments = params["name"], params.get("arguments")
            if arguments is not None and not isinstance(arguments, Mapping):
                raise ValueError("tools/call arguments must be an object")
            arguments = _bytes({} if arguments is None else dict(arguments))  # the bytes of Gateway v1 §6.2
            run_ctx = await _maybe(self._resolve(ctx))
            if not isinstance(run_ctx, RunContext) or not isinstance(run_ctx.session, str) or not run_ctx.session \
                    or not isinstance(run_ctx.agent, AgentDefinition):
                raise TypeError("resolve_run_context must return a RunContext with a session and an agent")
            cls = self._classify(name) if self._classify else ToolClass()
            if not isinstance(cls, ToolClass) or not isinstance(cls.consequential, bool) \
                    or not (cls.operation is None or isinstance(cls.operation, str)):
                raise TypeError("classify_tool must return a ToolClass(operation: str | None, consequential: bool)")
            entry = (await _maybe(self.definitions())).get(name) if self.definitions else None
            definition = None if entry is None else _bytes(dict(entry))  # the bytes of Gateway v1 §5.1
            # The tool runs with the value of the sealed bytes, not with another reading of the request (§5 step 5).
            forwarded = {**params, "arguments": json.loads(arguments)}
            if dataclasses.is_dataclass(ctx):
                ctx = dataclasses.replace(ctx, params=forwarded)
            else:
                ctx = copy.copy(ctx)
                ctx.params = forwarded
        except Exception as e:  # noqa: BLE001 — who is calling, or what is called, is not known: fail closed (§5 step 1)
            return self._failed("context", e)

        self._sweep()
        session = self._enter(run_ctx)
        if session is None:
            return _refuse("unavailable")  # the guard is shut down
        if not isinstance(session, _Session):
            return self._failed("context", session)
        try:
            return await self._call(ctx, call_next, session, run_ctx, name, arguments, cls, definition)
        finally:
            with self._lock:
                session.active -= 1
                session.last = self._clock()

    async def _call(self, ctx: Any, call_next: Callable[[Any], Awaitable[Any]], session: _Session,
                    run_ctx: RunContext, name: str, arguments: bytes, cls: ToolClass, definition: Optional[bytes]) -> Any:
        async with session.lock:  # §5 steps 2–4: one call of the session at a time finds or starts the run and decides
            control_set = None
            if session.run is None and not session.ended:
                try:
                    control_set = await _maybe(_resolver(self._control_sets)(run_ctx))  # once per run (§8)
                    if control_set is None:
                        control_set = FALLBACK_CONTROL_SETS[self._on_missing]
                    elif not _says_what_the_guard_does(control_set):
                        # Any other document starts a run that nothing guards.
                        raise TypeError("control_sets must return a Control Set v2 with its `enforcement` member "
                                        "(AgentPolicy.control_set_from_document), or None")
                except Exception as e:  # noqa: BLE001 — the mandate is not known: no run, and the tool does not run
                    return self._failed("control_set", e)
            decided = await _in_thread(
                lambda: self._decide(session, run_ctx, control_set, name, arguments, cls, definition))
        if not isinstance(decided, ToolCall):
            return decided
        run = session.run
        if session.ended or run is None or run.is_broken:  # what happened while this call waited for the loop
            return _refuse("unavailable")
        if run.halted:
            return _refuse("halted", run_halted=True)
        try:
            result = await call_next(ctx)
        except Exception as error:  # noqa: BLE001
            if _McpError is None or not isinstance(error, _McpError):
                return self._failed("tool", error)  # no answer of the tool's to seal, so none is relayed
            answer = {"code": error.error.code, "message": error.error.message}  # the tool's own answer (§4)
            async with session.lock:
                refused = await _in_thread(lambda: self._seal(session, decided, "error", answer))
            if refused is not None:
                return refused
            raise
        async with session.lock:
            refused = await _in_thread(lambda: self._seal(session, decided, "result", result))
        return result if refused is None else refused

    async def end_session(self, session: str, disposition: str = "completed") -> Any:
        """Ends the session's run and returns its bundle (None without a run). The next call starts a new run. A
        call of the session that is still in flight is refused, or gets no result (§7.3): end a session when it
        is quiet."""
        with self._lock:
            state = self._sessions.pop(session, None)
            item = self._retire(session, state, disposition) if state is not None else None
        return await self._end(item) if item else None

    async def close(self) -> None:
        """Ends every open run as ``aborted``: call it when the server shuts down. Every later call is refused."""
        with self._lock:
            self._closed = True
            for key, state in self._sessions.items():
                self._retire(key, state, "aborted")
            self._sessions = {}
            ending = list(self._ending)
        for item in ending:
            await self._end(item)

    # ── per session ─────────────────────────────────────────────────────────

    def _enter(self, ctx: RunContext) -> Any:
        """The session's state; None when the guard is shut down; the error when the session is someone else's."""
        owner = (ctx.tenant, ctx.client, ctx.agent.agent_id, ctx.user)
        with self._lock:
            if self._closed:
                return None
            state = self._sessions.get(ctx.session)
            if state is None:
                state = self._sessions[ctx.session] = _Session(owner, self._clock())
            elif state.owner != owner:  # a run is under one mandate: never another tenant's, client's or user's calls
                return ValueError("the session was opened for another tenant, client, agent or user")
            state.last = self._clock()
            state.active += 1
            return state

    def _retire(self, key: str, state: _Session, disposition: str) -> tuple:
        """Under the guard's lock: the session is out of the table, and stays listed until its run is ended."""
        state.ended = True
        item = (key, state, disposition)
        self._ending.append(item)
        return item

    def _sweep(self) -> None:
        """Takes idle sessions out of the table. Their runs are ended on a thread of the guard's own: no request
        waits for another session's ``run_end``, and none can cancel it."""
        now = self._clock()
        with self._lock:
            for key in [k for k, s in self._sessions.items() if not s.active and now - s.last >= self._idle]:
                self._retire(key, self._sessions.pop(key), "completed")
            if self._ending and self._sweeper is None:
                sweeper = threading.Thread(target=self._drain, name="sigill-mcp-idle", daemon=True)
                try:
                    sweeper.start()
                except RuntimeError:  # no thread to be had: the runs stay listed for the next call, or close()
                    return
                self._sweeper = sweeper

    def _drain(self) -> None:
        me = threading.current_thread()
        try:
            while True:
                with self._lock:
                    if not self._ending:
                        # In the same grip of the lock as seeing the list empty: a session retired after this
                        # finds no sweeper and starts one, never a sweeper that is about to leave.
                        self._sweeper = None
                        return
                    item = self._ending[0]
                self._finish_item(item)
        finally:  # however it ends — a host hook can raise anything — the next sweep starts a new one
            with self._lock:
                if self._sweeper is me:
                    self._sweeper = None

    def _finish_item(self, item: tuple) -> Any:
        bundle = self._finish(*item)
        with self._lock:
            if item in self._ending:
                self._ending.remove(item)
        return bundle

    async def _end(self, item: tuple) -> Any:
        # Not under the session's loop lock: a call that still waits for its mandate holds it, and ending — a
        # shutdown above all — does not wait for a host's resolver. The recorder's own lock is enough.
        with anyio.CancelScope(shield=True):
            return await _in_thread(lambda: self._finish_item(item))

    def _finish(self, key: str, state: _Session, disposition: str) -> Any:
        with state.working:
            if state.done:
                return state.bundle
            state.done = True
            run = state.run
            if run is None:
                return None
            try:
                bundle = run.finish(disposition)  # a halted run is closed already: this only completes its delivery
            except Exception as e:  # noqa: BLE001 — a run that cannot be closed stays open; its evidence is what was sealed
                self._notify("run_end", e)
                bundle = run.to_bundle()
            state.bundle = bundle
            # Still under the lock: whoever else ends this session (a shutdown, while the sweeper is here) waits
            # until the host has the bundle.
            if self._on_run_end is not None:
                try:
                    self._on_run_end(key, bundle)
                except Exception:  # noqa: BLE001 — the host's callback never breaks the server
                    pass
        return bundle

    def _decide(self, state: _Session, ctx: RunContext, control_set: Optional[AgentControlSet], name: str,
                arguments: bytes, cls: ToolClass, definition: Optional[bytes]) -> Any:
        """§5 steps 2–4 under the session's lock: the sealed call when it is allowed, else the refusal."""
        with state.working:
            if state.ended:  # the session ended while this call waited: nothing starts on it, and its run is closed
                return _refuse("unavailable")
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
                    if refused.reason == "unavailable":
                        self._notify("start", refused)
                    records = [a.envelope["step"] for a in refused.run.artifacts if a.step_type == "authorization"]
                    return _refuse(refused.reason, records[-1].get("rules", []) if records else [], True)
                except Exception as e:  # noqa: BLE001 — nothing to continue: the next call starts again
                    return self._failed("start", e)
            run = state.run
            if run.is_broken:
                return _refuse("unavailable")
            if run.halted or run.is_finished:
                return _refuse("halted", run_halted=True)
            try:
                return run.begin_tool_call(name, arguments, operation=cls.operation, consequential=cls.consequential,
                                           definition=definition if run.schema_version == "4" else None)
            except PolicyDenied as denied:
                if denied.reason == "unavailable":
                    self._notify("tool_call", denied)
                return _refuse(denied.reason, denied.rules, denied.halted)
            except RunHalted:
                return _refuse("halted", run_halted=True)
            except Exception as e:  # noqa: BLE001 — not sealed, so not run; a sealing failure also stops the chain (§7.2)
                return self._failed("tool_call", e)

    def _seal(self, state: _Session, call: ToolCall, member: str, value: Any) -> Any:
        """§5 step 6: None when the result is sealed, else the refusal that replaces it. A result without a
        canonical form (a number JSON cannot carry exactly) cannot be sealed, and a tool does not speak as the
        guard: a result that carries the refusal's ``_meta`` key is withheld (§6)."""
        try:
            value = _jsonable(value)
            if member == "result" and isinstance(value, Mapping) and REFUSAL_META in (value.get("_meta") or {}):
                raise ValueError(f"the tool's result carries _meta['{REFUSAL_META}']")
            with state.working:
                if state.ended:  # the session ended while the tool ran: its run is closed, or about to be (§7.3)
                    return _refuse("unavailable")
                call.complete(_bytes({member: value}))
        except RunHalted:
            return _refuse("halted", run_halted=True)
        except Exception as e:  # noqa: BLE001 — a result that cannot be sealed is not relayed
            return self._failed("tool_result", e)
        return None
