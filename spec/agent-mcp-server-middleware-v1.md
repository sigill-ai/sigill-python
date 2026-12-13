# Agent MCP Server Middleware v1 — Specification

**Status:** v1, draft. Changes are additive; a breaking change is a new version.
**Enforces:** [Agent Policy Control Set v2](./agent-policy-control-set-v2.md) §7 with the guard of the SDKs
**Records:** [Agent Enforcement v1](./agent-enforcement-v1.md) (Execution Evidence `schemaVersion "4"`)
**Shares with:** [Agent MCP Gateway v1](./agent-mcp-gateway-v1.md): the bytes of §5.1, §6.2 and §6.3 and the refusals of §7
**Common rules:** [`agent-profiles-common-v1.md`](./agent-profiles-common-v1.md)

The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Problem

The gateway guards an agent whose code is not ours to change, from the agent's side. The other
case is a service that offers its own product to agents through an MCP server of its own: many
tenants, many agents, one process, a remote transport. Its operator can change the server and
does not want guard code in every tool.

The **middleware** puts the SDK's guard inside that server. One registration covers every tool:
each `tools/call` is sealed and decided before the tool's handler runs, a refused call never
reaches the handler, and the result is sealed after it. The tools contain no Sigill code.

## 2. Model

- The middleware is a library, shipped by both SDKs, for the official MCP server libraries:
  in Python a server middleware of `mcp` 2.x (`(ctx, call_next) -> result`, registered on
  `MCPServer` or the low-level `Server`), in .NET a call-tool request filter of
  `ModelContextProtocol` 2.x. It handles `tools/call` requests and passes every other message
  on untouched. It MUST be the last of the server's middleware or filters, the one next to the
  handler: nothing may change a call between its decision and its tool.
- One **run** per agent session (§7). A run is an ordinary Execution Evidence run under the
  control set that applies to that session (§8); every decision is the SDK guard's. The
  middleware adds no rule, no reason and no switch of its own.
- It uses the SDK's sealing and, when configured, delivery. Only digests and envelope metadata
  leave the process (§9).
- It works with any transport the library offers. It keeps a run's chain in the memory of one
  process: see §7.4 for what that requires of a deployment.

## 3. What the host supplies

| Hook | Given | Returns | Without it |
|---|---|---|---|
| `resolveRunContext` | the inbound request as the library hands it over | the **run context** (below) | required |
| `controlSets` | the run context | the Control Set v2 that applies, or none (§8) | required |
| `classifyTool` | the tool's name | `operation` (optional) and `consequential` | every tool is consequential |
| `definitions` | — | what the server lists for each tool now, by name (§4) | no definition is sealed |
| `onRunEnd` | a session key and its finished run | — | finished runs are not handed over |
| `onError` | where a call failed, and the failure | — | failures are not reported |

`definitions` is a hook where the library does not tell the middleware which tool a call
matched (Python; the SDK supplies one that reads the server's own list). Where it does (.NET),
the matched tool's entry is used and there is no hook.

The **run context**:

| Member | | Sealed? |
|---|---|---|
| `session` | REQUIRED. An opaque, stable key of the agent session, chosen by the host. One run per key. | no |
| `agent` | REQUIRED. The agent's id, version and configuration objects, as for any run. | id and version; configuration as digests |
| `tenant`, `client`, `user` | Optional opaque identifiers. They select the control set (§8) and nothing else. | no |
| `activity` | The run's `activity.name`. Default `mcp-session`. | yes |
| `authority` | Optional bytes describing what the agent acts under, for example an access token's claims. | digest only (role `authority`) |

`tenant`, `client` and `user` never leave the process, in any form. A host that wants a run to
be findable by a business key uses its own records (it receives each finished run, §7.3).

A session belongs to the `tenant`, `client`, agent id and `user` of the call that opened it. A
call under the same `session` with another of these is refused (`unavailable`): a run is under
one mandate.

## 4. Bytes

- **Arguments**: the JCS form of the request's `arguments` member, or of `{}` when it is absent
  or `null` (Gateway v1 §6.2).
- **Result**: the JCS form of `{"result": R}`, where `R` is the tool result the handler
  returned, as the JSON object the library writes for it. The middleware seals what the handler
  produced, before the transport changes it.
- **Protocol error**: the JCS form of `{"error": {"code": C, "message": M}}` with the code and
  message of the error as the handler raised it. What the library adds or changes when it writes
  the error — `data`, a code translated for the protocol version in use — is not sealed.
- **Definition**: the JCS form of the tool's `tools/list` entry (Gateway v1 §5.1). Its SHA-256
  is what a control set pins as `definitionSha256`.

A value has no bytes when it holds a number that is an integer beyond ±(2^53 − 1), however it
is written, or a number that is not finite (the I-JSON rule of Control Set v2 §2): every SDK
seals the same bytes for a value, or none. So does a value with an object that repeats a member
name, where the library still shows the repetition; where its parser has already kept one of the
members (Python keeps the last), that value is what is sealed and what the tool runs with.
Arguments without bytes refuse the call (§5); a
result without bytes is not returned (§5 step 6); a definition without bytes is a definition
that could not be looked up (§5 step 1).

Only the tool's name and its arguments are sealed and decided. Other members of the request
(`_meta`, and whatever a protocol version adds) reach the handler as they are.

## 5. A `tools/call`

A `tools/call` sent as a notification is dropped: nothing is sealed and no handler runs. A
request is refused with `unavailable`, with nothing sealed, when

- its `name` is not a string of 1–128 characters `A–Z a–z 0–9 _ . -` (the tool names of
  Gateway v1 §4.3),
- its `arguments` is neither an object nor absent or `null`, or has no bytes (§4), or
- the tool the server matched for the call is not the tool the request names.

Otherwise:

1. **Who.** The run context is resolved, the tool classified, and its definition looked up.
   When any of that fails — a hook raises, or answers with something that is not a usable run
   context, classification or definition — the call is refused with `unavailable` and nothing
   is sealed: a call the host cannot attribute does not run.
2. **Run.** The session's run is found, or started (§7.1).
3. **Decide.** The guard seals the `tool_call` — the tool's name, `operation` and
   `consequential` from the classification, the argument bytes as `tool-arguments`, and, in a
   `schemaVersion "4"` run with a definition at hand, the definition bytes as `tool-definition`
   — and decides it (Control Set v2 §7.2).
4. **Refused.** The handler is not called. The answer is the refusal of §6.
5. **Allowed.** The run's state is checked once more: a run that was halted, stopped or ended
   while the call waited refuses it (`halted`, `unavailable`). Then the handler is called with
   the request's `arguments` replaced by the value of the argument bytes: what the tool runs
   with is what was sealed.
6. **Result.**
   - The handler returns a result: its bytes are sealed as the call's `tool_result`, and the
     result is returned unchanged.
   - The handler fails with the library's protocol error: the tool has answered. The error's
     bytes (§4) are sealed as the call's `tool_result`, and the error is passed on.
   - The handler fails in any other way: there is no answer to seal, so none is given. The call
     is answered `unavailable`, the failure goes to the host (`onError`), and the sealed
     `tool_call` stays without a `tool_result`. Where the library turns a failing tool into an
     error result before the middleware sees it (Python's `MCPServer` does), that result is a
     result like any other.
   - A result that cannot be sealed is not returned (`unavailable`): the seal failed, the
     result has no bytes (§4), or it carries the guard's own `_meta` key (§6).

Steps 2–4 run one call at a time per session, and so does the sealing of step 6; the chain's
order is the order in which the SDK sealed the events. Several calls of one session MAY be in
progress at once.

A tool that is not known to the server is decided like any other: with `unknownTools: "deny"`
it is refused, otherwise the server's own "unknown tool" error is its answer. The middleware
never passes a `tools/call` on undecided.

## 6. Refusals

A refused call is answered with a tool result, exactly as Gateway v1 §7 defines it — one text
item, `isError: true`, `_meta["ai.sigill/refusal"]` with `reason`, `runHalted` and `rules`; the
same reasons, the same sentences — with one word changed: the text begins
`"Sigill guard refused this tool call ("`. Where the protocol version in use requires more of a
tool result (for example `resultType`), the library's own result type supplies it; that member
is not part of the refusal.

The `_meta` key `ai.sigill/refusal` is the guard's. A tool does not speak as the guard: a
handler's result that carries the key is withheld (§5 step 6).

| Additional case | `reason` |
|---|---|
| The request has no usable name or arguments (§5) | `unavailable`, `runHalted: false` |
| The run context, the classification, the definitions or the control set could not be obtained (§5 step 1, §8) | `unavailable`, `runHalted: false` |
| The session belongs to another context (§3), has ended (§7.3), or the middleware is shut down | `unavailable`, `runHalted: false` |
| The run could not be started (§7.1) | `unavailable`, `runHalted: false` |
| The handler failed without answering, or its result could not be sealed (§5 step 6) | `unavailable`, `runHalted: false` |

## 7. The run

### 7.1 Start

A session's run starts at its first `tools/call` that reaches step 2. The middleware opens it
with the SDK, with the guard switched on, from the run context and its own configuration (the
certificate, the timestamp policy, `qualified`, delivery, policy disclosure) and the control set
of §8. With a Control Set v2 the run's events are Execution Evidence `schemaVersion "4"`.

When the guard refuses the start (Control Set v2 §7.4), the call is answered with the start's
reason and `runHalted: true`, and every later call of the session with `halted`. When the start
fails otherwise, the call is refused with `unavailable` and the session's next call starts a run
again; a Control Artifact that was sealed before the failure stays without events.

### 7.2 Halted and broken runs

- After a halt, every call of the session is refused with `halted`.
- A call whose `tool_call` could not be sealed is refused with `unavailable`, and a result that
  could not be sealed is not returned (`unavailable`). When the failure stopped the chain (common
  rules §6 rule 3), every later call of the session is refused with `unavailable` too, and
  nothing more is sealed for that run.

Both last until the session ends (§7.3); the session's next call then starts a new run.

### 7.3 End

| Event | `run_end` |
|---|---|
| The host ends the session | `completed`, or the disposition the host names |
| The session has had no `tools/call` for the idle time (default 30 minutes) | `completed` |
| The host shuts the middleware down | `aborted` |
| The run was halted, or its chain was stopped | none: the halt's `run_end` is already sealed, or nothing can be |

Idle sessions are taken out when a later call, of any session, arrives; an implementation MAY
also do so on a timer. Their runs are ended off that call's path: no call waits for another
session's `run_end`, and none can cancel it. A session with a call in flight is not idle. The finished run's
bundle is handed to the host (`onRunEnd`), which is where the host stores it with its own
records. A session whose run has ended starts a new run at its next call; the two runs are not
linked in v1.

Ending does not wait for calls in flight, nor for a control set that is still being looked up.
A call of an ended session that was not decided yet is
refused (`unavailable`), and nothing starts on the ended session; a call whose tool was running
gets no result sealed and none returned (`unavailable`), and its `tool_call` stays without a
`tool_result` in the ended run. A host ends a session when it is quiet. After shutdown every
call is refused (`unavailable`).

### 7.4 One process

A run lives in the process that started it. A deployment with several instances MUST route a
session's calls to one instance for as long as its run is open (session affinity), or accept
that a session produces one run per instance it reaches. A run holds at most 2,000 events
(common rules §7); at the limit the SDK refuses the event and §7.2 applies.

## 8. The control set

The run's control set is what `controlSets` returns for the run context, asked once per run —
also when several first calls of a session arrive together. It MUST be a Control Set v2 document
with the policy content type and with its `enforcement` member: a run under anything else would
be recorded but not guarded, and a control set that only observes says so (`"mode": "observe"`)
rather than leaving the member out. It is
bound at `run_start` like any control set, so the run states which mandate applied; a mandate
that changes later applies to the session's next run.

**Caching.** Both SDKs ship a caching resolver: one answer per (`tenant`, `client`, agent id,
`user`) for a time to live (default 300 seconds), "none" included, with a bound on the number of
entries. A resolver whose answer depends on anything else of the run context (the agent's
version, `authority`, `activity`) is not to be cached this way.

**None.** When the host has no control set for the run context, the run starts with one of
three fixed **fallback control sets**, chosen by the middleware's `onMissing` setting:

| `onMissing` | Fallback | Effect |
|---|---|---|
| `deny` (default) | `sigill-no-mandate` | every `tool_call` is refused by rule `no-mandate` |
| `deny_consequential` | `sigill-no-mandate-consequential` | a `tool_call` with `consequential: true` is refused by rule `no-mandate` |
| `observe` | `sigill-no-mandate-observe` | nothing is refused |

They are Control Set v2 documents with fixed bytes, the same in every SDK
([vectors](./test-vectors/18-mcp-server-middleware/README.md)). A session without a mandate is
therefore recorded like any other, and its evidence names the fallback.

**Failure.** When `controlSets` fails, or answers with anything but a Control Set v2 or "none",
no run starts and the call is refused with `unavailable` (§6): an unknown mandate is not "no
mandate".

**Approval.** Whether the control set a host supplies was approved is the host's statement. An
approval recorded with Sigill counts as for any run: the run's control set is matched by digest,
and an evaluation states whether it was approved before the run started. The middleware does not
check this when a run starts.

## 9. What leaves the process

What the SDK sends for any run: SHA-256 digests, opaque object URIs, content types, the
envelope's metadata (the agent's id and version, `activity`, the control set's `id` and
`version`, tool names, `operation`, `consequential`, use ids, times, decisions and rule ids).
Not sent, in any form: arguments,
results, definitions, the `authority` bytes, the control set's bytes (unless policy disclosure is
switched on), `session`, `tenant`, `client`, `user`, and anything of the request's headers.

A tool's name is metadata and is sent as is, for a tool the server does not know too: it is the
caller's text, limited to the characters of §5. A host whose tool names carry business data
MUST NOT use this middleware unchanged. The control set's `id` and `version`, the agent's id and
`activity` are the host's choice and are sent: they name a kind of mandate or agent, never a
client or a person.

## 10. Out of scope for v1

- Recording human approvals and asking for them (a later version; until then a rule that needs
  a bound approval refuses the call).
- Linking a session's successive runs, and runs that outlive a process.
- Messages other than `tools/call`: resources, prompts, sampling, elicitation.
- A tool call that the protocol answers in several rounds (an "input required" result): each
  request is one `tool_call` with that round's result.

## 11. Security considerations

- **Fail closed.** Every way of not knowing — who calls, what mandate applies, whether the call
  was sealed — ends in a refusal, never in an undecided call (§5, §8, §7.2).
- **The run context is the host's claim.** The middleware trusts `resolveRunContext`. A host
  that derives it from an unauthenticated header lets a caller choose its mandate.
- **Classification is the host's claim too**, and is sealed as such. Rules that must not depend
  on it test the tool's entity (`resource.consequential`) instead of `context.consequential`.
- **Definitions.** Without the `definitions` hook nothing pins what a model is told about a
  tool; a control set that pins a definition then refuses the tool (`tool_changed`), which is
  the safe reading of "cannot tell".
- **Nothing between the guard and the tool.** A middleware or filter placed after the guard
  can change a call after it was decided. In .NET the guard decides the tool the library
  matched and refuses a request that names another; in Python the order of the middleware is
  the host's to get right.
- **The tools are the host's code.** A tool that changes its result object after returning it,
  or a `tools/list` that is rewritten outside the server's own list, is outside what the guard
  can state.
- **The session key is the host's.** The first context to use a key owns the session (§3). A
  key a caller can choose lets it keep another caller out, so the host derives it from the
  authenticated principal and its own session, never from what the caller sends.
- **A halt lasts as long as its session.** A caller that can obtain a new session starts a new
  run. A caller without a mandate still costs seals — each new session opens a run — so the
  host limits sessions per caller before the guard.
- **Refusal text** never contains arguments, results, definitions or identifiers of the run
  context. What the host's error hook receives can quote the call (a number that has no bytes):
  it stays in the host's own logs.
- **Why a call was `unavailable`** is for the host, not the caller: the SDKs hand the failure to
  an error hook of the host's, and the refusal says nothing more than `unavailable`.

## 12. Test vectors

[`test-vectors/18-mcp-server-middleware/`](./test-vectors/18-mcp-server-middleware/README.md):
the three fallback control sets as exact bytes with their digests, and the refusal results of
§6. The SDKs' own tests run the acceptance story (two clients under two mandates in one
process, a refused call that never reaches its tool, a call that cannot be sealed) against each
library.

## 13. Decisions and open questions

- **A session key from the host, not the connection.** Current MCP transports include
  single-exchange HTTP, where a connection is one request: only the host knows what a session is.
- **The host supplies control sets.** It owns the relation between a client and its mandate.
- **A fallback control set instead of "no run".** A refusal is evidence only inside a run.
- **Idle ends a run as `completed`.** Most remote sessions end by going quiet; `aborted` is kept
  for a shutdown that cut sessions short.
- **The tool runs with the sealed value**, as behind the gateway: an auditor who is shown the
  arguments a tool logged can recompute the sealed digest from them.
- **Ending does not wait for calls in flight.** A wait has no bound when a tool hangs, and a
  shutdown must end.
- **A handler's unexplained failure is answered by the guard**, not passed on: what the library
  would write for it is not something the middleware saw or sealed.
- **Open:** approvals from the host's own interface; run rotation for long sessions; a way to
  tell an auditor which of a session's runs came first.
