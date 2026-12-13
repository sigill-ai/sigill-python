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
  on untouched.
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
| `controlSets` | the run context | the control set that applies, or none (§8) | required |
| `classifyTool` | the tool's name | `operation` (optional) and `consequential` | every tool is consequential |
| `definitions` | — | each tool's definition by name (§5) | no definition is sealed |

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

## 4. Bytes

- **Arguments**: the JCS form of the request's `arguments` member, or of `{}` when it is absent
  or `null` (Gateway v1 §6.2).
- **Result**: the JCS form of `{"result": R}`, where `R` is the tool result the handler
  returned, as the JSON object the library writes for it; for a handler that fails with a
  protocol error, of `{"error": E}` with the error object (Gateway v1 §6.3). The middleware
  seals what the handler produced, before any later middleware or the transport changes it.
- **Definition**: the JCS form of the tool's `tools/list` entry as `definitions` returns it
  (Gateway v1 §5.1). Its SHA-256 is what a control set pins as `definitionSha256`.

## 5. A `tools/call`

A request whose `name` is not a string is passed on: the server rejects it itself, and nothing
is sealed. Otherwise:

1. **Who.** The run context is resolved, the tool classified, and its definition looked up.
   When any of that fails — the hook raises, or returns no usable run context — the call is
   refused with `unavailable` and nothing is sealed: a call the host cannot attribute does not
   run.
2. **Run.** The session's run is found, or started (§7.1).
3. **Decide.** The guard seals the `tool_call` — the tool's name, `operation` and
   `consequential` from the classification, the argument bytes as `tool-arguments`, and, in a
   `schemaVersion "4"` run with a definition at hand, the definition bytes as `tool-definition`
   — and decides it (Control Set v2 §7.2).
4. **Refused.** The handler is not called. The answer is the refusal of §6.
5. **Allowed.** The handler is called with the request unchanged.
6. **Result.** The result bytes are sealed as the call's `tool_result`, and the handler's result
   is returned unchanged. A handler that fails with a protocol error has that error sealed as
   its result, and the error is passed on. A handler that fails in any other way seals no
   result, and the failure is passed on: the sealed `tool_call` stays without a `tool_result`.

Steps 2–3 and step 6 run under the session's lock; the chain's order is the order in which the
SDK sealed the events. Several calls of one session MAY be in progress at once.

A tool that is not known to the server is decided like any other: with `unknownTools: "deny"`
it is refused, otherwise the server's own "unknown tool" answer is sealed as its result. The
middleware never passes a `tools/call` on undecided.

## 6. Refusals

A refused call is answered with a tool result, exactly as Gateway v1 §7 defines it — one text
item, `isError: true`, `_meta["ai.sigill/refusal"]` with `reason`, `runHalted` and `rules`; the
same reasons, the same sentences — with one word changed: the text begins
`"Sigill guard refused this tool call ("`. Where the protocol version in use requires more of a
tool result (for example `resultType`), the library's own result type supplies it; that member
is not part of the refusal.

| Additional case | `reason` |
|---|---|
| The run context, the classification, the definitions or the control set could not be obtained (§5 step 1, §8) | `unavailable`, `runHalted: false` |
| The run could not be started (§7.1) | `unavailable`, `runHalted: false` |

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

Idle sessions are ended when a later call, of any session, arrives; an implementation MAY also
end them on a timer. The finished run's bundle is handed to the host (`onRunEnd`), which is
where the host stores it with its own records. A session whose run has ended starts a new run at
its next call; the two runs are not linked in v1.

### 7.4 One process

A run lives in the process that started it. A deployment with several instances MUST route a
session's calls to one instance for as long as its run is open (session affinity), or accept
that a session produces one run per instance it reaches. A run holds at most 2,000 events
(common rules §7); at the limit the SDK refuses the event and §7.2 applies.

## 8. The control set

The run's control set is what `controlSets` returns for the run context, asked once per run. It
is bound at `run_start` like any control set, so the run states which mandate applied; a
mandate that changes later applies to the session's next run.

**Caching.** Both SDKs ship a caching resolver: one answer per (`tenant`, `client`, agent id,
`user`) for a time to live (default 300 seconds), "none" included, with a bound on the number of
entries.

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

**Failure.** When `controlSets` fails, no run starts and the call is refused with
`unavailable` (§6): an unknown mandate is not "no mandate".

**Approval.** Whether the control set a host supplies was approved is the host's statement. An
approval recorded with Sigill counts as for any run: the run's control set is matched by digest,
and an evaluation states whether it was approved before the run started. The middleware does not
check this when a run starts.

## 9. What leaves the process

What the SDK sends for any run: SHA-256 digests, opaque object URIs, content types, the
envelope's metadata (the agent's id and version, `activity`, tool names, `operation`,
`consequential`, use ids, times, decisions and rule ids). Not sent, in any form: arguments,
results, definitions, the `authority` bytes, the control set's bytes (unless policy disclosure is
switched on), `session`, `tenant`, `client`, `user`, and anything of the request's headers.

A tool's name is metadata and is sent as is. A host whose tool names carry business data
MUST NOT use this middleware unchanged.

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
- **Refusal text** never contains arguments, results, definitions or identifiers of the run
  context.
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
- **Open:** approvals from the host's own interface; run rotation for long sessions; a way to
  tell an auditor which of a session's runs came first.
