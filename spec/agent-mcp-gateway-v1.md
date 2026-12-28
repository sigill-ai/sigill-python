# Agent MCP Gateway v1 — Specification

**Status:** v1, draft. Changes are additive; a breaking change is a new version.
**Enforces:** [Agent Policy Control Set v2](./agent-policy-control-set-v2.md) §7 with the guard of the SDKs
**Records:** [Agent Enforcement v1](./agent-enforcement-v1.md) (Execution Evidence `schemaVersion "4"`)
**Common rules:** [`agent-profiles-common-v1.md`](./agent-profiles-common-v1.md)

The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Problem

The guard of Control Set v2 runs inside the producer: an agent that is built with an SDK calls
`invoke_tool` / `InvokeToolAsync` before each tool. Most agents are not built that way. They
reach their tools through the Model Context Protocol (MCP), and their code is not ours to
change. The **gateway** puts the same guard between such an agent and its MCP servers: every
tool call is sealed, decided and, when allowed, forwarded; a denied call never reaches the
server. It needs no change to the agent, the servers or the Sigill platform.

## 2. Model

The gateway is a command-line program, `sigill-mcp-gateway`, shipped by both SDKs with the same
behaviour, flags and configuration (the Python SDK as a console script, the .NET SDK as a .NET
tool). It speaks MCP over stdio on both sides:

```
MCP client (the agent) ──stdio──▶ sigill-mcp-gateway ──stdio──▶ MCP server "fs"   (child process)
                                         │           └─stdio──▶ MCP server "crm"  (child process)
                                         └── SDK guard ── /seal/sign-hashes, /api/agent-evidence/artifacts
```

- The client launches the gateway as its MCP server. The gateway launches each configured
  server as a child process and is the MCP client of each.
- The gateway is the only MCP server the client sees. It offers tools and nothing else, and
  passes on only the messages §3.5 allows: `tools/list` and `tools/call` are intercepted, a short
  list of other messages is handled, and everything else is refused or dropped.
- One gateway process records at most one run (§8). The run is an ordinary
  Execution Evidence v4 run under a Control Set v2 policy: the gateway is its producer, and
  every decision is the SDK guard's. The gateway adds no rule, no reason and no switch of its
  own: with `enforcement.mode: "observe"` it records and never refuses.
- The gateway uses the SDK's sealing (`POST /seal/sign-hashes`) and delivery
  (`POST /api/agent-evidence/artifacts`). Only digests and envelope metadata leave the
  machine (§11).

## 3. Messages

### 3.1 Framing

Each direction is a stream of JSON-RPC 2.0 messages in UTF-8, one message per line, separated
by `\n` (a `\r` before it is ignored), as MCP's stdio transport defines. A line holds exactly
one message. Every message the gateway writes — its own, and each one it passes on — is written
in RFC 8785 (JCS) form on one line, so what a peer receives is exactly what the gateway decided
on and sealed. Each line a server writes to its stderr is copied to the gateway's stderr,
prefixed with `[<server name>] `.

### 3.2 Strict parsing

The gateway parses every line it receives, from the client and from servers, strictly: UTF-8
without a byte-order mark; I-JSON (RFC 7493) — no repeated member names, no lone surrogates
(also when escaped), no number whose exact decimal value as written is an integer beyond
±(2^53 − 1) (`9007199254740993`, `9007199254740993.0` and `9.007199254740993e15` all are;
`9007199254740993.5` is not), no number that is not finite as an IEEE 754 double (`1e400`);
and objects and arrays nested at most 64 levels deep, the outermost being level 1 (scalars do
not count). These are the rules of Control Set v2 §2.

A line that breaks them is not a message:

- **From the client** it is never forwarded. A line that is not JSON (RFC 8259) at all — a
  line that starts with a byte-order mark, or holds `NaN` or `Infinity`, included — is answered
  `{"error":{"code":-32700,"message":"Parse error"},"id":null,"jsonrpc":"2.0"}`. A line that is
  JSON but not strict is answered with error `-32600` `Invalid Request`, whose `id` is the
  line's id when its top-level value is an object with exactly one `id` member and that is a
  valid id (§3.3) of no outstanding request, else `null`. A server's parser could read a
  different message from the same bytes; the gateway decides only on what it parsed.
- **From a server** it is dropped and logged. When the line, read the same way, names the id
  of a request the gateway has outstanding with that server, that request fails at once
  (§3.6).

A line longer than 16 MiB (16 777 216 bytes, not counting its newline) is not parsed. From the client it is answered with a Parse error (-32700, id null). From a server it is discarded and logged; the requests outstanding at that server are not failed by it.

### 3.3 Ids and kinds of messages

A **valid id** is a string without lone surrogates, or a number whose value is an integer
within ±(2^53 − 1). Ids are compared as JSON values (`7` and `7.0` are equal; `7` and `"7"` are
not). A client request is **outstanding** from its arrival until the gateway has answered it or
the client has cancelled it (§6.5).

A strict client message is examined in this order:

1. Not an object (a JSON-RPC batch, or a scalar): error `-32600`, `id` `null`.
2. It has an `id` that is not a valid id (`null`, an object, an array, a boolean, `1.5`), or
   that equals the id of an outstanding request: error `-32600`, `id` `null`.
3. `jsonrpc` is not `"2.0"`; or it has `method` together with `result` or `error`; or it has
   none of the three: error `-32600` with its `id`, or no answer when it has no `id`.
4. It has `result` or `error` (a response): dropped and logged — the gateway sends the client
   no requests.
5. `method` is not a string, or `params` is present and not an object: error `-32600` with its
   `id`, or no answer when it has no `id`.
6. Otherwise it is a request (with `id`) or a notification (without), handled under §3.4–§3.5.

Toward the servers the gateway uses ids of its own: every request it sends a server carries an
id the gateway chose, unique among all its requests to that server for the life of the process.
It routes a server's response only through its table of the requests outstanding with that
server; a response whose id is not in that table is dropped and logged. A client's id never
reaches a server and a server's id never reaches the client: the gateway answers the client
with the client's own id.

### 3.4 Answers of the gateway's own

Besides the cases of §3.2 and §3.3, the gateway answers these client requests itself, without
forwarding or sealing anything (`<id>` is the request's id):

| Request | Answer |
|---|---|
| `initialize` | `{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":true}},"serverInfo":{"name":"sigill-mcp-gateway","version":<gateway version>}}`, whatever version the client asked for (§3.7). |
| `ping` | `{}` |
| `tools/list` with `params.cursor` | error `-32602` `Invalid cursor` (the gateway never returns a `nextCursor`) |
| Any method other than `initialize`, `ping`, `tools/list`, `tools/call` | error `-32601` `Method not found` |
| `tools/call` whose `params` has a member other than `name`, `arguments` and `_meta` (for example `task`) | error `-32602` `Invalid params` |
| `tools/call` whose `params.name` is a tool id of a configured server that has exited or failed to initialize (§3.7) | error `-32603` `Server not running` |
| `tools/call` whose `params.name` is not a tool id (§4.3) of a configured server, or not one of that server's kept entries (§4.4) after relisting it when §5.2 says so | error `-32602` `Unknown tool` |
| `tools/call` whose `params.arguments` is present and not an object | error `-32602` `Invalid arguments` |

The checks apply in the order of the table. Such a call cannot reach a server, so there is
nothing to record. Every other `tools/call` is decided by the guard (§6).

### 3.5 What passes

| From | Message | Handling |
|---|---|---|
| client | request `initialize`, `ping` | §3.4 |
| client | request `tools/list` | §4.4 |
| client | request `tools/call` | §3.4, then §6 |
| client | any other request | error `-32601` (§3.4) |
| client | notification `notifications/initialized` | consumed |
| client | notification `notifications/cancelled` | §6.5 |
| client | any other notification, `tools/call` without `id` included | dropped and logged |
| server | response | §3.3, §3.6 |
| server | notification `notifications/tools/list_changed` | marks that server's list stale (§5.2); the gateway sends the client `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}` |
| server | notification `notifications/progress` whose `progressToken` is the progress token the gateway forwarded with a call still in its routing table for that server (§6.1 step 4), while the run is neither halted nor beyond recording (§8.4) | the gateway sends the client `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":…,"progress":…,"total":…}}` with only those members (`total` when the server sent it; both numbers, else the notification is dropped) — never the server's `message` |
| server | any other notification | dropped |
| server | request `ping` | answered `{}` |
| server | any other request | error `-32601` |

Resources, prompts, completions, logging, sampling, elicitation, roots and tasks are therefore
neither offered to the client nor relayed from a server (§12).

### 3.6 Timeouts and failed requests

The gateway waits at most 30 seconds for a server's answer to `initialize` and to each
`tools/list` page, and at most `callTimeoutSeconds` (§9) for a forwarded `tools/call`. A request
to a server **fails** when that time passes, when the server exits, when a non-strict line names
its id (§3.2), or when its response is malformed: it has both `result` and `error`, or neither,
or the one it has is not an object.

A failed request leaves the routing table (a later response to it is dropped). After a timeout
the gateway sends the server `notifications/cancelled` with the request's id. A failed
`tools/list` fails that server's list (§4.4). A failed `tools/call` is answered to the client
with error `-32603` and message `Server timeout`, `Server exited` or `Invalid server response`;
its `tool_call` stays sealed without a `tool_result`. The tool may have run.

### 3.7 Initialization

When `run` or `pin` starts, the gateway starts every server and sends each, as its own request,
`initialize` with
`{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"sigill-mcp-gateway","version":<gateway version>}}`,
then `notifications/initialized`. A server that cannot be started, or answers with another
`protocolVersion`, with an error or not within 30 seconds, **fails to initialize**: `run` logs
it, stops it, and goes on with the other servers — the failed server's tools are not offered and
calls to them are answered `Server not running` (§3.4), the same isolation as a failed list
(§4.4). `run` exits with status `1` only when no server initializes. `pin` stops at the first
failure (§10.2).

The gateway speaks exactly MCP 2025-06-18 on both sides. It declares no client capability, so a
server has no reason to send sampling, elicitation or roots requests, and it does not pass a
server's capabilities to the client. Versions with task-augmented requests (2025-11-25:
`params.task`, `tasks/get`, `tasks/result`) are not spoken: a `tools/call` with `task` is
refused (§3.4), and so are the `tasks/*` methods.

## 4. Tool ids

The tool id is the name of the tool everywhere Sigill sees it: the `name` in the client's
`tools/list`, `step.tool.name` of every `tool_call` and `tool_result`, and the `id` of its
`Tool` entity in `cedar.entities`.

### 4.1 Server names

A server name is 1–64 characters matching `[A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*` as a whole
string: ASCII letters and digits, single `_` or `-` between them; never `__`, never a leading or
trailing `_` or `-`. Server names are unique in a configuration, also when compared ignoring
ASCII case. A configuration that breaks this is invalid (§9).

### 4.2 Tool names

A tool name, the `name` of a `tools/list` entry, is accepted when it is, as a whole string, 1–128
characters of `[A-Za-z0-9_.-]` (the character set MCP recommends for tool names). The gateway
does not escape or change names: an entry with any other name (with `/`, `:`, a space, a
non-ASCII letter, a trailing newline) is dropped and logged (§4.4).

### 4.3 Forming and reading a tool id

```
tool id = "mcp__" + server name + "__" + tool name
```

ASCII-only, at most 199 characters (within the 255 of `step.tool.name` and an entity `id`), and
compared exactly (case-sensitive).

To read a string as a tool id, the gateway matches the **whole string** — never a prefix, and
never up to a trailing newline (a pattern anchored with `$` in Python or .NET also matches before
a final `\n`; anchor with `\z` or use a full match) — against

```
mcp__([A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*)__([A-Za-z0-9_.-]{1,128})
```

with a server group of at most 64 characters, and requires that the tool id formed again from
the two groups equals the string. Since a server name contains no `__` and does not end in
`_`, the first `__` after `mcp__` ends the server name, and the match is unique:
`mcp__gh__issues__create` is server `gh`, tool `issues__create`; `mcp__fs___x` is server `fs`,
tool `_x`. Two different (server, tool) pairs never form the same tool id.

### 4.4 The `tools/list` the client sees

The gateway answers the client's `tools/list` with the tools of every configured server, in the
order of `servers` in the configuration and, within a server, in the server's order. For each
server it sends `tools/list` itself, following `nextCursor` until it is absent, and joins the
`tools` arrays of every page into the server's list; an entry's **index** is its position in
that joined list. Each entry is then, in this order:

1. dropped with reason `not_object` when it is not a JSON object;
2. dropped with reason `invalid_name` when its `name` is absent, not a string, or not a tool
   name (§4.2);
3. dropped with reason `duplicate_name` when another entry of the same server, not dropped by
   1–2, has the same `name` — every entry with that name is dropped, since the gateway cannot
   tell which definition a call would reach;
4. otherwise **kept**, with `name` replaced by its tool id and every other member unchanged.

A server's list **fails** when a page fails (§3.6) or is not strict (§3.2), when a page's
`tools` is absent or not an array, or after 100 pages or a `nextCursor` it has already sent. A
server whose list fails contributes no tools, and its tools cannot be called (§3.4) until a
later list of it succeeds; the other servers are not affected. The result is
`{"tools": [ ...kept entries... ]}`, without `nextCursor`. Dropped entries and failed lists are
logged with the server name, the entry's index and the reason — never the entry.

## 5. Tool definitions

### 5.1 The definition digest

A tool's **definition** is its `tools/list` entry exactly as the server returned it: the whole
entry object with every member it has (`name` with the server's own tool name, `title`,
`description`, `inputSchema`, `outputSchema`, `annotations`, `_meta`, and any other), before
the gateway replaces `name`. Its bytes are the JCS form of that object in UTF-8, and

```
definitionSha256 = lowercase hex SHA-256 (JCS(entry))
```

These bytes are what the gateway hands the guard as the call's `tool-definition` object
(Agent Enforcement v1 §3.3); the guard compares their signed digest with the `Tool` entity's
`attrs.definitionSha256` (Control Set v2 §5, §7.2 step 3). A mismatch is the guard's
`tool_changed`. JCS makes the digest independent of member order, insignificant whitespace,
string escapes and number spelling (`1.0`, `1e0` and `1` are the same number), and dependent on
everything else.

The whole entry is pinned on purpose. What a model is told about a tool — `description`,
`title`, `annotations`, the schemas' descriptions — steers what it does with it, and a server
that rewrites it (tool poisoning) is as much a change as a new schema. The consequence: any
change to a pinned entry, a reworded description included, makes every call of that tool
`tool_changed` until the control set carries the new digest and is approved again.

### 5.2 Which definition a call carries

The gateway keeps, per server, the kept entries (§4.4) of the most recent list of it that
succeeded, whether the client or the gateway asked for it. A list is **stale** after the server
sends `notifications/tools/list_changed`. Before deciding a `tools/call`, the gateway lists the
server again when it has no list or its list is stale. A call whose tool is not among the kept
entries then is answered `Unknown tool` (§3.4) — an unlisted tool, a dropped one, the same name
in another case, or a tool of a server whose list failed. Every call that reaches the guard
therefore carries the definition of its entry.

## 6. `tools/call`

### 6.1 Steps

For a `tools/call` the gateway does not answer under §3.2–§3.4, in this order:

1. **Run state.** If the run is halted, refuse with `halted` (§7). If the run can no longer be
   recorded (§8.4), refuse with `unavailable`.
2. **Start.** If the run has not started, start it (§8.1).
3. **Guard.** Seal the call through the SDK guard (`begin_tool_call` / `BeginToolCallAsync`,
   or `invoke_tool` / `InvokeToolAsync`) with:
   - tool: the tool id;
   - arguments: the bytes of §6.2, content type `application/json`;
   - definition: the bytes of §5.1;
   - consequential: `true` iff the call's `Tool` entity in `cedar.entities` has
     `attrs.consequential: true`;
   - no operation and no use id: the SDK generates the `useId`. The JSON-RPC id is never the
     `useId` — ids repeat across a session, and a `useId` must not (Agent Enforcement v1 §3.2).

   The guard seals the `tool_call`, decides, and on a denial seals the enforcement record and,
   when due, the halt. A denial (`PolicyDenied` / `PolicyDeniedException`) is answered with its
   refusal (§7); the call is not forwarded.
4. **Forward.** Check the run state again and, only if the run is neither halted nor beyond
   recording, write the request to the call's server: id of the gateway's own (§3.3), `method`
   `tools/call`, `params` with `name` set to the server's own tool name, `arguments` set to the
   argument bytes (§6.2) when the client sent `arguments`, and `_meta` set to
   `{"progressToken": t}` only when the client's `params._meta.progressToken` is a valid id
   `t` (§3.3) — no other member of the client's `_meta` reaches the server. The progress token
   is neither sealed nor an input of the policy; it carries no content of the call.
   Otherwise refuse with `halted` or `unavailable`: a call allowed before a halt but not yet
   written when the halt was sealed is never executed (Agent Enforcement v1 §4 rule 2).
5. **Result.** When the server's response arrives (§3.3), check the run state again and, if it
   still allows, seal the response as the call's `tool_result` (`ToolCall.complete` /
   `CompleteAsync`) with the bytes of §6.3, content type `application/json`, then relay it to
   the client: its `result` or `error` member written as exactly those bytes' member, with the
   client's id. If sealing the result halts the run (a `halt` rule on the `tool_result`), the
   response is still relayed: it is in the evidence. If the run was halted, or can no longer be
   recorded, before the result was sealed, or sealing fails, the response is not relayed; the
   client gets the `halted` or `unavailable` refusal (§7).

**One lock per run** covers the sealing of each event together with the guard's decision on it
(steps 3 and 5, and the start) and the check-and-write of step 4, so no request is written to a
server after a halt or a sealing failure has been sealed or has happened. Concurrent first calls
start the run once: the others wait for that start and take its outcome.

The lock never waits on a peer. The gateway reads every peer continuously and queues what it
reads, whatever the lock's state; and the write of step 4 is an enqueue onto that server's own
writer queue, which a writer outside the lock drains in order. A call counts as written when it
is enqueued. The writer still drops a queued `tools/call` when the run has been halted or can no
longer be recorded by the time it would write it, and the call is answered as in step 4.

**Every response to a `tools/call` that the client receives from a server is sealed first, and
is the sealed bytes.**

### 6.2 Argument bytes

```
argument bytes = JCS(params.arguments)    when params.arguments is present (an object, §3.4)
               = JCS({}) = "{}"           when it is absent
```

The `tool-arguments` object's digest is SHA-256 of these bytes, and so is the
`argumentsSha256` an approval would name (Agent Enforcement v1 §3.5). The server receives these
bytes as `params.arguments` (§6.1 step 4), not the client's spelling. That matters for numbers:
JCS writes every number as the IEEE 754 double nearest to it, so `0.1000000000000000000001`
becomes `0.1`, `1e-400` becomes `0` and `9007199254740993.5` becomes `9007199254740994`. What
the server runs with is what was sealed. A tool that needs exact decimals takes them as strings.

### 6.3 Result bytes

```
result bytes = JCS({"result": response.result})   for a result response
             = JCS({"error": response.error})     for an error response
```

The response's `jsonrpc` and `id` are not part of it; a malformed response is §3.6. A tool error
(`isError: true`) is a result; a JSON-RPC error is recorded too, because the gateway cannot know
whether the server ran anything before answering it.

### 6.4 Approvals

The gateway records no `human_approval`, so the `approval` fact of every call is `none`. A rule
that denies unless the call is `bound` denies every such call in v1: the gateway refuses, it
does not ask. Asking a person (MCP elicitation) and recording a bound approval is left to a
later version.

### 6.5 Concurrency and cancellation

The gateway MAY process several `tools/call` requests at the same time, within the run lock of
§6.1; the chain's order is the order in which the SDK sealed the events. A client
`notifications/cancelled` whose `requestId` is an outstanding `tools/call` stops it: before step
4 the call is not forwarded (whatever the guard sealed stays); after it the gateway sends the
server `notifications/cancelled` with its own id and drops the request from its table, so a
response that arrives anyway is neither sealed nor relayed. Either way the client gets no answer
(MCP), and a sealed `tool_call` stays without `tool_result`. A cancellation naming no outstanding
call is dropped.

## 7. Refusals

A refused `tools/call` is answered with a JSON-RPC **result**, not a JSON-RPC error, so that the
agent's model reads it like any tool error and can carry on without the tool (shown indented;
written in JCS form, §3.1):

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "result": {
    "content": [ { "type": "text", "text": "Sigill gateway refused this tool call (rule). Denied by policy rule no-writes-outside-tmp. The tool was not run." } ],
    "isError": true,
    "_meta": { "ai.sigill/refusal": { "reason": "rule", "runHalted": false, "rules": ["no-writes-outside-tmp"] } }
  }
}
```

- `id` is the request's own id.
- `content` is exactly one text item. Its text is
  `"Sigill gateway refused this tool call (" + reason + "). " + sentence`, then, when
  `runHalted` is `true` and `reason` is not `halted`,
  `" The run is halted: every further tool call will be refused."`
- `_meta["ai.sigill/refusal"]` has `reason`; `runHalted` (`true` when the run's evidence ends in
  a halt: this refusal's record halted it, or it was halted before); and `rules` exactly when
  the refusal has rule ids, in the enforcement record's order.
- There is no `structuredContent`, also for a tool with an `outputSchema`: a refusal is an
  error result, not the tool's output.
- The text and `_meta` never contain arguments, results, definitions or anything else of the
  call's content.

| `reason` | When | `rules` | Sentence |
|---|---|---|---|
| `rule` | The guard denied the call, or refused the start (§8.1), for matching rules. | The record's `rules`. | `Denied by policy rule <id>.` (several: `rules <id>, <id>`) `The tool was not run.` |
| `rule_error` | The guard denied the call because rules could not be evaluated. | The record's `rules`. | `Policy rule <id> could not be evaluated.` (several: `rules …`) `The tool was not run.` |
| `unknown_tool` | The tool has no `Tool` entity and `unknownTools` is `deny`. | — | `The tool is not declared in the control set. The tool was not run.` |
| `tool_changed` | The definition does not match `definitionSha256` (§5). | — | `The tool's definition differs from the one pinned in the control set. The tool was not run.` |
| `unavailable` | The guard could not evaluate (record `unavailable`, run halted), or the gateway could not seal: the start, the call or its result (§8.4). | — | `The call could not be evaluated or recorded. No result is returned.` |
| `configuration_locked` | The start was refused for a locked configuration (§8.1). | — | `The agent's configuration differs from the one locked in the control set. The tool was not run.` |
| `halted` | The run was halted before this call was decided, written or answered (§6.1); nothing more is sealed for this call. | — | `The run was halted. No result is returned.` |

The `<id>`s are joined with `", "`. The `unavailable` and `halted` sentences do not say the tool
was not run: when the response of a forwarded call is withheld, it may have been.

`unknown_tool` (the guard: the tool is listed but not declared in the control set) is not the
JSON-RPC error `Unknown tool` of §3.4 (the gateway: no such listed tool).

## 8. The run

### 8.1 Start

The run starts at the first `tools/call` that reaches step 2 of §6.1 — a session without tool
calls records nothing. The gateway opens the run with the SDK (`AgentRun.start` /
`AgentRun.StartAsync`), with the guard switched on (the SDK's Cedar core), from the
configuration (§9): the agent's id and version, the configuration objects, the certificate, the
activity name, the timestamp policy, `qualified`, delivery and policy disclosure; and the
control set: the bytes of the file, content type `application/vnd.sigill.control-set+json`,
`id` and `version` from the document. The run's events are Execution Evidence
`schemaVersion "4"`.

When the guard refuses the start (`StartRefused` / `StartRefusedException`; Control Set v2
§7.4), the call that started it is answered with a refusal whose `reason` is the start's reason
(`configuration_locked`, `unavailable` or `rule`), `rules` those of the start's enforcement
record, and `runHalted: true`. Every later call is refused with `halted`.

When the start fails before anything was sealed (for example Sigill cannot be reached), the call
is refused with `unavailable` and the next `tools/call` starts again; once anything of the run
has been sealed, a failure is §8.4.

### 8.2 End

| Event | `run_end` |
|---|---|
| The client closes the gateway's stdin | `completed` |
| SIGINT, SIGTERM or SIGHUP (on Windows: Ctrl+C, Ctrl+Break or closing the console) | `aborted` |
| The run was halted, or can no longer be recorded | none: the halt's `run_end` is already sealed, or nothing can be |

Before sealing `run_end` the gateway waits up to 10 seconds for the responses of forwarded
calls and seals them (§6.1 step 5); requests still outstanding then fail (§3.6). Then it closes
the servers' stdin, waits up to 5 seconds, and terminates those still running. A server that
exits on its own does not end the run: its outstanding calls fail (§3.6) and later calls to it
are answered under §3.4.

### 8.3 Observe mode

The control set's `enforcement.mode` decides. With `observe`, or without `enforcement`, the guard
denies and halts nothing: every call that is not answered under §3.2–§3.4, and not refused under
§8.1 or §8.4, is sealed, forwarded, and its result sealed. The gateway has no flag, setting or
environment variable that changes this.

### 8.4 Sealing failures

A sealing failure — Sigill unreachable after the SDK's retries (common rules §6.2), a missing
timestamp, the SDK's refusal of an event that would break the run's limits — stops the chain
(common rules §6 rule 3): the call being decided is refused with `unavailable` and not
forwarded, a result that could not be sealed is not relayed, and every later `tools/call` is
refused with `unavailable` until the gateway exits. Nothing is sealed later, `run_end`
included; the run verifies as `run_open`. A delivery failure (`/api/agent-evidence/artifacts`)
is not a sealing failure (common rules §6.1): the run goes on.

The guard's own `unavailable` (the Cedar core cannot evaluate) is different: the record and the
halt are sealed (Control Set v2 §7.5), and later calls are refused with `halted`.

## 9. Configuration

One JSON file, strict JSON (§3.2), named by `--config`. Relative paths in it are relative to the
file's directory; this includes a server's `command` when it is a relative path (it contains
`/`, or on Windows `\` or `/`). A `command` that is a bare name is looked up in `PATH`.

```json
{
  "configVersion": "1",
  "baseUrl": "https://api.sigill.ai",
  "certificateId": "<seal certificate id>",
  "agent": { "id": "urn:example:agent:support", "version": "1.4.0" },
  "activity": "mcp-session",
  "controlSet": "control-set.json",
  "configuration": { "instruction-set": "prompts/system.txt" },
  "timestampPolicy": { "profile": "throughput", "everyEvents": 0, "everySeconds": 0, "consequential": true },
  "qualified": false,
  "deliver": true,
  "disclosePolicy": false,
  "callTimeoutSeconds": 300,
  "servers": [
    { "name": "fs", "command": "npx", "args": ["-y", "<filesystem server package>", "/srv/data"] },
    { "name": "crm", "command": "crm-mcp", "args": [], "env": { "CRM_REGION": "eu" } }
  ]
}
```

| Member | Required | Meaning |
|---|---|---|
| `configVersion` | yes | `"1"`. |
| `baseUrl` | no | The Sigill platform's API base URL. Default `https://api.sigill.ai`. MUST be `https`, except `http` to a loopback host (`localhost`, `127.0.0.1`, `[::1]`). |
| `certificateId` | yes | The seal certificate that signs the run (common rules §3). |
| `agent` | yes | `id` and `version`: `actor.id` and `actor.version` of every event. |
| `activity` | no | `activity.name`. Default `mcp-session`. |
| `controlSet` | yes | Path of the control set. It MUST be a valid Control Set v2 document (`schemaVersion "2"`). |
| `configuration` | no | Paths of configuration objects bound into the Control Artifact, keyed by role: `instruction-set`, `tool-manifest`, `execution-policy`, `model-config`. Their bytes are what `lockedConfiguration` is checked against. |
| `timestampPolicy` | no | The signed timestamp policy (common rules §4), in its JSON form (`profile`, `everyEvents`, `everySeconds`, `consequential`). Default: the SDK's. |
| `qualified` | no | Request qualified timestamps. Default `false`. |
| `deliver` | no | Deliver each artifact to the organisation's evidence index as it is sealed. Default `true`. |
| `disclosePolicy` | no | Send the control-set document with the Control Artifact's delivery. Default `false`. |
| `callTimeoutSeconds` | no | How long a forwarded `tools/call` may take (§3.6): an integer 1–86400. Default `300`. |
| `servers` | yes | 1–32 servers, in order: `name` (§4.1), `command` (the executable), `args` (array of strings, default `[]`), `env` (object of string values, default `{}`). |

The top-level object, `agent`, `timestampPolicy` and each server allow exactly the members
listed; `configuration` allows only the four role names as keys; `env` allows any variable name
except `SIGILL_KEY` and `SIGILL_API_KEY`, compared ignoring ASCII case. The gateway validates the whole file, the
control set included, before it starts a server; an invalid configuration exits with status 2.

A server is started in the gateway's working directory, with the gateway's own environment minus
every variable whose name is `SIGILL_KEY` or `SIGILL_API_KEY` ignoring ASCII case, plus its `env`.

## 10. Command line

```
sigill-mcp-gateway run --config <path>
sigill-mcp-gateway pin --config <path>
sigill-mcp-gateway --version
```

### 10.1 `run`

Starts and initializes every server (§3.7), then serves the client on stdin/stdout. stdout
carries only MCP messages; everything else goes to stderr. Exit status: `0` after the client
closed stdin or a signal (§8.2), `2` for an invalid configuration or a missing API key, `1` when
no server initializes (§3.7) or another error stops the gateway.

### 10.2 `pin`

Prints the `Tool` entities to paste into `cedar.entities` of a control set. `pin` reads only
`configVersion` and `servers` of the configuration (other members are not validated; a
control set may not exist yet) and needs no API key. For each server in turn it starts and
initializes it exactly as `run` does (§3.7), lists it (§4.4), and stops it (§8.2).

Output, on stdout, exactly: `[` and `\n`; then one line per kept entry of every server, sorted by
tool id (unsigned UTF-16 code units; the ids are ASCII), each line two spaces and the JCS form of

```json
{ "uid": { "type": "Tool", "id": <tool id> }, "attrs": { "definitionSha256": <§5.1> }, "parents": [] }
```

lines separated by `,\n`; then `\n]\n`. With no kept entry the output is `[\n\n]\n`. Dropped
entries are reported on stderr (server, index, reason). If any server cannot be started,
initialized or listed, nothing is printed on stdout and the exit status is `1`.

The output pins definitions; the owner of the control set adds `consequential`, tool groups
(`parents`) and rules. See §5.1 for what pinning a whole entry means.

## 11. Authentication and what leaves the machine

The gateway authenticates to the Sigill platform with the system's key (`sgk_…`), read from the
environment variable `SIGILL_KEY`, which signs requests for access and is never sent (RFC 7523).
Without one it reads a tenant API key from `SIGILL_API_KEY`, accepted until 31 January 2027. There is
no other way to pass either. OAuth sign-in is left to a later
version. The gateway calls the SDK's existing sealing and delivery and no other endpoint.

What leaves the machine is what the SDK seals and delivers (Control Set v2 §8; common rules §5
rule 5, §6.1): envelopes and object digests. Arguments, results, definitions and configuration
files stay local; only their SHA-256 digests are sealed. Tool ids are envelope metadata
(`step.tool.name`): server and tool names leave the machine, so neither should contain personal
data.

The gateway's own lines on stderr name tool ids, use ids, seqs, reasons, rule ids, server names
and entry indexes; they MUST NOT contain arguments, results, definitions, message contents, or
the API key. The lines copied from a server's stderr (§3.1) are the server's own output and may
contain anything the server writes.

## 12. Out of scope for v1

- Transports other than stdio (Streamable HTTP, SSE), as client or as server.
- MCP versions other than 2025-06-18, and with them task-augmented requests (§3.7).
- Continuing a run past the bundle limit of 2000 execution artifacts (common rules §7): when
  the SDK refuses the next event, §8.4 applies.
- Recording model calls (agent-model-calls-v1.md): the gateway sees tool calls only.
- Resources, prompts, completions, logging, sampling, elicitation and roots: not offered and not
  relayed (§3.5).
- Asking for and recording human approvals (§6.4).
- OAuth (§11).

## 13. Security considerations

- **Only the path through the gateway is guarded.** An agent that can reach a server, or any
  other tool, without the gateway is not. The client's MCP configuration and the agent's
  environment must leave the gateway as its only way to these servers.
- **The API key is the tenant's.** An agent that can read the gateway's environment or the
  client's MCP configuration holds a key that can seal anything for the tenant, outside any
  run. The key is not passed to servers (§9), but keep it out of reach of the agent itself.
- **Who can write the configuration or the control set controls the policy.** An agent that can
  change them is not stopped by the gateway: it runs under the policy it wrote. That is visible,
  not prevented — the run's sealed control set is then an unapproved or changed policy version
  on the Sigill platform.
- **Parser differentials.** The gateway decides on the message it parsed, and writes what it
  passes on in JCS form. Strict parsing (§3.2), refusing batches, invalid ids and
  malformed messages (§3.3), and dropping `tools/call` notifications (§3.5) leave no line that the
  gateway reads as something else than a server would.
- **Routing.** The gateway's own ids and its routing table (§3.3) mean a server cannot answer a
  request the gateway did not send it, answer the wrong one, or reach the client with a response
  the gateway has not sealed; a client cannot have two requests in flight under one id.
- **Allow-list.** Only the messages of §3.5 pass, and a progress notification passes as numbers
  only: no server text reaches the client outside a sealed result, and none after a halt. A newer MCP feature that could carry a tool's
  result past the guard (such as task results) is not spoken.
- **A pinned definition binds what the server declares, not what it does.** A server that
  behaves differently under an unchanged definition is not detected. A server that changes its
  definition is detected on the first call after the gateway lists it again (§5.2); one that
  changes without `notifications/tools/list_changed` is detected at the next listing.
- What the evidence cannot show is Agent Enforcement v1 §6; in addition, that a call answered
  under §3.2–§3.4 was attempted.

## 14. Test vectors

`test-vectors/16-mcp-gateway/`: strict parsing (§3.2), including nesting of exactly 64 and 65
levels and numbers judged by their exact value; tool ids from (server, tool) pairs and the
reading of tool ids as whole strings (§4); `tools/list` results with member orders, escapes,
Unicode keys and number spellings, their definitions, canonical bytes and digests (§5.1), the
entries dropped and why, a server whose list fails, and the list the client sees (§4.4); the
exact `pin` output (§10.2); argument and result bytes and digests, numbers reduced to doubles
and malformed responses (§6.2, §6.3, §3.6); the refusal for every reason (§7); and the gateway's
own answers (§3.2–§3.4), including invalid and repeated ids, task-augmented calls and methods
outside the allow-list.

## 15. Decisions and open questions

- **No escaping of tool names.** A name outside MCP's recommended character set is dropped, not
  escaped: an escaping scheme would be one more thing every control-set author must apply by
  hand, and a dropped tool cannot be called, so it fails closed.
- **The definition is the whole entry** (§5.1): descriptions are security-relevant.
- **A refusal is a result, not an error.** A JSON-RPC error tells the client the request was
  malformed; a tool error tells the model the tool could not be used, which is what happened.
- **Allow-list and a pinned MCP version.** Passing unknown methods through would let any new
  protocol feature bypass the guard; v1 speaks one version and the messages it understands.
- **What is passed on is what was sealed.** Arguments and results travel in their JCS form, so
  the server runs with, and the client receives, exactly the sealed bytes.
- **One server's failure is its own.** A server whose list fails loses its tools; the others
  keep theirs.
- **Lazy start.** The run starts at the first tool call: until then the agent has done nothing
  the gateway can see, and an idle session costs no seals.
- **Open:** asking a person for approval through MCP elicitation, and recording it as a bound
  approval; HTTP transports; newer MCP versions; signing in with OAuth instead of an API key.
