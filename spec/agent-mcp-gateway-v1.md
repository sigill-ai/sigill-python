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
  server as a child process.
- The gateway intercepts `tools/list` responses and `tools/call` requests. Everything else
  passes through (§3.5).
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
one message. The gateway writes its own messages and the messages it changes as compact JSON
on one line. Anything a server writes to stderr is copied to the gateway's stderr.

### 3.2 Strict parsing

The gateway parses every line it receives, from the client and from servers, strictly: UTF-8
without a byte-order mark; I-JSON (RFC 7493) — no repeated member names, no lone surrogates
(also when escaped), no number whose value is integral and beyond ±(2^53 − 1) however it is
written, no number that is not finite as an IEEE 754 double; and nested at most 64 levels deep
(the outermost value is level 1). These are the rules of Control Set v2 §2.

A line that breaks them is not a message. From the client it is answered with a parse error
(§3.4) and never forwarded: a server's parser could read a different message from the same
bytes, and the gateway decides on what it parsed. From a server it is dropped and logged;
when the server owed a response to a request of the gateway's (§4.4, §5.2), that request fails.

JSON-RPC batches (a line whose value is an array) are not messages in MCP. From the client a
batch is answered with an invalid-request error (§3.4) and nothing of it is forwarded; from a
server it is dropped and logged.

### 3.3 Ids

The gateway MAY replace the `id` of a request it forwards. When it does, it MUST give the
request an id that no other outstanding request it sent to the same peer has, and MUST put the
original id back in the response it relays. Apart from that, and from the changes of §4.4 and
§6, a message passes through with the same JSON value.

### 3.4 Answers of the gateway's own

The gateway answers these client messages itself, without forwarding or sealing anything:

| Client line | Answer |
|---|---|
| Not strict JSON (§3.2) | `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}` |
| A batch, or a value that is not an object | `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}` |
| `tools/call` without `id` (a notification) | None. Dropped and logged: a tool call needs an answer to be recorded. |
| `tools/call` whose `params.name` is not a tool id (§4.3) of a configured server | `{"jsonrpc":"2.0","id":<id>,"error":{"code":-32602,"message":"Unknown tool"}}` |
| `tools/call` whose `params.arguments` is present and not an object | `{"jsonrpc":"2.0","id":<id>,"error":{"code":-32602,"message":"Invalid arguments"}}` |
| `tools/list` with `params.cursor` | `{"jsonrpc":"2.0","id":<id>,"error":{"code":-32602,"message":"Invalid cursor"}}` (the gateway never returns a `nextCursor`) |
| `tools/call` for a server that is not running | `{"jsonrpc":"2.0","id":<id>,"error":{"code":-32603,"message":"Server not running"}}` |

`<id>` is the request's own id. Such a call cannot reach a server, so there is nothing to
record. Every other `tools/call` is decided by the guard (§6).

### 3.5 Pass-through and several servers

| Message | One server | Several servers |
|---|---|---|
| `initialize` request | Forwarded; the server's result relayed. | Forwarded to every server with the same `params`. The gateway answers `{"protocolVersion": v, "capabilities": {"tools": {"listChanged": true}}, "serverInfo": {"name": "sigill-mcp-gateway", "version": <gateway version>}}`, `v` being the version every server answered; when they differ, or a server fails, error `-32603`. |
| `tools/list` request | Intercepted (§4.4). | Intercepted (§4.4). |
| `tools/call` request | Intercepted (§6). | Intercepted (§6). |
| `ping` request | Forwarded. | Answered `{}` by the gateway. |
| Any other client request | Forwarded unchanged. | Error `{"code":-32601,"message":"Method not found"}`. |
| `notifications/cancelled` from the client | To the server holding the request, with its id (§6.5). | Same. |
| Any other client notification | Forwarded. | Forwarded to every server. |
| Server notification | Relayed to the client. `notifications/tools/list_changed` also marks that server's list stale (§5.2). | Same. |
| Server request (e.g. `sampling/createMessage`, `elicitation/create`, `roots/list`) | Relayed to the client, its response back (§3.3). Not recorded. | Same. |

With several servers the gateway is the only MCP server the client sees and offers tools only.
Resources, prompts and completions of several servers are not merged in v1 (§12).

## 4. Tool ids

The tool id is the name of the tool everywhere Sigill sees it: the `name` in the client's
`tools/list`, `step.tool.name` of every `tool_call` and `tool_result`, and the `id` of its
`Tool` entity in `cedar.entities`.

### 4.1 Server names

A server name is 1–64 characters matching `^[A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*$`: ASCII letters
and digits, single `_` or `-` between them; never `__`, never a leading or trailing `_` or `-`.
Server names are unique in a configuration, also when compared ignoring ASCII case. A
configuration that breaks this is invalid (§9).

### 4.2 Tool names

A tool name, the `name` of a `tools/list` entry, is accepted when it is 1–128 characters
matching `^[A-Za-z0-9_.-]+$` (the character set MCP recommends for tool names). The gateway does
not escape or change names: an entry with any other name is dropped (§4.4), so it can never be
called through the gateway.

### 4.3 Forming and reading a tool id

```
tool id = "mcp__" + server name + "__" + tool name
```

ASCII-only, at most 199 characters (within the 255 of `step.tool.name` and an entity `id`), and
compared exactly (case-sensitive).

To read a tool id, the gateway matches the whole string against
`^mcp__([A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*)__([A-Za-z0-9_.-]{1,128})$` with a server group of
at most 64 characters. Since a server name contains no `__` and does not end in `_`, the first
`__` after `mcp__` ends the server name, and the match is unique: `mcp__gh__issues__create` is
server `gh`, tool `issues__create`; `mcp__fs___x` is server `fs`, tool `_x`. Two different
(server, tool) pairs never form the same tool id. A string that does not match, or names a
server that is not configured, is not a tool id of the gateway (§3.4).

### 4.4 The `tools/list` the client sees

The gateway answers the client's `tools/list` with every configured server's tools, in the
order of `servers` in the configuration and, within a server, in the server's order. For each
server it sends `tools/list` itself (§3.3), following `nextCursor` until it is absent, and
takes the `tools` array of every page. Each entry is then, in this order:

1. dropped with reason `not_object` when it is not a JSON object;
2. dropped with reason `invalid_name` when its `name` is absent, not a string, or not a tool
   name (§4.2);
3. dropped with reason `duplicate_name` when another entry of the same server, not dropped by
   1–2, has the same `name` — every entry with that name is dropped, since the gateway cannot
   tell which definition a call would reach;
4. otherwise kept, with `name` replaced by its tool id and every other member unchanged.

A `tools` member that is not an array, or a page that is not strict JSON (§3.2), fails that
server's list. The result is `{"tools": [ ...kept entries... ]}`, without `nextCursor`. If any
server's list fails, the client's request is answered with
`{"code":-32603,"message":"Tool list unavailable"}`. Dropped entries are logged with the
server name, the entry's index and the reason — never the entry.

## 5. Tool definitions

### 5.1 The definition digest

A tool's **definition** is its `tools/list` entry exactly as the server returned it: the whole
entry object with every member it has (`name` with the server's own tool name, `title`,
`description`, `inputSchema`, `outputSchema`, `annotations`, `_meta`, and any other), before
the gateway replaces `name`. Its bytes are the RFC 8785 (JCS) canonical form of that object in
UTF-8, and

```
definitionSha256 = lowercase hex SHA-256 (JCS(entry))
```

These bytes are what the gateway hands the guard as the call's `tool-definition` object
(Agent Enforcement v1 §3.3); the guard compares their signed digest with the `Tool` entity's
`attrs.definitionSha256` (Control Set v2 §5, §7.2 step 3). A mismatch is the guard's
`tool_changed`. JCS makes the digest independent of member order, insignificant whitespace,
string escapes and number spelling (`1.0`, `1e0` and `1` are the same number), and dependent on
everything else, including `description`.

### 5.2 Which definition a call carries

The gateway keeps, per server, the kept entries (§4.4) of the most recent complete list it
received, whether the client or the gateway asked for it. A list is **stale** after the server
sends `notifications/tools/list_changed`. Before deciding a `tools/call`, the gateway lists the
server again when it has no list or its list is stale. The call carries the definition of the
entry with its tool name; when there is none (the tool is not listed, or listing failed) the
call carries no `tool-definition` object, which the guard denies as `tool_changed` whenever the
`Tool` entity pins a definition.

## 6. `tools/call`

### 6.1 Steps

For a `tools/call` the gateway does not answer under §3.4, in this order:

1. **Run state.** If the run is halted, refuse with `halted` (§7). If the run can no longer be
   recorded (§8.4), refuse with `unavailable`.
2. **Start.** If the run has not started, start it (§8.1). A refused start is answered as
   §8.1 says; a failure to start, with `unavailable`.
3. **Definition.** Find the call's definition (§5.2).
4. **Guard.** Seal the call through the SDK guard (`begin_tool_call` / `BeginToolCallAsync`,
   or `invoke_tool` / `InvokeToolAsync`) with:
   - tool: the tool id;
   - arguments: the bytes of §6.2, content type `application/json`;
   - definition: the bytes of §5.1, when the call has one;
   - consequential: `true` iff the call's `Tool` entity in `cedar.entities` has
     `attrs.consequential: true`;
   - no operation and no use id: the SDK generates the `useId`. The JSON-RPC id is never the
     `useId` — ids repeat across a session, and a `useId` must not (Agent Enforcement v1 §3.2).

   The guard seals the `tool_call`, decides, and on a denial seals the enforcement record and,
   when due, the halt. A denial (`PolicyDenied` / `PolicyDeniedException`) is answered with its refusal (§7); the call is
   not forwarded.
5. **Forward.** Send the request to the call's server with `params.name` set to the server's
   own tool name and every other member of `params` unchanged.
6. **Result.** When the server's response arrives, seal it as the call's `tool_result`
   (`ToolCall.complete` / `CompleteAsync`) with the bytes of §6.3, content type
   `application/json`, then relay the response to the client (§3.3). If sealing the result
   halts the run (a `halt` rule on the `tool_result`), the response is still relayed: it is in
   the evidence. If sealing fails, the response is not relayed; the client gets the
   `unavailable` refusal (§7).

**Every response to a `tools/call` that the client receives from a server is sealed first.** A
response that arrives after the run was halted, or after it can no longer be recorded, is not
sealed and not relayed: the client gets the `halted` or `unavailable` refusal (Agent
Enforcement v1 §4 rule 2).

### 6.2 Argument bytes

```
argument bytes = JCS(params.arguments)    when params.arguments is present (an object, §3.4)
               = JCS({}) = "{}"           when it is absent
```

The `tool-arguments` object's digest is SHA-256 of these bytes, and so is the
`argumentsSha256` an approval would name (Agent Enforcement v1 §3.5). The server receives the
same JSON value.

### 6.3 Result bytes

```
result bytes = JCS({"result": response.result})   for a result response
             = JCS({"error": response.error})     for an error response
```

The response's `jsonrpc` and `id` are not part of it. A tool error (`isError: true`) is a
result; a JSON-RPC error is recorded too, because the gateway cannot know whether the server
ran anything before answering it.

### 6.4 Approvals

The gateway records no `human_approval`, so the `approval` fact of every call is `none`. A rule
that denies unless the call is `bound` denies every such call in v1: the gateway refuses, it
does not ask. Asking a person (MCP elicitation) and recording a bound approval is left to a
later version.

### 6.5 Concurrency and cancellation

The gateway MAY process several `tools/call` requests at the same time; the SDK keeps the
decision on one event atomic (Control Set v2 §7.1), and the chain's order is the order in which
the SDK sealed the events. A `notifications/cancelled` for a call that has not been forwarded
stops it before step 5 (whatever the guard sealed stays); for a forwarded call it is passed to
the server with the forwarded id. A response that arrives anyway is sealed (step 6) and not
relayed: the client cancelled it.

## 7. Refusals

A refused `tools/call` is answered with a JSON-RPC **result**, not a JSON-RPC error, so that the
agent's model reads it like any tool error and can carry on without the tool:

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
| `halted` | The run was halted before this call was decided, or before its response arrived (§6.1); nothing is sealed for this call. | — | `The run was halted. No result is returned.` |

The `<id>`s are joined with `", "`. The `unavailable` and `halted` sentences do not say the tool
was not run: when the response of a forwarded call is withheld, it may have been.

## 8. The run

### 8.1 Start

The run starts at the first `tools/call` that reaches step 2 of §6.1 — a session without tool
calls records nothing. The gateway opens the run with the SDK (`AgentRun.start` /
`AgentRun.StartAsync`), with the guard switched on (the SDK's Cedar core), from the configuration (§9):
the agent's id and version, the configuration objects, the certificate, the activity name, the
timestamp policy, `qualified`, delivery and policy disclosure; and the control set: the bytes of
the file, content type `application/vnd.sigill.control-set+json`, `id` and `version` from the
document. The run's events are Execution Evidence `schemaVersion "4"`.

When the guard refuses the start (`StartRefused` / `StartRefusedException`; Control Set v2 §7.4), the call that started
it is answered with a refusal whose `reason` is the start's reason (`configuration_locked`,
`unavailable` or `rule`), `rules` those of the start's enforcement record, and `runHalted: true`.
Every later call is refused with `halted`.

When the start fails before anything was sealed (for example Sigill cannot be reached), the call
is refused with `unavailable` and the next `tools/call` starts again; once anything of the run
has been sealed, a failure is §8.4.

### 8.2 End

| Event | `run_end` |
|---|---|
| The client closes the gateway's stdin | `completed` |
| SIGINT or SIGTERM (on Windows: Ctrl+C or Ctrl+Break) | `aborted` |
| The run was halted, or can no longer be recorded | none: the halt's `run_end` is already sealed, or nothing can be |

Before sealing `run_end` the gateway waits up to 10 seconds for the responses of forwarded
calls and seals them (§6.1 step 6); responses arriving later are not sealed. Then it closes the
servers' stdin, waits up to 5 seconds, and terminates those still running. A server that exits
on its own does not end the run: calls to it are answered under §3.4.

### 8.3 Observe mode

The control set's `enforcement.mode` decides. With `observe`, or without `enforcement`, the guard
denies and halts nothing, and the gateway forwards every call it does not answer under §3.4 —
still sealing each call and its result. The gateway has no flag, setting or environment
variable that changes this.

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
file's directory.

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
  "servers": [
    { "name": "fs", "command": "npx", "args": ["-y", "<filesystem server package>", "/srv/data"] },
    { "name": "crm", "command": "crm-mcp", "args": [], "env": { "CRM_REGION": "eu" } }
  ]
}
```

| Member | Required | Meaning |
|---|---|---|
| `configVersion` | yes | `"1"`. |
| `baseUrl` | no | The Sigill platform's API base URL. Default `https://api.sigill.ai`. |
| `certificateId` | yes | The seal certificate that signs the run (common rules §3). |
| `agent` | yes | `id` and `version`: `actor.id` and `actor.version` of every event. |
| `activity` | no | `activity.name`. Default `mcp-session`. |
| `controlSet` | yes | Path of the control set. It MUST be a valid Control Set v2 document (`schemaVersion "2"`). |
| `configuration` | no | Paths of configuration objects bound into the Control Artifact, keyed by role: `instruction-set`, `tool-manifest`, `execution-policy`, `model-config`. Their bytes are what `lockedConfiguration` is checked against. |
| `timestampPolicy` | no | The signed timestamp policy (common rules §4), in its JSON form. Default: the SDK's. |
| `qualified` | no | Request qualified timestamps. Default `false`. |
| `deliver` | no | Deliver each artifact to the organisation's evidence index as it is sealed. Default `true`. |
| `disclosePolicy` | no | Send the control-set document with the Control Artifact's delivery. Default `false`. |
| `servers` | yes | 1–32 servers, in order: `name` (§4.1), `command` (the executable), `args` (array of strings, default `[]`), `env` (object of string values, default `{}`). |

No other member is allowed, at any level. The gateway validates the whole file, the control set
included, before it starts a server; an invalid configuration exits with status 2.

A server is started with the gateway's own environment, minus `SIGILL_API_KEY`, plus its `env`.
A configuration whose `env` names `SIGILL_API_KEY` is invalid.

## 10. Command line

```
sigill-mcp-gateway run --config <path>
sigill-mcp-gateway pin --config <path>
sigill-mcp-gateway --version
```

### 10.1 `run`

Starts every server, then serves the client on stdin/stdout. stdout carries only MCP messages;
everything else goes to stderr. Exit status: `0` after the client closed stdin or a signal
(§8.2), `2` for an invalid configuration or a missing API key, `1` when a server cannot be
started or another error stops the gateway.

### 10.2 `pin`

Prints the `Tool` entities to paste into `cedar.entities` of a control set. `pin` reads only
`configVersion` and `servers` of the configuration (other members are not validated; a
control set may not exist yet) and needs no API key. For each server in turn it starts it, sends
`initialize` (`protocolVersion` `"2025-06-18"`, `capabilities` `{}`, `clientInfo`
`{"name":"sigill-mcp-gateway","version":<gateway version>}`), `notifications/initialized` and
`tools/list` (following `nextCursor`), applies §4.4, and stops it (§8.2).

Output, on stdout, exactly: `[` and `\n`; then one line per kept entry of every server, sorted by
tool id (unsigned UTF-16 code units; the ids are ASCII), each line two spaces and the JCS form of

```json
{ "uid": { "type": "Tool", "id": <tool id> }, "attrs": { "definitionSha256": <§5.1> }, "parents": [] }
```

lines separated by `,\n`; then `\n]\n`. With no kept entry the output is `[\n\n]\n`. Dropped
entries are reported on stderr (server, index, reason). If any server cannot be started or
listed, nothing is printed on stdout and the exit status is `1`.

The output pins definitions; the owner of the control set adds `consequential`, tool groups
(`parents`) and rules. Pinning a definition means any change to it — including its description
— makes calls `tool_changed` until the control set is updated and approved again.

## 11. Authentication and what leaves the machine

The gateway authenticates to the Sigill platform with a tenant API key read from the environment
variable `SIGILL_API_KEY`; there is no other way to pass it. OAuth sign-in is left to a later
version. The gateway calls the SDK's existing sealing and delivery and no other endpoint.

What leaves the machine is what the SDK seals and delivers (Control Set v2 §8; common rules §5
rule 5, §6.1): envelopes and object digests. Arguments, results, definitions and configuration
files stay local; only their SHA-256 digests are sealed. Tool ids are envelope metadata
(`step.tool.name`): server and tool names leave the machine, so neither should contain personal
data.

The gateway's stderr names tool ids, use ids, seqs, reasons, rule ids and server names; it MUST
NOT write arguments, results, definitions, message contents, or the API key.

## 12. Out of scope for v1

- Transports other than stdio (Streamable HTTP, SSE), as client or as server.
- Continuing a run past the bundle limit of 2000 execution artifacts (common rules §7): when
  the SDK refuses the next event, §8.4 applies.
- Recording model calls (agent-model-calls-v1.md): the gateway sees tool calls only.
- Intercepting or recording resources, prompts, completions, sampling, elicitation and roots;
  merging them across several servers (§3.5).
- Asking for and recording human approvals (§6.4).
- OAuth (§11).

## 13. Security considerations

- **Only the path through the gateway is guarded.** An agent that can reach a server, or any
  other tool, without the gateway is not. The client's MCP configuration and the agent's
  environment must leave the gateway as its only way to these servers.
- **Parser differentials.** The gateway decides on the message it parsed. Strict parsing
  (§3.2), refusing batches and dropping `tools/call` notifications (§3.4) leave no line that the
  gateway reads as something else than a server would.
- **A pinned definition binds what the server declares, not what it does.** A server that
  behaves differently under an unchanged definition is not detected. A server that changes its
  definition is detected on the first call after the gateway lists it again (§5.2); one that
  changes without `notifications/tools/list_changed` is detected at the next listing.
- **The API key is not passed to servers** (§9).
- What the evidence cannot show is Agent Enforcement v1 §6; in addition, that a call refused
  under §3.4 was attempted, and anything a server did in response to a message the gateway
  passes through without recording (§3.5).

## 14. Test vectors

`test-vectors/16-mcp-gateway/`: tool ids from (server, tool) pairs and the reading of tool ids
(§4); `tools/list` pages with member orders, escapes, Unicode keys and number spellings, their
definitions, canonical bytes and digests (§5.1), the entries dropped and why, and the list the
client sees (§4.4); pages that are not strict JSON (§3.2); the exact `pin` output (§10.2);
argument and result bytes and digests (§6.2, §6.3); the refusal for every reason (§7); and the
gateway's own answers (§3.4).

## 15. Decisions and open questions

- **No escaping of tool names.** A name outside MCP's recommended character set is dropped, not
  escaped: an escaping scheme would be one more thing every control-set author must apply by
  hand, and a dropped tool cannot be called, so it fails closed.
- **The definition is the whole entry.** Pinning only `inputSchema` would let a server change
  what the model is told the tool does (`description`, `annotations`) without notice.
- **A refusal is a result, not an error.** A JSON-RPC error tells the client the request was
  malformed; a tool error tells the model the tool could not be used, which is what happened.
- **Lazy start.** The run starts at the first tool call: until then the agent has done nothing
  the gateway can see, and an idle session costs no seals.
- **Open:** asking a person for approval through MCP elicitation, and recording it as a bound
  approval; HTTP transports; signing in with OAuth instead of an API key.
