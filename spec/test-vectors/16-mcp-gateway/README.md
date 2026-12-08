# Vector 16 — MCP gateway

The pure parts of the gateway (`agent-mcp-gateway-v1.md`): everything that can be checked without
a running gateway, a server or a network. `_generate.py` is the reference computation; it uses
[`jcs`](https://pypi.org/project/jcs/) 0.2.1, as vectors 01, 02 and 10.

| File | Content |
|---|---|
| `cases.json` | The source: the gateway version and the configured `servers`; (server, tool) pairs, invalid server and tool names and strings to read as tool ids (§4); `strictJson` lines every implementation accepts and rejects (§3.2); `invalidLists` (§4.4); arguments as exact text (`null`: absent) and arguments that are not an object; server responses to a `tools/call` as exact lines, malformed ones included (§3.6); refusals (`id`, `reason`, `rules`, `runHalted`); `gatewayAnswers`: client lines the gateway answers itself, with the ids of the client requests `outstanding` at the time (§3.2–§3.4). |
| `tools-list/<server>.json` | The `tools/list` result each configured server returns, as exact text: member orders, `\u` escapes (an escaped surrogate pair included), Unicode keys and number spellings that JCS must normalise, and entries the gateway drops. `broken.json` is not strict (an integer beyond 2^53), so that server's list fails and only that server loses its tools. |
| `expected.json` | `toolIds.pairs` (the tool id of each pair), `toolIds.parse` (server and tool, or `invalid`); `strictJson` (names accepted and rejected); `definitions` (per kept entry: server, index in its joined list, tool id, `canonical` = the exact JCS text of the entry, `definitionSha256`); `dropped` (server, index, reason); `failedServers`; `clientToolsListResult` (the exact JCS text of the `result` the client receives); `invalidLists`; `arguments` and `results` (`canonical` = the exact bytes handed to the guard and passed on, and their SHA-256; `invalid` for a malformed response); `refusals` and `gatewayAnswers` (the JSON-RPC message, which the gateway writes in JCS form; `null` for no answer). Numbers in this file are written in JCS form. |
| `pin-output.txt` | The exact stdout of `sigill-mcp-gateway pin` (§10.2) for the servers whose lists succeed (`fs`, `crm-api`, `my_tools`). With `broken` configured as well, `pin` prints nothing and exits with status 1. |

The canonical texts are compared as UTF-8 bytes. `canonical` of `crm-api`'s first tool contains
a raw U+2028 and a supplementary character, and orders the keys `""`, `Z`, `_`, `a`, `é`, `€`,
`😀`, `！` — UTF-16 code-unit order, in which U+1F600 sorts before U+FF01. The numbers `1.0`,
`-0.0`, `1.5E+3`, `100e-2`, `123.456e-2`, `12.5e1` and `5e-324` become `1`, `0`, `1500`, `1`,
`1.23456`, `125` and `5e-324`; in arguments, `0.1000000000000000000001`, `1e-400` and
`9007199254740993.5` become `0.1`, `0` and `9007199254740994` (§6.2).

The SDK tests check `strictJson` with each SDK's strict parser (the one Control Set v2 §2 uses),
tool-id reading with the pattern of §4.3, and every digest with each SDK's canonicalizer. The
rest needs the gateway and is checked once it exists.

Regenerate from the repository root (CI fails when the committed files differ):

```bash
pip install "jcs==0.2.1"
python spec/test-vectors/16-mcp-gateway/_generate.py
```
