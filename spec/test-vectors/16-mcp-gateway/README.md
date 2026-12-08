# Vector 16 — MCP gateway

The pure parts of the gateway (`agent-mcp-gateway-v1.md`): everything that can be checked without
a running gateway, a server or a network. `_generate.py` is the reference computation; it uses
[`jcs`](https://pypi.org/project/jcs/) 0.2.1, as vectors 01, 02 and 10.

| File | Content |
|---|---|
| `cases.json` | The source: (server, tool) pairs and server and tool names that are invalid (§4.1–§4.2); strings to read as tool ids (§4.3); the configured `servers`; `tools/list` responses that are not strict JSON (§3.2), as exact text; arguments as exact text (`null`: absent); arguments that are not an object (§3.4); server responses to a `tools/call` as exact lines; refusals (`id`, `reason`, `rules`, `runHalted`); client lines the gateway answers itself (§3.4). |
| `tools-list/<server>.json` | The `tools/list` result each configured server returns, as exact text: member orders, escapes, Unicode keys and number spellings that JCS must normalise, and entries the gateway drops. |
| `expected.json` | `toolIds.pairs` (the tool id of each pair), `toolIds.parse` (server and tool, or `invalid`); `definitions` (per kept entry: server, index in its list, tool id, `canonical` = the exact JCS text of the entry, `definitionSha256`); `dropped` (server, index, reason); `clientToolsList` (the result the client receives); `invalidResponses` (names of the cases every implementation rejects); `arguments` and `results` (`canonical` = the exact bytes handed to the guard, and their SHA-256); `refusals` and `protocolErrors` (the exact JSON-RPC message, `null` for no answer). |
| `pin-output.txt` | The exact stdout of `sigill-mcp-gateway pin` for these servers (§10.2). |

The canonical texts are compared as UTF-8 bytes; the messages as JSON values. `canonical` of
`crm-api`'s first tool contains a raw U+2028 and a supplementary character, and orders the keys
`""`, `Z`, `_`, `a`, `é`, `€`, `😀`, `！` — UTF-16 code-unit order, in which U+1F600 sorts before
U+FF01. The numbers `1.0`, `-0.0`, `1.5E+3`, `100e-2`, `123.456e-2`, `12.5e1` and `5e-324`
become `1`, `0`, `1500`, `1`, `1.23456`, `125` and `5e-324`.

Regenerate from the repository root (CI fails when the committed files differ):

```bash
pip install "jcs==0.2.1"
python spec/test-vectors/16-mcp-gateway/_generate.py
```
