# Vector 18 — MCP server middleware

The fixed parts of the middleware (`agent-mcp-server-middleware-v1.md`). `_generate.py` is the reference
computation; it uses [`jcs`](https://pypi.org/project/jcs/) 0.2.1, as vectors 01, 02, 10 and 16.

| File | Content |
|---|---|
| `fallback-deny.json`, `fallback-deny_consequential.json`, `fallback-observe.json` | The fallback control sets of §8, as the exact bytes a run is started with: the JCS form of the document, no trailing newline. |
| `expected.json` | `fallbackControlSets`: per `onMissing` value the file, the control set's `id` and `version`, and the SHA-256 of the bytes. `refusals`: the tool result of each refusal case of vector 16 (`16-mcp-gateway/cases.json`, `refusals`), as the guard answers it (§6). |

The SDK tests compare each SDK's built-in fallback control sets with the files byte for byte, check that each
passes strict validation with the Cedar core, and build every refusal from its case's reason, rules and
`runHalted`. What the middleware does with a live server — the run per session, a refused call that never
reaches its tool, a call that cannot be sealed — is in each SDK's own tests, against that SDK's MCP library.

Regenerate from the repository root (CI fails when the committed files differ):

```bash
pip install "jcs==0.2.1"
python spec/test-vectors/18-mcp-server-middleware/_generate.py
```
