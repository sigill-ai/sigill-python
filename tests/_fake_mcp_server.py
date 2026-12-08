"""A tiny MCP server over stdio for the gateway tests: ``python _fake_mcp_server.py <tools file> [<log file>]``.

``tools/list`` answers with the tools file's text as its ``result``, as written (newlines removed: one message per
line). Every line received is appended to the log file. ``tools/call`` by tool name: ``sleep`` never answers,
``exit`` exits, ``fail`` answers a JSON-RPC error, ``progress`` sends a progress notification first; any other tool
answers a result that spells a number as ``1.0``. ``FAKE_PROTOCOL`` sets the protocol version it answers with.
"""
import json
import os
import sys


def main() -> None:
    tools_text = open(sys.argv[1], encoding="utf-8").read().replace("\r", "").replace("\n", "")
    log = open(sys.argv[2], "ab") if len(sys.argv) > 2 else None
    out = sys.stdout.buffer
    sys.stderr.write("fake server ready\n")
    sys.stderr.flush()

    def send(text: str) -> None:
        out.write(text.encode("utf-8") + b"\n")
        out.flush()

    for line in sys.stdin.buffer:
        if log is not None:
            log.write(line)
            log.flush()
        msg = json.loads(line)
        method, i = msg.get("method"), json.dumps(msg.get("id"))
        if method == "initialize":
            version = json.dumps(os.environ.get("FAKE_PROTOCOL", "2025-06-18"))
            send(f'{{"jsonrpc":"2.0","id":{i},"result":{{"protocolVersion":{version},"capabilities":{{"tools":{{}}}},'
                 f'"serverInfo":{{"name":"fake","version":"1"}}}}}}')
        elif method == "tools/list":
            send(f'{{"jsonrpc":"2.0","id":{i},"result":{tools_text}}}')
        elif method == "tools/call":
            params = msg["params"]
            name = params["name"]
            if name == "sleep":
                continue
            if name == "exit":
                os._exit(0)
            if name == "fail":
                send(f'{{"jsonrpc":"2.0","id":{i},"error":{{"code":-32000,"message":"boom"}}}}')
                continue
            if name == "progress":
                token = json.dumps(params["_meta"]["progressToken"])
                send(f'{{"jsonrpc":"2.0","method":"notifications/progress","params":{{"progressToken":{token},'
                     f'"progress":1,"total":2,"message":"halfway"}}}}')
            text = json.dumps(json.dumps(params.get("arguments")))
            send(f'{{"jsonrpc":"2.0","id":{i},"result":{{"content":[{{"type":"text","text":{text}}}],'
                 f'"isError":false,"n":1.0}}}}')


if __name__ == "__main__":
    main()
