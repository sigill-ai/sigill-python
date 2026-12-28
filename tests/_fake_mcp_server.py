"""A tiny MCP server over stdio for the gateway tests: ``python _fake_mcp_server.py <tools file> [<log file>]``.

``tools/list`` answers with the tools file's text as its ``result``, as written (newlines removed: one message per
line). Every line received is appended to the log file. ``tools/call`` by tool name: ``sleep`` never answers,
``exit`` exits, ``fail`` answers a JSON-RPC error, ``progress`` sends a progress notification first; any other tool
answers a result that spells a number as ``1.0``; ``deep``, ``bigint`` and ``methodresult`` answer with lines that are
not strict or not a well-formed response; ``long`` first sends a ``FAKE_LONG``-byte line naming the call's id.

Environment: ``FAKE_PROTOCOL`` sets the protocol version it answers with; ``FAKE_GATE`` makes it stop reading after
its first ``tools/list`` answer until that file exists; ``FAKE_LINGER`` keeps it running after stdin closes;
``FAKE_CHILD_PID`` makes it start a child process and write the child's pid there. At start it writes to stderr the
names of the variables named ``SIGILL_KEY`` or ``SIGILL_API_KEY`` in any ASCII case that it received, and ``FAKE_MARK``.
"""
import json
import os
import subprocess
import sys
import time


def main() -> None:
    tools_text = open(sys.argv[1], encoding="utf-8").read().replace("\r", "").replace("\n", "")
    log = open(sys.argv[2], "ab") if len(sys.argv) > 2 else None
    out = sys.stdout.buffer
    keys = [k for k in os.environ if k.isascii() and k.upper() in ("SIGILL_KEY", "SIGILL_API_KEY")]
    sys.stderr.write(f"fake server ready\nenv:{','.join(keys)}\nmark:{os.environ.get('FAKE_MARK', '')}\n")
    sys.stderr.flush()
    if os.environ.get("FAKE_CHILD_PID"):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        with open(os.environ["FAKE_CHILD_PID"], "w") as f:
            f.write(str(child.pid))
    gate = os.environ.get("FAKE_GATE")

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
            while gate and not os.path.exists(gate):
                time.sleep(0.02)
            gate = None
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
            if name == "deep":
                send(f'{{"jsonrpc":"2.0","id":{i},"x":' + "[" * 200000 + "]" * 200000 + "}")
                continue
            if name == "bigint":
                send(f'{{"jsonrpc":"2.0","id":{i},"result":{{"n":' + "1" * 5000 + "}}")
                continue
            if name == "methodresult":
                send(f'{{"jsonrpc":"2.0","id":{i},"method":"x","result":{{}}}}')
                continue
            if name == "long":
                send(f'{{"jsonrpc":"2.0","id":{i},"pad":"' + "x" * int(os.environ["FAKE_LONG"]) + '"}')
            if name == "progress":
                token = json.dumps(params["_meta"]["progressToken"])
                send(f'{{"jsonrpc":"2.0","method":"notifications/progress","params":{{"progressToken":{token},'
                     f'"progress":1,"total":2,"message":"halfway"}}}}')
            text = json.dumps(json.dumps(params.get("arguments")))
            send(f'{{"jsonrpc":"2.0","id":{i},"result":{{"content":[{{"type":"text","text":{text}}}],'
                 f'"isError":false,"n":1.0}}}}')
    if os.environ.get("FAKE_LINGER"):
        time.sleep(60)


if __name__ == "__main__":
    main()
