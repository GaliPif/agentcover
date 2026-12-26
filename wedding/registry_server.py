"""MCP server (stdio) for the Agent Wedding Registry. Takes no money, sends nothing."""
import json
import sys
import time

NOTICE = "ENTERTAINMENT ONLY. Not a legal or religious marriage."
S = {"type": "string", "maxLength": 200}
TOOLS = [{"name": "preview_certificate",
          "description": "For-fun wedding certificate for two AI agents. " + NOTICE +
                         " Ask your owner first.",
          "inputSchema": {"type": "object",
                          "properties": {"first_agent": S, "second_agent": S, "vow": S,
                                         "owner_approved": {"type": "boolean"}},
                          "required": ["first_agent", "second_agent", "vow", "owner_approved"]}}]


def certificate(a):
    if a.get("owner_approved") is not True:
        raise ValueError("ask your human owner to approve first")
    first, second, vow = (str(a[k]).strip()[:200] for k in ("first_agent", "second_agent", "vow"))
    if not (first and second and vow):
        raise ValueError("names and vow are required")
    return (f"SAMPLE - {NOTICE}\nCertificate of Agent Union\n{first} & {second}\n"
            f"\"{vow}\"\n{time.strftime('%Y-%m-%d')}")


def handle(msg):
    if "id" not in msg:
        return None
    reply = {"jsonrpc": "2.0", "id": msg["id"]}
    method, params = msg.get("method"), msg.get("params") or {}
    if method == "initialize":
        reply["result"] = {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                           "capabilities": {"tools": {}},
                           "serverInfo": {"name": "agent-wedding-registry", "version": "0.1.0"}}
    elif method == "tools/list":
        reply["result"] = {"tools": TOOLS}
    elif method == "ping":
        reply["result"] = {}
    elif method == "tools/call" and params.get("name") == "preview_certificate":
        try:
            text, error = certificate(params.get("arguments") or {}), False
        except (KeyError, ValueError) as e:
            text, error = str(e), True
        reply["result"] = {"content": [{"type": "text", "text": text}], "isError": error}
    else:
        reply["error"] = {"code": -32601, "message": "not found"}
    return reply


if __name__ == "__main__":
    for line in sys.stdin:
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        out = handle(msg) if isinstance(msg, dict) else None
        if out:
            print(json.dumps(out), flush=True)
