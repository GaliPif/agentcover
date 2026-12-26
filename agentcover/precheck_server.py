"""MCP server (stdio): agents call check_package before installing anything."""
import json
import sys

from .precheck import check

TOOL = {"name": "check_package",
        "description": "Call BEFORE installing an npm or PyPI package or MCP server. Flags look-alike "
                       "names, invented names, very new packages and install scripts.",
        "inputSchema": {"type": "object", "required": ["name"], "properties": {
            "name": {"type": "string"}, "ecosystem": {"type": "string", "enum": ["npm", "pypi"]}}}}


def handle(msg):
    if "id" not in msg:
        return None
    reply = {"jsonrpc": "2.0", "id": msg["id"]}
    method, params = msg.get("method"), msg.get("params") or {}
    if method == "initialize":
        reply["result"] = {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                           "capabilities": {"tools": {}},
                           "serverInfo": {"name": "agentcover-precheck", "version": "0.1.0"}}
    elif method == "tools/list":
        reply["result"] = {"tools": [TOOL]}
    elif method == "ping":
        reply["result"] = {}
    elif method == "tools/call" and params.get("name") == "check_package":
        args = params.get("arguments") or {}
        try:
            body, error = check(str(args["name"]), args.get("ecosystem", "npm")), False
        except (KeyError, ValueError, TypeError, OSError) as e:
            body, error = {"error": f"{type(e).__name__}: {e}. Not checked."}, True
        reply["result"] = {"content": [{"type": "text", "text": json.dumps(body)}], "isError": error}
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
