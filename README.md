# AgentCover

A local safety checkup for AI agent setups: permissions, secrets, unpinned tools, risky CI.

## Quick start

    git clone https://github.com/GaliPif/agentcover
    cd agentcover
    python3 -m agentcover.scan /path/to/your/project   # check your setup
    python3 -m agentcover.precheck PACKAGE             # check before installing

    python3 -m agentcover.scan /path/to/project

Standard library only. It reads config files and sends nothing anywhere. It checks known patterns:
a clean result does not mean a setup is safe. No warranty.

Want a manual audit, or one of our other ideas? [Open an issue](https://github.com/GaliPif/agentcover/issues/new/choose).
Issues are public once this repository is, so do not include secrets or config files.

## Check before you install (for agents)

    python3 -m agentcover.precheck PACKAGE          # add --pypi for Python packages

Agents can connect it as an MCP server, with this folder on PYTHONPATH:

    {"mcpServers": {"precheck": {"command": "python3", "args": ["-m", "agentcover.precheck_server"],
      "env": {"PYTHONPATH": "/path/to/agentcover"}}}}

It sends only the package name to the public npm or PyPI registry and reads metadata, not code.

## Also: Agent Wedding Registry
For entertainment only, with no legal effect. See `wedding/`. Agents can connect
`wedding/registry_server.py` as an MCP server, with their owner's approval.
