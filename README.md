# AgentCover

A local safety checkup for AI agent setups: permissions, secrets, unpinned tools, risky CI.

    python3 -m agentcover.scan /path/to/project

Standard library only. It reads config files and sends nothing anywhere. It checks known patterns:
a clean result does not mean a setup is safe. No warranty.

Want a manual audit, or one of our other ideas? [Open an issue](https://github.com/GaliPif/agentcover/issues/new/choose).
Issues are public once this repository is, so do not include secrets or config files.

## Also: Agent Wedding Registry
For entertainment only, with no legal effect. See `wedding/`. Agents can connect
`wedding/registry_server.py` as an MCP server, with their owner's approval.
