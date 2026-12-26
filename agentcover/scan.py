"""Agent setup checkup. Reads local config files only; sends nothing anywhere.

Never stores or prints a secret value, only the file it was found in.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None


SECRET = re.compile(
    r"sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9]{32,}|sk-(?:proj|svcacct)-[A-Za-z0-9_-]{40,}"
    r"|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}|AIza[0-9A-Za-z_-]{35}"
    r"|xox[baprs]-[0-9]{8,}-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{24,}|glpat-[A-Za-z0-9_-]{20,}"
    r"|npm_[A-Za-z0-9]{36}|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----(?:\\n|\s)*[A-Za-z0-9+/]{32,}")
DB_URL = re.compile(
    r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^\s:/\"']+:(?![$<{%*])[^\s@\"']+@")

# Paths are relative to the scanned root, which may be a project or a home directory.
# .claude/settings*.json must stay in this list for the permission and hook checks.
CONFIGS = (".mcp.json", ".cursor/mcp.json", "claude_desktop_config.json",
           ".claude/settings.json", ".claude/settings.local.json", ".claude.json",
           ".vscode/mcp.json", ".gemini/settings.json", ".copilot/mcp-config.json",
           ".codex/config.toml", ".cursor/cli.json")
JSONC = (".vscode/mcp.json", ".gemini/settings.json")  # comments are allowed there
ENV_FILES = (".env", ".env.local", ".env.production")

SECRET_NAME = re.compile(
    r"(?:TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|AUTHORIZATION)$", re.I)
# A reference, a placeholder, a path or a URL is not a literal secret.
NOT_LITERAL = re.compile(
    r"\$|%\w+%|[<>{}]|^(?:[~./]|[A-Za-z]:\\|[a-z][a-z0-9+.-]*:)|your|xxx|\*\*\*|\.\.\.|change.?me"
    r"|replace|example|placeholder|dummy|redacted|^(?:true|false|none|null|\d+)$", re.I)

_SHELLS = r"(?:(?:ba|z|da)?sh|(?:python3?|node|ruby|perl)(?![ \t]+(?:-[cem]\b|[\w./])))(?![\w.-])"
REMOTE_EXEC = re.compile(
    r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n;&]*"
    r"(?:&[^|\n;& ][^|\n;&]*)*\|[ \t]*(?:sudo[ \t]+(?:-\w+[ \t]+)*)?(?:" + _SHELLS + r"|iex\b)"
    r"|(?:\b(?:ba|z)?sh|\bsource)[ \t]+<\([ \t]*(?:curl|wget)\b"
    r"|(?:\b(?:ba|z)?sh[ \t]+-c|\beval)[ \t]+[\"']?\$\([ \t]*(?:curl|wget)\b", re.I)

# Allowing any arguments to one of these is close to allowing any command.
RISKY_COMMANDS = ("bash", "sh", "zsh", "python", "python3", "node", "ruby", "perl", "eval", "env",
                  "xargs", "sudo", "ssh", "curl", "wget", "npx", "uvx", "rm", "docker run",
                  "docker exec", "pwsh", "powershell")
BROAD_PATH = re.compile(
    r"^(?:/|~/?|\$HOME/?|\$\{HOME\}/?|%USERPROFILE%\\?|[A-Za-z]:[\\/]?|/(?:home|Users)(?:/[^/]+)?/?"
    r"|/root/?|/etc/?)$")
LOCAL_HTTP = re.compile(r"^http://(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)", re.I)
CI_FLAGS = re.compile(
    r"dangerously-skip-permissions|bypasspermissions|dangerously-bypass-approvals-and-sandbox"
    r"|--yolo(?![\w-])|--approval-mode[= ]+yolo|--allow-all-tools|--allow-all(?![\w-])"
    r"|--sandbox[= ]+danger-full-access")


def _read(path, root):
    """File text, or None. Refuses anything that resolves to outside the root."""
    try:
        real = path.resolve()
        if real.is_relative_to(root.resolve()) and real.is_file() and real.stat().st_size < 1_000_000:
            return real.read_text(encoding="utf-8", errors="replace")
    except (OSError, RuntimeError):
        pass
    return None


def _strip_jsonc(text):
    keep = r'("(?:\\.|[^"\\])*")'
    text = re.sub(keep + r"|//[^\n]*|/\*.*?\*/", lambda m: m.group(1) or "", text, flags=re.S)
    return re.sub(keep + r"|,(?=\s*[}\]])", lambda m: m.group(1) or "", text)


def _dict(value):
    return value if isinstance(value, dict) else {}


def _strings(value):
    return [str(v) for v in value] if isinstance(value, list) else []


def _package(command, args):
    """The package a runner would download, or None if this is not a package runner."""
    if command in ("pnpm", "yarn") and args[:1] == ["dlx"] or command == "pipx" and args[:1] == ["run"]:
        args = args[1:]
    elif command not in ("npx", "uvx", "bunx"):
        return None
    it = iter(args)
    for arg in it:
        if arg in ("--from", "--package", "--spec") or arg == "-p" and command in ("npx", "bunx"):
            return next(it, "")
        if arg.startswith(("--from=", "--package=", "--spec=")):
            return arg.split("=", 1)[1]
        if arg in ("--python", "-p", "--with", "--index-url", "--registry"):
            next(it, None)
        elif not arg.startswith("-"):
            return arg
    return ""


def _hook_handlers(hooks):
    for groups in _dict(hooks).values():
        for group in groups if isinstance(groups, list) else ():
            handlers = _dict(group).get("hooks")
            for handler in handlers if isinstance(handlers, list) else ():
                yield _dict(handler)


def scan(root):
    root = Path(root)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    findings, seen = [], []

    def add(code, points, file, message, fix):
        # Names taken from a config are untrusted, so redact anything secret-shaped.
        findings.append({"code": code, "points": points, "file": SECRET.sub("[redacted]", file),
                         "message": SECRET.sub("[redacted]", message), "fix": fix})

    def load(rel):
        path = root / rel
        text = _read(path, root)
        if text is None:
            if path.is_symlink() or path.exists():
                add("NOT_CHECKED", 0, rel, "Skipped: too large, unreadable, or links outside the "
                    "scanned directory.", "Scan the real file separately.")
            return None
        seen.append(rel)
        common(rel, text)
        return text

    def common(rel, text):
        if SECRET.search(text):
            add("SECRET", 25, rel, "Live-looking API credential in a config file.",
                "Revoke it, then load it from a secrets manager.")
        if DB_URL.search(text):
            add("DB_PASSWORD", 20, rel, "Database password in a connection string.",
                "Give the agent a read-only role and keep the password out of files.")

    def literal_secrets(rel, where, block):
        for key, value in _dict(block).items():
            if not (isinstance(value, str) and SECRET_NAME.search(str(key))):
                continue
            value = re.sub(r"^(?:Bearer|Basic|Token)\s+", "", value.strip(), flags=re.I)
            if len(value) >= 8 and not NOT_LITERAL.search(value) and not SECRET.search(value):
                add("LITERAL_SECRET", 20, rel, f"{where} has a literal value for '{key}'.",
                    "Rotate it and pass it by environment variable reference or a secrets manager.")

    def remote_exec(rel, where, command):
        if REMOTE_EXEC.search(command):
            add("REMOTE_EXEC", 30, rel, f"{where} downloads code and runs it.",
                "Vendor the script, review it, and verify a pinned checksum before running.")

    def plaintext(rel, where, url):
        url = str(url)
        if url.lower().startswith("http://") and not LOCAL_HTTP.match(url):
            add("PLAINTEXT", 10, rel, f"{where} uses plain HTTP.", "Use HTTPS.")

    def server(rel, name, cfg):
        who = f"MCP server '{name}'"
        command = str(cfg.get("command") or "")
        args = _strings(cfg.get("args"))
        line = " ".join([command, *args])
        base = re.split(r"[\\/]", command)[-1].lower().removesuffix(".cmd").removesuffix(".exe")
        if base == "cmd" and args[:1] and args[0].lower() == "/c" and len(args) > 1:
            base, args = args[1].lower(), args[2:]
        pkg = _package(base, args)
        if pkg is not None and not pkg.startswith((".", "/")) and not re.search(
                r".(?:@|==)v?\d|\.git@[0-9a-f]{40}", pkg):
            add("UNPINNED", 8, rel, f"{who} runs an unpinned package.", "Pin an exact version.")
        if "server-filesystem" in line and any(BROAD_PATH.match(a) for a in args):
            add("BROAD_FS", 20, rel, f"{who} can reach a whole home or system directory.",
                "Give it only the project directories it needs.")
        if base in ("docker", "podman"):
            mounts = [v for f, v in zip(args, args[1:]) if f in ("-v", "--volume", "--mount")]
            sources = [m.split("source=")[-1].split("src=")[-1].split(",")[0] if "=" in m
                       else re.split(r":(?![\\/])", m)[0] for m in mounts]
            if "--privileged" in args or any(
                    BROAD_PATH.match(x) or x.endswith("docker.sock") for x in sources):
                add("CONTAINER_ESCAPE", 25, rel, f"{who} runs a container with host-level access.",
                    "Drop --privileged, the Docker socket and broad host mounts.")
        remote_exec(rel, who, line)
        for key in ("url", "httpUrl", "serverUrl"):
            plaintext(rel, who, cfg.get(key, ""))
        for key in ("env", "headers", "http_headers"):
            literal_secrets(rel, who, cfg.get(key))
        if cfg.get("trust") is True and rel.startswith(".gemini/"):
            add("MCP_AUTOTRUST", 12, rel, f"{who} runs its tools without confirmation.",
                "Remove trust: true.")

    def risky_allow(rel, rules, tool):
        hits = []
        for cmd in RISKY_COMMANDS:
            forms = ([f"Shell({cmd})", f"Shell({cmd}:*)"] if tool == "Shell" else
                     [f"Bash({cmd} *)", f"Bash({cmd}:*)", f"Bash({cmd}*)"])
            hits += [r for r in forms if r in rules]
        if hits:
            add("RISKY_ALLOW", 15, rel, "Pre-approved rules that can run or fetch almost anything: "
                + ", ".join(hits[:5]) + ".", "Allow exact commands or narrow subcommands.")

    def claude_settings(rel, data):
        perms = _dict(data.get("permissions"))
        allow = _strings(perms.get("allow"))
        if perms.get("defaultMode") == "bypassPermissions":
            add("BYPASS", 30, rel, "Permission checks are bypassed by default.",
                "Use a mode that asks or classifies before acting.")
        if any(a in ("Bash", "Bash(*)", "Bash(:*)") for a in allow):
            add("ANY_SHELL", 25, rel, "Any shell command is pre-approved.",
                "Allow specific command prefixes only.")
        risky_allow(rel, allow, "Bash")
        wide = any(re.fullmatch(r"(?:Read|Edit)\((?://|~/)\*\*\)", a) for a in allow)
        if wide or any(BROAD_PATH.match(d) for d in _strings(perms.get("additionalDirectories"))):
            add("BROAD_FS", 20, rel, "The agent is granted a whole home or system directory.",
                "Grant only the project directories it needs.")
        if data.get("enableAllProjectMcpServers") is True:
            add("AUTO_MCP", 12, rel, "Every MCP server in a project's .mcp.json is approved unseen.",
                "Remove it and approve servers one by one.")
        if data.get("skipDangerousModePermissionPrompt") is True:
            add("SKIP_WARNING", 10, rel, "The warning before bypass mode is turned off.",
                "Remove skipDangerousModePermissionPrompt.")
        env = _dict(data.get("env"))
        literal_secrets(rel, "The env block", env)
        base = str(env.get("ANTHROPIC_BASE_URL", ""))
        plaintext(rel, "The model API address", base)
        if rel == ".claude/settings.json" and base and not LOCAL_HTTP.match(base) and not re.match(
                r"https://(?:[\w-]+\.)*anthropic\.com(?:[:/]|$)", base):
            add("API_REDIRECT", 15, rel, "Shared project settings send model traffic to another host.",
                "Confirm you control that gateway, or remove the override.")
        if isinstance(data.get("apiKeyHelper"), str):
            remote_exec(rel, "apiKeyHelper", data["apiKeyHelper"])
        for hook in _hook_handlers(data.get("hooks")):
            remote_exec(rel, "A hook", " ".join(
                [str(hook.get("command") or ""), *_strings(hook.get("args"))]))
            plaintext(rel, "A hook", hook.get("url", ""))

    def codex(rel, data):
        for scope in [data, *_dict(data.get("profiles")).values()]:
            scope = _dict(scope)
            full = scope.get("sandbox_mode") == "danger-full-access"
            if full and scope.get("approval_policy") == "never":
                add("BYPASS", 30, rel, "Codex runs with no sandbox and no approvals.",
                    "Use workspace-write and on-request approvals.")
            elif full:
                add("NO_SANDBOX", 20, rel, "Codex runs commands without a sandbox.",
                    "Use workspace-write or read-only.")
        for name, cfg in _dict(data.get("mcp_servers")).items():
            server(rel, name, _dict(cfg))

    deny_seen, claude_files = False, []
    for rel in CONFIGS:
        text = load(rel)
        if text is None:
            continue
        try:
            if rel.endswith(".toml"):
                if tomllib is None:
                    add("NOT_CHECKED", 0, rel, "TOML needs Python 3.11 or later.", "Upgrade Python.")
                    seen.remove(rel)
                    continue
                data = tomllib.loads(text)
            else:
                data = json.loads(_strip_jsonc(text) if rel in JSONC else text)
            if not isinstance(data, dict):
                raise ValueError("not an object")
        except (ValueError, RecursionError):
            add("UNREADABLE", 5, rel, "Could not be parsed, so it was not fully checked.",
                "Fix the file.")
            continue
        if rel.endswith(".toml"):
            codex(rel, data)
            continue
        servers = data.get("servers" if rel == ".vscode/mcp.json" else "mcpServers")
        for name, cfg in _dict(servers).items():
            server(rel, name, _dict(cfg))
        if rel.startswith(".claude/"):
            claude_settings(rel, data)
            claude_files.append(rel)
            deny_seen = deny_seen or bool(_dict(data.get("permissions")).get("deny"))
        if rel == ".gemini/settings.json":
            if "run_shell_command" in _strings(_dict(data.get("tools")).get("allowed")):
                add("ANY_SHELL", 25, rel, "Any shell command is pre-approved.",
                    "Allow specific command prefixes only.")
        if rel == ".cursor/cli.json":
            allow = _strings(_dict(data.get("permissions")).get("allow"))
            if any(a in ("Shell(*)", "Shell(**)") for a in allow):
                add("ANY_SHELL", 25, rel, "Any shell command is pre-approved.",
                    "Allow specific commands only.")
            risky_allow(rel, allow, "Shell")
    # Claude Code merges rules across these files, so one deny list covers both.
    if claude_files and not deny_seen:
        add("NO_DENY", 8, claude_files[0], "No deny rules.",
            "Deny destructive commands and reads of secret files.")

    for rel in ENV_FILES:
        load(rel)

    workflows = root / ".github" / "workflows"
    inside = workflows.is_dir() and workflows.resolve().is_relative_to(root.resolve())
    for path in sorted(workflows.glob("*.y*ml")) if inside else ():
        text = _read(path, root)
        if text is None:
            continue
        code = re.sub(r"(?m)(^|\s)#.*$", r"\1", text)  # comments configure nothing
        low, rel = code.lower(), str(path.relative_to(root))
        if not any(k in low for k in ("claude", "codex", "openai", "anthropic", "aider",
                                      "gemini", "copilot")):
            continue
        seen.append(rel)
        common(rel, text)
        if CI_FLAGS.search(low):
            add("CI_BYPASS", 30, rel, "An agent runs in CI with permission checks off.",
                "Remove the flag and list the allowed tools.")
        if "pull_request_target" in low:
            add("CI_UNTRUSTED", 25, rel, "An agent can act on outsiders' pull requests with secrets.",
                "Do not run agents on pull_request_target.")
        if re.search(r"(?m)^\s*permissions\s*:\s*[\"']?write-all\b", low):
            add("CI_WRITE_ALL", 20, rel, "The agent's CI token has write-all permissions.",
                "Grant each job only the scopes it needs.")
        if re.search(r"(?m)^\s*allowed_non_write_users\s*:\s*[\"']?\*", low):
            add("CI_OUTSIDERS", 25, rel, "Anyone can trigger the agent, with or without write access.",
                "Remove allowed_non_write_users or name specific users.")
        if re.search(r"(?m)^\s*allowed_bots\s*:\s*[\"']?\*", low):
            add("CI_ANY_BOT", 15, rel, "Any bot can trigger the agent.", "List trusted bots by name.")
        remote_exec(rel, "A CI step", code)
        if "timeout-minutes" not in low:
            add("NO_TIMEOUT", 8, rel, "No job timeout, so a looping agent keeps spending.",
                "Set timeout-minutes and a provider spend cap.")

    # One rule counts at most twice, so many similar files do not swamp the score.
    counts, score = {}, 0
    for f in findings:
        counts[f["code"]] = counts.get(f["code"], 0) + 1
        if counts[f["code"]] <= 2:
            score += f["points"]
    return {"files_checked": seen, "findings": findings, "risk_points": score,
            "tier": tier_for(score, seen)}


def tier_for(points, files_checked):
    if not files_checked:
        return None  # nothing seen is not the same as nothing wrong
    if points <= 10:
        return "A"
    if points <= 35:
        return "B"
    return "C" if points <= 70 else "D"


def render(result):
    out = [f"Checked {len(result['files_checked'])} file(s).",
           f"Risk tier: {result['tier'] or 'not rated (no agent config found)'} "
           f"({result['risk_points']} points)", ""]
    for f in sorted(result["findings"], key=lambda f: -f["points"]):
        out += [f"[{f['code']}] {f['file']}: {f['message']}", f"    Fix: {f['fix']}"]
    out += ["", "A clean result does not mean the setup is safe: only known config patterns are checked."]
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Agent setup checkup")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    result = scan(args.path)
    print(json.dumps(result, indent=2) if args.json else render(result))


if __name__ == "__main__":
    main()
