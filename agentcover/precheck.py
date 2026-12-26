"""Check a package before an agent installs it. Looks up public registry metadata only.

Only the package name is sent, to registry.npmjs.org or pypi.org. A result with no flags
does not mean the package is safe: the code itself is not inspected.
"""
import argparse
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# Well-known names that look-alike packages tend to imitate. Not exhaustive.
KNOWN = {"npm": ["@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-memory",
                 "@playwright/mcp", "express", "lodash", "react", "axios", "typescript"],
         "pypi": ["mcp", "fastmcp", "requests", "openai", "anthropic", "langchain", "numpy", "boto3"]}
NAME = re.compile(r"(@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*", re.I)


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "agentcover-precheck"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def distance(a, b):
    # Two swapped neighbouring letters count as one edit.
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        if len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]]:
            return 1
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        prev, row[0] = row[0], i
        for j, y in enumerate(b, 1):
            prev, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, prev + (x != y))
    return row[-1]


def age_days(stamp, now):
    return (now - datetime.fromisoformat(stamp.replace("Z", "+00:00"))).days


def check(name, ecosystem="npm", get=fetch, now=None):
    now = now or datetime.now(timezone.utc)
    if ecosystem not in KNOWN or not NAME.fullmatch(name) or len(name) > 214:
        raise ValueError("ecosystem must be npm or pypi, and the name a plain package name")
    flags = []

    def flag(level, text):
        flags.append({"level": level, "text": text})

    for known in KNOWN[ecosystem]:
        if name.lower() != known and distance(name.lower(), known) <= (1 if len(known) < 8 else 2):
            flag("high", f"Name is very close to the well-known package '{known}'.")
            break
    url = ("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@") if ecosystem == "npm"
           else f"https://pypi.org/pypi/{urllib.parse.quote(name, safe='')}/json")
    try:
        data = get(url)
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        flag("high", "No such package. An agent may have invented the name.")
        return result(name, ecosystem, flags)

    if ecosystem == "npm":
        latest = (data.get("dist-tags") or {}).get("latest")
        version = (data.get("versions") or {}).get(latest) or {}
        created = (data.get("time") or {}).get("created")
        if str(latest).endswith("-security"):
            flag("high", "npm replaced this package with a security placeholder.")
        if not version:
            flag("high", "No installable latest version.")
        if set(version.get("scripts") or {}) & {"preinstall", "install", "postinstall"}:
            flag("medium", "Runs a script during installation.")
        if version.get("deprecated"):
            flag("medium", "The latest version is deprecated.")
        if not data.get("repository"):
            flag("low", "No source repository listed.")
        if len(data.get("maintainers") or []) == 1:
            flag("low", "A single maintainer.")
    else:
        info = data.get("info") or {}
        latest = info.get("version")
        times = [f["upload_time_iso_8601"] for files in (data.get("releases") or {}).values()
                 for f in files if f.get("upload_time_iso_8601")]
        created = min(times) if times else None
        if not times:
            flag("high", "No downloadable files.")
        if info.get("yanked"):
            flag("medium", "The latest version was withdrawn (yanked).")
        if not info.get("project_urls"):
            flag("low", "No project links listed.")
    if created and age_days(created, now) < 30:
        flag("high", f"First published {age_days(created, now)} days ago.")
    return result(name, ecosystem, flags, latest)


def result(name, ecosystem, flags, latest=None):
    levels = {f["level"] for f in flags}
    advice = ("stop and ask your human owner" if "high" in levels
              else "review before installing" if "medium" in levels
              else "no major red flags in the metadata (not proof of safety)")
    return {"package": name, "ecosystem": ecosystem, "latest": latest, "advice": advice, "flags": flags}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check a package before installing it")
    ap.add_argument("name")
    ap.add_argument("--pypi", action="store_true")
    a = ap.parse_args(argv)
    print(json.dumps(check(a.name, "pypi" if a.pypi else "npm"), indent=2))


if __name__ == "__main__":
    main()
