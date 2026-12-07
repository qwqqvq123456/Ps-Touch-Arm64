#!/usr/bin/env python3
"""Fetch the latest upstream release tag and notes for the stable channel.

The tag is used as this repository's release tag and version label; the body is
appended to the local release notes so changelogs stay identical to upstream.
"""
import json
import os
import sys
import urllib.request

REPO = "keyarr/touch-revived"
API = f"https://api.github.com/repos/{REPO}/releases"


def main() -> None:
    req = urllib.request.Request(API, headers={"Accept": "application/vnd.github+json"})
    token = os.environ.get("GH_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            releases = json.load(response)
    except Exception as exc:  # upstream unreachable -> local timestamp fallback in caller
        print(f"upstream release unavailable: {exc}", file=sys.stderr)
        sys.exit(2)

    stable = next((r for r in releases if not r.get("prerelease")), None)
    if stable is None:
        print("no stable upstream release", file=sys.stderr)
        sys.exit(3)

    out_dir = os.environ.get("OUT_DIR", ".")
    with open(os.path.join(out_dir, "upstream-tag.txt"), "w", encoding="utf-8") as f:
        f.write(stable["tag_name"].strip())
    with open(os.path.join(out_dir, "upstream-notes.md"), "w", encoding="utf-8") as f:
        f.write((stable.get("body") or "").strip())
    print(stable["tag_name"])


if __name__ == "__main__":
    main()
