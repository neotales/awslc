#!/usr/bin/env python3
"""Check aws/aws-lc and P-H-C/phc-winner-argon2 for newer release tags.

Updates versions.json when --apply is passed and prints GitHub Actions outputs
to GITHUB_OUTPUT if set.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SEMVER_TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
VERSION_RE = re.compile(r"^(\d+\.\d+\.\d+)-(\d+)$")


def gh_json(url: str) -> object:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "anomalyco-awslc-upstream-check",
    }
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def resolve_tag_commit(repo_url: str, tag: str) -> str:
    """Resolve a tag to its peeled commit SHA via git ls-remote."""
    out = subprocess.run(
        ["git", "ls-remote", "--tags", repo_url, f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    peeled = None
    direct = None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        sha, ref = parts
        if ref == f"refs/tags/{tag}^{{}}":
            peeled = sha
        elif ref == f"refs/tags/{tag}":
            direct = sha
    commit = peeled or direct
    if not commit or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise RuntimeError(f"Could not resolve commit SHA for {repo_url} tag {tag}")
    return commit


def set_output(key: str, value: str) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if out_path:
        with open(out_path, "a", encoding="utf-8") as f:
            f.write(f"{key}={value}\n")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apply", action="store_true", help="Write updated versions.json")
    args = ap.parse_args()

    versions_path = REPO_ROOT / "versions.json"
    data = json.loads(versions_path.read_text(encoding="utf-8"))

    cur_version = data["version"]
    cur_awslc_tag = data["awslc"]["tag"]
    cur_argon2_tag = data["argon2"]["tag"]

    # Latest non-prerelease, non-draft GitHub release for aws/aws-lc.
    awslc_rel = gh_json("https://api.github.com/repos/aws/aws-lc/releases/latest")
    latest_awslc_tag = awslc_rel["tag_name"]  # type: ignore[index]
    m_cur = SEMVER_TAG_RE.match(cur_awslc_tag)
    m_new = SEMVER_TAG_RE.match(latest_awslc_tag)
    if not m_cur or not m_new:
        raise RuntimeError(f"Unexpected aws-lc tag format: current={cur_awslc_tag}, latest={latest_awslc_tag}")
    awslc_newer = tuple(map(int, m_new.groups())) > tuple(map(int, m_cur.groups()))

    # Latest tag for P-H-C/phc-winner-argon2 (date tags like 20190702).
    argon2_tags = gh_json("https://api.github.com/repos/P-H-C/phc-winner-argon2/tags?per_page=20")
    date_tags = sorted(
        (t["name"] for t in argon2_tags if re.fullmatch(r"\d{8}", t["name"])),  # type: ignore[union-attr]
        reverse=True,
    )
    latest_argon2_tag = date_tags[0] if date_tags else cur_argon2_tag
    argon2_newer = latest_argon2_tag > cur_argon2_tag

    print(f"aws-lc: current={cur_awslc_tag} latest={latest_awslc_tag} newer={awslc_newer}")
    print(f"argon2: current={cur_argon2_tag} latest={latest_argon2_tag} newer={argon2_newer}")

    if not awslc_newer and not argon2_newer:
        set_output("updated", "false")
        return 0

    changes: list[str] = []
    if awslc_newer:
        sha = resolve_tag_commit(data["awslc"]["repo"], latest_awslc_tag)
        data["awslc"]["tag"] = latest_awslc_tag
        data["awslc"]["commit"] = sha
        changes.append(f"aws-lc {cur_awslc_tag} -> {latest_awslc_tag} ({sha[:12]})")

    if argon2_newer:
        sha = resolve_tag_commit(data["argon2"]["repo"], latest_argon2_tag)
        data["argon2"]["tag"] = latest_argon2_tag
        data["argon2"]["commit"] = sha
        changes.append(f"argon2 {cur_argon2_tag} -> {latest_argon2_tag} ({sha[:12]})")

    if awslc_newer:
        new_version = f"{latest_awslc_tag.lstrip('v')}-1"
    else:
        mv = VERSION_RE.match(cur_version)
        if not mv:
            raise RuntimeError(f"Unexpected current version format: {cur_version}")
        new_version = f"{mv.group(1)}-{int(mv.group(2)) + 1}"

    data["version"] = new_version
    summary = ", ".join(changes)
    print(f"update available: {cur_version} -> {new_version} ({summary})")

    if args.apply:
        versions_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    set_output("updated", "true")
    set_output("old_version", cur_version)
    set_output("new_version", new_version)
    set_output("summary", summary)
    set_output("awslc_tag", data["awslc"]["tag"])
    set_output("awslc_commit", data["awslc"]["commit"])
    set_output("argon2_tag", data["argon2"]["tag"])
    set_output("argon2_commit", data["argon2"]["commit"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
