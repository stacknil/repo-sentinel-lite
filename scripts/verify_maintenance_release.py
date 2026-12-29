"""Check the maintenance checkout before building or confirming a GitHub release."""

import ast
import json
import os
import re
import subprocess
import tomllib
from pathlib import Path

BRANCH = "refs/heads/maintenance/0.8.x"


def package_tag() -> str:
    with Path("pyproject.toml").open("rb") as project:
        version = tomllib.load(project)["project"]["version"]
    if not isinstance(version, str) or not re.fullmatch(
        r"0\.8\.(0|[1-9][0-9]*)", version
    ):
        raise SystemExit("Expected a stable 0.8.x version")

    tree = ast.parse(Path("src/repo_sentinel/__init__.py").read_text(encoding="utf-8"))
    values = [
        node.value
        for node in tree.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name) and target.id == "__version__"
    ]
    if (
        len(values) != 1
        or not isinstance(values[0], ast.Constant)
        or values[0].value != version
    ):
        raise SystemExit("Package version must match pyproject.toml")
    return "v" + version


def check_event(tag: str) -> bool:
    """Return True for a tag build or a published release, False for a branch build."""
    ref = os.environ["GITHUB_REF"]
    event = os.environ["GITHUB_EVENT_NAME"]
    data = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    if event == "push":
        if data.get("deleted") is not False or data.get("ref") != ref:
            raise SystemExit("Expected a live push to the event ref")
        if ref == BRANCH:
            return False
    elif event == "release":
        release = data["release"]
        if (
            data.get("action") != "published"
            or release.get("tag_name") != tag
            or release.get("draft") is not False
            or release.get("prerelease") is not False
        ):
            raise SystemExit("Expected a published stable release for the package tag")
    else:
        raise SystemExit("Unsupported release event")
    if ref != "refs/tags/" + tag:
        raise SystemExit("Tag must match the maintenance version")
    return True


def verify() -> None:
    if os.environ["GITHUB_REPOSITORY"] != "stacknil/repo-sentinel-lite":
        raise SystemExit("Unexpected repository")
    tag = package_tag()
    tagged = check_event(tag)
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if head != os.environ["GITHUB_SHA"]:
        raise SystemExit("Checkout differs from the event commit")

    # Use live refs. A checkout of an older event can still have its original tag.
    ref = "refs/tags/" + tag
    peeled = ref + "^{}"
    refs = [BRANCH, ref, peeled] if tagged else [BRANCH]
    remote = subprocess.check_output(["git", "ls-remote", "origin", *refs], text=True)
    tips = {name: sha for sha, name in (line.split() for line in remote.splitlines())}
    if tips.get(BRANCH) != head:
        raise SystemExit("Checkout must be the current maintenance/0.8.x tip")
    if tagged and (ref not in tips or tips.get(peeled, tips[ref]) != head):
        raise SystemExit("Remote tag must point to the reviewed maintenance tip")
    print(f"Verified {tag} at {head} on maintenance/0.8.x")


if __name__ == "__main__":
    verify()
