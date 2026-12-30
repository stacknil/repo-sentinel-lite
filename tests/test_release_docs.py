from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_superseded_production_pypi_docs_do_not_use_current_go_live_phrasing() -> None:
    forbidden_fragments = (
        "does not currently exist on\n  production PyPI",
        "does not yet have a `pypi` environment",
        "Manual confirmations still required before push/tag",
        "What still must be manually verified before a real production publish",
        "What still requires manual verification",
        "first stable release still requires explicit maintainer action",
    )

    stale_matches: list[str] = []
    for path in sorted((ROOT / "docs").glob("production-pypi-*.md")):
        text = path.read_text(encoding="utf-8")
        if "Current status: Superseded" not in text:
            continue
        for fragment in forbidden_fragments:
            if fragment in text:
                stale_matches.append(f"{path.relative_to(ROOT)}: {fragment}")

    assert stale_matches == []


def test_only_maintenance_builds_can_hand_off_distributions() -> None:
    path = ROOT / ".github" / "workflows" / "release.yml"
    workflow = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow["on"] == {
        "push": {"branches": ["maintenance/0.8.x"], "tags": ["v0.8.*"]},
        "release": {"types": ["published"]},
    }
    assert set(workflow["jobs"]) == {"build"}
    job = workflow["jobs"]["build"]
    assert "permissions" not in job and "environment" not in job
    steps = job["steps"]
    assert [s["uses"].split("@")[0] for s in steps if "uses" in s] == [
        "actions/checkout",
        "actions/setup-python",
        "actions/upload-artifact",
    ]
    for step in steps:
        if "uses" in step:
            assert re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40}", step["uses"])
    assert steps[0]["with"]["persist-credentials"] == "false"
    verify, build = [s for s in steps if "run" in s]
    assert verify["run"] == "python scripts/verify_maintenance_release.py"
    assert "if" not in verify and "continue-on-error" not in verify
    assert build["if"] == "github.event_name == 'push'"
    assert build["run"].splitlines() == [
        "python -m pip install build twine",
        "python -m build",
        "python -m twine check --strict dist/*",
    ]
    assert steps.index(verify) < steps.index(build) < len(steps) - 1
    assert steps[-1]["if"] == (
        "github.event_name == 'push' && github.ref_type == 'tag'"
    )
    artifact = steps[-1]["with"]
    assert artifact["if-no-files-found"] == "error"
    assert artifact["name"] == "maintenance-${{ github.sha }}"
    assert artifact["path"].splitlines() == ["dist/*.whl", "dist/*.tar.gz"]
    sop = (ROOT / "RELEASE.md").read_text(encoding="utf-8")
    assert "maintenance/0.8.x" in sop and "--verify-tag" in sop


def test_docs_do_not_include_profile_positioning_notes() -> None:
    forbidden_names = {
        "profile-pin-note.md",
    }

    committed_notes = [
        path.relative_to(ROOT).as_posix()
        for path in sorted((ROOT / "docs").rglob("*.md"))
        if path.name in forbidden_names
    ]

    assert committed_notes == []
