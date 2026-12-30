from __future__ import annotations

import json
import runpy
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "scripts" / "verify_maintenance_release.py"
BRANCH = "refs/heads/maintenance/0.8.x"
TAG = "refs/tags/v0.8.42"
HEAD = "1" * 40
OTHER = "2" * 40


@pytest.fixture
def release(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    package = tmp_path / "src" / "repo_sentinel"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text(
        'raise RuntimeError("do not import")\n__version__ = "0.8.42"\n'
    )
    Path("pyproject.toml").write_text('[project]\nversion = "0.8.42"\n')
    refs = {BRANCH: HEAD, TAG: OTHER, TAG + "^{}": HEAD}

    def git(cmd, **kwargs):
        if cmd == ["git", "rev-parse", "HEAD"]:
            return HEAD + "\n"
        assert cmd[:3] == ["git", "ls-remote", "origin"]
        return "".join(f"{refs[r]}\t{r}\n" for r in cmd[3:] if r in refs)

    monkeypatch.setattr(subprocess, "check_output", git)
    monkeypatch.setenv("GITHUB_REPOSITORY", "stacknil/repo-sentinel-lite")
    monkeypatch.setenv("GITHUB_SHA", HEAD)
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(tmp_path / "event.json"))

    def verify(ref=TAG, *, published=False, **fields):
        event = {"ref": ref, "deleted": False}
        if published:
            info = {"tag_name": "v0.8.42", "draft": False, "prerelease": False}
            event = {"action": "published", "release": {**info, **fields}}
        else:
            event.update(fields)
        Path("event.json").write_text(json.dumps(event))
        monkeypatch.setenv("GITHUB_EVENT_NAME", "release" if published else "push")
        monkeypatch.setenv("GITHUB_REF", ref)
        runpy.run_path(str(CHECK), run_name="__main__")

    return verify, refs


def test_branch_tag_and_published_release(release):
    verify, refs = release
    verify()
    verify(published=True)
    del refs[TAG + "^{}"]
    refs[TAG] = HEAD
    verify()
    del refs[TAG]
    verify(BRANCH)


@pytest.mark.parametrize("ref", [BRANCH, TAG + "^{}", TAG])
def test_missing_or_moved_remote_ref(release, ref):
    verify, refs = release
    del refs[ref]
    with pytest.raises(SystemExit):
        verify()
    refs[ref] = OTHER
    if ref == TAG:
        del refs[TAG + "^{}"]
    with pytest.raises(SystemExit):
        verify()


@pytest.mark.parametrize(
    "ref, fields",
    [
        ("refs/heads/main", {}),
        ("refs/tags/v0.8.41", {}),
        ("refs/tags/v0.8.42rc1", {}),
        ("refs/tags/v0.9.0", {}),
        (TAG, {"deleted": True}),
        (TAG, {"published": True, "prerelease": True}),
        (TAG, {"published": True, "draft": True}),
        (TAG, {"published": True, "tag_name": "v0.8.43"}),
    ],
)
def test_wrong_event(release, ref, fields):
    verify, refs = release
    refs.setdefault(ref, HEAD)
    with pytest.raises(SystemExit):
        verify(ref, **fields)


def test_wrong_source(release, monkeypatch):
    verify, _ = release
    monkeypatch.setenv("GITHUB_SHA", OTHER)
    with pytest.raises(SystemExit):
        verify()
    monkeypatch.setenv("GITHUB_SHA", HEAD)
    monkeypatch.setenv("GITHUB_REPOSITORY", "example/repo-sentinel-lite")
    with pytest.raises(SystemExit):
        verify()


@pytest.mark.parametrize(
    "project, package",
    [
        ("0.8.43", "0.8.42"),
        ("0.8.42", "0.8.43"),
        ("0.8.42rc1", "0.8.42rc1"),
        ("0.9.0", "0.9.0"),
    ],
)
def test_wrong_versions_even_on_branch(release, project, package):
    verify, _ = release
    Path("pyproject.toml").write_text(f'[project]\nversion = "{project}"\n')
    Path("src/repo_sentinel/__init__.py").write_text(f'__version__ = "{package}"\n')
    with pytest.raises(SystemExit):
        verify(BRANCH)
