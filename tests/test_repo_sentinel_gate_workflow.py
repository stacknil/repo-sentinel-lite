from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from itertools import takewhile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / ".github" / "workflows" / "repo-sentinel-gate.yml"
GUIDE = ROOT / "docs" / "consumer-minimal-setup.md"
SCAN = "Scan changed files"
POLICY = "Reject changed security policy files"


def _git(repository: Path, *args: str, input_text: str | None = None) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=repository,
        input=input_text,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _commit_regular_to_symlink_change(repository: Path, path: str) -> tuple[str, str]:
    repository.mkdir(exist_ok=True)
    _git(repository, "init", "--quiet")
    _git(repository, "config", "user.email", "test@example.com")
    _git(repository, "config", "user.name", "Test User")

    tracked_path = repository / path
    tracked_path.write_text("regular file\n", encoding="utf-8")
    _git(repository, "add", "--", path)
    _git(
        repository,
        "commit",
        "--quiet",
        "--no-gpg-sign",
        "-m",
        "add regular file",
    )
    base_sha = _git(repository, "rev-parse", "HEAD")

    target_blob = _git(
        repository, "hash-object", "-w", "--stdin", input_text="target\n"
    )
    _git(repository, "update-index", "--cacheinfo", f"120000,{target_blob},{path}")
    _git(
        repository,
        "commit",
        "--quiet",
        "--no-gpg-sign",
        "-m",
        "change file type",
    )
    head_sha = _git(repository, "rev-parse", "HEAD")

    assert _git(repository, "diff", "--name-status", base_sha, head_sha) == f"T\t{path}"
    return base_sha, head_sha


def test_remote_gate_scans_changed_files_and_blocks_only_errors() -> None:
    workflow = GATE.read_text(encoding="utf-8")

    assert "pull_request:" in workflow
    assert "--changed-files" in workflow
    assert "--fail-on-severity error" in workflow
    assert "warnings and coverage skips are report-only" in workflow
    assert "--fail-on-severity warning" not in workflow
    assert "Reject changed security policy files" in workflow
    assert ".reposentinel.toml|.reposentinel-baseline.json" in workflow
    assert "Require dedicated policy review" in workflow
    assert "git diff --name-only --diff-filter=ACMRTD --no-renames" in workflow
    assert "git diff --name-only --diff-filter=ACMRT --no-renames" in workflow
    assert 'git cat-file -e "${BASE_SHA}:.reposentinel-baseline.json"' in workflow
    assert 'git show "${BASE_SHA}:.reposentinel-baseline.json"' in workflow
    assert "baseline_args=(--no-default-baseline)" in workflow
    assert "baseline_args=(--baseline \"$trusted_baseline\")" in workflow


def test_policy_filter_includes_type_change(tmp_path: Path) -> None:
    repository = tmp_path / "policy-type-change"
    path = ".reposentinel.toml"
    base_sha, head_sha = _commit_regular_to_symlink_change(repository, path)

    changed_paths = _git(
        repository,
        "diff",
        "--name-only",
        "--diff-filter=ACMRTD",
        "--no-renames",
        base_sha,
        head_sha,
    ).splitlines()

    assert path in changed_paths


def test_changed_filter_includes_type_change(
    tmp_path: Path,
) -> None:
    repository = tmp_path / "ordinary-type-change"
    path = "src/config.py"
    (repository / "src").mkdir(parents=True)
    base_sha, head_sha = _commit_regular_to_symlink_change(repository, path)

    changed_paths = _git(
        repository,
        "diff",
        "--name-only",
        "--diff-filter=ACMRT",
        "--no-renames",
        base_sha,
        head_sha,
    ).splitlines()

    assert path in changed_paths


def test_baseline_audit_is_independent_and_non_blocking() -> None:
    workflow = GATE.read_text(encoding="utf-8")

    assert "baseline-audit:" in workflow
    assert "continue-on-error: true" in workflow
    assert "baseline audit --format text" in workflow
    assert "needs: changed-file-gate" not in workflow


def _bash_step(
    repo: Path,
    source: Path,
    step: str,
    base: str,
    head: str,
    event: str = "pull_request",
) -> subprocess.CompletedProcess[str]:
    # Execute the checked-in Bash body with the runner's error-handling flags.
    text = source.read_text(encoding="utf-8")
    body = text.split(f"- name: {step}\n", 1)[1].split("run: |\n", 1)[1]
    lines = takewhile(
        lambda s: not s.strip() or s.startswith(" " * 10), body.splitlines()
    )
    return subprocess.run(
        [
            "bash",
            "--noprofile",
            "--norc",
            "-eo",
            "pipefail",
            "-c",
            textwrap.dedent("\n".join(lines)),
        ],
        cwd=repo,
        env=dict(
            os.environ,
            BASE_SHA=base,
            HEAD_SHA=head,
            GITHUB_EVENT_NAME=event,
            PATH=str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"],
        ),
        capture_output=True,
        text=True,
        timeout=15,
    )


@pytest.mark.skipif(sys.platform != "linux", reason="Ubuntu Actions shell step")
@pytest.mark.parametrize(
    ("source", "step"), [(GATE, POLICY), (GATE, SCAN), (GUIDE, SCAN)]
)
def test_gate_distinguishes_failed_empty_and_nonempty_diffs(
    tmp_path: Path, source: Path, step: str
) -> None:
    _git(tmp_path, "init", "--quiet")
    for name in ("README.md", "LICENSE", ".gitignore"):
        (tmp_path / name).touch()
    _git(tmp_path, "add", ".")
    base = _git(tmp_path, "write-tree")
    empty = _bash_step(tmp_path, source, step, base, base)
    assert empty.returncode == 0, empty.stderr

    missing = _bash_step(tmp_path, source, step, "1" * 40, base)
    assert missing.returncode != 0
    assert "nothing to scan" not in missing.stdout

    name = ".reposentinel.toml" if step == POLICY else "-new finding.pem"
    (tmp_path / name).write_text("example\n", encoding="utf-8")
    _git(tmp_path, "add", "--", name)
    head = _git(tmp_path, "write-tree")
    changed = _bash_step(tmp_path, source, step, base, head)
    assert changed.returncode == 1 and name in changed.stdout, changed.stderr


@pytest.mark.skipif(sys.platform != "linux", reason="Ubuntu Actions shell step")
@pytest.mark.parametrize("source", [GATE, GUIDE])
def test_changed_file_steps_scan_symlink_replaced_by_file(
    tmp_path: Path, source: Path
) -> None:
    name = "example.pem"
    # The helper changes the index only. The working tree still has the file.
    regular, link = _commit_regular_to_symlink_change(tmp_path, name)
    changed = _bash_step(tmp_path, source, SCAN, link, regular)
    assert changed.returncode == 1 and name in changed.stdout, changed.stderr


@pytest.mark.skipif(sys.platform != "linux", reason="Ubuntu Actions shell step")
def test_consumer_gate_on_first_and_subsequent_pushes(tmp_path: Path) -> None:
    guide = GUIDE.read_text(encoding="utf-8")
    assert "github.event.pull_request.base.sha || github.event.before" in guide
    assert "github.event.pull_request.head.sha || github.sha" in guide
    _git(tmp_path, "init", "--quiet")
    (tmp_path / "initial.pem").write_text("example\n", encoding="utf-8")
    _git(tmp_path, "add", ".")
    head = _git(tmp_path, "write-tree")
    first = _bash_step(tmp_path, GUIDE, SCAN, "0" * 40, head, "push")
    assert first.returncode == 1 and "initial.pem" in first.stdout, first.stderr

    # A later push with only a clean file must not rescan the historical finding.
    (tmp_path / "README.md").touch()
    _git(tmp_path, "add", "README.md")
    next_head = _git(tmp_path, "write-tree")
    later = _bash_step(tmp_path, GUIDE, SCAN, head, next_head, "push")
    assert later.returncode == 0 and "initial.pem" not in later.stdout, later.stderr
