"""Read a baseline written by the released 0.8.2 wheel, without installing it in CI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from repo_sentinel.cli import main
from validate_wheel_upgrade import fixture_text, release_bytes, sample


def _consumer(root: Path, text: str) -> None:
    root.mkdir()
    for name in ("LICENSE", ".gitignore"):
        (root / name).write_text("demo\n", encoding="utf-8")
    (root / "README.md").write_text(text, encoding="utf-8")


def _read_redacted(text: str) -> dict:
    if any(sample(label) in text for label in ("repeated", "unique")):
        pytest.fail("synthetic value present in a redacted output")
    return json.loads(text)


def _run(capsys, *args: str, status: int = 0) -> dict:
    code = main(list(args))
    out, err = capsys.readouterr()
    assert code == status
    assert not err
    return _read_redacted(out)


@pytest.fixture
def v082(tmp_path: Path, capsys) -> Path:
    root = tmp_path / "original"
    _consumer(root, fixture_text())
    output = tmp_path / "current.json"
    _run(capsys, "scan", "--write-baseline", str(output), str(root))
    # Never use output from the new writer as a reference without verifying
    # every field against the independently captured release snapshot.
    old = tmp_path / "reviewed.json"
    old.write_bytes(release_bytes(output.read_text(encoding="utf-8")))
    return old


def test_release_rows_still_round_trip(tmp_path: Path, capsys, v082: Path) -> None:
    root = tmp_path / "consumer"
    _consumer(root, fixture_text())
    old = _read_redacted(v082.read_text(encoding="utf-8"))
    audit = _run(
        capsys,
        "baseline",
        "audit",
        "--baseline",
        str(v082),
        "--format",
        "json",
        str(root),
    )
    assert audit["summary"]["active"] == 5
    assert sum(audit["summary"].values()) == 5
    assert audit["active"] == old["findings"]


@pytest.mark.parametrize(
    ("positions", "visible", "ambiguous", "kept"),
    [
        ((1, 3, 5, 7), [], 0, [1, 3, 5, 7, 12]),
        ((1, 3, 5, 8), [], 0, [1, 3, 5, 8, 12]),
        ((1, 3, 5, 7, 8), [8], 0, [1, 3, 5, 7, 12]),
        ((1, 4, 6, 8), [4, 6, 8], 3, [1, 12]),
        ((1, 3, 6), [6], 2, [1, 3, 12]),
        ((2, 4, 6, 8), [2, 4, 6, 8], 4, [12]),
        ((), [], 0, [12]),
    ],
    ids=[
        "exact",
        "single-move",
        "extra-copy",
        "one-reserved",
        "two-to-one",
        "all-moved",
        "deleted",
    ],
)
def test_release_baseline_upgrade(
    tmp_path: Path, capsys, v082: Path, positions, visible, ambiguous, kept
) -> None:
    root = tmp_path / "consumer"
    _consumer(root, fixture_text(positions, unique=12))
    source = root / ".reposentinel-baseline.json"
    source.write_bytes(v082.read_bytes())
    status = 1 if visible else 0
    audit = _run(capsys, "baseline", "audit", "--format", "json", str(root))
    assert audit["summary"]["ambiguous"] == ambiguous
    assert audit["summary"]["unmatched"] == len(visible)
    assert [r["line"] for r in audit["unmatched"]] == visible
    for entry in audit["ambiguous"]:
        assert [r["line"] for r in entry["candidates"]] == visible

    fail = ["--fail-on-severity", "error"]
    changed = [
        "scan",
        "--changed-files",
        *fail,
        str(root),
        "--",
        "README.md",
    ]
    report = _run(capsys, *changed, status=status)
    assert [r["line"] for r in report["findings"]] == visible

    pruned = tmp_path / "pruned.json"
    full = _run(
        capsys,
        "scan",
        "--baseline",
        str(source),
        "--prune-baseline",
        str(pruned),
        *fail,
        str(root),
        status=status,
    )
    assert full["findings"] == report["findings"]
    retained = _read_redacted(pruned.read_text(encoding="utf-8"))
    assert [r["line"] for r in retained["findings"]] == kept
    assert source.read_bytes() == v082.read_bytes()
    replay = _run(
        capsys, "scan", "--baseline", str(pruned), *fail, str(root), status=status
    )
    assert replay["findings"] == report["findings"]
    assert audit["summary"]["rule_changed"] == 0
