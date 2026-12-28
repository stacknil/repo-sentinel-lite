from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from repo_sentinel.cli import main


@pytest.mark.parametrize(
    "flag", ["--output", "--write-baseline", "--update-baseline", "--prune-baseline"]
)
def test_scan_preserves_config_before_writing_any_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], flag: str
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    config = root / ".reposentinel.toml"
    original = b'ignore_globs = ["build/**"]\n'
    config.write_bytes(original)
    baseline = tmp_path / "reviewed.json"
    assert main(["scan", "--write-baseline", str(baseline), str(root)]) == 0
    capsys.readouterr()

    early = tmp_path / "other.json"
    other_flag = "--output" if flag == "--write-baseline" else "--write-baseline"
    args = ["scan", "--baseline", str(baseline), other_flag, str(early)]
    assert main([*args, flag, str(config), str(root)]) == 2
    captured = capsys.readouterr()
    assert flag in captured.err and config.name in captured.err
    assert captured.out == ""
    assert not early.exists()
    assert config.read_bytes() == original
    assert main(["scan", str(root)]) == 0


def test_scan_reserves_missing_config_and_existing_alias(tmp_path: Path) -> None:
    config = tmp_path / ".reposentinel.toml"
    assert main(["scan", "--output", str(config), str(tmp_path)]) == 2
    assert not config.exists()

    config.write_bytes(b"# keep\n")
    link = tmp_path / "alias.json"
    link.hardlink_to(config)
    assert main(["scan", "--write-baseline", str(link), str(tmp_path)]) == 2
    assert config.read_bytes() == b"# keep\n"


@pytest.mark.parametrize("name", ["reviewed.", "reviewed ", "reviewed::$DATA", "NUL"])
def test_scan_validates_windows_names_before_creating_a_baseline(
    tmp_path: Path, name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline = tmp_path / "reviewed"
    report = tmp_path / name
    args = ["scan", "--write-baseline", str(baseline), "--output", str(report)]
    status = main([*args, str(tmp_path)])
    if os.name == "nt":
        assert status == 2
        assert "--output" in capsys.readouterr().err
        assert not baseline.exists()
    else:
        assert status == 0
        assert "findings" in json.loads(report.read_bytes())
        assert "findings" in json.loads(baseline.read_bytes())
