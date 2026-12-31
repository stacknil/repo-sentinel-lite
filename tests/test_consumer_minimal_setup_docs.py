from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_consumer_minimal_setup_covers_small_adoption_path() -> None:
    guide = (ROOT / "docs" / "consumer-minimal-setup.md").read_text(
        encoding="utf-8"
    )

    for heading in (
        "## Install",
        "## First Scan",
        "## Optional Config",
        "## Optional Baseline",
        "## Optional Pre-Commit",
        "## Optional CI",
    ):
        assert heading in guide

    for required in (
        "python -m pip install repo-sentinel-lite==0.7.1",
        "repo-sentinel scan .",
        "repo-sentinel scan --fail-on-severity error --format text .",
        "repo-sentinel scan --fail-on-severity warning --format text .",
        'ignore_globs = ["dist/**", "generated/**"]',
        "repo-sentinel scan --no-default-baseline --format text .",
        "repo-sentinel scan --write-baseline .reposentinel-baseline.json .",
        "--update-baseline .reposentinel-baseline.next.json",
        "rev: v0.8.2",
        "id: repo-sentinel-error",
        ".github/workflows/repo-sentinel.yml",
        "name: Repo Sentinel",
        "runs-on: ubuntu-24.04",
        'python-version: "3.11"',
        "python -m pip install --upgrade repo-sentinel-lite==0.8.1",
        "baseline-review.md",
        "pre-commit-integration.md",
        "output-format-stability.md",
    ):
        assert required in guide


def test_install_examples_use_the_github_patch() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    guide = (ROOT / "docs" / "consumer-minimal-setup.md").read_text(encoding="utf-8")
    releases = "https://github.com/stacknil/repo-sentinel-lite/releases"
    wheel = f"{releases}/download/v0.8.2/repo_sentinel_lite-0.8.2-py3-none-any.whl"
    install = f"python -m pip install --upgrade {wheel}"

    assert f"[v0.8.2]({releases}/tag/v0.8.2)" in readme
    assert install in readme.split("## Usage")[0]
    assert install in guide.split("## Upgrade compatibility")[0]
    assert f"- run: {install}" in guide.split("## Optional CI")[1]
