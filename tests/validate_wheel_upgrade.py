"""Exercise two trusted local wheels in one disposable consumer environment."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

# Captured from the GitHub 0.8.2 wheel with the synthetic input below.
_RELEASE_SHA256 = "4b309f6dfe7f6e505704d8349ac03d275ebf4cc809c8546deb87435601c31e14"


def sample(label: str) -> str:
    digest = hashlib.sha256(label.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii")


def fixture_text(positions=(1, 3, 5, 7), unique=11) -> str:
    lines = ["ordinary"] * 12
    for position in positions:
        lines[position - 1] = sample("repeated")
    lines[unique - 1] = sample("unique")
    return "\n".join(lines) + "\n"


def release_bytes(text: str) -> bytes:
    """Accept only the frozen release output, apart from its generation time."""
    data = json.loads(text)
    stamp = data["generated_at"]
    if not isinstance(stamp, str) or not stamp:
        raise ValueError("missing baseline generation time")
    data["generated_at"] = "2026-12-31T11:25:00Z"
    encoded = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()
    if hashlib.sha256(encoded).hexdigest() != _RELEASE_SHA256:
        raise ValueError("baseline differs from the 0.8.2 fixture")
    return encoded


def verify(old: Path, new: Path, tmp: Path) -> None:
    env = tmp / "env"
    root = tmp / "consumer"
    root.mkdir()
    for name in ("LICENSE", ".gitignore"):
        (root / name).write_text("fixture\n", encoding="utf-8")
    source = root / "README.md"
    baseline = tmp / "reviewed.json"
    values = [sample(name).encode() for name in ("repeated", "unique")]
    source.write_text(fixture_text(), encoding="utf-8")

    subprocess.run([sys.executable, "-I", "-m", "venv", str(env)], cwd=tmp, check=True)
    windows = os.name == "nt"
    commands = env / ("Scripts" if windows else "bin")
    python = commands / ("python.exe" if windows else "python")
    cli = commands / ("repo-sentinel.exe" if windows else "repo-sentinel")

    def run(*args: str | Path, expected: int = 0) -> bytes:
        result = subprocess.run(args, cwd=root, capture_output=True, check=False)
        if any(v in result.stdout or v in result.stderr for v in values):
            raise RuntimeError("unredacted synthetic value in command output")
        if result.returncode != expected:
            raise RuntimeError(
                f"{Path(args[0]).name} {args[1]} returned {result.returncode}, "
                f"expected {expected}"
            )
        return result.stdout

    def install(wheel: Path, version: str) -> None:
        pip = [python, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check"]
        run(*pip, "install", "--no-index", "--no-deps", "--upgrade", wheel)
        run(*pip, "check")
        if run(cli, "--version").decode().strip() != f"repo-sentinel {version}":
            raise RuntimeError("unexpected installed CLI version")

    install(old, "0.8.2")
    report = json.loads(run(cli, "scan", "--write-baseline", baseline, "."))
    original = baseline.read_bytes()
    release_bytes(baseline.read_text(encoding="utf-8"))
    if len(report["findings"]) != 5 or any(v in original for v in values):
        raise RuntimeError("invalid 0.8.2 baseline")

    def scan(expected: list[int]) -> None:
        result = run(
            cli,
            "scan",
            "--baseline",
            baseline,
            "--changed-files",
            "--fail-on-severity",
            "error",
            ".",
            "--",
            "README.md",
            expected=int(bool(expected)),
        )
        if [row["line"] for row in json.loads(result)["findings"]] != expected:
            raise RuntimeError("unexpected changed-file result")
        if baseline.read_bytes() != original:
            raise RuntimeError("input baseline changed")

    scan([])
    install(new, "0.9.0.dev0")
    scan([])
    source.write_text(fixture_text((1, 3, 5, 7, 8)), encoding="utf-8")
    scan([8])
    audit = json.loads(
        run(cli, "baseline", "audit", "--baseline", baseline, "--format", "json", ".")
    )
    if [row["line"] for row in audit["unmatched"]] != [8]:
        raise RuntimeError("audit disagrees with the upgraded gate")
    source.write_text(fixture_text(), encoding="utf-8")
    install(old, "0.8.2")
    scan([])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("released_wheel", type=Path)
    parser.add_argument("development_wheel", type=Path)
    args = parser.parse_args()
    wheels = [
        p.resolve(strict=True) for p in (args.released_wheel, args.development_wheel)
    ]
    if not all(p.is_file() and p.suffix == ".whl" for p in wheels):
        parser.error("two local wheel files are required")
    with tempfile.TemporaryDirectory() as tmp:
        verify(wheels[0], wheels[1], Path(tmp))
    print("Upgrade, copy detection and rollback passed.")


if __name__ == "__main__":
    main()
