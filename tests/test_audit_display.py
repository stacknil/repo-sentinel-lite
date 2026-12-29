from __future__ import annotations

import json
import random
import string
from pathlib import Path

import pytest

from repo_sentinel.baseline import format_baseline_audit
from repo_sentinel.cli import main
from repo_sentinel.redaction import redact_token


def _sample(seed: int) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(random.Random(seed).sample(alphabet, 38))


@pytest.mark.parametrize(
    "case",
    [
        "active",
        "relocated",
        "changed",
        "stale",
        "ambiguous",
        "unmatched",
        "rule_changed",
    ],
)
def test_audit_display(tmp_path: Path, capsys, case: str) -> None:
    root = tmp_path / "project"
    root.mkdir()
    for name in ("README.md", "LICENSE", ".gitignore"):
        (root / name).write_text("example\n", encoding="utf-8")
    first, second = _sample(34), _sample(52)
    source = root / "example.py"
    line = f'api_key = "{first}"\n'
    source.write_text(line, encoding="utf-8")
    baseline = tmp_path / "reviewed.json"
    assert main(["scan", "--write-baseline", str(baseline), str(root)]) == 0
    capsys.readouterr()
    if case == "rule_changed":
        data = json.loads(baseline.read_bytes())
        data["findings"][0].pop("rule_version")
        baseline.write_text(json.dumps(data), encoding="utf-8")
    original = baseline.read_bytes()
    (entry,) = json.loads(original)["findings"]
    marker = entry["token"]
    assert marker == redact_token(first)
    fixture = {
        "active": line,
        "rule_changed": line,
        "relocated": "# note\n" + line,
        "changed": line.replace(first, second),
        "stale": "# removed\n",
        "ambiguous": "# note\n" + line * 2,
        "unmatched": line + line.replace(first, second),
    }
    source.write_text(fixture[case], encoding="utf-8")
    args = ["baseline", "audit", "--baseline", str(baseline), "--format"]
    outputs = {}
    for fmt in ("text", "json"):
        assert main([*args, fmt, str(root)]) == 0
        captured = capsys.readouterr()
        outputs[fmt] = captured.out
        if any(v in captured.out + captured.err for v in (first, second)):
            pytest.fail("Audit output contained a synthetic input value.")
    assert original == baseline.read_bytes()

    audit = json.loads(outputs["json"])
    assert audit["summary"][case] == 1
    selected = audit[case][0]
    if case in ("active", "stale"):
        assert selected["token"] == marker
    elif case == "unmatched":
        assert audit["active"][0]["token"] == marker
        assert selected["token"] == redact_token(second)
    else:
        assert selected["baseline"]["token"] == marker
        if case == "ambiguous":
            assert [c["token"] for c in selected["candidates"]] == [marker, marker]
        elif case == "changed":
            assert selected["current"]["token"] == redact_token(second)
        else:
            assert selected["current"]["token"] == marker


def test_audit_rejects_unverified_markers() -> None:
    digest = "a" * 64
    marker = f"<redacted:sha256:{digest[:12]}>"
    for token, evidence in (
        (marker + "suffix", {"token_sha256": digest}),
        (marker, {"token_sha256": "b" * 64}),
        (marker, {"token_sha256": digest[:12]}),
        (marker, {"token_sha256": digest[:12] + "g" * 52}),
        (marker, {}),
        (marker, None),
    ):
        entry = {"token": token, "evidence": evidence}
        audit = {"active": [entry]}
        output = format_baseline_audit(audit, output_format="json")
        assert json.loads(output)["active"][0]["token"] == redact_token(token)
        assert entry["token"] == token
