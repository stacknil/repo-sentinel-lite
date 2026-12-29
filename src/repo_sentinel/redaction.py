from __future__ import annotations

import re

from .config import token_sha256

REDACTED_TOKEN_PREFIX = "<redacted:sha256:"


def render_token(token: str, reveal_secrets: bool) -> str:
    if reveal_secrets:
        return token
    return redact_token(token)


def redact_token(token: str) -> str:
    digest = token_sha256(token)
    return f"{REDACTED_TOKEN_PREFIX}{digest[:12]}>"


def redact_report(report: dict[str, object]) -> dict[str, object]:
    return _redact_tokens(report)


def redact_baseline(baseline: dict[str, object]) -> dict[str, object]:
    return _redact_tokens(baseline)


def redact_audit(audit: dict[str, object]) -> dict[str, object]:
    """Render mixed reviewed and current findings without masking a marker twice."""
    return _redact_tokens(audit, audit=True)


def _matches_display_marker(finding: dict[str, object], token: str) -> bool:
    evidence = finding.get("evidence")
    if not isinstance(evidence, dict):
        return False
    digest = evidence.get("token_sha256")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return False
    return token == f"{REDACTED_TOKEN_PREFIX}{digest[:12]}>"


def _redact_tokens(value: object, *, audit: bool = False) -> object:
    if isinstance(value, dict):
        redacted: dict[str, object] = {}
        for key, item in value.items():
            if key == "token" and isinstance(item, str):
                if audit and _matches_display_marker(value, item):
                    redacted[key] = item
                else:
                    redacted[key] = redact_token(item)
            else:
                redacted[key] = _redact_tokens(item, audit=audit)
        return redacted
    if isinstance(value, list):
        return [_redact_tokens(item, audit=audit) for item in value]
    return value
