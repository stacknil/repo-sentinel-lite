# Baseline Review Guide

Baselines are reviewable suppression files. They let a repository keep known
findings visible in version control without failing every scan forever.

See [`examples/sample-baseline.json`](../examples/sample-baseline.json) for a
small synthetic baseline.

## What a baseline suppresses

A baseline suppresses findings that match entries in the baseline JSON file.
`repo-sentinel-lite` currently records these finding kinds:

- `high_entropy`: a high-entropy token at a file and line
- `missing_file`: a required repository file that is absent
- `suspicious_file`: a suspicious filename such as `.env`, `*.pem`, `*.key`,
  `id_rsa`, or `*.kdbx`
- `pem_private_key`: a PEM private-key header
- `github_token`: a GitHub-token-like prefix
- `aws_access_key_id`: an AWS access-key-like identifier
- `assignment_context`: a secret-adjacent assignment context such as
  `token=` or `api_key=`

Each current finding also includes `rule_id`, `rule_version`, `severity`,
`fingerprint`, `evidence`, and `remediation_hint`. The legacy `kind` field is
kept so older baseline entries remain readable.

`rule_version` is the review boundary for rule semantics. Rule authors must bump
it when detection behavior, severity, or remediation changes require a fresh
security judgment. Changing metadata without a version bump cannot trigger a
new review state automatically.

Matching reserves exact fingerprints first. A line-only move can use
`rule_id + path + token_sha256` when one source and one destination remain.
An extra copy stays visible. If several assignments are possible, all
unresolved candidates stay visible and pruning retains none of them.
Legacy entries without fingerprints still match by their historical finding
identity, such as kind plus path, or kind plus file, line, token, and entropy
for high-entropy findings.

Apply an explicit baseline with:

```bash
repo-sentinel scan --baseline baseline.json .
```

If `.reposentinel-baseline.json` exists in the scanned repository root,
`repo-sentinel scan .` applies it automatically unless
`--no-default-baseline` is passed.

## Upgrading a 0.8.2 baseline

The development CLI reads schema-v1 files from 0.8.2. A scan that used to pass
can now block on repeated content. For example, if three of four reviewed
occurrences move, the exact match on the unchanged line is reserved. The
other three require review. A single move after three exact matches still
passes.

Run the offline regression with the development dependencies installed.

```bash
python -m pytest -q tests/test_baseline_upgrade.py
```

The test reconstructs the five-row baseline from synthetic input. It checks
the entire canonical JSON against a snapshot from the
[0.8.2 GitHub wheel](https://github.com/stacknil/repo-sentinel-lite/releases/tag/v0.8.2)
after normalizing the generation time. A mismatch stops the test before it
can reuse the file for scanning, auditing or pruning.

For an independent installation check, supply the trusted wheel paths as
`RELEASE_WHEEL` and `DEVELOPMENT_WHEEL`. The script creates a temporary
virtual environment, installs with `--no-index --no-deps`, writes a baseline
with 0.8.2 and upgrades to 0.9.0.dev0. It checks an extra copy and rolls back
to 0.8.2 with the original baseline untouched.

```bash
python tests/validate_wheel_upgrade.py "$RELEASE_WHEEL" "$DEVELOPMENT_WHEEL"
```

Review the candidates against the previously approved source. Preserve the
input file while comparing the old and new results. A full
`--update-baseline` would include unrelated findings.

## What it does not prove

A baseline does not prove that a finding is safe. It only records that the
finding was reviewed and intentionally suppressed for this repository state.

A baseline also does not prove:

- that a high-entropy token is harmless
- that a suspicious file is safe to publish
- that missing repository files are acceptable forever
- that new findings outside the baseline will be ignored

Reviewers should treat baseline changes like security-adjacent code changes:
small, explicit, and explained in the commit or pull request.

## How redaction works

High-entropy token values are redacted by default in CLI output and generated
baselines. Redacted values look like:

```text
<redacted:sha256:3eb1bd439947>
```

The suffix is a short SHA-256 digest prefix of the token value. This keeps
baseline files deterministic enough to review without writing the raw token
body to the repository.

Use `--reveal-secrets` only for local investigation:

```bash
repo-sentinel scan --reveal-secrets .
```

Do not commit revealed token values. If a real secret was committed, rotate or
revoke it; redaction and history cleanup are not substitutes for revocation.

## How to review baseline drift

Review baseline drift by comparing the current scan, the existing baseline, and
a refreshed candidate baseline.

1. Run a scan without the default root baseline when you need to see all current
   findings:

```bash
repo-sentinel scan --no-default-baseline .
```

2. Run with the committed baseline to confirm only new unsuppressed findings
   remain:

```bash
repo-sentinel scan --baseline .reposentinel-baseline.json .
```

3. Write a refreshed candidate baseline for review:

```bash
repo-sentinel scan \
  --baseline .reposentinel-baseline.json \
  --update-baseline .reposentinel-baseline.next.json \
  .
```

`--update-baseline` always writes the complete current findings state. New
current findings are added, stale findings are removed, and a changed
fingerprint is replaced by the current canonical finding. The input baseline
still controls scan-output suppression, but it does not filter the candidate.

4. Diff the old and new files. Review each added, removed, or moved finding.
   Added entries need an explanation. Removed entries are usually good news, but
   still confirm they disappeared because the underlying issue was fixed or the
   path was intentionally removed.

5. Prune stale entries when you only want to keep suppressions that still match
   current findings:

```bash
repo-sentinel scan \
  --baseline .reposentinel-baseline.json \
  --prune-baseline .reposentinel-baseline.pruned.json \
  .
```

Unlike update, prune only retains current findings that match an existing
baseline entry. Use it when the output must remain a subset of previously
reviewed suppressions.

6. Audit the committed baseline when you need classification instead of a
   rewritten candidate file:

```bash
repo-sentinel baseline audit --baseline .reposentinel-baseline.json .
```

The audit output groups entries as:

- `active`: a baseline entry still matches a current finding
- `rule_changed`: the same `rule_id` and content identity match a unique current
  finding, but the persisted `rule_version` differs or was not recorded
- `relocated`: the same `rule_id`, path, and token hash are present at a
  different line
- `changed`: the same `rule_id`, path, and line remain, but the token hash
  changed
- `stale`: a baseline entry no longer matches any current finding
- `ambiguous`: multiple possible assignments prevent a reliable match
  after stronger matches are reserved
- `unmatched`: a current finding is not covered by the baseline

The audit's content identity is `rule_id + path + token_sha256`; its location
identity is that content identity plus `line`. Findings without tokens use
`rule_id + path`. The legacy fingerprint remains accepted for compatibility,
but line movement is classified through these identities instead of being
reported as stale.

`rule_changed` is evaluated before `active` and `relocated`. Its JSON detail
contains both the baseline and current findings, so reviewers can compare the
persisted and current versions and still inspect a line move. A schema-v1
baseline without an explicit `rule_version` remains readable and suppressible,
but audit reports `unknown baseline rule version`; it is never filled from the
live registry and presented as previously reviewed.

After reviewing the current rule semantics, generate and commit a refreshed
baseline. The baseline writer records the current version, so the next audit
returns the entry to `active`. This does not change the baseline schema version,
fingerprint algorithm, or suppression key.

Treat `rule_changed`, `relocated`, `changed`, `ambiguous`, and `unmatched`
entries as review prompts. Do not silently refresh them without checking why
the rule changed, the finding moved, content changed, or a unique identity match
was lost.

## CI Gate Policy

The remote pull-request gate scans only changed files, but it does not trust
policy files from the pull request to define its own security boundary. The
root `.reposentinel.toml` and `.reposentinel-baseline.json` are protected
policy files:

- changing either file fails the ordinary changed-file gate and requires a
  dedicated policy review
- when neither file changed, the gate extracts `.reposentinel-baseline.json`
  from the trusted `BASE_SHA` and passes it through explicit `--baseline`
- when the trusted base has no baseline, the gate passes `--no-default-baseline`
  so a PR-head baseline cannot become an implicit suppression source

The unchanged policy is then used with this exit policy:

- an error finding in a changed file blocks the pull request
- a warning finding in a changed file is reported but does not block
- skipped coverage entries are reported but do not change the exit status
- baseline `active`, `rule_changed`, `relocated`, `changed`, `stale`,
  `ambiguous`, and `unmatched` classifications are
  emitted by a separate non-blocking audit job

This keeps historical active suppressions out of the normal changed-file gate
without allowing a pull request to add its own exemption. They remain
reviewable in the audit artifact rather than becoming daily pull request noise.

Manual classification is still required before changing a committed baseline:

1. Confirm each active entry is an intentionally reviewed example or repository
   condition.
2. Investigate every rule-changed, relocated, changed, stale, ambiguous, and
   unmatched entry against the source diff and current rule evidence.
3. Keep the audit result as review evidence; do not make the audit job blocking
   merely to force historical suppressions to zero.

## Allowlists and Scoped Exceptions

Use a baseline for reviewed findings that should remain visible as committed
suppression state. Use an allowlist only for narrower exceptions where the
finding should not be emitted at all for that repository configuration.

`.reposentinel.toml` supports:

```toml
[allowlist]
paths = ["fixtures/**"]
rules = ["repo.suspicious_filename"]
token_hashes = ["sha256:3eb1bd439947"]
```

Inline scoped comments are also supported for one-line fixture exceptions:

```text
# repo-sentinel: allow secret.assignment_context
api_key=example_fixture_value
```

Prefer the narrowest exception that explains the fixture. Avoid broad
rule-level allowlists in repositories that still need secret-adjacent review.

## How fail-on-findings behaves

`--fail-on-findings` evaluates the report after baseline suppression is applied.
If the baseline suppresses every current finding, the command exits `0` even
when the unsuppressed scan would have findings.

```bash
repo-sentinel scan \
  --baseline .reposentinel-baseline.json \
  --fail-on-findings \
  .
```

New findings that are not in the baseline remain in the report and make
`--fail-on-findings` exit `1`.

For severity-specific gates, use `--fail-on-severity warning` or
`--fail-on-severity error`. These gates also run after baseline suppression.
