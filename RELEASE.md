# GitHub releases for maintenance/0.8.x

This branch distributes stable 0.8.x builds through GitHub Releases only.
Its [workflow](.github/workflows/release.yml) has read-only repository access
and no registry jobs or OIDC permission. The [main workflow](https://github.com/stacknil/repo-sentinel-lite/blob/main/.github/workflows/release.yml)
still publishes to package indexes. Never cut a maintenance tag from main
or from an older checkout with the previous workflow.

## Check the candidate

Use a fresh clone of `maintenance/0.8.x` after the release PR merges. Check
the reviewed commit, passing CI and **Maintenance release** branch build.
The branch build tests the packaging path without staging release files.

```bash
python -m pip install -e ".[dev]" build twine
python -m pytest -q
python -m ruff check .
python -m build
python -m twine check --strict dist/*
```

Reproduce the upgrade from the previous wheel in a clean environment.
Check the CLI, baseline audit and `sec-writeups-public` consumer gate.
For 0.8.2, warn users to treat old 0.8.1 audit JSON as sensitive.

## Stage an approved tag

Tagging and publishing require explicit approval. In Bash, set `REVIEWED_SHA`
to the full approved merge commit. Keep the maintenance tip fixed through
publication. The version in both package files must match the tag.

```bash
set -eu
tag=v0.8.2
sha=${REVIEWED_SHA:?}
test "$(git rev-parse HEAD)" = "$sha"
git fetch --no-tags origin refs/heads/maintenance/0.8.x
test "$(git rev-parse FETCH_HEAD)" = "$sha"
git tag -a "$tag" "$sha" -m "$tag"
git push origin "refs/tags/$tag"
```

Wait for the **tag push** run of **Maintenance release**. It checks the
event, checkout, live tag (including annotated tags), maintenance tip and
both versions. Only this run stages a wheel and source archive. A branch
build or a published-release check cannot supply the artifact.

## Publish on GitHub

Set `RUN_ID` to the successful tag run and `NOTES` to the reviewed release
notes file. Continue in the same shell. Stop on any mismatch or failed check.

```bash
repo=stacknil/repo-sentinel-lite
run=${RUN_ID:?}
result=$(gh api "repos/$repo/actions/runs/$run" \
  --jq '[.event,.head_branch,.head_sha,.path,.conclusion] | join("|")')
test "$result" = "push|$tag|$sha|.github/workflows/release.yml|success"
assets=$(mktemp -d)
gh run download "$run" -R "$repo" -n "maintenance-$sha" -D "$assets"
wheel="$assets/repo_sentinel_lite-${tag#v}-py3-none-any.whl"
source="$assets/repo_sentinel_lite-${tag#v}.tar.gz"
python -m twine check --strict "$wheel" "$source"
for ref in refs/heads/maintenance/0.8.x "refs/tags/$tag"; do
  git fetch --no-tags "https://github.com/$repo.git" "$ref"
  test "$(git rev-parse 'FETCH_HEAD^{commit}')" = "$sha"
done
gh release create "$tag" -R "$repo" --verify-tag --target "$sha" \
  --title "$tag" --notes-file "${NOTES:?}" "$wheel" "$source"
```

Confirm the published-release check, both assets and a clean installation
from the downloaded wheel. The `published` event occurs after the release
is public. If it fails, pause distribution and investigate. Do not move
a published tag or rerun an older registry workflow.

## SARIF fallback workflow

When GitHub code scanning is unavailable or not configured, use
`.github/workflows/code-scanning.yml` as the fallback path.

1. Open the repository `Actions` tab.
2. Run the `Code Scanning` workflow manually.
3. After the run completes, open the workflow run and download the
   `repo-sentinel-lite-sarif` artifact.
4. The artifact contains the generated `results.sarif` file.
