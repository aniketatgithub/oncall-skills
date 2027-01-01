# Use change-safety as a GitHub Actions gate

The flagship checker also ships as a composite GitHub Action, so the same
deterministic verdict that stops your coding agent can stop a merge in CI —
whoever, or whatever, wrote the change. Python 3 standard library only,
read-only, no network calls from the checker.

## Gate a pull request on its diff

```yaml
name: change-safety
on: pull_request

permissions:
  contents: read

jobs:
  change-safety:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Build the PR diff
        run: git diff "origin/${{ github.base_ref }}...HEAD" > change.diff
      - uses: aniketatgithub/oncall-skills@v0.5.2
        with:
          diff: change.diff
          fail-on: high
```

The step fails (exit 2) when risk is at or above `fail-on`, and always
writes the findings table to the job summary.

## Gate on before/after manifests

```yaml
      - uses: aniketatgithub/oncall-skills@v0.5.2
        with:
          before: deploy/before/
          after: deploy/after/
          fail-on: high
```

## Inputs and outputs

| Input | Meaning |
|---|---|
| `diff` | Unified diff file to check (instead of before/after) |
| `before` / `after` | Manifest file or directory, before and after the change |
| `fail-on` | `low`, `medium`, `high` (default), or `critical` |
| `sarif-file` | Optional path to also write findings as SARIF 2.1.0 |

Outputs: `risk-level`, `gate`, `findings-count` — usable in later steps,
e.g. to post a comment or require an approval label only on high risk.

## What it catches

331 named rules over Kubernetes manifests, plan text (destructive DDL,
Terraform destroys), app-config diffs, and GitHub Actions workflow
diffs (write permissions, pwn-request checkout, script injection,
self-hosted runners on public triggers, tag-pinned actions): replicas to zero, wildcard RBAC,
PDB deleted, probe removed, retry/timeout keys dropped, and more. Accuracy
is published, not promised: 231/231 eval scenarios, 0/101 false positives on
safe controls — see [evals/EVALS.md](../evals/EVALS.md). A clean check is
not proof of safety; canary and a human read still apply.

Pin to a release tag (as above) or a full commit SHA. The checker itself
needs nothing installed beyond the Python 3 already on GitHub-hosted
runners.

## Publish findings to code scanning (SARIF)

Set `sarif-file` and upload the result; findings then appear in the
repository Security tab alongside other scanners, deduplicated across runs
by content fingerprint:

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  change-safety:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - run: git diff "origin/${{ github.base_ref }}...HEAD" > change.diff
      - uses: aniketatgithub/oncall-skills@v0.5.2
        with:
          diff: change.diff
          fail-on: high
          sarif-file: change-safety.sarif
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: change-safety.sarif
```

Findings are semantic (resource-level), not line-level, so SARIF results
point at the analysed input file and carry the resource, evidence, and
remediation in the message and properties. Severity maps critical/high to
`error`, medium to `warning`, low to `note`. The checker also emits SARIF
directly: `risk_check.py --diff change.diff --format sarif`.
