# Gate commits locally with pre-commit

The same deterministic checker that gates merges in CI (see
[github-action.md](github-action.md)) can stop a dangerous change at
commit time, before it ever reaches a pull request — whoever, or
whatever, wrote it. Python 3 standard library only, read-only, no
network calls from the checker.

## Setup

Add to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/aniketatgithub/oncall-skills
    rev: v0.5.2
    hooks:
      - id: change-safety
        # args: [--fail-on, critical]   # default: high
```

Then `pre-commit install`. The hook runs when staged YAML/JSON/TOML
files change (manifests, app config, GitHub Actions workflows).

## What it checks

The hook diffs what you are about to commit (staged changes; if
nothing is staged, e.g. `pre-commit run --all-files`, the working
tree against `HEAD`) and runs the change-safety checker over it:
334 named rules over Kubernetes manifests, plan text (destructive
DDL, Terraform destroys), app-config diffs, and GitHub Actions
workflow diffs. Accuracy is published, not promised: 233/233 eval
scenarios, 0/102 false positives on safe controls — see
[evals/EVALS.md](../evals/EVALS.md).

Example failure output:

```text
change-safety: risk_level=critical gate=stop-human-approval-required findings=1
  [critical] replicas-to-zero: + replicas: 0
```

Exit codes mirror the checker: `0` below `--fail-on` (or no changes),
`2` at or above it, `1` on input error. Pass `--json` in `args` for
the checker's full JSON report (evidence, message, remediation per
finding) instead of the summary.

A clean check is not proof of safety; canary and a human read still
apply. Pin `rev` to a release tag or a full commit SHA.
