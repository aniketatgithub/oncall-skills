# oncall-skills

[![skills.sh](https://skills.sh/b/aniketatgithub/oncall-skills)](https://skills.sh/aniketatgithub/oncall-skills)
[![CI](https://github.com/aniketatgithub/oncall-skills/actions/workflows/ci.yml/badge.svg)](https://github.com/aniketatgithub/oncall-skills/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**SRE and on-call Claude Code skills for change safety and incident response. Your coding agent can write the deploy. This pack makes it check the deploy first.**

Most SRE skill packs are prose: advice an agent may follow, skim, or ignore at 3 a.m., with nothing to stop the merge either way. This pack is nine production-engineering skills covering change safety, alert triage, rollback calls, and postmortems. Every skill ships a deterministic check the agent actually runs. Python 3 stdlib only: JSON in, JSON out, no dependencies, no network, read-only. A human approves every write.

```bash
npx skills add aniketatgithub/oncall-skills --skill change-safety -a claude-code
```

Start with `change-safety`, the flagship. Then ask your agent:

- *"Review this manifest change before I merge it. Is it safe to ship?"*
- *"This alert is firing. Page, watch, or noise?"*
- *"Errors started at 14:03. Was it the deploy? Should we roll back?"*

Measured results: the change-safety checker passes **231/231 published eval scenarios** (15/15 core findings, 255/255 stretch findings, **0/101 false positives** on safe controls), and **694 unit tests** run in CI. Known limits are published in [evals/EVALS.md](evals/EVALS.md). Reproduce with `python3 evals/run_evals.py`.

Listed in [Build with Claude](https://github.com/davepoon/buildwithclaude) and on [skills.sh](https://skills.sh/aniketatgithub/oncall-skills).

Same dangerous manifest change, two reviews: replicas 6 → 0, wildcard RBAC verbs, `retry_budget` key removed, PDB deleted ([full example](skills/change-safety/examples/b-dangerous-change/)):

| Without an executable check | With `change-safety` (real output) |
|---|---|
| The verdict is the model's opinion that run. It may flag the change, skim it, or approve it, and a re-run can disagree | `risk_level: critical`, `gate: stop-human-approval-required` |
| Nothing blocks the merge: no exit code, nothing for CI to gate on | **13 findings**, incl. `rbac-wildcard-added` and `replicas-to-zero` (critical), `configmap-key-removed`, `pdb-deleted` (high) |
| Accuracy is unmeasured, so you find out what it misses in production | `exit=2` under `--fail-on high`; accuracy published: 231/231 eval scenarios, 0/101 false positives |

![Terminal demo: change-safety flags a dangerous manifest change as critical with 13 findings and exit code 2](docs/demo.gif)

## Try it in 60 seconds, no install

```bash
git clone https://github.com/aniketatgithub/oncall-skills
cd oncall-skills
python3 skills/change-safety/scripts/risk_check.py \
  --before skills/change-safety/examples/b-dangerous-change/before.yaml \
  --after  skills/change-safety/examples/b-dangerous-change/after.yaml \
  --fail-on high; echo "exit=$?"
```

Real output (abridged; the full JSON carries evidence, message, and remediation for all 13 findings):

```json
{
  "risk_level": "critical",
  "gate": "stop-human-approval-required",
  "findings": [
    {"rule": "rbac-wildcard-added", "severity": "critical",
     "evidence": "Role/prod/payments rules gain '*' in: ['verbs']"},
    {"rule": "replicas-to-zero", "severity": "critical",
     "evidence": "Deployment/prod/payments spec.replicas: 6 -> 0"},
    {"rule": "configmap-key-removed", "severity": "high",
     "evidence": "ConfigMap/prod/payments-config data key 'retry_budget' removed"},
    {"rule": "image-latest-or-untagged", "severity": "high", "...": "..."},
    {"rule": "pdb-deleted", "severity": "high", "...": "..."},
    {"rule": "probe-removed", "severity": "high", "...": "..."}
  ],
  "blast_radius": {"resources_touched": 5, "namespaces": ["prod"],
                   "replicas_before": 6, "replicas_after": 0}
}
exit=2
```

That exit code is the point: wire `--fail-on high` into CI and the dangerous change stops before merge, whoever wrote it. More end-to-end runs with real output: [docs/examples.md](docs/examples.md). If that verdict would have stopped a page for you, a star helps other on-call engineers find this before their 3 a.m.

## Install

| Harness | Command |
|---|---|
| One skill (recommended start) | `npx skills add aniketatgithub/oncall-skills --skill change-safety -a claude-code` |
| All 9 skills, global | `npx skills add aniketatgithub/oncall-skills --skill '*' -g -a claude-code -y` |
| Claude Code plugin | `/plugin marketplace add aniketatgithub/oncall-skills` then `/plugin install oncall-skills@oncall-skills` |
| Manual | `cp -r skills/* ~/.claude/skills/` |
| CI gate (GitHub Action) | `uses: aniketatgithub/oncall-skills@v0.5.2`. See [docs](docs/github-action.md) |
| Local gate (pre-commit) | `repo: https://github.com/aniketatgithub/oncall-skills`, hook `change-safety`. See [docs](docs/pre-commit.md) |

`-a` takes any harness [skills.sh](https://skills.sh/aniketatgithub/oncall-skills) supports; the manual copy works for any agent that reads `SKILL.md` folders. Verify: start a new session and ask *"which on-call skills do you have?"*

## Why executable checks

Prose is advice. Every skill here pairs its `SKILL.md` judgment with a deterministic script, so the verdict is reproducible, testable in CI, and arguable on evidence. Because the checks are code, their accuracy is measurable, hence the [published evals](evals/EVALS.md), including the gaps. The structural comparison with prose-only packs: [docs/comparison.md](docs/comparison.md).

## Skills

| Skill | Use when | Executable check |
|---|---|---|
| [`change-safety`](skills/change-safety/SKILL.md) | Before any prod change ships | `risk_check.py` (331 named rules, blast radius, CI gate) + `rollback_check.py` (plan completeness) |
| [`alert-triage`](skills/alert-triage/SKILL.md) | An alert fires | `triage_check.py`: PAGE / WATCH / NOISE with reasons |
| [`deploy-correlation`](skills/deploy-correlation/SKILL.md) | Regression starts, deploy suspected | `correlate.py`: window + diff-touch verdict, causation caveats |
| [`rollback-call`](skills/rollback-call/SKILL.md) | Roll back, forward, or hold? | `rollback_decision.py`: rule trace, escalates on forward-only migrations |
| [`error-budget-check`](skills/error-budget-check/SKILL.md) | Should deploys freeze? | `burn_rate.py`: SRE Workbook multi-window burn rates |
| [`capacity-check`](skills/capacity-check/SKILL.md) | Launch / traffic shift / thin headroom | `headroom.py`: days-to-saturation vs lead time |
| [`incident-comms`](skills/incident-comms/SKILL.md) | Stakeholders need an update | `comms_check.py`: impact/status/next-update completeness, cadence |
| [`on-call-handover`](skills/on-call-handover/SKILL.md) | Ending a shift | `handover_lint.py`: watch items need check-time + threshold |
| [`blameless-postmortem`](skills/blameless-postmortem/SKILL.md) | After the incident | `postmortem_lint.py`: sections, owners+dates, blame-language flags |

Worked examples with real output for the three flagship skills: [docs/examples.md](docs/examples.md).

Skills that query Prometheus pair with [prom-mcp](https://github.com/aniketatgithub/prom-mcp), a Prometheus MCP server that explains firing alerts. The pack works without it (paste the graph data); with it, the agent fetches the signal itself.

## ONCALL.md

Services carry a README for humans and an AGENTS.md for coding agents. On-call gets a wiki nobody can find at 3 a.m., and agents can't read at all.

**[ONCALL.md](spec/ONCALL.md)** is a convention for the file an agent (or a tired human) reads first during an incident: SLOs, dashboards, alerts, runbooks, dependencies, rollback, escalation, known failure modes. One file, repo root, links over duplication, visible staleness date. Includes a [validator](tools/validate_oncall.py), a [full example](examples/sample-service/ONCALL.md), a [background-worker example](examples/worker-service/ONCALL.md), a [minimal example](examples/minimal/ONCALL.md), and the [rationale](spec/WHY.md).

```bash
python3 tools/validate_oncall.py path/to/ONCALL.md
```

## Design rules

1. **Check first, act second.** Read-only until a human approves a write. The agent never rolls back, silences, or pushes config on its own; high/critical risk stops for human approval.
2. **Never invent a metric, a cause, or a number.** Discover what exists before querying; quote what was measured.
3. **Correlate before you blame.** Treat a deploy in the window as a suspect until the evidence confirms it.
4. **A clean check is not proof of safety.** The checker catches known killers; canary and human read still apply. Limits are documented per skill.
5. **Write the note.** Triage notes, handover, postmortem: if it isn't written down, it didn't happen.

## FAQ

**Does it act on production?** No. Every check is read-only and local. It reads files or JSON facts you give it and prints a verdict. It never rolls back, silences an alert, or pushes config. High/critical findings stop for human approval by design.

**A clean check means the change is safe?** No. It means none of the 331 known-danger patterns fired. The eval scenarios are ones we wrote. That makes them a floor test, and they do not prove coverage of unseen change shapes. Canary and a human read still apply; the known gaps are listed in [evals/EVALS.md](evals/EVALS.md).

**Do I need Kubernetes?** Only `change-safety` speaks manifests, and it also reads plan text (destructive DDL, Terraform destroys) and app-config diffs. The other skills take JSON facts about an alert, a deploy window, an error budget, with no cluster access, no credentials.

**What does it need to run?** Python 3, standard library only, for the checks. Node only if you install via `npx skills`. No network calls from any script.

**How is this different from an SRE agent platform?** Those query your stack and investigate for you. This is a judgment layer for the coding agent you already use: deterministic checks it runs before shipping, plus the discipline to correlate before blaming and write the note after. It pairs with tools that fetch signal (e.g. [prom-mcp](https://github.com/aniketatgithub/prom-mcp)) rather than replacing them.

**Where do the rules come from?** Public SRE practice: the Google SRE Workbook's burn-rate alerts, standard Kubernetes failure modes, and blameless-postmortem conventions, encoded as tests and eval scenarios you can read. If a rule is wrong for your stack, [open an issue](https://github.com/aniketatgithub/oncall-skills/issues) with the before/after; a rule request with a safe control is the most useful contribution there is.

## Evals

[evals/](evals/) holds the methodology, 231 change-safety scenarios, 9 agent-behavior rubrics (guided-vs-unguided harness ready, runs not yet published; see evals/AGENT-BEHAVIOR.md), and the runner; [EVALS.md](evals/EVALS.md) publishes results and known gaps.

## Contributing

New rules, scenarios, and skills welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), or start from a [good first issue](https://github.com/aniketatgithub/oncall-skills/labels/good%20first%20issue). Every check needs a test; every eval claim needs a reproducible run. Questions and war stories: [Discussions](https://github.com/aniketatgithub/oncall-skills/discussions). Stuck? [docs/troubleshooting.md](docs/troubleshooting.md). How it is built and versioned: [docs/architecture.md](docs/architecture.md), [CHANGELOG.md](CHANGELOG.md), [docs/RELEASING.md](docs/RELEASING.md).

Maintained by [Aniket Kumar Tikariha](https://github.com/aniketatgithub), a production engineer. MIT licensed.

**Follow along:** Watch → *Releases only* ([releases](https://github.com/aniketatgithub/oncall-skills/releases)) for new rules and eval results (next: agent-behavior eval numbers: guided vs. unguided runs, published either way). Ran the checker on a real change? [Post a change the checker caught (or missed)](https://github.com/aniketatgithub/oncall-skills/discussions/10). Real artifacts become new rules. If this would have stopped a page for you, a star helps other on-call engineers find it.

## Related

- [prom-mcp](https://github.com/aniketatgithub/prom-mcp): Prometheus MCP server for AI agents: query metrics, explain firing alerts, discover series.
- [shardeval](https://github.com/aniketatgithub/shardeval): shard your own evals: measure the FULL vs SHARDED accuracy drop from multi-turn task sharding, with a CI gate.
- [camelguard](https://github.com/aniketatgithub/camelguard): CaMeL-style capability runtime for MCP agents: plan-then-execute with provenance tags so untrusted tool output cannot steer control flow.
- [compactionguard](https://github.com/aniketatgithub/compactionguard): never lose a constraint to context compaction: preserve-instructions, recoverable store, post-compaction re-injection, retention audit.
- [conformal-gate](https://github.com/aniketatgithub/conformal-gate): split-conformal emit/abstain gate for LLM judges, with a stated marginal error bound
