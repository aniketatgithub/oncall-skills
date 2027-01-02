# Worked examples

Three flagship skills, end to end: the input, the exact command, and the
real output. Every output below was produced by running the command shown
against this repo — re-run them and you will get the same JSON. The agent's
job around each check is in the skill's `SKILL.md`: gather the facts, run
the check, act on the verdict, write the note.

## 1. change-safety — stop the dangerous change, pass the safe one

The dangerous case is in the [README](../README.md#try-it-in-60-seconds-no-install):
13 findings, `risk_level: critical`, gate `stop-human-approval-required`,
exit code 2 under `--fail-on high`.

A checker that blocks everything is a checker everyone disables, so here is
the other half — a pinned patch bump that should sail through:

```bash
python3 skills/change-safety/scripts/risk_check.py \
  --before skills/change-safety/examples/a-safe-image-bump/before.yaml \
  --after  skills/change-safety/examples/a-safe-image-bump/after.yaml \
  --fail-on high; echo "exit=$?"
```

```json
{
  "risk_level": "low",
  "gate": "proceed",
  "mode": "manifests",
  "findings": [
    {
      "rule": "image-change",
      "severity": "low",
      "resource": "Deployment/prod/checkout",
      "evidence": "Deployment/prod/checkout container 'checkout' image: registry.example.com/checkout:1.4.2 -> registry.example.com/checkout:1.4.3",
      "message": "Image version change.",
      "remediation": "Confirm the tag exists and is the build you tested."
    }
  ],
  "blast_radius": {
    "resources_touched": 1,
    "resources": [
      "Deployment/prod/checkout"
    ],
    "namespaces": [
      "prod"
    ],
    "kinds": [
      "Deployment"
    ],
    "replicas_before": 4,
    "replicas_after": 4,
    "stateful": false
  }
}
exit=0
```

One informational finding, gate `proceed`. That asymmetry — loud on the
killers, quiet on routine changes — is what the
[eval suite](../evals/EVALS.md) measures: 15/15 core dangers detected,
0/102 false positives on safe controls like this one.

**What the agent does with this:** on `stop-human-approval-required` it
presents the findings with evidence and remediation and waits; it does not
merge, apply, or argue. On `proceed` it still canaries — a clean check is
not proof of safety.

## 2. alert-triage — page, watch, or noise

The skill scopes the alert first (blast radius on the underlying signal,
trend shape, firing history), then encodes the facts as JSON. Input
([`skills/alert-triage/examples/alert.json`](../skills/alert-triage/examples/alert.json)):

```json
{
  "name": "CheckoutErrorRateHigh",
  "severity": "critical",
  "firing_duration_min": 12,
  "labels": {"service": "checkout", "team": "payments", "runbook": "https://example.com/runbooks/checkout-errors"},
  "annotations": {"summary": "checkout 5xx above 5% for 10m"},
  "user_facing": true,
  "scope": {"affected": 18, "total": 20},
  "trend": "step",
  "history": {"fires_7d": 1, "self_resolved_7d": 0}
}
```

```bash
python3 skills/alert-triage/scripts/triage_check.py skills/alert-triage/examples/alert.json
```

```json
{
  "alert": "CheckoutErrorRateHigh",
  "verdict": "PAGE",
  "reasons": [
    "critical and user-facing: this is what paging is for",
    "step change: correlate with deploys/config pushes (deploy-correlation skill)"
  ],
  "findings": [],
  "checklist": [
    {
      "item": "severity_known",
      "status": "ok",
      "detail": "critical"
    },
    {
      "item": "runbook_linked",
      "status": "ok",
      "detail": "https://example.com/runbooks/checkout-errors"
    },
    {
      "item": "user_impact_known",
      "status": "ok",
      "detail": "user-facing"
    },
    {
      "item": "blast_radius_scoped",
      "status": "ok",
      "detail": "18/20 affected"
    },
    {
      "item": "trend_classified",
      "status": "ok",
      "detail": "step"
    }
  ],
  "scope_fraction": 0.9,
  "flapping": false,
  "next_check": "declare/scope user impact and start incident comms; triage is done, mitigation is next"
}
```

**How to read it:** verdict `PAGE`, with the reasons stated and a checklist
showing every required fact was actually gathered — severity, runbook,
user impact, scope (18/20), trend (`step`, which points at a deploy or
config push and hands off to `deploy-correlation`). Missing facts come back
as findings, not assumptions: feed it an alert with no runbook link or
unknown scope and the checklist says so. `next_check` names the handoff —
triage is done, mitigation is next.

## 3. rollback-call — a decision you can argue with

Correlation says the deploy is the likely cause and the SLO is breaching.
Roll back, roll forward, or hold? Input
([`skills/rollback-call/examples/input.json`](../skills/rollback-call/examples/input.json)) —
note `rollback_path_tested: false` and no written fix:

```json
{
  "correlation": "likely",
  "slo_breaching": true,
  "data_corruption_risk": false,
  "security_exposure": false,
  "blast_radius_growing": true,
  "previous_known_good": true,
  "rollback_path_tested": false,
  "forward_only_migration": false,
  "error_rate_pct": 8.4,
  "baseline_error_rate_pct": 0.2,
  "duration_min": 14,
  "rollback_eta_min": 10,
  "fix_forward": {"written": false, "eta_min": null, "pipeline_healthy": true}
}
```

```bash
python3 skills/rollback-call/scripts/rollback_decision.py skills/rollback-call/examples/input.json
```

```json
{
  "call": "ROLL_BACK",
  "reason": "SLO breaching now and the deploy is the likely cause; proceed despite: rollback path untested/unknown \u2014 mitigation speed wins, verify the watch metric at +10m",
  "trace": [
    {
      "rule": "hard_trigger",
      "fired": false,
      "detail": "data-corruption or security exposure: minutes matter more than certainty"
    },
    {
      "rule": "blast_radius_growing",
      "fired": true,
      "detail": "more hosts/regions/error types over minutes"
    },
    {
      "rule": "slo_breaching_now",
      "fired": true,
      "detail": "user-facing errors/latency breaching SLO right now"
    },
    {
      "rule": "correlation_coincidence",
      "fired": false,
      "detail": "deploy-correlation cleared this change"
    },
    {
      "rule": "forward_only_migration",
      "fired": false,
      "detail": "rollback would strand data the old version cannot read"
    },
    {
      "rule": "previous_known_good",
      "fired": true,
      "detail": "previous version verified healthy on the same metric"
    },
    {
      "rule": "rollback_path_tested",
      "fired": false,
      "detail": "rollback path untested or unknown: it may be a second incident"
    },
    {
      "rule": "fix_forward_ready",
      "fired": false,
      "detail": "no written fix in hand: 'fix forward' would just delay the rollback"
    }
  ],
  "risks": [
    "rollback path untested/unknown"
  ],
  "watch": "name the exact metric + threshold that proves this worked, checked 10m after it completes",
  "if_wrong": "metric does not recover in 10m => the deploy was not (only) the cause; reopen correlation"
}
```

**How to read it:** the call is `ROLL_BACK`, and the trace shows every rule
considered, fired or not — including the uncomfortable one: the rollback
path is untested, named as a risk you proceed despite because mitigation
speed wins, with a watch metric due 10 minutes after. `if_wrong` states the
falsification condition up front: if the metric does not recover, the deploy
was not (only) the cause and correlation reopens. Change one input —
`forward_only_migration: true` — and the same facts escalate instead,
because rollback becomes a data decision. Unknowns stay `null` in the input;
unknown is never treated as safe.

**What the agent does with this:** it recommends; a human approves and
executes. The skill never rolls anything back itself.
