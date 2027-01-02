# Executable checks vs. prose-only skill packs

Most agent skill packs are prose: a `SKILL.md` that tells the agent what good
judgment looks like. Prose is useful — this pack ships it too. The difference
is what happens after the agent reads it. This page compares the two
*structures*, not specific projects; any pack can move from one column to the
other by shipping code alongside its prose.

| | Prose-only pack | oncall-skills (prose + executable check) |
|---|---|---|
| **Verdict** | The model's opinion that run. Re-running the same review can produce a different answer, and there is no artifact to diff. | A deterministic script's output: same input, same JSON verdict, every run. The agent interprets the verdict; it does not invent it. |
| **Enforcement** | Advisory. If the agent skims, forgets, or disagrees with the prose, nothing stops the change from merging. | Gateable. `--fail-on high` exits 2 on high/critical findings, so CI can block the merge whoever — or whatever — wrote the change. |
| **Accuracy** | Unmeasured by construction. There is no test surface, so "it works" rests on anecdotes and the author's confidence. | Measurable, and measured in public: 233/233 published eval scenarios (15/15 core planted dangers, 258/258 stretch), 0/102 false positives on safe controls, 702 unit tests in CI. Known gaps are listed in [evals/EVALS.md](../evals/EVALS.md). |
| **Evidence** | The agent's summary of what it noticed. Arguing with it means arguing with prose. | Every finding carries the rule name, severity, the exact evidence (e.g. `spec.replicas: 6 -> 0`), and a remediation. Disagreement is about a specific rule, which can be fixed in a PR. |
| **Failure mode** | Silent. A missed danger looks identical to a safe change: both get a confident-sounding review. | Explicit. A clean check means "none of the 200 known-danger patterns fired" — a floor test, stated as such, with the gaps published. |
| **Blast radius** | Whatever the agent happens to mention. | Computed: resources touched, namespaces, replicas before/after, statefulness — in the same JSON. |
| **Safety posture** | Depends on the prose being followed. | Structural: checks are read-only, local, Python 3 stdlib, no network. High/critical findings stop for human approval; the agent never acts on production. |
| **Improvement loop** | Edit the prose and hope the next run reads it more carefully. | A missed pattern becomes a rule + test + eval scenario + safe control. The improvement is regression-tested, not hoped for. |

## Where prose-only is genuinely fine

- **Judgment-heavy, low-blast-radius work** — drafting, summarising, style
  guidance — where a wrong call is cheap and visible.
- **Exploration**, where you want the model's range, not a gate.
- **Teams without CI on config changes yet.** A prose pack is better than
  nothing; it just isn't a control.

## Where the structure matters

The dangerous-change review is the case this pack is built for: the change
looks routine, the reviewer (human or agent) is tired or rushed, and the cost
of a miss is a 3 a.m. page. Advice doesn't survive that combination reliably.
An exit code does.

This is also not an SRE agent platform: those query your stack and
investigate for you. oncall-skills is a judgment layer for the coding agent
you already use, and it pairs with tools that fetch signal rather than
replacing them.

Try the flagship in 60 seconds — no install — from the
[README](../README.md#try-it-in-60-seconds-no-install). The shareable verdict
card from that run: [docs/verdict-card.png](verdict-card.png).
