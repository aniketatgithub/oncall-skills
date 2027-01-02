# Changelog

All notable changes to oncall-skills are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/) as defined in
[docs/RELEASING.md](docs/RELEASING.md). Eval and test numbers below are the
measured values at each release, reproducible with
`python3 evals/run_evals.py` and the unit-test loop in CONTRIBUTING.md.

## [Unreleased]

### Added

- Change-safety rules `supplemental-groups-policy-merge`
  (medium: pod `supplementalGroupsPolicy` `Strict` -> `Merge`/unset,
  so image-defined groups rejoin the process group set),
  `ingressclass-controller-change` (high: IngressClass
  `spec.controller` changed or removed where set),
  `ingressclass-default-removed` and `ingressclass-default-enabled`
  (medium: the `is-default-class` annotation dropped or newly set,
  re-routing classless Ingresses). PriorityClass and IngressClass
  are now labelled cluster-scoped. Eval scenarios CS208 (danger)
  and CS209 (safe control).
- Change-safety rules `runtimeclass-handler-change` (high:
  RuntimeClass `handler` changed or removed where set, moving
  every pod on the class to another container runtime),
  `runtimeclass-scheduling-removed` and
  `runtimeclass-overhead-removed` (medium: scheduling pinning or
  `overhead.podFixed` entries dropped). RuntimeClass is now
  labelled cluster-scoped. Eval scenarios CS210 (danger) and
  CS211 (safe control).
- Change-safety rules for API Priority and Fairness:
  `flowschema-priority-level-change` and `prioritylevel-type-change`
  (high: FlowSchema repointed to another priority level, or a
  PriorityLevelConfiguration flipped Limited/Exempt),
  `flowschema-matching-precedence-change`,
  `flowschema-distinguisher-change`,
  `prioritylevel-concurrency-shares-cut` (shares cut to a quarter
  or less) and `prioritylevel-limit-response-reject` (Queue ->
  Reject) at medium. FlowSchema and PriorityLevelConfiguration are
  now labelled cluster-scoped. Eval scenarios CS212 (danger) and
  CS213 (safe control).
- Change-safety rules `scheduler-name-change` and
  `node-name-pinning` (medium, issues #110/#111, PRs #215/#216 by
  dheerajc8073: pod `schedulerName` switched away from the default
  scheduler, or `nodeName` added/changed pinning pods to one node;
  removing either back to scheduler placement stays clean). Eval
  scenarios CS214 (danger) and CS215 (safe control).
- Change-safety rules `validating-admission-policy-failure-weakened`
  (medium, issue #219, PR #221: ValidatingAdmissionPolicy
  `spec.failurePolicy` `Fail` -> `Ignore`/unset fails open on CEL
  errors; ValidatingAdmissionPolicy is now labelled cluster-scoped)
  and `httproute-backend-change` (high, issue #220, PR #222:
  HTTPRoute `spec.rules[].backendRefs` name/namespace/port set
  changed, repointing Gateway traffic; weight-only changes stay
  clean), both by 2389400626lh-ops. Eval scenarios CS216 (danger)
  and CS217 (safe control).
- Change-safety rules `grpcroute-backend-change` (high, issue
  #223, PR #225: GRPCRoute `spec.rules[].backendRefs`
  name/namespace/port set changed, repointing gRPC Gateway
  traffic; weight-only changes stay clean) and
  `validating-admission-policy-binding-deny-removed` (medium,
  issue #224, PR #226: binding `spec.validationActions` drops
  `Deny`, so failing requests are admitted while the binding
  still looks enforced; ValidatingAdmissionPolicyBinding is now
  labelled cluster-scoped), both by BlackYuriJDU. 315 named
  rules, 217/217 eval scenarios, 0/94 false positives, 648
  unit tests.
- Change-safety rule `tlsroute-backend-change` (high, issue
  #227, PR #229 by BlackYuriJDU: TLSRoute
  `spec.rules[].backendRefs` name/namespace/port set changed,
  repointing TLS passthrough Gateway traffic; weight-only
  changes stay clean). 316 named rules, 217/217 eval
  scenarios, 0/94 false positives, 651 unit tests.
- Change-safety rule `referencegrant-widened` (medium, issue
  #228, PR #230 by Brilliancoder: an existing ReferenceGrant
  gaining a `spec.from` or `spec.to` entry, or a `to` name
  dropped so every object of that kind is covered, grants other
  namespaces cross-namespace access that was previously denied;
  narrowing stays clean). Eval scenarios CS218 (danger, covering
  the GRPCRoute, TLSRoute, ReferenceGrant, and policy-binding
  rules) and CS219 (safe control). 317 named rules, 219/219 eval
  scenarios, 0/95 false positives, 653 unit tests.
- Change-safety rules `tcproute-backend-change` and
  `udproute-backend-change` (high, issue #233, PR #235 by
  BlackYuriJDU: TCPRoute/UDPRoute `spec.rules[].backendRefs`
  name/namespace/port set changed, repointing raw L4 Gateway
  traffic; weight-only changes stay clean). Eval scenarios
  CS220 (danger) and CS221 (safe control). 319 named rules,
  221/221 eval scenarios, 0/96 false positives, 656 unit
  tests.
- Change-safety rules `gateway-allowed-routes-widened`
  (medium, issue #232, PR #236 by BlackYuriJDU: an existing
  Gateway listener's `allowedRoutes.namespaces` widening to
  `All`, from `Same` to `Selector`, or dropping a selector
  term admits routes from more namespaces; narrowing stays
  clean) and `gateway-listener-changed` (high, issue #234,
  PR #237 by BlackYuriJDU: an existing listener's port,
  protocol, or hostname set, changed, or removed, or a
  listener removed, can break every attached route at once;
  adding a listener beside the existing ones stays clean).
  Eval scenarios CS222 (danger) and CS223 (safe control).
  321 named rules, 223/223 eval scenarios, 0/97 false
  positives, 663 unit tests.
- Change-safety rules `gateway-class-change` (high, issue
  #238, PR #240 by BlackYuriJDU: an existing Gateway's
  `spec.gatewayClassName` changed, removed, or set where none
  was set hands every listener and attached route to a
  different controller implementation, or to none) and
  `backend-tls-validation-weakened` (medium, issue #239,
  PR #241 by BlackYuriJDU: a BackendTLSPolicy
  `spec.validation.hostname` change, a `caCertificateRefs`
  entry removed, or a switch from pinned CA refs to
  `wellKnownCACertificates: System` repoints backend TLS
  trust; adding a CA ref and switching from System to pinned
  refs stay clean). Eval scenarios CS224 (danger) and CS225
  (safe control). 323 named rules, 225/225 eval scenarios,
  0/98 false positives, 670 unit tests.
- Change-safety rules `gatewayclass-controller-change` (high,
  issue #242, PR #246 by BlackYuriJDU: an existing GatewayClass's
  `spec.controllerName` changed, removed, or set where none was
  set hands every Gateway on the class to a different controller
  implementation, or to none; GatewayClass is now labelled
  cluster-scoped), `backend-tls-target-change` (medium, issue
  #245, PR #247 by BlackYuriJDU: a BackendTLSPolicy
  `spec.targetRefs` entry removed, renamed, or repointed moves
  pinned TLS validation off the old backend; adding a target
  beside existing ones stays clean), and
  `listenerset-listener-changed` (high, issue #243, PR #248 by
  BlackYuriJDU: an existing ListenerSet listener's port,
  protocol, or hostname changed, a listener removed, or
  `spec.parentRef` repointed can break every route attached
  through those listeners; adding a listener stays clean).
  Eval scenarios CS226 (danger) and CS227 (safe control).
  326 named rules, 227/227 eval scenarios, 0/99 false
  positives, 681 unit tests.

- Change-safety rules `listenerset-allowed-routes-widened`
  (medium, issue #249, PR #253 by BlackYuriJDU: an existing
  ListenerSet listener's `allowedRoutes.namespaces` widening
  admits routes from more namespaces through the parent
  Gateway; narrowing stays clean), `httproute-timeout-raised`
  (medium, issue #252, PR #254 by moaedsamer: an HTTPRoute
  rule's `timeouts.request`/`backendRequest` removed or raised
  4x or more lets slow backends hold connections far longer;
  smaller raises and newly set timeouts stay clean), and
  `gatewayclass-parameters-change` (medium, issue #250,
  PR #255 by moaedsamer: a GatewayClass `spec.parametersRef`
  changed or removed reprovisions every Gateway on the class
  with different parameters; setting one where none was set
  stays clean). Eval scenarios CS228 (danger) and CS229
  (safe control). 329 named rules, 229/229 eval scenarios,
  0/100 false positives, 690 unit tests.
- Change-safety rules `httproute-hostnames-change` (high,
  issue #257, PR #258 by Michelle632: an HTTPRoute/GRPCRoute
  drops or renames a `spec.hostnames` entry, or the whole list,
  so that host stops matching or matching broadens to all
  listener hosts; additions and reordering stay clean) and
  `route-parentrefs-change` (high, issue #256, PR #259 by
  Michelle632: an HTTPRoute/GRPCRoute/TLSRoute/TCPRoute/UDPRoute
  loses or changes a `spec.parentRefs` entry, moving traffic to
  another Gateway or listener; adding parents and writing out
  implicit defaults stay clean). Eval scenarios CS230 (danger)
  and CS231 (safe control). 331 named rules, 231/231 eval
  scenarios, 0/101 false positives, 694 unit tests.
- Change-safety rules `httproute-filter-change` (high,
  issue #263, PR #264 by techkayacodes: an HTTPRoute rule
  gains, changes, or removes a `RequestMirror`, `URLRewrite`,
  or `RequestRedirect` filter, copying live traffic to another
  backend or sending users to a new destination;
  header-modifier-only tweaks stay clean),
  `httproute-matches-widened` (high, issue #262, PR #265 by
  JoelObinnaEze: an HTTPRoute rule loses a `matches` entry or
  a path/headers/queryParams/method constraint, silently
  broadening which requests it serves; adding constraints
  stays clean), and `tcpsroute-backend-change` (high,
  issue #231, PR #266 by JoelObinnaEze: TCPSRoute
  `backendRefs` repointed; weight-only changes stay clean).
  Eval scenarios CS232 (danger) and CS233 (safe control).
  334 named rules, 233/233 eval scenarios, 0/102 false
  positives, 702 unit tests.

## [0.5.2] - 2026-12-19

### Added

- Change-safety rules `hpa-scale-down-stabilization-raised`
  (medium; issue #210, PR #212), `priorityclass-preemption-reenabled`
  (medium; issue #211, PR #213: `preemptionPolicy` `Never` ->
  `PreemptLowerPriority`/unset), `job-restart-policy-change` and
  `workload-restart-policy-invalid` (medium; issue #70, PR #214).
  Eval scenarios CS205, CS206 (danger) and CS207 (safe control) for
  the stabilization/preemption rules; safe control CS86 no longer
  treats restoring preemption as safe. 296 named rules, 207/207 eval
  scenarios, 0/89 false positives, 621 unit tests.
- Change-safety rules `hpa-scale-down-select-policy-disabled`
  (medium; issue #208: HPA `spec.behavior.scaleDown.selectPolicy`
  set to `Disabled` from `Max`/`Min`/unset, unset counting as `Max`,
  so excess replicas persist and node drains can stall) and
  `priorityclass-value-raised` (medium; issue #209: PriorityClass
  `value` raised by 10x or more and by at least 1000, so pods on
  the class can preempt lower-priority workloads cluster-wide).
  Eval scenarios CS203/CS204.
- Change-safety rules `namespace-psa-warn-audit-version-downgraded`
  (medium; issue #206: a matched Namespace's Pod Security
  `warn-version`/`audit-version` pinned to an older profile revision
  while the matching level gates on both sides, unset counting as
  `latest`, one finding per label) and
  `storageclass-allowed-topologies-change` (medium; issue #207: a
  matched StorageClass's immutable `allowedTopologies` constraint set
  changed, added, or removed, compared normalized so reordering
  stays clean). Eval scenarios CS201/CS202: 290 named rules, 202/202
  eval scenarios, 0/87 false positives, 609 unit tests.
- Change-safety rules `storageclass-mount-options-change` (medium;
  issue #203: a matched StorageClass's immutable `mountOptions` set
  changed, entry added or removed, before/after named) and
  `hpa-scale-down-policy-cut` (medium; issue #204: a
  `spec.behavior.scaleDown.policies` entry matched by type and
  `periodSeconds` cut by 4x or more, mirroring the scale-up rule).
  Eval scenarios CS199/CS200: 288 named rules, 200/200 eval
  scenarios, 0/86 false positives, 605 unit tests.
- Change-safety rules `namespace-psa-warn-audit-weakened` (medium;
  issue #202: a matched Namespace's Pod Security `warn`/`audit`
  label weakened or removed, so violations stop surfacing before
  the next enforce tightening) and
  `storageclass-volume-binding-mode-change` (medium: a matched
  StorageClass's immutable `volumeBindingMode` edited in place,
  unset counting as `Immediate`). Eval scenarios CS197/CS198: 286
  named rules, 198/198 eval scenarios, 0/85 false positives, 601
  unit tests.
- Change-safety rules `hpa-scale-up-stabilization-raised` (medium:
  `spec.behavior.scaleUp.stabilizationWindowSeconds` raised by 300s
  or more to at least 300s, unset counting as 0, delaying scale-up
  into a traffic spike) and `storageclass-parameters-change`
  (medium: StorageClass `parameters` edited in place, which is
  immutable in Kubernetes). Safe-control scenario CS71 now keeps
  parameters unchanged (the old fixture encoded a parameter addition
  as safe). Eval scenarios CS195/CS196: 283 named rules, 196/196
  eval scenarios, 0/84 false positives, 595 unit tests.
- Change-safety rule `limitrange-entry-added` (medium; issue #201:
  a matched LimitRange gains a `spec.limits` entry type it did not
  have before, so previously unbounded objects can be refused at
  admission). Safe controls in five older tests now expect only this
  rule for a wholly new entry type. 284 named rules, 196/196 eval
  scenarios, 0/84 false positives, 597 unit tests.

- Change-safety rules `namespace-psa-enforce-version-downgraded`
  (medium: `enforce-version` pinned to an older Pod Security profile
  revision than before, unset counting as `latest`, while enforce
  still gates admission) and `limitrange-min-cut` (medium: an
  entry's `min` floor cut 4x or more). Eval scenarios CS193/CS194:
  281 named rules, 194/194 eval scenarios, 0/83 false positives,
  591 unit tests.

- Change-safety rules `resourcequota-scope-added` (medium; issue
  #199: a `spec.scopeSelector` newly added where the quota had none,
  narrowing what counts against `hard`) and
  `resourcequota-scopes-narrowed` (medium; issue #200: an entry added
  to an existing `spec.scopes` list). Safe-control scenarios
  CS178/CS180/CS182 now use unchanged/reordered scope controls (the
  old fixtures encoded the newly-flagged narrowing as safe). Eval
  scenarios CS191/CS192: 279 named rules, 192/192 eval scenarios,
  0/82 false positives, 588 unit tests.

- Change-safety rules `resourcequota-scopes-added` (medium; issue
  #197: a `spec.scopes` list newly added where the quota had none,
  narrowing what counts against `hard`) and `limitrange-min-removed`
  (medium; issue #198: a matched LimitRange entry's `min` floor for
  a resource removed). Eval scenarios CS189/CS190: 277 named rules,
  190/190 eval scenarios, 0/81 false positives, 586 unit tests.

- Change-safety rule `limitrange-ratio-added` (medium; issue #194):
  a matched LimitRange entry gaining a new `maxLimitRequestRatio`
  for a resource it did not ratio-cap before: 275 named rules,
  188/188 eval scenarios, 0/80 false positives, 584 unit tests.
- Change-safety rule `limitrange-default-added` (medium; issue #193):
  a matched LimitRange entry gaining a new `default` or
  `defaultRequest` value for a resource it did not default before:
  275 named rules, 188/188 eval scenarios, 0/80 false positives,
  584 unit tests.

- Two change-safety rules: `limitrange-ratio-cut` (medium; a matched
  LimitRange entry's `maxLimitRequestRatio` cut 4x or more, or to
  zero) and `limitrange-default-cut` (medium; a matched entry's
  `default`/`defaultRequest` cut 4x or more, or to zero). Eval
  scenarios CS185/CS186 (danger: ratio cut + default cut; safe
  control: both cut 2x): 273 named rules, 186/186 eval scenarios,
  0/79 false positives, 580 unit tests.

- Eval scenarios CS183/CS184 for the two rules above (danger: newly
  added LimitRange max ceiling + ResourceQuota hard bound; safe
  control: existing bounds raised modestly): 271 named rules,
  184/184 eval scenarios, 0/78 false positives, 576 unit tests.
- Change-safety rule `resourcequota-hard-added` (medium; issue #190):
  a matched ResourceQuota gaining a new `spec.hard` bound for a
  resource it did not bound before: 271 named rules, 182/182 eval
  scenarios, 0/77 false positives, 576 unit tests.
- Change-safety rule `limitrange-max-added` (medium; issue #189): a
  matched LimitRange entry gaining a `max` ceiling for a resource it
  did not cap before: 270 named rules, 182/182 eval scenarios, 0/77
  false positives, 575 unit tests.

- Two change-safety rules (issues #185, #186):
  `limitrange-max-cut` (medium; a matched LimitRange entry's `max`
  ceiling cut 4x or more, or to zero) and
  `resourcequota-scope-changed` (medium; a matched ResourceQuota
  whose non-empty `spec.scopeSelector` is changed to a different
  non-empty selector). Eval scenarios CS181/CS182: 269 named
  rules, 182/182 eval scenarios, 0/77 false positives, 573 unit
  tests.

- Two change-safety rules (issues #182, #183):
  `resourcequota-scopes-widened` (medium; a ResourceQuota
  `spec.scopes` entry dropped) and `limitrange-default-raised`
  (medium; a matched LimitRange entry's `default`/`defaultRequest`
  raised 4x or more). Eval scenarios CS179/CS180: 267 named
  rules, 180/180 eval scenarios, 0/76 false positives, 569 unit
  tests.

- Two change-safety rules (issues #180, #181):
  `limitrange-ratio-raised` (medium; a matched LimitRange entry's
  `maxLimitRequestRatio` raised 4x or more, or removed) and
  `resourcequota-scope-widened` (medium; a non-empty ResourceQuota
  `spec.scopeSelector` removed or emptied). Eval scenarios
  CS177/CS178: 265 named rules, 178/178 eval scenarios, 0/75
  false positives, 564 unit tests.

- Change-safety rule `resourcequota-hard-cut` (medium; issue
  #175): a matched ResourceQuota `spec.hard` value cut 4x or
  more, or to zero, with quantities and plain counts handled like
  the existing raise rule. Eval scenario CS175/CS176: 263 named
  rules, 176/176 eval scenarios, 0/74 false positives, 558
  unit tests.
- Change-safety rule `pdb-tightened` (medium; issue #174): a
  matched PodDisruptionBudget raising `minAvailable` or cutting
  `maxUnavailable` (like units only).
- Change-safety rule `limitrange-min-raised` (medium; issue
  #176): a matched LimitRange entry's `min` raised 4x or more, or
  newly added.

- Two change-safety rules (issues #172, #173):
  `rbac-rules-removed` (medium; a matched Role/ClusterRole
  losing a `rules` entry) and `networkpolicy-rule-removed`
  (medium; a matched NetworkPolicy losing an `ingress` or
  `egress` entry). Eval scenarios CS173/CS174: 260 named
  rules, 174/174 eval scenarios, 0/73 false positives, 536
  unit tests.

- Two change-safety rules (issues #170, #171):
  `serviceaccount-secret-removed` (medium; a matched
  ServiceAccount losing a `secrets` entry) and
  `clusterrole-aggregation-removed` (medium; a matched
  ClusterRole losing its `aggregationRule`). Eval scenarios
  CS171/CS172: 258 named rules, 172/172 eval scenarios, 0/72
  false positives, 531 unit tests.

- Effective pod-level `runAsUser` coverage (issue #145): the
  existing `run-as-root` rule (high) now judges the effective UID
  per container including init containers (container value
  overrides pod value; removing a container override under a
  pod-level 0 fires), instead of only the container field. Plus
  `rbac-subjects-removed` (medium; issue #169; a matched
  RoleBinding/ClusterRoleBinding losing a subject). Eval
  scenarios CS169/CS170: 256 named rules, 170/170 eval
  scenarios, 0/71 false positives, 527 unit tests.


- Two change-safety rules (issues #167, #168):
  `namespace-psa-enforce-weakened` (high; a matched Namespace's
  Pod Security `enforce` label moving down restricted -> baseline
  -> privileged or removed where it gated admission) and
  `rolebinding-roleref-change` (high; a matched
  RoleBinding/ClusterRoleBinding repointing its immutable
  `roleRef`, with the cluster-admin case left to the critical rule
  so it is not double-reported). Eval scenarios CS167/CS168: 255
  named rules, 168/168 eval scenarios, 0/70 false positives, 523
  unit tests.

- Two change-safety rules (issues #165, #166):
  `secret-type-change` (medium; a matched Secret retyped, with unset
  counting as `Opaque` so spelling the default out stays clean) and
  `serviceaccount-pull-secret-removed` (medium; a matched
  ServiceAccount losing an `imagePullSecrets` entry). Eval scenarios
  CS165/CS166: 253 named rules, 166/166 eval scenarios, 0/69 false
  positives, 519 unit tests.

- Two change-safety rules (issues #163, #164):
  `config-immutable-removed` (medium; a matched ConfigMap/Secret
  going `immutable: true` -> `false`/removed) and
  `projected-volume-source-optional` (medium; a matched projected
  volume `secret`/`configMap` source going required ->
  `optional: true`, with no double-report from the generic
  `volume-source-change` rule). Eval scenarios CS163/CS164: 251
  named rules, 164/164 eval scenarios, 0/68 false positives, 515
  unit tests.

- Two change-safety optional-source rules (issues #161, #162):
  `env-valuefrom-optional` and `volume-source-optional` (medium;
  a matched `secretKeyRef`/`configMapKeyRef` env var or
  `secret`/`configMap` volume going required -> `optional: true`
  is named specifically, with no double-report from the generic
  `env-var-changed`/`volume-source-change` rules). Eval scenarios
  CS161/CS162: 249 named rules, 162/162 eval scenarios, 0/67
  false positives, 513 unit tests.

- Three change-safety rules from contributor PRs #157/#158
  (issues #155, #156): `env-from-optional` (medium; envFrom
  entries matched by source kind and name, required ->
  `optional: true` flagged instead of misreported as removed)
  and `cronjob-history-limit-zero` / `cronjob-history-limit-cut`
  (medium; history limits cut to 0 or 4x+, unset judged against
  the Kubernetes defaults). Eval scenarios CS158-CS160: 247
  named rules, 160/160 eval scenarios, 0/66 false positives,
  511 unit tests.

- Two change-safety pod-spec rules from contributor PRs #153/#154
  (issues #151, #152): `pod-active-deadline-relaxed` (medium;
  pod `activeDeadlineSeconds` removed or raised 4x+) and
  `preemption-policy-preempt-lower-priority` (medium;
  `preemptionPolicy` `Never` -> `PreemptLowerPriority` or unset).
  Eval scenarios CS156/CS157: 244 named rules, 157/157 eval
  scenarios, 0/65 false positives, 509 unit tests.

- Two change-safety pod-spec rules from contributor PRs #149/#150
  (issues #147, #148): `pod-overhead-raised` (medium; overhead
  entry added where unset or raised 4x+) and
  `pod-resource-claims-change` (medium; resourceClaims entry
  added or its claim/template retargeted or dropped). Eval
  scenarios CS154/CS155: 242 named rules, 155/155 eval
  scenarios, 0/64 false positives, 506 unit tests.

- Two change-safety root-group rules (issue #146):
  `fsgroup-root-group` (medium; pod `fsGroup` becomes 0 from unset
  or a non-zero value, reported instead of the generic
  `fsgroup-change`) and `supplemental-root-group-added` (high;
  `supplementalGroups` gains 0, partitioned from the generic
  `supplemental-group-added`). Eval scenarios CS152/CS153: 240
  named rules, 153/153 eval scenarios, 0/63 false positives,
  502 unit tests.


- Two change-safety rules (issues #143, #144):
  `run-as-root-group` (medium; effective `runAsGroup` becomes 0,
  container value overrides pod value, init containers included)
  and `ephemeral-storage-cut` (medium; ephemeral-storage request
  or limit removed or cut by 4x or more, reported once instead of
  by the generic resource rules). Eval scenarios CS150/CS151: 238
  named rules, 151/151 eval scenarios, 0/62 false positives,
  500 unit tests.

- podAffinity coverage + claim-template evidence (issues #141,
  #142): `affinity-removed` / `affinity-required-terms-removed`
  now also cover `affinity.podAffinity` (co-location guarantee,
  same rule ids), and `volume-claim-template-change` evidence
  names each template and what changed (storageClassName /
  accessModes retarget, storage shrink vs grow, template added
  or removed; adding the first template to an existing
  StatefulSet now fires too). Eval scenarios CS148/CS149: 236
  named rules, 149/149 eval scenarios, 0/61 false positives,
  496 unit tests.

- Two change-safety rules (issues #137, #138):
  `csi-volume-retargeted` (high; an existing volume gains a
  `csi` source, or its CSI `driver`/`volumeHandle` changes) and
  `affinity-required-terms-removed` (medium; required
  nodeAffinity/podAntiAffinity terms dropped while the affinity
  block remains). Eval scenarios CS146/CS147: 236 named rules,
  147/147 eval scenarios, 0/60 false positives, 492 unit tests.

- Two change-safety rules (issues #134, #135):
  `emptydir-sizelimit-removed` (medium; an existing emptyDir
  volume's `sizeLimit` removed or raised 4x or more) and
  `hostpath-volume-added` (high; an existing volume gains a
  `hostPath` source, or an existing hostPath `path`/`type`
  changes). Eval scenarios CS144/CS145: 234 named rules,
  145/145 eval scenarios, 0/59 false positives, 488 unit tests.

- Three change-safety rules (issues #131, #132):
  `probe-success-threshold-raised` (medium; readiness
  `successThreshold` raised 3x or more, unset meaning 1; liveness/
  startup not judged since the API server rejects values other
  than 1 there), `probe-timeout-cut` (medium; probe
  `timeoutSeconds` cut to a third or less, unset meaning 1, so
  removing an explicit timeout of 3s or more fires), and
  `volume-mount-recursive-readonly-weakened` (medium;
  `recursiveReadOnly` weakened on an existing mount, unset meaning
  `Disabled`). Eval scenarios CS142/CS143: 232 named rules,
  143/143 eval scenarios, 0/58 false positives, 484 unit tests.

- Two change-safety rules (issues #129, #130):
  `probe-period-stretched` (medium; `periodSeconds` raised 3x or
  more with unset meaning 10, `initialDelaySeconds` raised 3x and
  by at least 30s where set or 60s or more added where unset) and
  `volume-default-mode-widened` (medium; a secret/configMap/
  projected/downwardAPI `defaultMode` gains permission bits, unset
  meaning `0644`, so removing a narrower mode fires too).
  Eval scenarios CS140/CS141: 229 named rules, 141/141 eval
  scenarios, 0/57 false positives, 477 unit tests.

- Two change-safety rules (issues #127, #128):
  `termination-message-change` (medium; policy/path changed, unset
  means `File` / `/dev/termination-log`, spelling either default out
  stays clean) and `projected-volume-source-change` (medium; a
  projected source identity removed or replaced on an existing
  volume, an added source or wholly new projected volume stays
  clean).
  Eval scenarios CS138/CS139: 227 named rules, 139/139 eval scenarios,
  0/56 false positives, 473 unit tests.

- Two change-safety rules (issues #125, #126): `volume-mount-writable`
  (medium; `readOnly: true` dropped on an existing mount, a wholly new
  writable mount stays clean) and `container-port-protocol-change`
  (medium; protocol switched on an existing containerPort, unset means
  TCP, dual TCP+UDP pairs stay clean).
  Eval scenarios CS136/CS137: 225 named rules, 137/137 eval scenarios,
  0/55 false positives, 469 unit tests.

- Two change-safety rules (issues #123, #124): `stop-signal-change`
  (medium; changed, removed, or added where unset, since adding
  overrides the image default) and `volume-subpath-change` (medium;
  `subPath`/`subPathExpr` changed, added, or removed on an existing
  mount, a wholly new mount stays clean).
  Eval scenarios CS134/CS135: 223 named rules, 135/135 eval scenarios,
  0/54 false positives, 465 unit tests.

- Two change-safety rules (issues #121, #122): `working-dir-change`
  (medium; changed, removed, or added where unset) and
  `mount-propagation-bidirectional` (medium; unset/`None`/
  `HostToContainer` -> `Bidirectional`, switching away stays clean).
  Eval scenarios CS132/CS133: 221 named rules, 133/133 eval scenarios,
  0/53 false positives, 461 unit tests.

- Three change-safety rules (issues #119, #120):
  `poststart-hook-removed`/`poststart-hook-changed` (medium; adding a
  hook where unset stays clean) and `interactive-terminal-enabled`
  (medium; `stdin`/`tty` to true, `stdinOnce` alone out of scope).
  Eval scenarios CS130/CS131: 219 named rules, 131/131 eval scenarios,
  0/52 false positives, 457 unit tests.

- Two change-safety rules (issues #117, #118): `toleration-added`
  (medium; wildcard empty-key `Exists` tolerations fire too, named
  as wildcard) and `windows-identity-change` (medium; effective
  `windowsOptions.runAsUserName`/gMSA spec/name added, changed, or
  removed, container value overriding pod value per field). Eval
  scenarios CS128/CS129: 216 named rules, 129/129 eval scenarios,
  0/51 false positives, 453 unit tests.

- Two change-safety rules (issues #114, #115):
  `windows-host-process-enabled` (high, contributed in PR #116) and
  `fsgroup-change-policy-always` (medium). Eval scenarios CS126/CS127:
  214 named rules, 127/127 eval scenarios, 0/50 false positives, 447
  unit tests.

- Two change-safety rules (issues #112, #113):
  `selinux-options-weakened` (medium) and
  `ephemeral-container-added` (medium). Eval scenarios CS124/CS125:
  212 named rules, 125/125 eval scenarios, 0/49 false positives, 440
  unit tests.

- Two change-safety rules (issues #107, #108):
  `job-suspended` (medium) and `job-index-failure-limit-raised`
  (medium). Eval scenarios CS122/CS123: 210 named rules, 123/123
  eval scenarios, 0/48 false positives, 436 unit tests.

- Two change-safety rules (issues #105, #106):
  `job-success-policy-weakened` (medium) and `deployment-paused`
  (medium). Eval scenarios CS120/CS121: 208 named rules, 121/121
  eval scenarios, 0/47 false positives, 432 unit tests.

- Two change-safety rules (issues #101, #102, external contributions
  by abubokkor-cse): `cronjob-timezone-change` (medium) and
  `job-manual-selector-enabled` (medium). Eval scenarios
  CS118/CS119: 206 named rules, 119/119 eval scenarios, 0/46 false
  positives, 428 unit tests.

- Two change-safety rules (issues #99, #100):
  `job-pod-failure-policy-weakened` (medium) and
  `job-pod-replacement-policy-weakened` (medium). Eval scenarios
  CS116/CS117: 204 named rules, 117/117 eval scenarios, 0/45 false
  positives, 424 unit tests.

- Two change-safety rules (issues #94, #95, external contributions
  by dheerajc8073): `topology-spread-min-domains-lowered` (medium)
  and `container-resize-policy-restart` (medium). Eval scenarios
  CS114/CS115: 202 named rules, 115/115 eval scenarios, 0/44 false
  positives, 420 unit tests.

- Two change-safety rules (issues #92, #93):
  `service-port-protocol-change` (medium) and
  `service-exposure-removed` (medium). Eval scenarios
  CS112/CS113: 200 named rules, 113/113 eval scenarios, 0/43 false
  positives, 416 unit tests.

- Two change-safety rules (issues #90, #91):
  `service-session-affinity-timeout-cut` (medium) and
  `service-port-app-protocol-change` (medium). Eval scenarios
  CS110/CS111: 198 named rules, 111/111 eval scenarios, 0/42 false
  positives, 412 unit tests.

- Two change-safety rules (issues #88, #89):
  `service-internal-traffic-policy-change` (medium) and
  `service-traffic-distribution-change` (medium). Eval scenarios
  CS108/CS109: 196 named rules, 109/109 eval scenarios, 0/41 false
  positives, 409 unit tests.

- Two change-safety rules (issues #84, #85, external contribution
  by atom2558): `service-cluster-ips-change` (high) and
  `pod-hostname-fqdn-change` (medium). Eval scenarios
  CS106/CS107: 194 named rules, 107/107 eval scenarios, 0/40 false
  positives, 406 unit tests.

- Two change-safety rules (issues #82, #83):
  `service-lb-node-ports-disabled` (medium) and
  `service-links-disabled` (medium). Eval scenarios
  CS104/CS105: 192 named rules, 105/105 eval scenarios, 0/39 false
  positives, 403 unit tests.

- Two change-safety rules (issues #80, #81):
  `service-load-balancer-ip-change` (high) and
  `pod-hostname-change` (medium). Eval scenarios
  CS102/CS103: 190 named rules, 103/103 eval scenarios, 0/38 false
  positives, 398 unit tests.

- Two immutable-field change-safety rules (issues #78, #79):
  `pvc-data-source-change` (high) and
  `service-ip-family-change` (high). Eval scenarios
  CS100/CS101: 188 named rules, 101/101 eval scenarios, 0/37 false
  positives, 393 unit tests.

- Two immutable-field change-safety rules (issues #76, #77):
  `pvc-volume-mode-change` (high) and
  `service-load-balancer-class-change` (high). Eval scenarios
  CS98/CS99: 186 named rules, 99/99 eval scenarios, 0/36 false
  positives, 387 unit tests.

## [0.5.1] - 2026-12-15

### Added

- Three app-config change-safety rules closing the published known
  gap: `shard-count-change` (high), `partition-count-change`
  (medium, high when lowered), and `autoscaler-target-raised`
  (medium/high at +20/+40 utilization points, percent or fraction
  scale). Eval scenarios CS96/CS97: 184 named rules, 97/97 eval
  scenarios, 0/35 false positives, 381 unit tests.


- Five change-safety rules from external contributions
  (issues #65-#69, PRs #71-#75): `revision-history-limit-zero`
  (medium), `service-external-ips-added` (high),
  `storageclass-provisioner-change` (high),
  `job-completion-mode-change` (medium), and
  `readiness-gate-removed` (medium). Eval scenarios
  CS90-CS95 cover all five plus a combined safe control:
  181 named rules, 95/95 eval scenarios, 0/34 false positives,
  378 unit tests.

- Two autoscaling/availability change-safety rules (issues #63,
  #64): `hpa-scale-target-change` (high; HPA
  `spec.scaleTargetRef` apiVersion/kind/name changed or removed
  where set) and `pdb-selector-widened` (high; PDB `spec.selector`
  non-empty -> empty `{}` or removed). Also fixed a false positive:
  the generic workload `selector-change`/`selector-label-mismatch`
  rules no longer fire on kinds with mutable selectors and no pod
  template (e.g. PodDisruptionBudget). Eval scenarios
  CS87/CS88/CS89: 176 named rules, 89/89 eval scenarios, 0/33
  false positives, 365 unit tests.

- Four Ingress-TLS/PriorityClass change-safety rules (issues #61,
  #62): `ingress-tls-secret-change` (high; `spec.tls[].secretName`
  changed or removed where set, matched by entry hosts; adding a
  secret where unset or a new TLS entry stays clean, and whole
  `spec.tls` removal is not double-reported),
  `priorityclass-value-lowered` (medium; `value` lowered where
  set), `priorityclass-preemption-policy-never` (medium;
  `preemptionPolicy` `PreemptLowerPriority`/unset -> `Never`), and
  `priorityclass-global-default-enabled` (medium; `globalDefault`
  false/unset -> `true`). Eval scenarios CS84/CS85/CS86: 174 named
  rules, 86/86 eval scenarios, 0/32 false positives, 357 unit
  tests.

- Two storage/Service-identity change-safety rules (issues #59,
  #60): `persistent-volume-reclaim-policy-delete` (high;
  PersistentVolume `spec.persistentVolumeReclaimPolicy`
  `Retain` -> `Delete`, removal counts) and
  `service-cluster-ip-change` (high; `spec.clusterIP` changed or
  removed where set, including headless `None` transitions both
  ways; pinning where unset stays clean). Eval scenarios
  CS81/CS82/CS83: 170 named rules, 83/83 eval scenarios, 0/31
  false positives, 347 unit tests.

- Four NetworkPolicy/Job-lifecycle change-safety rules (issues
  #57, #58): `networkpolicy-pod-selector-widened` (high;
  `spec.podSelector` non-empty -> empty/removed, selecting every
  pod in the namespace), `job-ttl-after-finished-cut` (medium;
  `ttlSecondsAfterFinished` set where unset or cut 4x or more,
  CronJob `jobTemplate` included), and
  `cronjob-starting-deadline-removed` /
  `cronjob-starting-deadline-blowup` (medium;
  `startingDeadlineSeconds` removed where set or raised 4x or
  more). Eval scenarios CS78/CS79/CS80: 168 named rules, 80/80
  eval scenarios, 0/30 false positives, 341 unit tests.

- Five admission-webhook/APIService change-safety rules (issues
  #55, #56): `webhook-failure-policy-weakened` (high; webhook
  `failurePolicy` `Fail` -> `Ignore`/removed, matched by webhook
  name on both webhook configuration kinds),
  `webhook-selector-widened` (medium; `namespaceSelector`/
  `objectSelector` `matchLabels` dropped to empty/absent where
  previously non-empty), `apiservice-backend-change` (high;
  `spec.service.name`/`namespace` changed or removed),
  `apiservice-cabundle-removed` (medium; `spec.caBundle` removed
  where set, rotation stays clean), and
  `apiservice-group-version-change` (high; `spec.group`/
  `spec.version` changed). Eval scenarios CS75/CS76/CS77: 164
  named rules, 77/77 eval scenarios, 0/29 false positives, 338
  unit tests.

- Three StatefulSet-identity/Service-redirect change-safety rules
  (issues #53, #54): `statefulset-service-name-change` (high;
  `spec.serviceName` changed or removed where set, setting it where
  unset stays clean), `pvc-retention-policy-delete` (high;
  `persistentVolumeClaimRetentionPolicy.whenDeleted`/`whenScaled`
  -> `Delete` from `Retain`/unset), and
  `service-external-name-change` (high; `spec.externalName`
  changed or removed where set, setting it where unset stays
  clean). Eval scenarios CS72/CS73/CS74: 159 named rules, 74/74
  eval scenarios, 0/28 false positives, 328 unit tests.

- Four StorageClass/deletion-protection change-safety rules (issues
  #51, #52): `storageclass-reclaim-policy-delete` (high;
  `reclaimPolicy` `Retain` -> `Delete`, removal counts since unset
  defaults to `Delete`), `storageclass-volume-expansion-disabled`
  (medium; `allowVolumeExpansion: true -> false` or removed),
  `finalizer-removed` (medium; a `metadata.finalizers` entry
  removed, evidence names it), and `owner-reference-removed`
  (medium; an ownerReference removed, matched by uid falling back
  to kind+name, or `blockOwnerDeletion` flipped off/removed).
  Eval scenarios CS69/CS70/CS71: 156 named rules, 71/71 eval
  scenarios, 0/27 false positives, 321 unit tests.

- Four PDB/HPA behavior change-safety rules (issues #49, #50):
  `pdb-unhealthy-eviction-always-allow`
  (`unhealthyPodEvictionPolicy` set/changed to `AlwaysAllow`, unset
  defaults to `IfHealthyBudget`), `hpa-scale-down-stabilization-cut`
  (`behavior.scaleDown.stabilizationWindowSeconds` cut under 60s,
  including newly set low against the 300s default),
  `hpa-scale-up-disabled` (`behavior.scaleUp.selectPolicy` ->
  `Disabled`), and `hpa-scale-up-policy-cut` (scale-up policy
  `value`, matched by type and `periodSeconds`, cut by 4x or more).
  Eval scenarios CS66/CS67/CS68: 152 named rules, 68/68 eval
  scenarios, 0/26 false positives, 314 unit tests.

- Four StatefulSet/DaemonSet rollout change-safety rules (issues #47,
  #48): `pod-management-policy-parallel` (`OrderedReady`/unset ->
  `Parallel`), `statefulset-partition-raised` (rolling-update partition
  increased where set), `daemonset-update-ondelete`
  (`RollingUpdate`/unset -> `OnDelete`), and
  `daemonset-max-unavailable-raised` (percentage above 25%, or count
  >= 5 and >= 4x previous; unset defaults to 1). Eval scenarios
  CS63/CS64/CS65: 148 named rules, 65/65 eval scenarios, 0/25 false
  positives, 308 unit tests.

- Two rollout-timing change-safety rules (issue #46):
  `min-ready-seconds-lowered` (`spec.minReadySeconds` decreased, or
  removed where set above 0, on a Deployment/StatefulSet) and
  `progress-deadline-removed` (`spec.progressDeadlineSeconds` removed
  where set on a Deployment; setting or changing it stays clean).
  Eval scenarios CS61/CS62: 144 named rules, 62/62 eval scenarios,
  0/24 false positives, 302 unit tests.

- Automated agent-behavior eval harness (`evals/agent_behavior.py`,
  `run_evals.py agent-run`): paired guided-vs-unguided fresh-session
  runs, shuffled order, separate blind judge, complete-scorecard
  validation, paired-delta summary. Pre-registered protocol and honest
  not-yet-run status in `evals/AGENT-BEHAVIOR.md`; simulated plumbing
  records are labelled and excluded from summaries. Three new
  scenarios (change-safety, capacity-check, on-call-handover) bring
  the set to 9. No agent-behavior results are claimed yet.

## [0.5.0] - 2026-12-15

### Added

- pre-commit hook (`change-safety`, `.pre-commit-hooks.yaml` +
  `tools/precommit_change_safety.py`): gates the staged change locally
  with the same checker as the GitHub Action, `--fail-on` configurable,
  `--json` for the full report. Setup in docs/pre-commit.md.

- Nine change-safety rules from external contributions (PRs #42-#45):
  Service `loadBalancerSourceRanges` widening (CIDR-coverage aware),
  `externalTrafficPolicy` change, session affinity removal,
  `publishNotReadyAddresses` enabled, `healthCheckNodePort` change on
  Local LoadBalancer Services, Ingress class change/removal and
  default-backend change, pod `schedulingGates` added, and
  `preemptionPolicy: Never`. Eval scenarios CS57/CS58.

- Six GitHub Actions workflow-diff rules in diff mode (issue #7):
  `permissions: write-all`, write permission scopes (incl.
  `id-token: write`), `pull_request_target` + PR-head checkout
  (pwn-request), tag-pinned actions, untrusted-context script
  injection into `run:`, and self-hosted runners on public triggers.
  The composite Action therefore gates workflow edits in a PR diff
  with no extra wiring. Eval scenarios CS59/CS60: 142 named rules,
  60/60 eval scenarios, 0/23 false positives, 290 unit tests.

## [0.4.0] - 2026-12-15

### Added

- SARIF 2.1.0 output for the change-safety checker
  (`risk_check.py --format sarif`) and a `sarif-file` input on the GitHub
  Action, so findings can be uploaded to GitHub code scanning
  (`github/codeql-action/upload-sarif`) or other SARIF consumers.
  Severity maps critical/high to `error`, medium to `warning`, low to
  `note`; results carry stable content fingerprints for deduplication
  and point at the analysed input (findings are resource-level, not
  line-level). CI dogfoods SARIF generation on the dangerous example.
  266 unit tests, 56/56 eval scenarios, 0/21 false positives.

## [0.3.0] - 2026-12-15

### Added

- Composite GitHub Action (`action.yml`): gate a pull request on the
  change-safety checker via `uses: aniketatgithub/oncall-skills@v0.3.0`
  with `diff` or `before`/`after` inputs, `fail-on` threshold,
  `risk-level`/`gate`/`findings-count` outputs, and a findings table in
  the job summary. Inputs flow through `env:` (no script interpolation).
  CI dogfoods it on the dangerous and safe examples. Docs:
  `docs/github-action.md`.

- Background-worker ONCALL.md example (`examples/worker-service/`):
  lag/completion/DLQ SLOs, no-progress and poison-message alerts,
  DLQ-replay and pause runbooks, in-flight-message rollback.
- Safe-control eval scenarios CS53-CS56 (ConfigMap key added, Ingress
  path added, HPA ceiling raised modestly, digest-pinned image bump):
  56/56 eval scenarios, 0/21 false positives, 257 unit tests. CS54
  caught `ingress-backend-change` over-firing on a pure path
  addition; the rule now fires only when an existing route is
  repointed, narrowed, or removed.

- Pod sysctl and host-users rules (`sysctl-added`,
  `sysctl-value-changed`, `host-users-weakened`, the last contributed
  in PR #36) with eval scenarios CS51/CS52: 127 named rules, 52/52
  eval scenarios, 0/17 false positives, 255 unit tests.

- Group-ownership and proc-mount rules (`fsgroup-change`,
  `supplemental-group-added`, `proc-mount-unmasked`) with eval
  scenarios CS49/CS50: 124 named rules, 50/50 eval scenarios,
  0/16 false positives, 251 unit tests.
- Host-port and non-root rules (`host-port-binding`,
  `run-as-non-root-weakened`) with eval scenarios CS47/CS48:
  121 named rules, 48/48 eval scenarios, 0/15 false positives,
  246 unit tests.
- Filesystem-confinement and registry-credential rules
  (`readonly-root-filesystem-weakened`, `image-pull-secret-removed`)
  with eval scenarios CS45/CS46: 119 named rules, 46/46 eval
  scenarios, 0/14 false positives, 241 unit tests.
- Image pull-policy and pod DNS override rules
  (`image-pull-policy-weakened`, `host-aliases-change`,
  `dns-nameservers-change`) with eval scenarios CS43/CS44: 117 named
  rules, 44/44 eval scenarios, 0/13 false positives, 237 unit tests.

- Topology-spread and graceful-shutdown rules
  (`topology-spread-removed`, `topology-spread-schedule-anyway`,
  `topology-spread-max-skew-raised`, `termination-grace-period-cut`,
  `prestop-hook-removed`) with eval scenarios CS41/CS42: 114 named
  rules, 42/42 eval scenarios, 0/12 false positives, 233 unit tests.

- LimitRange rules (`limitrange-entry-removed`, `limitrange-max-removed`,
  `limitrange-max-blowup`, `limitrange-default-removed`) and pod-spec
  field rules (`dns-policy-change`, `runtime-class-change`,
  `priority-class-removed`, `priority-class-lowered`) with eval
  scenarios CS38-CS40: 109 named rules, 40/40 eval scenarios, 0/11
  false positives, 227 unit tests.
- Host-namespace change-safety rules (`host-pid-enabled`,
  `host-ipc-enabled`, `share-process-namespace-enabled`) with eval
  scenarios CS36/CS37: 101 named rules, 37/37 eval scenarios, 0/10
  false positives, 218 unit tests. External contribution.

## [0.2.1] - 2026-12-15

### Added

- CI quality gates: ruff lint + format check, Python 3.10–3.13 test
  matrix, coverage floor on the check scripts, SHA-pinned actions with
  dependabot upkeep.
- Architecture documentation and decision records (`docs/architecture.md`,
  `docs/adr/`), troubleshooting guide, CODEOWNERS.
- Version-consistency check (`tools/check_versions.py`) so plugin and
  marketplace metadata cannot drift from the changelog again.

### Fixed

- Marketplace metadata still advertised 0.1.0 after the 0.2.0 release.
- README eval-scenario count and release footer were stale.
- Eval results JSON embedded the runner's absolute local path; it now
  records the repo-relative checker path.

## [0.2.0] - 2026-12-15

### Added

- Change-safety rule families: app-config capacity (connection pool,
  queue depth, concurrency, rate limit, feature-flag flips), cache
  TTL/disabled, batch size, flag-rollout cohort jumps, SQL migration
  plan-text (first external contribution), CronJob schedule/concurrency,
  Argo CD prune/destination/targetRevision, Job fan-out/retry/deadline,
  ServiceAccount token automount, seccomp/AppArmor confinement,
  ResourceQuota. Checker: 76 → 98 named rules.
- Eval scenarios CS21–CS35 (35 total: 35/35 passing, 0/9 false
  positives, 213 unit tests).

### Changed

- Plugin metadata prepared for directory review; demo video removed from
  the plugin bundle (GIF remains in the README).

## [0.1.0] - 2026-12-14

### Added

- Nine skills, each pairing `SKILL.md` judgment with a deterministic
  Python 3 stdlib check: change-safety (76 named rules, blast radius,
  CI gate exit code, rollback-plan checker), alert-triage,
  deploy-correlation, rollback-call, error-budget-check, capacity-check,
  incident-comms, on-call-handover, blameless-postmortem.
- ONCALL.md spec v0.1 with validator and full/minimal examples.
- Published evals: 26/26 scenarios, 0/6 false positives, 163 unit tests;
  known gaps documented in `evals/EVALS.md`.

[Unreleased]: https://github.com/aniketatgithub/oncall-skills/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/aniketatgithub/oncall-skills/releases/tag/v0.2.1
[0.2.0]: https://github.com/aniketatgithub/oncall-skills/releases/tag/v0.2.0
[0.1.0]: https://github.com/aniketatgithub/oncall-skills/releases/tag/v0.1.0
