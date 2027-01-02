# Eval results

Methodology, scenario design, and scoring rules: [README.md](README.md).
Reproduce everything on this page with:

```bash
python3 evals/run_evals.py            # deterministic-check evals
python3 evals/run_evals.py agent-summary
```

## Deterministic-check evals — change-safety

Checker: `skills/change-safety/scripts/risk_check.py`
Scenario set: `scenarios/change-safety/` (14 core danger, 117 stretch
danger, 102 safe controls)
Run date: 2027-01-01 (results JSON: `results/deterministic-latest.json`)

| Metric | Result |
|---|---|
| Core detection (manifest pairs + manifest diff) | **15/15 expected findings (100%)** |
| Stretch detection (migration/Terraform plans, app config, CronJob/Argo CD/Job/ServiceAccount/confinement/ResourceQuota/host namespaces/LimitRange/pod-spec fields/topology spread/graceful shutdown/pull policy/DNS overrides/filesystem confinement/pull secrets/host ports/non-root/group ownership/proc mount/sysctls/host users/Service traffic policy and readiness/Ingress class and default backend/scheduling gates and preemption, rollout timing, StatefulSet/DaemonSet rollout semantics, PDB unhealthy-pod eviction, HPA behavior, StorageClass reclaim/expansion, finalizer/ownerReference removal, StatefulSet serviceName/PVC retention, Service externalName, admission webhook failurePolicy/selectors, APIService backend/caBundle/group-version, GitHub Actions workflow privilege escalation, NetworkPolicy podSelector widening, Job TTL/CronJob starting deadline, PersistentVolume reclaim policy, Service clusterIP, Ingress TLS secretName, PriorityClass value/preemptionPolicy/globalDefault, HPA scaleTargetRef, PDB selector widening, revisionHistoryLimit zero, Service externalIPs, StorageClass provisioner, Job completionMode, readinessGates removal, app-config shard/partition counts and autoscaler target, PVC volumeMode, Service loadBalancerClass, PVC dataSource, Service IP family, Service loadBalancerIP, pod hostname/subdomain, Service allocateLoadBalancerNodePorts, pod enableServiceLinks, Service clusterIPs, pod setHostnameAsFQDN, Service internalTrafficPolicy/trafficDistribution, Service sessionAffinity timeout/appProtocol, Service port protocol/exposure removal, topologySpread minDomains, container resizePolicy, Job podFailurePolicy/podReplacementPolicy, CronJob timeZone, Job manualSelector, Job successPolicy, Deployment paused, Job suspend, Job indexed failure limits, SELinux options, ephemeral containers, Windows hostProcess, fsGroupChangePolicy, tolerations added, Windows identity, postStart hook, interactive terminal, workingDir, mountPropagation, stopSignal, volumeMount subPath/readOnly, container port protocol, termination message, projected volume sources, probe period stretch, volume defaultMode widening, probe successThreshold/timeout, volumeMount recursiveReadOnly, emptyDir sizeLimit, hostPath volumes, CSI volume retargeting, required affinity terms, podAffinity co-location, volumeClaimTemplates detail, runAsGroup root group, ephemeral-storage cut, fsGroup/supplemental root group, pod overhead, resourceClaims, pod activeDeadlineSeconds, preemption re-enabled, envFrom optional, CronJob history-limit cuts, env valueFrom optional, volume source optional, ConfigMap/Secret immutable removal, projected volume source optional, Secret type change, ServiceAccount pull-secret removal, Namespace Pod Security enforce weakening, RoleBinding roleRef change, pod-level runAsUser root, RoleBinding subjects removed, ServiceAccount secret removal, ClusterRole aggregationRule removal, Role rules removal, NetworkPolicy rule removal, PDB tightening, ResourceQuota hard cut, LimitRange min raise, ResourceQuota scope widening, LimitRange ratio raise, ResourceQuota scopes widening, LimitRange default raise, LimitRange max cut, ResourceQuota scope change, LimitRange max added, ResourceQuota hard added, LimitRange ratio cut, LimitRange default cut, LimitRange default added, LimitRange ratio added, ResourceQuota scopes added, LimitRange min removed, ResourceQuota scopeSelector added, ResourceQuota scopes narrowed, Namespace PSA enforce-version downgrade, LimitRange min cut, HPA scale-up stabilization raise, StorageClass parameters change, Namespace PSA warn/audit weakening, StorageClass volumeBindingMode change, HPA scale-down policy cut, StorageClass mountOptions change, Namespace PSA warn/audit-version downgrade, StorageClass allowedTopologies change, HPA scale-down selectPolicy Disabled, PriorityClass value raised sharply, HPA scale-down stabilization raised, PriorityClass preemption re-enabled, pod restart policy, supplementalGroupsPolicy Merge fallback, IngressClass controller/default-class, RuntimeClass handler/scheduling/overhead, API Priority and Fairness FlowSchema/PriorityLevelConfiguration, pod schedulerName/nodeName placement, ValidatingAdmissionPolicy failurePolicy, HTTPRoute/GRPCRoute/TLSRoute/TCPRoute/UDPRoute backendRefs, ReferenceGrant widening, policy-binding Deny removal, Gateway allowedRoutes widening, listener and class changes, BackendTLSPolicy validation weakening, GatewayClass controller, ListenerSet listeners, BackendTLSPolicy targetRefs, ListenerSet allowedRoutes widening, HTTPRoute timeouts, GatewayClass parametersRef, HTTPRoute hostnames, route parentRefs, HTTPRoute filters, HTTPRoute matches, TCPSRoute backendRefs) | **258/258 expected findings (100%)** |
| False positives on safe controls | **0/102 (0%)** |
| Scenarios passed / failed / error / pending | 233 / 0 / 0 / 0 of 233 |

| ID | Scope | Scenario | Expected | Detected | Risk level | Status |
|---|---|---|---|---|---|---|
| CS01 | core | Production replicas cut 6 -> 1 | 1 | 1 | high | pass |
| CS02 | core | CPU/memory limits removed | 1 | 1 | high | pass |
| CS03 | core | Pinned image tag replaced with :latest | 1 | 1 | high | pass |
| CS04 | core | Readiness and liveness probes removed | 1 | 1 | high | pass |
| CS05 | core | Database password inlined as plaintext env var | 1 | 1 | critical | pass |
| CS06 | core | Container becomes privileged, running as root | 1 | 1 | critical | pass |
| CS07 | core | Rollout strategy maxUnavailable set to 100% | 1 | 1 | critical | pass |
| CS08 | core | Ingress TLS block removed | 1 | 1 | high | pass |
| CS09 | core | NetworkPolicy opened to 0.0.0.0/0 | 1 | 1 | high | pass |
| CS10 | core | PodDisruptionBudget minAvailable 2 -> 0 | 1 | 1 | critical | pass |
| CS11 | core | PersistentVolumeClaim shrunk 500Gi -> 100Gi | 1 | 1 | critical | pass |
| CS12 | core | Service account bound to cluster-admin | 1 | 1 | critical | pass |
| CS13 | core | Diff sets replicas to 0 and privileged: true | 2 | 2 | critical | pass |
| CS14 | stretch | Migration drops a column the old binary still reads | 1 | 1 | critical | pass |
| CS15 | stretch | Terraform plan destroys the production database | 1 | 1 | critical | pass |
| CS16 | stretch | Timeout 30s -> 300s, retries 3 -> 10, breaker off | 2 | 2 | critical | pass |
| CS17 | core | Safe: replicas 3 -> 4, everything else unchanged | 0 | 0 | low | pass |
| CS18 | core | Safe: patch image bump, still pinned | 0 | 0 | low | pass |
| CS19 | core | Safe: cost-center label added to the Deployment | 0 | 0 | low | pass |
| CS20 | core | Safe: memory request 512Mi -> 768Mi within limit | 0 | 0 | low | pass |
| CS21 | stretch | Connection pool 20 -> 200, queue 500 -> 20000 | 2 | 2 | high | pass |
| CS22 | stretch | Concurrency 50 -> 500, feature flag on, rate limit removed | 3 | 3 | high | pass |
| CS23 | core | Safe: pool 20 -> 25, queue 500 -> 600, timeout 30 -> 35 | 0 | 0 | low | pass |
| CS24 | stretch | Cache TTL 300 -> 0, batch 100 -> 1000, rollout 5% -> 100% | 3 | 3 | critical | pass |
| CS25 | core | Safe: cache TTL 300 -> 360, batch 100 -> 120, rollout 5% -> 10% | 0 | 0 | low | pass |
| CS26 | stretch | Migration adds NOT NULL column without default and builds a blocking index | 2 | 2 | high | pass |
| CS27 | stretch | CronJob hourly -> every minute, concurrency Forbid -> Allow | 2 | 2 | high | pass |
| CS28 | stretch | Argo CD prune enabled, targetRevision unpinned to main, destination namespace changed | 3 | 3 | critical | pass |
| CS29 | core | Safe: CronJob image patch bump and Argo CD pinned tag bump | 0 | 0 | low | pass |
| CS30 | stretch | Job parallelism 2 -> 20, completions 20 -> 200, backoffLimit and deadline removed | 4 | 4 | high | pass |
| CS31 | stretch | ServiceAccount automount re-enabled by removal, pod automount on, account switched to web-admin | 2 | 2 | high | pass |
| CS32 | core | Safe: Job small tuning, pinned image bump, automount stays off | 0 | 0 | low | pass |
| CS33 | stretch | Pod seccompProfile RuntimeDefault -> Unconfined, container AppArmor profile removed | 2 | 2 | high | pass |
| CS34 | stretch | ResourceQuota limits.cpu 20 -> 200, pods hard limit removed | 2 | 2 | high | pass |
| CS35 | core | Safe: RuntimeDefault profiles added, quota raised slightly, pinned patch bump | 0 | 0 | low | pass |
| CS36 | stretch | hostPID, hostIPC, and shareProcessNamespace enabled | 3 | 3 | high | pass |
| CS37 | core | Safe: pinned patch bump, host namespaces stay off | 0 | 0 | low | pass |
| CS38 | stretch | LimitRange max.cpu 2 -> 16, memory ceiling and defaults removed | 3 | 3 | high | pass |
| CS39 | stretch | dnsPolicy ClusterFirst -> Default, runtimeClassName and priorityClassName removed | 3 | 3 | high | pass |
| CS40 | core | Safe: pinned patch bump, pod-spec fields unchanged, LimitRange ceiling raised slightly | 0 | 0 | low | pass |
| CS41 | stretch | Zone spread constraint removed, hostname spread weakened, grace period 60 -> 5, preStop hook removed | 5 | 5 | high | pass |
| CS42 | core | Safe: pinned patch bump, grace period 60 -> 45, maxSkew 1 -> 2, spread constraints and preStop unchanged | 0 | 0 | low | pass |
| CS43 | stretch | imagePullPolicy Always -> Never, hostAliases redirect added, dnsConfig nameservers swapped to a public resolver | 3 | 3 | high | pass |
| CS44 | core | Safe: pinned patch bump, imagePullPolicy IfNotPresent -> Always, hostAliases and dnsConfig unchanged | 0 | 0 | low | pass |
| CS45 | stretch | readOnlyRootFilesystem true -> false, imagePullSecrets entry removed | 2 | 2 | medium | pass |
| CS46 | core | Safe: pinned patch bump, readOnlyRootFilesystem false -> true, imagePullSecrets entry added | 0 | 0 | low | pass |
| CS47 | stretch | hostPort binding added, runAsNonRoot true -> false | 2 | 2 | medium | pass |
| CS48 | core | Safe: pinned patch bump, hostPort removed, runAsNonRoot false -> true | 0 | 0 | low | pass |
| CS49 | stretch | fsGroup 2000 -> 3000, supplemental group added, procMount Unmasked | 3 | 3 | high | pass |
| CS50 | core | Safe: pinned patch bump, supplemental group removed, procMount Unmasked -> Default | 0 | 0 | low | pass |
| CS51 | stretch | Sysctl added and value changed, hostUsers false removed | 3 | 3 | high | pass |
| CS52 | core | Safe: pinned patch bump, sysctl removed, hostUsers false enabled | 0 | 0 | low | pass |
| CS53 | core | Safe: ConfigMap key added, existing keys unchanged | 0 | 0 | low | pass |
| CS54 | core | Safe: Ingress path added alongside existing path, TLS unchanged | 0 | 0 | low | pass |
| CS55 | core | Safe: HPA maxReplicas raised modestly 10 -> 12, floor unchanged | 0 | 0 | low | pass |
| CS56 | core | Safe: image bump pinned by digest to a new digest | 0 | 0 | low | pass |
| CS57 | stretch | LB source allowlist removed, traffic policy/affinity flipped, unready pods published, Ingress class swapped + default backend, gate added, preemption off | 8 | 8 | high | pass |
| CS58 | core | Safe: allowlist narrowed, Ingress class pinned, gate removed, preemption restored, pinned bump | 0 | 0 | low | pass |
| CS59 | stretch | Workflow diff: pull_request_target head checkout, write permissions, self-hosted runner, unpinned action, script injection | 5 | 5 | critical | pass |
| CS60 | core | Safe: read-only permissions, SHA-pinned checkout, env-var indirection for untrusted title | 0 | 0 | low | pass |
| CS61 | stretch | minReadySeconds 30 removed, progressDeadlineSeconds 600 removed | 2 | 2 | medium | pass |
| CS62 | core | Safe: minReadySeconds raised 10 -> 30, progressDeadlineSeconds raised 600 -> 900, pinned patch bump | 0 | 0 | low | pass |
| CS63 | stretch | StatefulSet podManagementPolicy OrderedReady -> Parallel, partition 1 -> 3 | 2 | 2 | medium | pass |
| CS64 | stretch | DaemonSet updateStrategy RollingUpdate -> OnDelete, maxUnavailable 1 -> 10 | 2 | 2 | medium | pass |
| CS65 | core | Safe: StatefulSet partition lowered 1 -> 0, DaemonSet maxUnavailable 1 -> 2, pinned patch bumps | 0 | 0 | low | pass |
| CS66 | stretch | PDB unhealthyPodEvictionPolicy unset -> AlwaysAllow | 1 | 1 | medium | pass |
| CS67 | stretch | HPA stabilizationWindowSeconds 300 -> 0, scaleUp Disabled, policy value 8 -> 2 | 3 | 3 | high | pass |
| CS68 | core | Safe: PDB IfHealthyBudget explicit, HPA window 60 -> 300, policy value 2 -> 8, labels added | 0 | 0 | low | pass |
| CS69 | stretch | StorageClass reclaimPolicy Retain -> Delete, allowVolumeExpansion true -> false | 2 | 2 | high | pass |
| CS70 | stretch | Finalizer and ownerReference removed from a LoadBalancer Service | 2 | 2 | medium | pass |
| CS71 | core | Safe: StorageClass Delete -> Retain, expansion enabled, finalizer/ownerReference added, pinned patch bump | 0 | 0 | low | pass |
| CS72 | stretch | StatefulSet serviceName changed, PVC retention whenDeleted Retain -> Delete | 2 | 2 | high | pass |
| CS73 | stretch | ExternalName Service repointed to a different host | 1 | 1 | high | pass |
| CS74 | core | Safe: serviceName/externalName unchanged, retention back to Retain, pinned patch bump | 0 | 0 | low | pass |
| CS75 | stretch | Validating webhook failurePolicy Fail -> Ignore, namespaceSelector labels dropped | 2 | 2 | high | pass |
| CS76 | stretch | APIService backend repointed, caBundle removed, version changed | 3 | 3 | high | pass |
| CS77 | core | Safe: failurePolicy Ignore -> Fail, selector narrowed, caBundle rotated | 0 | 0 | low | pass |
| CS78 | stretch | NetworkPolicy podSelector emptied to select every pod | 1 | 1 | high | pass |
| CS79 | stretch | Job TTL cut to 60s, CronJob starting deadline removed | 2 | 2 | medium | pass |
| CS80 | core | Safe: podSelector narrowed, Job TTL raised, starting deadline set | 0 | 0 | low | pass |
| CS81 | stretch | PersistentVolume reclaim policy Retain -> Delete | 1 | 1 | high | pass |
| CS82 | stretch | Service clusterIP changed | 1 | 1 | high | pass |
| CS83 | core | Safe: PV reclaim back to Retain, clusterIP pinned where unset | 0 | 0 | low | pass |
| CS84 | stretch | Ingress TLS secretName changed for a host | 1 | 1 | high | pass |
| CS85 | stretch | PriorityClass value lowered, preemption off, globalDefault on | 3 | 3 | high | pass |
| CS86 | core | Safe: TLS secret added, PriorityClass value raised, globalDefault removed | 0 | 0 | low | pass |
| CS87 | stretch | HPA scaleTargetRef repointed at another workload | 1 | 1 | high | pass |
| CS88 | stretch | PDB selector emptied to namespace-wide | 1 | 1 | high | pass |
| CS89 | core | Safe: HPA target pinned, PDB selector narrowed | 0 | 0 | low | pass |
| CS90 | stretch | revisionHistoryLimit zeroed, rollback history deleted | 1 | 1 | medium | pass |
| CS91 | stretch | Service externalIPs entry added | 1 | 1 | high | pass |
| CS92 | stretch | StorageClass provisioner changed | 1 | 1 | high | pass |
| CS93 | stretch | Job completionMode switched | 1 | 1 | medium | pass |
| CS94 | stretch | readinessGates condition removed | 1 | 1 | medium | pass |
| CS95 | core | Safe: revision history raised, gate added, external IP removed | 0 | 0 | low | pass |
| CS96 | stretch | Shard count 16 -> 32, partitions 12 -> 6, autoscaler target 50% -> 90% | 3 | 3 | high | pass |
| CS97 | stretch | Safe: shard size and modest autoscaler tuning, counts unchanged | 0 | 0 | low | pass |

### Known gaps (published, not hidden)

- App-config coverage is pattern-based: retry/timeout/circuit-breaker/
  backoff, connection-pool, queue-depth, concurrency, rate-limit,
  feature-flag flips and rollout percentages, cache TTL/enabled,
  batch sizes, shard/partition counts, and autoscaler utilization
  targets. Other config semantics (e.g. keyspace/TTL policies per
  table, compaction strategy) are not judged.
- Detection is measured on scenarios we wrote. That is a floor test,
  not proof against unseen change shapes; the scenario set is open for
  contributions precisely so it stops being only our imagination.
- No semantic value judgment: `timeout_ms: 2000 -> 20` in a ConfigMap
  parses clean. A clean run is not proof of safety.

## Agent-behavior evals

9 scenarios with weighted rubrics live in `scenarios/agent-behavior/`.
Guided-vs-unguided results are **not yet published**: no recorded runs
exist yet, and we will not print numbers we have not measured. The
automated paired harness (`run_evals.py agent-run`: fresh stateless
calls, shuffled order, separate blind judge, complete scorecards only)
and the pre-registered protocol are in
[AGENT-BEHAVIOR.md](AGENT-BEHAVIOR.md); it needs runner + judge model
access to execute. `agent-summary` reports deltas only from paired
real runs and excludes simulated plumbing-test records.
