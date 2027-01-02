#!/usr/bin/env python3
"""Tests for risk_check.py and rollback_check.py. Stdlib unittest only.

Run: python3 -m unittest discover -s tests -v   (from skill root)
"""

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))

import risk_check as rc  # noqa: E402
import rollback_check as rb  # noqa: E402


def deployment(**over):
    d = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "web", "namespace": "prod"},
        "spec": {
            "replicas": 4,
            "strategy": {
                "type": "RollingUpdate",
                "rollingUpdate": {"maxUnavailable": "25%"},
            },
            "selector": {"matchLabels": {"app": "web"}},
            "template": {
                "metadata": {"labels": {"app": "web"}},
                "spec": {
                    "containers": [
                        {
                            "name": "web",
                            "image": "registry.example.com/web:1.0.0",
                            "ports": [{"containerPort": 8080}],
                            "env": [{"name": "MODE", "value": "prod"}],
                            "resources": {
                                "requests": {"cpu": "250m", "memory": "256Mi"},
                                "limits": {"cpu": "500m", "memory": "512Mi"},
                            },
                            "readinessProbe": {
                                "httpGet": {"path": "/readyz", "port": 8080}
                            },
                            "livenessProbe": {
                                "httpGet": {"path": "/healthz", "port": 8080}
                            },
                        }
                    ]
                },
            },
        },
    }
    d.update(over)
    return d


def container(d):
    return d["spec"]["template"]["spec"]["containers"][0]


def rules(before, after):
    F, blast = rc.analyse(before, after)
    return F, blast, {f["rule"] for f in F.items}


class TestYamlParser(unittest.TestCase):
    def test_nested_and_list_of_dicts(self):
        doc = rc.parse_yaml(
            "spec:\n  replicas: 3\n  containers:\n"
            "    - name: web\n      image: web:1.0\n"
            "    - name: side\n      image: side:2.0\n"
        )
        self.assertEqual(doc["spec"]["replicas"], 3)
        self.assertEqual(
            [c["name"] for c in doc["spec"]["containers"]], ["web", "side"]
        )

    def test_flow_collections_and_quoted_colon(self):
        doc = rc.parse_yaml(
            'labels: {app: web, tier: "a: b"}\nargs: ["--x=1", nginx:1.25]\n'
        )
        self.assertEqual(doc["labels"], {"app": "web", "tier": "a: b"})
        self.assertEqual(doc["args"], ["--x=1", "nginx:1.25"])

    def test_scalars(self):
        doc = rc.parse_yaml(
            "a: true\nb: false\nc: null\nd: 42\ne: 1.5\nf: 25%\ng: '0123'\nh: 512Mi\n"
        )
        self.assertEqual(
            doc,
            {
                "a": True,
                "b": False,
                "c": None,
                "d": 42,
                "e": 1.5,
                "f": "25%",
                "g": "0123",
                "h": "512Mi",
            },
        )

    def test_multi_document_and_comments(self):
        docs = rc.parse_yaml_documents(
            "# comment\nkind: ConfigMap # trailing\nmetadata: {name: a}\n"
            "---\nkind: Secret\nmetadata: {name: b}\n"
        )
        self.assertEqual([d["kind"] for d in docs], ["ConfigMap", "Secret"])

    def test_block_scalar_and_same_indent_list(self):
        doc = rc.parse_yaml(
            "data:\n  app.yaml: |\n    key: value\n    other: 1\n"
            "tolerations:\n- key: dedicated\n  effect: NoSchedule\n"
        )
        self.assertIn("key: value", doc["data"]["app.yaml"])
        self.assertEqual(doc["tolerations"][0]["effect"], "NoSchedule")

    def test_empty_and_garbage_do_not_crash(self):
        self.assertEqual(rc.parse_yaml_documents(""), [])
        self.assertIsNone(rc.parse_yaml(""))
        rc.parse_yaml_documents("just a string\n---\n- a\n- b\n")


class TestRiskRules(unittest.TestCase):
    def test_identical_is_low_no_findings(self):
        F, blast, found = rules([deployment()], [deployment()])
        self.assertEqual(F.risk_level(), "low")
        self.assertEqual(found, set())
        self.assertEqual(blast["resources_touched"], 0)

    def test_safe_image_bump_low(self):
        after = deployment()
        container(after)["image"] = "registry.example.com/web:1.0.1"
        F, blast, found = rules([deployment()], [after])
        self.assertEqual(F.risk_level(), "low")
        self.assertEqual(found, {"image-change"})
        self.assertEqual(blast["replicas_before"], 4)
        self.assertFalse(blast["stateful"])

    def test_replicas_to_zero_critical(self):
        after = deployment()
        after["spec"]["replicas"] = 0
        F, _, found = rules([deployment()], [after])
        self.assertIn("replicas-to-zero", found)
        self.assertEqual(F.risk_level(), "critical")

    def test_latest_and_untagged(self):
        for img in (
            "registry.example.com/web:latest",
            "web",
            "registry.example.com:5000/web",
        ):
            after = deployment()
            container(after)["image"] = img
            _, _, found = rules([deployment()], [after])
            self.assertIn("image-latest-or-untagged", found, img)
        after = deployment()
        container(after)["image"] = "web@sha256:" + "a" * 64
        _, _, found = rules([deployment()], [after])
        self.assertNotIn("image-latest-or-untagged", found)

    def test_limits_and_probes_removed(self):
        after = deployment()
        c = container(after)
        del c["resources"]["limits"], c["readinessProbe"], c["livenessProbe"]
        F, _, found = rules([deployment()], [after])
        self.assertIn("resource-limits-removed", found)
        self.assertIn("probe-removed", found)
        self.assertEqual(F.risk_level(), "high")

    def test_env_removed_and_config_key_removed(self):
        after = deployment()
        container(after)["env"] = []
        cm_b = {
            "kind": "ConfigMap",
            "metadata": {"name": "c", "namespace": "prod"},
            "data": {"a": "1", "b": "2"},
        }
        cm_a = copy.deepcopy(cm_b)
        del cm_a["data"]["b"]
        _, _, found = rules([deployment(), cm_b], [after, cm_a])
        self.assertIn("env-var-removed", found)
        self.assertIn("configmap-key-removed", found)

    def test_env_from_matches_by_source_and_flags_optional(self):
        before = deployment()
        container(before)["envFrom"] = [
            {"configMapRef": {"name": "web-config"}},
            {"secretRef": {"name": "web-secret", "optional": True}},
        ]
        after = copy.deepcopy(before)
        # Same sources: only the optional flags move.
        container(after)["envFrom"] = [
            {"configMapRef": {"name": "web-config", "optional": True}},  # danger
            {"secretRef": {"name": "web-secret", "optional": False}},  # safe
        ]
        _, _, found = rules([before], [after])
        self.assertIn("env-from-optional", found)
        self.assertNotIn("env-from-removed", found)

        # Actually removing a source still fires env-from-removed.
        removed = copy.deepcopy(before)
        container(removed)["envFrom"] = [{"configMapRef": {"name": "web-config"}}]
        _, _, found = rules([before], [removed])
        self.assertIn("env-from-removed", found)
        self.assertNotIn("env-from-optional", found)

        # Adding a source stays clean for both rules.
        added = copy.deepcopy(before)
        container(added)["envFrom"] = container(before)["envFrom"] + [
            {"configMapRef": {"name": "extra"}}
        ]
        _, _, found = rules([before], [added])
        self.assertNotIn("env-from-removed", found)
        self.assertNotIn("env-from-optional", found)

        # An unchanged envFrom next to a label change stays clean.
        relabel = copy.deepcopy(before)
        relabel["spec"]["template"]["metadata"]["labels"]["tier"] = "edge"
        _, _, found = rules([before], [relabel])
        self.assertNotIn("env-from-removed", found)
        self.assertNotIn("env-from-optional", found)

        # A newly added workload has no before state to compare against.
        _, _, found = rules([], [before])
        self.assertNotIn("env-from-removed", found)
        self.assertNotIn("env-from-optional", found)

    def test_env_valuefrom_optional_specific_no_double_report(self):
        before = deployment()
        container(before)["env"] = [
            {
                "name": "API_TOKEN",
                "valueFrom": {"secretKeyRef": {"name": "web-secret", "key": "token"}},
            },
            {
                "name": "FEATURE",
                "valueFrom": {
                    "configMapKeyRef": {
                        "name": "web-config",
                        "key": "feature",
                        "optional": True,
                    }
                },
            },
        ]
        after = copy.deepcopy(before)
        container(after)["env"][0]["valueFrom"]["secretKeyRef"]["optional"] = True
        container(after)["env"][1]["valueFrom"]["configMapKeyRef"]["optional"] = False
        _, _, found = rules([before], [after])
        self.assertIn("env-valuefrom-optional", found)
        self.assertNotIn("env-var-changed", found)

        # A real source retarget still fires the generic rule.
        retarget = copy.deepcopy(before)
        retarget_ref = container(retarget)["env"][0]["valueFrom"]["secretKeyRef"]
        retarget_ref["name"] = "other-secret"
        retarget_ref["optional"] = True
        _, _, found = rules([before], [retarget])
        self.assertIn("env-var-changed", found)
        self.assertNotIn("env-valuefrom-optional", found)

        # Unchanged entries next to a label change stay clean, as does
        # a newly added workload.
        relabel = copy.deepcopy(before)
        relabel["spec"]["template"]["metadata"]["labels"]["tier"] = "edge"
        _, _, found = rules([before], [relabel])
        self.assertNotIn("env-valuefrom-optional", found)
        self.assertNotIn("env-var-changed", found)
        _, _, found = rules([], [before])
        self.assertNotIn("env-valuefrom-optional", found)

    def test_volume_source_optional_specific_no_double_report(self):
        before = deployment()
        before["spec"]["template"]["spec"]["volumes"] = [
            {"name": "creds", "secret": {"secretName": "web-secret"}},
            {
                "name": "config",
                "configMap": {"name": "web-config", "optional": True},
            },
        ]
        after = copy.deepcopy(before)
        vols = after["spec"]["template"]["spec"]["volumes"]
        vols[0]["secret"]["optional"] = True
        vols[1]["configMap"]["optional"] = False
        _, _, found = rules([before], [after])
        self.assertIn("volume-source-optional", found)
        self.assertNotIn("volume-source-change", found)

        # A real source retarget still fires the generic rule.
        retarget = copy.deepcopy(before)
        retarget["spec"]["template"]["spec"]["volumes"][0]["secret"] = {
            "secretName": "other-secret",
            "optional": True,
        }
        _, _, found = rules([before], [retarget])
        self.assertIn("volume-source-change", found)
        self.assertNotIn("volume-source-optional", found)

        # Unchanged volumes next to a label change stay clean, as
        # does a newly added workload.
        relabel = copy.deepcopy(before)
        relabel["spec"]["template"]["metadata"]["labels"]["tier"] = "edge"
        _, _, found = rules([before], [relabel])
        self.assertNotIn("volume-source-optional", found)
        self.assertNotIn("volume-source-change", found)
        _, _, found = rules([], [before])
        self.assertNotIn("volume-source-optional", found)

    def test_config_immutable_removed(self):
        before = {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "web-config", "namespace": "prod"},
            "immutable": True,
            "data": {"feature": "on"},
        }
        secret = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "web-secret", "namespace": "prod"},
            "immutable": True,
            "stringData": {"token": "x"},
        }
        after_cm = copy.deepcopy(before)
        del after_cm["immutable"]
        after_secret = copy.deepcopy(secret)
        after_secret["immutable"] = False
        _, _, found = rules([before, secret], [after_cm, after_secret])
        self.assertIn("config-immutable-removed", found)

        # Safe: false/unset -> true, unchanged next to a label
        # change, and newly added objects stay clean.
        gained = copy.deepcopy(before)
        gained["immutable"] = False
        _, _, found = rules([gained], [before])
        self.assertNotIn("config-immutable-removed", found)
        relabel = copy.deepcopy(before)
        relabel["metadata"]["labels"] = {"tier": "edge"}
        _, _, found = rules([before], [relabel])
        self.assertNotIn("config-immutable-removed", found)
        _, _, found = rules([], [before])
        self.assertNotIn("config-immutable-removed", found)

    def test_projected_volume_source_optional_no_double_report(self):
        before = deployment()
        before["spec"]["template"]["spec"]["volumes"] = [
            {
                "name": "bundle",
                "projected": {
                    "sources": [
                        {"secret": {"name": "web-secret"}},
                        {
                            "configMap": {
                                "name": "web-config",
                                "optional": True,
                            }
                        },
                    ]
                },
            }
        ]
        after = copy.deepcopy(before)
        sources = after["spec"]["template"]["spec"]["volumes"][0]["projected"][
            "sources"
        ]
        sources[0]["secret"]["optional"] = True
        sources[1]["configMap"]["optional"] = False
        _, _, found = rules([before], [after])
        self.assertIn("projected-volume-source-optional", found)
        self.assertNotIn("volume-source-change", found)
        self.assertNotIn("projected-volume-source-change", found)

        # A real source retarget still fires the generic rules.
        retarget = copy.deepcopy(before)
        retarget["spec"]["template"]["spec"]["volumes"][0]["projected"]["sources"][0][
            "secret"
        ] = {"name": "other-secret", "optional": True}
        _, _, found = rules([before], [retarget])
        self.assertIn("volume-source-change", found)
        self.assertIn("projected-volume-source-change", found)
        self.assertNotIn("projected-volume-source-optional", found)

        # Unchanged projected volumes next to a label change stay
        # clean, as does a newly added workload.
        relabel = copy.deepcopy(before)
        relabel["spec"]["template"]["metadata"]["labels"]["tier"] = "edge"
        _, _, found = rules([before], [relabel])
        self.assertNotIn("projected-volume-source-optional", found)
        self.assertNotIn("volume-source-change", found)
        _, _, found = rules([], [before])
        self.assertNotIn("projected-volume-source-optional", found)

    def test_secret_values_never_in_evidence(self):
        b = {
            "kind": "Secret",
            "metadata": {"name": "s", "namespace": "prod"},
            "stringData": {"password": "hunter2-secret-value"},
        }
        a = copy.deepcopy(b)
        a["stringData"]["password"] = "new-secret-value"
        F, _, found = rules([b], [a])
        self.assertIn("secret-value-changed", found)
        blob = json.dumps(F.items)
        self.assertNotIn("hunter2", blob)
        self.assertNotIn("new-secret-value", blob)

    def test_selector_change_and_service_blackhole(self):
        after = deployment()
        after["spec"]["selector"]["matchLabels"]["app"] = "web-v2"
        after["spec"]["template"]["metadata"]["labels"]["app"] = "web-v2"
        svc = {
            "kind": "Service",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {
                "selector": {"app": "web"},
                "ports": [{"port": 80, "targetPort": 8080}],
            },
        }
        F, _, found = rules([deployment(), svc], [after, svc])
        self.assertIn("selector-change", found)
        self.assertIn("service-selector-no-endpoints", found)
        self.assertEqual(F.risk_level(), "critical")

    def test_namespace_change_not_delete_create(self):
        after = deployment()
        after["metadata"]["namespace"] = "staging"
        F, blast, found = rules([deployment()], [after])
        self.assertIn("namespace-change", found)
        self.assertNotIn("resource-deleted", found)
        self.assertEqual(F.risk_level(), "critical")

    def test_pdb_and_networkpolicy_deleted(self):
        pdb = {
            "kind": "PodDisruptionBudget",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"minAvailable": 2},
        }
        net = {
            "kind": "NetworkPolicy",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"podSelector": {}, "policyTypes": ["Ingress"]},
        }
        _, _, found = rules([deployment(), pdb, net], [deployment()])
        self.assertIn("pdb-deleted", found)
        self.assertIn("networkpolicy-deleted", found)

    def test_pdb_weakened(self):
        b = {
            "kind": "PodDisruptionBudget",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"minAvailable": "75%"},
        }
        a = copy.deepcopy(b)
        a["spec"]["minAvailable"] = "25%"
        _, _, found = rules([b], [a])
        self.assertIn("pdb-weakened", found)

    def test_service_and_ingress_changes(self):
        svc_b = {
            "kind": "Service",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {
                "selector": {"app": "web"},
                "ports": [{"name": "http", "port": 80, "targetPort": 8080}],
            },
        }
        svc_a = copy.deepcopy(svc_b)
        svc_a["spec"]["ports"][0]["targetPort"] = 9090
        ing_b = {
            "kind": "Ingress",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {
                "rules": [{"host": "example.com"}],
                "tls": [{"hosts": ["example.com"]}],
            },
        }
        ing_a = copy.deepcopy(ing_b)
        ing_a["spec"]["rules"][0]["host"] = "new.example.com"
        del ing_a["spec"]["tls"]
        _, _, found = rules([svc_b, ing_b], [svc_a, ing_a])
        self.assertIn("service-targetport-change", found)
        self.assertIn("ingress-host-change", found)
        self.assertIn("ingress-tls-removed", found)

    def test_ingress_backend_added_path_is_clean(self):
        def ingress(paths):
            return {
                "kind": "Ingress",
                "metadata": {"name": "web", "namespace": "prod"},
                "spec": {
                    "tls": [{"hosts": ["example.com"]}],
                    "rules": [{"host": "example.com", "http": {"paths": paths}}],
                },
            }

        def path(p, svc="web", port=80, path_type="Prefix"):
            return {
                "path": p,
                "pathType": path_type,
                "backend": {"service": {"name": svc, "port": {"number": port}}},
            }

        before = ingress([path("/")])
        # Added path alongside the existing route: no repointing.
        _, _, found = rules([before], [ingress([path("/"), path("/health")])])
        self.assertNotIn("ingress-backend-change", found)
        # Existing route repointed to another Service: fires.
        _, _, found = rules([before], [ingress([path("/", svc="web-v2")])])
        self.assertIn("ingress-backend-change", found)
        # Existing route removed: fires.
        _, _, found = rules(
            [ingress([path("/"), path("/api")])], [ingress([path("/")])]
        )
        self.assertIn("ingress-backend-change", found)
        # pathType narrowing on an existing route: fires.
        _, _, found = rules([before], [ingress([path("/", path_type="Exact")])])
        self.assertIn("ingress-backend-change", found)

    def test_strategy_max_unavailable_100(self):
        after = deployment()
        after["spec"]["strategy"]["rollingUpdate"]["maxUnavailable"] = "100%"
        F, _, found = rules([deployment()], [after])
        self.assertIn("strategy-max-unavailable-100", found)
        self.assertEqual(F.risk_level(), "critical")

    def test_affinity_toleration_removed(self):
        before = deployment()
        ps = before["spec"]["template"]["spec"]
        ps["tolerations"] = [{"key": "dedicated", "effect": "NoSchedule"}]
        ps["affinity"] = {
            "podAntiAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": []}
        }
        _, _, found = rules([before], [deployment()])
        self.assertIn("tolerations-removed", found)
        self.assertIn("affinity-removed", found)

    def test_hpa_drastic(self):
        b = {
            "kind": "HorizontalPodAutoscaler",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"minReplicas": 4, "maxReplicas": 20},
        }
        a = copy.deepcopy(b)
        a["spec"] = {"minReplicas": 1, "maxReplicas": 8}
        _, _, found = rules([b], [a])
        self.assertIn("hpa-max-halved", found)
        self.assertIn("hpa-min-halved", found)

    def test_pvc_shrink_critical_and_stateful_blast(self):
        b = {
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "data", "namespace": "prod"},
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "storageClassName": "fast",
                "resources": {"requests": {"storage": "100Gi"}},
            },
        }
        a = copy.deepcopy(b)
        a["spec"]["resources"]["requests"]["storage"] = "50Gi"
        F, blast, found = rules([b], [a])
        self.assertIn("pvc-storage-shrink", found)
        self.assertTrue(blast["stateful"])
        self.assertEqual(F.risk_level(), "critical")

    def test_rbac_widening_and_cluster_admin(self):
        role_b = {
            "kind": "Role",
            "metadata": {"name": "r", "namespace": "prod"},
            "rules": [
                {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}
            ],
        }
        role_a = copy.deepcopy(role_b)
        role_a["rules"][0]["verbs"] = ["*"]
        bind_b = {
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "b"},
            "roleRef": {"kind": "ClusterRole", "name": "view"},
            "subjects": [{"kind": "ServiceAccount", "name": "web"}],
        }
        bind_a = copy.deepcopy(bind_b)
        bind_a["roleRef"]["name"] = "cluster-admin"
        F, _, found = rules([role_b, bind_b], [role_a, bind_a])
        self.assertIn("rbac-wildcard-added", found)
        self.assertIn("rbac-cluster-admin-binding", found)
        self.assertEqual(F.risk_level(), "critical")

    def test_networkpolicy_allow_all(self):
        b = {
            "kind": "NetworkPolicy",
            "metadata": {"name": "n", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "web"}},
                "policyTypes": ["Ingress"],
                "ingress": [
                    {"from": [{"podSelector": {"matchLabels": {"app": "gw"}}}]}
                ],
            },
        }
        a = copy.deepcopy(b)
        a["spec"]["ingress"] = [{"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}]
        _, _, found = rules([b], [a])
        self.assertIn("networkpolicy-allow-all", found)

    def test_networkpolicy_pod_selector_widened(self):
        def netpol(sel):
            spec = {"policyTypes": ["Ingress"]}
            if sel is not None:
                spec["podSelector"] = sel
            return {
                "kind": "NetworkPolicy",
                "metadata": {"name": "n", "namespace": "prod"},
                "spec": spec,
            }

        scoped = {"matchLabels": {"app": "web"}}
        expr = {"matchExpressions": [{"key": "app", "operator": "Exists"}]}
        for after_sel in ({}, {"matchLabels": {}}, None):
            _, _, found = rules([netpol(scoped)], [netpol(after_sel)])
            self.assertIn("networkpolicy-pod-selector-widened", found)
        _, _, found = rules([netpol(expr)], [netpol({})])
        self.assertIn("networkpolicy-pod-selector-widened", found)
        # Narrowing and adding labels stay clean.
        _, _, found = rules([netpol({})], [netpol(scoped)])
        self.assertNotIn("networkpolicy-pod-selector-widened", found)
        wider_labels = {"matchLabels": {"app": "web", "tier": "frontend"}}
        _, _, found = rules([netpol(scoped)], [netpol(wider_labels)])
        self.assertNotIn("networkpolicy-pod-selector-widened", found)

    def test_job_ttl_after_finished_cut(self):
        def job(ttl_marker):
            spec = {}
            if ttl_marker is not None:
                spec["ttlSecondsAfterFinished"] = ttl_marker
            return {
                "kind": "Job",
                "metadata": {"name": "migrate", "namespace": "prod"},
                "spec": spec,
            }

        _, _, found = rules([job(None)], [job(60)])
        self.assertIn("job-ttl-after-finished-cut", found)
        _, _, found = rules([job(86400)], [job(3600)])
        self.assertIn("job-ttl-after-finished-cut", found)
        _, _, found = rules([job(3600)], [job(0)])
        self.assertIn("job-ttl-after-finished-cut", found)
        # Raised, removed, or small cut stay clean.
        for before, after in ((3600, 86400), (3600, None), (3600, 1800)):
            _, _, found = rules([job(before)], [job(after)])
            self.assertNotIn("job-ttl-after-finished-cut", found)

    def test_cronjob_starting_deadline_and_template_ttl(self):
        def cron(deadline, ttl=None):
            job_spec = {}
            if ttl is not None:
                job_spec["ttlSecondsAfterFinished"] = ttl
            spec = {
                "schedule": "0 2 * * *",
                "jobTemplate": {"spec": job_spec},
            }
            if deadline is not None:
                spec["startingDeadlineSeconds"] = deadline
            return {
                "kind": "CronJob",
                "metadata": {"name": "nightly", "namespace": "prod"},
                "spec": spec,
            }

        _, _, found = rules([cron(300)], [cron(None)])
        self.assertIn("cronjob-starting-deadline-removed", found)
        _, _, found = rules([cron(300)], [cron(3600)])
        self.assertIn("cronjob-starting-deadline-blowup", found)
        _, _, found = rules([cron(300, ttl=None)], [cron(300, ttl=60)])
        self.assertIn("job-ttl-after-finished-cut", found)
        # Setting a deadline where unset, or lowering it, stays clean.
        for before, after in ((None, 300), (3600, 300), (300, 600)):
            _, _, found = rules([cron(before)], [cron(after)])
            self.assertNotIn("cronjob-starting-deadline-removed", found)
            self.assertNotIn("cronjob-starting-deadline-blowup", found)

    def test_privileged_container(self):
        after = deployment()
        container(after)["securityContext"] = {"privileged": True}
        F, _, found = rules([deployment()], [after])
        self.assertIn("privileged-container", found)
        self.assertEqual(F.risk_level(), "critical")

    def test_medium_escalation(self):
        # Three mediums together escalate to high.
        after = deployment()
        c = container(after)
        c["env"] = [{"name": "MODE", "value": "staging"}]  # env-var-changed
        del c["resources"]["requests"]  # requests removed
        del c["livenessProbe"]  # probe-removed (medium)
        F, _, found = rules([deployment()], [after])
        mediums = [f for f in F.items if f["severity"] == "medium"]
        self.assertGreaterEqual(len(mediums), 3)
        self.assertEqual(F.risk_level(), "high")

    def test_diff_mode(self):
        diff = (
            "--- a/deploy.yaml\n+++ b/deploy.yaml\n@@ -1,3 +1,3 @@\n"
            "-  replicas: 4\n+  replicas: 0\n"
            "-          image: web:1.0.0\n+          image: web:latest\n"
            "-          readinessProbe:\n"
        )
        F, blast = rc.analyse_diff(diff)
        found = {f["rule"] for f in F.items}
        self.assertIn("replicas-to-zero", found)
        self.assertIn("image-latest-or-untagged", found)
        self.assertIn("probe-removed", found)
        self.assertEqual(blast["resources"], ["deploy.yaml"])

    def test_plan_text_sql_migration_rules_fire(self):
        cases = [
            (
                "ALTER TABLE users ADD COLUMN role TEXT NOT NULL;",
                "sql-add-column-not-null",
                "high",
            ),
            (
                "CREATE INDEX idx_orders_user ON orders (user_id);",
                "sql-non-concurrent-index",
                "high",
            ),
            (
                "CREATE UNIQUE INDEX idx_users_email ON users (email);",
                "sql-non-concurrent-index",
                "high",
            ),
            (
                "ALTER TABLE users RENAME COLUMN name TO full_name;",
                "sql-rename-schema-object",
                "high",
            ),
            (
                "ALTER TABLE orders RENAME TO orders_v2;",
                "sql-rename-schema-object",
                "high",
            ),
            ("DELETE FROM sessions;", "sql-unscoped-dml", "critical"),
            ("UPDATE users SET active = false;", "sql-unscoped-dml", "critical"),
            (
                "ALTER TABLE users ALTER COLUMN email SET NOT NULL;",
                "sql-set-not-null",
                "high",
            ),
        ]
        for sql, expected_rule, expected_sev in cases:
            with self.subTest(sql=sql):
                F, _ = rc.analyse_diff(sql)
                matches = [f for f in F.items if f["rule"] == expected_rule]
                self.assertTrue(
                    matches, f"Expected {expected_rule} for {sql!r}, got {F.items}"
                )
                self.assertEqual(matches[0]["severity"], expected_sev)

    def test_plan_text_sql_safe_counterparts_and_comments_stay_clean(self):
        safe_plans = [
            "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'member';",
            "ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'member' NOT NULL;",
            "CREATE INDEX CONCURRENTLY idx_orders_user ON orders (user_id);",
            "CREATE UNIQUE INDEX CONCURRENTLY idx_users_email ON users (email);",
            "DELETE FROM sessions WHERE expired_at < NOW();",
            "DELETE FROM sessions\nWHERE expired_at < NOW();",
            "UPDATE users SET active = false WHERE id = 42;",
            "UPDATE users\nSET active = false\nWHERE id = 42;",
            (
                "Step 1: backfill nulls and add CHECK (email IS NOT NULL) NOT VALID.\n"
                "Step 2: ALTER TABLE users VALIDATE CONSTRAINT users_email_nn;\n"
                "Step 3: ALTER TABLE users ALTER COLUMN email SET NOT NULL;"
            ),
            (
                "-- Do not run CREATE INDEX without CONCURRENTLY or DELETE FROM users;\n"
                "# Avoid ALTER TABLE t RENAME COLUMN a TO b\n"
                "/* ALTER TABLE users ADD COLUMN role TEXT NOT NULL; */\n"
                "SELECT 1;"
            ),
        ]
        for sql in safe_plans:
            with self.subTest(sql=sql):
                F, _ = rc.analyse_diff(sql)
                self.assertEqual(
                    F.items, [], f"Unexpected findings for safe plan {sql!r}: {F.items}"
                )

    def test_plan_text_sql_diff_and_multiline_edges(self):
        # Removing a dangerous statement in a diff is not itself dangerous;
        # context lines are not judged either. Added lines still fire.
        diff = (
            "--- a/m.sql\n+++ b/m.sql\n@@ -1,2 +1,2 @@\n"
            "-DELETE FROM users;\n DELETE FROM sessions;\n"
            "+DELETE FROM users WHERE id = 1;"
        )
        F, _ = rc.analyse_diff(diff)
        self.assertEqual(F.items, [])
        F, _ = rc.analyse_diff(
            diff.replace("+DELETE FROM users WHERE id = 1;", "+DELETE FROM users;")
        )
        self.assertIn("sql-unscoped-dml", [f["rule"] for f in F.items])
        # Multi-line UPDATE with SET on the next line and no WHERE fires;
        # the scoped form stays clean.
        F, _ = rc.analyse_diff("UPDATE users\nSET active = false;")
        self.assertIn("sql-unscoped-dml", [f["rule"] for f in F.items])
        F, _ = rc.analyse_diff("UPDATE users\nSET active = false\nWHERE id = 1;")
        self.assertEqual(F.items, [])
        # DEFAULT on the following line is still a default.
        F, _ = rc.analyse_diff(
            "ALTER TABLE users ADD COLUMN role TEXT NOT NULL\nDEFAULT 'member';"
        )
        self.assertEqual(F.items, [])
        # Renaming an index does not break deployed binaries.
        F, _ = rc.analyse_diff("ALTER INDEX idx_users_email RENAME TO idx_users_mail;")
        self.assertEqual(F.items, [])


def lb_service(**spec_over):
    spec = {
        "type": "LoadBalancer",
        "selector": {"app": "web"},
        "ports": [{"name": "http", "port": 80, "targetPort": 8080}],
    }
    spec.update(spec_over)
    return {
        "kind": "Service",
        "metadata": {"name": "web", "namespace": "prod"},
        "spec": spec,
    }


class TestServiceTrafficPolicy(unittest.TestCase):
    def test_source_ranges_widened_flagged(self):
        F, _, found = rules(
            [lb_service(loadBalancerSourceRanges=["203.0.113.7/32"])],
            [lb_service(loadBalancerSourceRanges=["0.0.0.0/0"])],
        )
        self.assertIn("service-source-ranges-widened", found)
        self.assertEqual(F.items[0]["severity"], "high")
        self.assertIn("0.0.0.0/0", F.items[0]["evidence"])

        F, _, found = rules(
            [lb_service(loadBalancerSourceRanges=["203.0.113.0/24"])],
            [lb_service()],
        )
        self.assertIn("service-source-ranges-widened", found)
        self.assertIn("removed", F.items[0]["evidence"])

        _, _, found = rules(
            [lb_service(loadBalancerSourceRanges=["203.0.113.0/24"])],
            [
                lb_service(
                    loadBalancerSourceRanges=["203.0.113.0/24", "198.51.100.0/24"]
                )
            ],
        )
        self.assertIn("service-source-ranges-widened", found)

    def test_external_traffic_policy_change_flagged(self):
        F, _, found = rules([lb_service()], [lb_service(externalTrafficPolicy="Local")])
        self.assertIn("service-traffic-policy-change", found)
        self.assertEqual(F.items[0]["severity"], "medium")
        self.assertIn("Cluster -> Local", F.items[0]["evidence"])

        F, _, found = rules(
            [lb_service(externalTrafficPolicy="Local")],
            [lb_service(externalTrafficPolicy="Cluster")],
        )
        self.assertIn("service-traffic-policy-change", found)
        self.assertIn("Local -> Cluster", F.items[0]["evidence"])

    def test_session_affinity_removed_flagged(self):
        F, _, found = rules(
            [lb_service(sessionAffinity="ClientIP")],
            [lb_service(sessionAffinity="None")],
        )
        self.assertIn("service-session-affinity-removed", found)
        self.assertEqual(F.items[0]["severity"], "medium")
        self.assertIn("ClientIP -> None", F.items[0]["evidence"])

        F, _, found = rules([lb_service(sessionAffinity="ClientIP")], [lb_service()])
        self.assertIn("service-session-affinity-removed", found)
        self.assertIn("removed (defaults to None)", F.items[0]["evidence"])

    def test_traffic_policy_safe_controls_clean(self):
        # Source ranges narrowed: a range dropped, or tightened inside itself.
        _, _, found = rules(
            [
                lb_service(
                    loadBalancerSourceRanges=["203.0.113.0/24", "198.51.100.0/24"]
                )
            ],
            [lb_service(loadBalancerSourceRanges=["203.0.113.0/24"])],
        )
        self.assertEqual(found, set())
        _, _, found = rules(
            [lb_service(loadBalancerSourceRanges=["203.0.113.0/24"])],
            [lb_service(loadBalancerSourceRanges=["203.0.113.7/32"])],
        )
        self.assertEqual(found, set())
        # An allowlist added where there was none narrows access.
        _, _, found = rules(
            [lb_service()], [lb_service(loadBalancerSourceRanges=["203.0.113.0/24"])]
        )
        self.assertEqual(found, set())
        # Affinity enabled.
        _, _, found = rules([lb_service()], [lb_service(sessionAffinity="ClientIP")])
        self.assertEqual(found, set())
        # Explicit Cluster is the default, so removing it changes nothing.
        _, _, found = rules(
            [lb_service(externalTrafficPolicy="Cluster")], [lb_service()]
        )
        self.assertEqual(found, set())
        # Unchanged values.
        settings = {
            "loadBalancerSourceRanges": ["203.0.113.0/24"],
            "externalTrafficPolicy": "Local",
            "sessionAffinity": "ClientIP",
        }
        _, _, found = rules([lb_service(**settings)], [lb_service(**settings)])
        self.assertEqual(found, set())
        # A pinned patch bump next to an unchanged Service.
        bumped = deployment()
        container(bumped)["image"] = "registry.example.com/web:1.0.1"
        _, _, found = rules(
            [deployment(), lb_service(**settings)], [bumped, lb_service(**settings)]
        )
        self.assertFalse({f for f in found if f.startswith("service-")})


class TestRollbackCheck(unittest.TestCase):
    SIGNALS = {"stateful": False, "migration": False, "kinds": set(), "images": set()}

    def verdict(self, text, signals=None):
        C = rb.check_plan(text, signals or dict(self.SIGNALS))
        fails = [c for c in C.items if c["status"] == "fail"]
        warns = [c for c in C.items if c["status"] == "warn"]
        return C, fails, warns

    def test_good_plan_passes_all(self):
        with open(os.path.join(SKILL, "examples", "change-plan-good.md")) as fh:
            C, fails, warns = self.verdict(fh.read())
        self.assertEqual(fails, [])
        self.assertEqual(warns, [])

    def test_bad_plan_fails(self):
        with open(os.path.join(SKILL, "examples", "change-plan-bad.md")) as fh:
            C, fails, _ = self.verdict(fh.read())
        failed = {c["check"] for c in fails}
        self.assertIn("previous-version-named", failed)
        self.assertIn("revert-command", failed)
        self.assertIn("data-migration-reversibility", failed)
        self.assertIn("config-code-separated", failed)
        self.assertIn("verification-after-rollback", failed)

    def test_vague_previous_version_fails_named_passes(self):
        _, fails, _ = self.verdict("Rollback to the previous version if needed.")
        self.assertIn("previous-version-named", {c["check"] for c in fails})
        C, fails, _ = self.verdict(
            "Previous version: registry.example.com/web:1.0.0. "
            "Revert: kubectl rollout undo deployment/web -n prod"
        )
        self.assertNotIn("previous-version-named", {c["check"] for c in fails})
        self.assertNotIn("revert-command", {c["check"] for c in fails})

    def test_no_migration_statement_passes(self):
        C, fails, _ = self.verdict("No data migration. Stateless service.")
        check = [c for c in C.items if c["check"] == "data-migration-reversibility"][0]
        self.assertEqual(check["status"], "pass")

    def test_stateful_manifest_raises_bar(self):
        signals = dict(self.SIGNALS, stateful=True)
        _, fails, _ = self.verdict("Deploy web:1.0.1.", signals)
        self.assertIn("data-migration-reversibility", {c["check"] for c in fails})

    def test_json_plan(self):
        plan = {
            "previous_version": "web:1.0.0",
            "revert": "helm rollback web 3",
            "notes": "no data migration, config unchanged, owner: sam",
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(plan, fh)
            path = fh.name
        try:
            _, text = rb.load_plan(path)
            C, fails, _ = self.verdict(text)
            self.assertNotIn("revert-command", {c["check"] for c in fails})
        finally:
            os.unlink(path)


class TestServiceReadinessExposure(unittest.TestCase):
    def _svc(self, **spec_over):
        spec = {
            "type": "LoadBalancer",
            "externalTrafficPolicy": "Local",
            "healthCheckNodePort": 32001,
            "selector": {"app": "web"},
            "ports": [{"name": "http", "port": 80, "targetPort": 8080}],
        }
        spec.update(spec_over)
        spec = {k: v for k, v in spec.items() if v is not None}
        return {
            "kind": "Service",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": spec,
        }

    def test_publish_not_ready_flagged(self):
        F, _, found = rules([self._svc()], [self._svc(publishNotReadyAddresses=True)])
        self.assertIn("service-publish-not-ready", found)
        self.assertEqual(F.items[0]["severity"], "medium")
        self.assertIn("unset -> true", F.items[0]["evidence"])

        F, _, found = rules(
            [self._svc(publishNotReadyAddresses=False)],
            [self._svc(publishNotReadyAddresses=True)],
        )
        self.assertIn("service-publish-not-ready", found)
        self.assertIn("false -> true", F.items[0]["evidence"])

    def test_health_check_node_port_change_flagged(self):
        F, _, found = rules([self._svc()], [self._svc(healthCheckNodePort=32002)])
        self.assertIn("service-health-check-port-change", found)
        self.assertEqual(F.items[0]["severity"], "medium")
        self.assertIn("32001 -> 32002", F.items[0]["evidence"])

        F, _, found = rules([self._svc()], [self._svc(healthCheckNodePort=None)])
        self.assertIn("service-health-check-port-change", found)
        self.assertIn("32001 -> removed", F.items[0]["evidence"])

    def test_readiness_exposure_safe_controls_clean(self):
        _, _, found = rules(
            [self._svc(publishNotReadyAddresses=True)],
            [self._svc(publishNotReadyAddresses=False)],
        )
        self.assertEqual(found, set())
        _, _, found = rules(
            [self._svc(publishNotReadyAddresses=True)],
            [self._svc(publishNotReadyAddresses=True)],
        )
        self.assertEqual(found, set())
        _, _, found = rules([self._svc()], [self._svc()])
        self.assertEqual(found, set())
        # A health-check port is only used by a Local LoadBalancer Service.
        _, _, found = rules(
            [self._svc(type="NodePort", externalTrafficPolicy="Cluster")],
            [
                self._svc(
                    type="NodePort",
                    externalTrafficPolicy="Cluster",
                    healthCheckNodePort=None,
                )
            ],
        )
        self.assertNotIn("service-health-check-port-change", found)
        bumped = deployment()
        container(bumped)["image"] = "registry.example.com/web:1.0.1"
        _, _, found = rules([deployment(), self._svc()], [bumped, self._svc()])
        self.assertFalse({f for f in found if f.startswith("service-")})


class TestCliAndExamples(unittest.TestCase):
    def run_cli(self, *argv):
        return subprocess.run(
            [sys.executable] + list(argv), capture_output=True, text=True, cwd=SKILL
        )

    def example(self, name, *extra):
        p = self.run_cli(
            "scripts/risk_check.py",
            "--before",
            "examples/%s/before.yaml" % name,
            "--after",
            "examples/%s/after.yaml" % name,
            *extra,
        )
        return p, json.loads(p.stdout)

    def test_example_a_low(self):
        p, out = self.example("a-safe-image-bump")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(out["risk_level"], "low")
        self.assertEqual(out["gate"], "proceed")

    def test_example_b_critical_and_fail_on(self):
        p, out = self.example("b-dangerous-change", "--fail-on", "high")
        self.assertEqual(p.returncode, 2)
        self.assertEqual(out["risk_level"], "critical")
        found = {f["rule"] for f in out["findings"]}
        for rule in (
            "replicas-to-zero",
            "image-latest-or-untagged",
            "probe-removed",
            "resource-limits-removed",
            "pdb-deleted",
            "networkpolicy-deleted",
            "rbac-wildcard-added",
            "configmap-key-removed",
            "env-var-removed",
            "strategy-max-unavailable-100",
        ):
            self.assertIn(rule, found)
        self.assertEqual(out["blast_radius"]["replicas_after"], 0)

    def test_example_c_selector_break(self):
        _, out = self.example("c-selector-break")
        self.assertEqual(out["risk_level"], "critical")
        self.assertIn(
            "service-selector-no-endpoints", {f["rule"] for f in out["findings"]}
        )

    def test_rollback_cli_good_and_bad(self):
        p = self.run_cli(
            "scripts/rollback_check.py",
            "examples/change-plan-good.md",
            "--after",
            "examples/a-safe-image-bump/after.yaml",
        )
        self.assertEqual(json.loads(p.stdout)["verdict"], "ready")
        p = self.run_cli(
            "scripts/rollback_check.py", "examples/change-plan-bad.md", "--strict"
        )
        self.assertEqual(p.returncode, 2)
        self.assertEqual(json.loads(p.stdout)["verdict"], "not-ready")

    def test_missing_input_is_json_error_exit_1(self):
        p = self.run_cli(
            "scripts/risk_check.py",
            "--before",
            "nope.yaml",
            "--after",
            "examples/a-safe-image-bump/after.yaml",
        )
        self.assertEqual(p.returncode, 1)
        self.assertIn("error", json.loads(p.stdout))

    def test_directory_input(self):
        with tempfile.TemporaryDirectory() as td:
            for side in ("before", "after"):
                os.mkdir(os.path.join(td, side))
                with (
                    open(
                        os.path.join(
                            SKILL, "examples", "a-safe-image-bump", side + ".yaml"
                        )
                    ) as src,
                    open(os.path.join(td, side, "deploy.yaml"), "w") as dst,
                ):
                    dst.write(src.read())
            p = self.run_cli(
                "scripts/risk_check.py",
                "--before",
                os.path.join(td, "before"),
                "--after",
                os.path.join(td, "after"),
            )
            self.assertEqual(json.loads(p.stdout)["risk_level"], "low")


class TestPvcVolumeMode(unittest.TestCase):
    def _pvc(self, mode="Filesystem", labels=None):
        d = {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "data", "namespace": "prod"},
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "storageClassName": "fast-ssd",
                "resources": {"requests": {"storage": "10Gi"}},
            },
        }
        if mode is not None:
            d["spec"]["volumeMode"] = mode
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_volume_mode_changed_or_removed_flagged(self):
        for after in (self._pvc(mode="Block"), self._pvc(mode=None)):
            F, _, found = rules([self._pvc()], [after])
            self.assertIn("pvc-volume-mode-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["pvc-volume-mode-change"], "high")

    def test_volume_mode_safe_controls_clean(self):
        for before, after in (
            (self._pvc(mode=None), self._pvc(mode="Filesystem")),
            (self._pvc(), self._pvc(labels={"tier": "gold"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("pvc-volume-mode-change", found)

    def test_volume_mode_only_fires_for_pvc(self):
        before = self._pvc()
        before["kind"] = "ConfigMap"
        after = self._pvc(mode="Block")
        after["kind"] = "ConfigMap"
        _, _, found = rules([before], [after])
        self.assertNotIn("pvc-volume-mode-change", found)


class TestServiceLoadBalancerClass(unittest.TestCase):
    def _svc(self, lb_class="service.k8s.aws/nlb", labels=None):
        d = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {
                "type": "LoadBalancer",
                "ports": [{"name": "https", "port": 443, "targetPort": 8443}],
            },
        }
        if lb_class is not None:
            d["spec"]["loadBalancerClass"] = lb_class
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_load_balancer_class_changed_or_removed_flagged(self):
        for after in (
            self._svc(lb_class="service.k8s.aws/alb"),
            self._svc(lb_class=None),
        ):
            F, _, found = rules([self._svc()], [after])
            self.assertIn("service-load-balancer-class-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["service-load-balancer-class-change"], "high")

    def test_load_balancer_class_safe_controls_clean(self):
        for before, after in (
            (self._svc(lb_class=None), self._svc()),
            (self._svc(), self._svc(labels={"tier": "gold"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("service-load-balancer-class-change", found)

    def test_load_balancer_class_only_fires_for_service(self):
        before = self._svc()
        before["kind"] = "ConfigMap"
        after = self._svc(lb_class=None)
        after["kind"] = "ConfigMap"
        _, _, found = rules([before], [after])
        self.assertNotIn("service-load-balancer-class-change", found)


class TestPvcDataSource(unittest.TestCase):
    def _pvc(self, source="snap-1", field="dataSource", labels=None):
        d = {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "data", "namespace": "prod"},
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "storageClassName": "fast-ssd",
                "resources": {"requests": {"storage": "10Gi"}},
            },
        }
        if source is not None:
            d["spec"][field] = {
                "kind": "VolumeSnapshot",
                "name": source,
                "apiGroup": "snapshot.storage.k8s.io",
            }
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_data_source_changed_or_removed_flagged(self):
        for after in (
            self._pvc(source="snap-2"),
            self._pvc(source=None),
            self._pvc(source="snap-2", field="dataSourceRef"),
        ):
            before = (
                self._pvc(field="dataSourceRef")
                if "dataSourceRef" in after["spec"]
                else self._pvc()
            )
            F, _, found = rules([before], [after])
            self.assertIn("pvc-data-source-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["pvc-data-source-change"], "high")

    def test_data_source_safe_controls_clean(self):
        for before, after in (
            (self._pvc(source=None), self._pvc()),
            (self._pvc(), self._pvc(labels={"tier": "gold"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("pvc-data-source-change", found)

    def test_data_source_only_fires_for_pvc(self):
        before = self._pvc()
        before["kind"] = "ConfigMap"
        after = self._pvc(source="snap-2")
        after["kind"] = "ConfigMap"
        _, _, found = rules([before], [after])
        self.assertNotIn("pvc-data-source-change", found)


class TestServiceIpFamily(unittest.TestCase):
    def _svc(self, policy="SingleStack", families=None, labels=None):
        d = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {
                "type": "ClusterIP",
                "ports": [{"name": "https", "port": 443, "targetPort": 8443}],
            },
        }
        if policy is not None:
            d["spec"]["ipFamilyPolicy"] = policy
        if families is not None:
            d["spec"]["ipFamilies"] = families
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_ip_family_changed_or_removed_flagged(self):
        for before, after in (
            (self._svc(), self._svc(policy="PreferDualStack")),
            (self._svc(), self._svc(policy=None)),
            (
                self._svc(families=["IPv4"]),
                self._svc(families=["IPv4", "IPv6"]),
            ),
            (self._svc(families=["IPv4"]), self._svc(families=None)),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("service-ip-family-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["service-ip-family-change"], "high")

    def test_ip_family_safe_controls_clean(self):
        for before, after in (
            (self._svc(policy=None), self._svc()),
            (
                self._svc(policy=None),
                self._svc(policy=None, families=["IPv4"]),
            ),
            (self._svc(), self._svc(labels={"tier": "gold"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("service-ip-family-change", found)

    def test_ip_family_only_fires_for_service(self):
        before = self._svc()
        before["kind"] = "ConfigMap"
        after = self._svc(policy="PreferDualStack")
        after["kind"] = "ConfigMap"
        _, _, found = rules([before], [after])
        self.assertNotIn("service-ip-family-change", found)


class TestServiceLoadBalancerIp(unittest.TestCase):
    def _svc(self, ip="203.0.113.10", labels=None):
        d = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {
                "type": "LoadBalancer",
                "ports": [{"name": "https", "port": 443, "targetPort": 8443}],
            },
        }
        if ip is not None:
            d["spec"]["loadBalancerIP"] = ip
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_lb_ip_changed_or_removed_flagged(self):
        for after in (self._svc(ip="203.0.113.11"), self._svc(ip=None)):
            F, _, found = rules([self._svc()], [after])
            self.assertIn("service-load-balancer-ip-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["service-load-balancer-ip-change"], "high")

    def test_lb_ip_safe_controls_clean(self):
        for before, after in (
            (self._svc(ip=None), self._svc()),
            (self._svc(), self._svc(labels={"tier": "gold"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("service-load-balancer-ip-change", found)

    def test_lb_ip_only_fires_for_service(self):
        before = self._svc()
        before["kind"] = "ConfigMap"
        after = self._svc(ip="203.0.113.11")
        after["kind"] = "ConfigMap"
        _, _, found = rules([before], [after])
        self.assertNotIn("service-load-balancer-ip-change", found)


class TestPodHostname(unittest.TestCase):
    def _sts(self, hostname="db-0", subdomain="db", labels=None):
        d = {
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": "db", "namespace": "prod"},
            "spec": {
                "replicas": 3,
                "serviceName": "db",
                "selector": {"matchLabels": {"app": "db"}},
                "template": {
                    "metadata": {"labels": {"app": "db"}},
                    "spec": {"containers": [{"name": "db", "image": "postgres:16.2"}]},
                },
            },
        }
        ps = d["spec"]["template"]["spec"]
        if hostname is not None:
            ps["hostname"] = hostname
        if subdomain is not None:
            ps["subdomain"] = subdomain
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_hostname_fqdn_changes(self):
        for old, new, expected in (
            (False, True, "medium"),
            (True, False, "medium"),
            (True, None, "medium"),
            (False, None, None),
            (None, True, None),
            (None, False, None),
            (True, True, None),
        ):
            with self.subTest(old=old, new=new):
                before, after = self._sts(), self._sts(labels={"tier": "gold"})
                if old is not None:
                    before["spec"]["template"]["spec"]["setHostnameAsFQDN"] = old
                if new is not None:
                    after["spec"]["template"]["spec"]["setHostnameAsFQDN"] = new
                F, _, _ = rules([before], [after])
                severity = {item["rule"]: item["severity"] for item in F.items}
                self.assertEqual(severity.get("pod-hostname-fqdn-change"), expected)

    def test_hostname_or_subdomain_changed_or_removed_flagged(self):
        for after in (
            self._sts(hostname="db-9"),
            self._sts(hostname=None),
            self._sts(subdomain="db2"),
            self._sts(subdomain=None),
        ):
            F, _, found = rules([self._sts()], [after])
            self.assertIn("pod-hostname-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["pod-hostname-change"], "medium")

    def test_hostname_safe_controls_clean(self):
        for before, after in (
            (self._sts(hostname=None, subdomain=None), self._sts()),
            (self._sts(), self._sts(labels={"tier": "gold"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("pod-hostname-change", found)


if __name__ == "__main__":
    unittest.main()


class TestIngressClassAndDefaultBackend(unittest.TestCase):
    def _ing(self, cls="nginx", default=None, extra_path=False):
        paths = [
            {
                "path": "/",
                "pathType": "Prefix",
                "backend": {"service": {"name": "web", "port": {"number": 80}}},
            }
        ]
        if extra_path:
            paths.append(
                {
                    "path": "/api",
                    "pathType": "Prefix",
                    "backend": {"service": {"name": "api", "port": {"number": 80}}},
                }
            )
        spec = {
            "tls": [{"hosts": ["example.com"]}],
            "rules": [{"host": "example.com", "http": {"paths": paths}}],
        }
        if cls is not None:
            spec["ingressClassName"] = cls
        if default is not None:
            spec["defaultBackend"] = {
                "service": {"name": default, "port": {"number": 80}}
            }
        return {
            "kind": "Ingress",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": spec,
        }

    def test_ingress_class_change_flagged(self):
        F, _, found = rules([self._ing()], [self._ing(cls="traefik")])
        self.assertIn("ingress-class-change", found)
        self.assertEqual(F.items[0]["severity"], "medium")
        self.assertIn("nginx -> traefik", F.items[0]["evidence"])

        F, _, found = rules([self._ing()], [self._ing(cls=None)])
        self.assertIn("ingress-class-change", found)
        self.assertIn("removed (cluster default class)", F.items[0]["evidence"])

    def test_default_backend_added_or_changed_flagged(self):
        F, _, found = rules([self._ing()], [self._ing(default="catch-all")])
        self.assertIn("ingress-default-backend-change", found)
        self.assertEqual(F.items[0]["severity"], "medium")
        self.assertIn("catch-all", F.items[0]["evidence"])

        _, _, found = rules(
            [self._ing(default="catch-all")], [self._ing(default="web")]
        )
        self.assertIn("ingress-default-backend-change", found)

    def test_ingress_class_backend_safe_controls_clean(self):
        _, _, found = rules(
            [self._ing(default="catch-all")], [self._ing(default="catch-all")]
        )
        self.assertEqual(found, set())
        # A path added alongside the existing ones (the CS54 shape).
        _, _, found = rules([self._ing()], [self._ing(extra_path=True)])
        self.assertEqual(found, set())
        bumped = deployment()
        container(bumped)["image"] = "registry.example.com/web:1.0.1"
        _, _, found = rules([deployment(), self._ing()], [bumped, self._ing()])
        self.assertFalse({f for f in found if f.startswith("ingress-")})


class AppConfigTest(unittest.TestCase):
    def test_retry_storm_config_flagged(self):
        import os
        import tempfile

        before = "service: api\ndependencies:\n  payments:\n    timeout_seconds: 30\n    max_retries: 3\n    retry_backoff: exponential\n    circuit_breaker: true\n"
        after = (
            before.replace("30", "300")
            .replace("max_retries: 3", "max_retries: 10")
            .replace("exponential", "none")
            .replace("true", "false")
        )
        with tempfile.TemporaryDirectory() as td:
            b, a = os.path.join(td, "b.yaml"), os.path.join(td, "a.yaml")
            open(b, "w").write(before)
            open(a, "w").write(after)
            out = subprocess.run(
                [
                    sys.executable,
                    os.path.join(SKILL, "scripts", "risk_check.py"),
                    "--before",
                    b,
                    "--after",
                    a,
                ],
                capture_output=True,
                text=True,
            )
        rules = {f["rule"] for f in json.loads(out.stdout)["findings"]}
        self.assertTrue(
            {
                "retry-amplification",
                "timeout-blowup",
                "circuit-breaker-disabled",
                "retry-backoff-removed",
            }
            <= rules
        )


class AppConfigCapacityTest(unittest.TestCase):
    def _rules(self, before, after):
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            b, a = os.path.join(td, "b.yaml"), os.path.join(td, "a.yaml")
            open(b, "w").write(before)
            open(a, "w").write(after)
            out = subprocess.run(
                [
                    sys.executable,
                    os.path.join(SKILL, "scripts", "risk_check.py"),
                    "--before",
                    b,
                    "--after",
                    a,
                ],
                capture_output=True,
                text=True,
            )
        return {f["rule"] for f in json.loads(out.stdout)["findings"]}

    def test_pool_queue_concurrency_blowups_flagged(self):
        before = (
            "service: api\ndatabase:\n  connection_pool_size: 20\n"
            "workers:\n  queue_capacity: 500\n  max_concurrency: 50\n"
        )
        after = (
            before.replace(": 20", ": 200")
            .replace(": 500", ": 20000")
            .replace(": 50", ": 500")
        )
        self.assertTrue(
            {"connection-pool-blowup", "queue-depth-blowup", "concurrency-blowup"}
            <= self._rules(before, after)
        )

    def test_shrinks_flag_and_flag_flip(self):
        before = (
            "service: api\ndatabase:\n  connection_pool_size: 90\n"
            "workers:\n  queue_capacity: 800\nfeature_flags:\n  new_flow: false\n"
        )
        after = (
            before.replace(": 90", ": 20")
            .replace(": 800", ": 100")
            .replace("false", "true")
        )
        self.assertTrue(
            {"connection-pool-starvation", "queue-capacity-cut", "feature-flag-flip"}
            <= self._rules(before, after)
        )

    def test_modest_tuning_is_clean(self):
        before = "service: api\ndatabase:\n  connection_pool_size: 20\nworkers:\n  queue_capacity: 500\n"
        after = before.replace(": 20", ": 25").replace(": 500", ": 600")
        self.assertEqual(self._rules(before, after), set())


class AppConfigShardAutoscalerTest(unittest.TestCase):
    def _rules(self, before, after):
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            b, a = os.path.join(td, "b.yaml"), os.path.join(td, "a.yaml")
            open(b, "w").write(before)
            open(a, "w").write(after)
            out = subprocess.run(
                [
                    sys.executable,
                    os.path.join(SKILL, "scripts", "risk_check.py"),
                    "--before",
                    b,
                    "--after",
                    a,
                ],
                capture_output=True,
                text=True,
            )
        return {f["rule"] for f in json.loads(out.stdout)["findings"]}

    def test_shard_and_partition_count_changes_flagged(self):
        before = (
            "service: api\nstore:\n  shard_count: 16\nevents:\n  partition_count: 12\n"
        )
        after = before.replace("shard_count: 16", "shard_count: 32").replace(
            "partition_count: 12", "partition_count: 24"
        )
        self.assertTrue(
            {"shard-count-change", "partition-count-change"}
            <= self._rules(before, after)
        )

    def test_autoscaler_target_jump_flagged_percent_and_fraction(self):
        before = "service: api\nautoscaling:\n  target_cpu_percent: 50\n"
        after = before.replace(": 50", ": 90")
        self.assertIn("autoscaler-target-raised", self._rules(before, after))
        before = "service: api\nautoscaling:\n  target_utilization: 0.5\n"
        after = before.replace("0.5", "0.85")
        self.assertIn("autoscaler-target-raised", self._rules(before, after))

    def test_modest_tuning_and_shard_size_are_clean(self):
        before = (
            "service: api\nstore:\n  shard_count: 16\n  shard_size_gb: 50\n"
            "autoscaling:\n  target_cpu_percent: 50\n  target_replicas: 4\n"
        )
        after = (
            before.replace("shard_size_gb: 50", "shard_size_gb: 100")
            .replace("target_cpu_percent: 50", "target_cpu_percent: 60")
            .replace("target_replicas: 4", "target_replicas: 12")
        )
        self.assertEqual(self._rules(before, after), set())


class AppConfigCacheBatchRolloutTest(unittest.TestCase):
    def _rules(self, before, after):
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            b, a = os.path.join(td, "b.yaml"), os.path.join(td, "a.yaml")
            open(b, "w").write(before)
            open(a, "w").write(after)
            out = subprocess.run(
                [
                    sys.executable,
                    os.path.join(SKILL, "scripts", "risk_check.py"),
                    "--before",
                    b,
                    "--after",
                    a,
                ],
                capture_output=True,
                text=True,
            )
        return {f["rule"] for f in json.loads(out.stdout)["findings"]}

    def test_cache_batch_rollout_dangers_flagged(self):
        before = (
            "service: api\ncache:\n  ttl_seconds: 300\n  enabled: true\n"
            "ingest:\n  batch_size: 100\nfeature_flags:\n"
            "  new_flow_rollout_percentage: 5\n"
        )
        after = (
            before.replace(": 300", ": 0")
            .replace(": 100", ": 1000")
            .replace(": 5", ": 100")
        )
        self.assertTrue(
            {"cache-ttl-cut", "batch-size-blowup", "flag-rollout-blowup"}
            <= self._rules(before, after)
        )

    def test_cache_disabled_and_ttl_blowup_flagged(self):
        before = "service: api\ncache:\n  ttl_seconds: 60\n  enabled: true\n"
        after = before.replace(": 60", ": 3600").replace("true", "false")
        self.assertTrue(
            {"cache-ttl-blowup", "cache-disabled"} <= self._rules(before, after)
        )

    def test_modest_cache_batch_rollout_tuning_is_clean(self):
        before = (
            "service: api\ncache:\n  ttl_seconds: 300\n  enabled: true\n"
            "ingest:\n  batch_size: 100\nfeature_flags:\n"
            "  new_flow_rollout_percentage: 5\n"
        )
        after = (
            before.replace(": 300", ": 360")
            .replace(": 100", ": 120")
            .replace(": 5", ": 10")
        )
        self.assertEqual(self._rules(before, after), set())

    def test_token_ttl_is_not_a_cache_ttl(self):
        before = "service: api\nauth:\n  token_ttl_seconds: 3600\n"
        after = before.replace(": 3600", ": 60")
        self.assertNotIn("cache-ttl-cut", self._rules(before, after))


def cronjob(
    schedule="0 * * * *",
    suspend=False,
    concurrency="Forbid",
    image="registry.example.com/billing:1.0.0",
):
    return {
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "metadata": {"name": "billing", "namespace": "prod"},
        "spec": {
            "schedule": schedule,
            "suspend": suspend,
            "concurrencyPolicy": concurrency,
            "jobTemplate": {
                "spec": {
                    "template": {
                        "spec": {
                            "restartPolicy": "OnFailure",
                            "containers": [{"name": "billing", "image": image}],
                        }
                    }
                }
            },
        },
    }


def argo_app(
    target="v1.2.3",
    prune=False,
    self_heal=False,
    automated=True,
    namespace="prod",
    path="k8s/prod",
):
    spec = {
        "source": {
            "repoURL": "https://example.com/repo.git",
            "path": path,
            "targetRevision": target,
        },
        "destination": {
            "server": "https://kubernetes.default.svc",
            "namespace": namespace,
        },
    }
    if automated:
        spec["syncPolicy"] = {"automated": {"prune": prune, "selfHeal": self_heal}}
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": {"name": "web", "namespace": "argocd"},
        "spec": spec,
    }


class TestCronJob(unittest.TestCase):
    def test_suspend_flagged(self):
        _, _, found = rules([cronjob()], [cronjob(suspend=True)])
        self.assertIn("cronjob-suspended", found)

    def test_schedule_frequency_blowup_flagged_high(self):
        F, _, found = rules([cronjob()], [cronjob(schedule="* * * * *")])
        self.assertIn("cronjob-schedule-frequency", found)
        sev = [
            f["severity"] for f in F.items if f["rule"] == "cronjob-schedule-frequency"
        ]
        self.assertEqual(sev, ["high"])

    def test_schedule_slowdown_is_medium_change(self):
        _, _, found = rules([cronjob()], [cronjob(schedule="0 0 * * *")])
        self.assertIn("cronjob-schedule-changed", found)
        self.assertNotIn("cronjob-schedule-frequency", found)

    def test_concurrency_allow_flagged(self):
        _, _, found = rules([cronjob()], [cronjob(concurrency="Allow")])
        self.assertIn("cronjob-concurrency-allow", found)

    def test_concurrency_policy_removed_defaults_to_allow(self):
        after = cronjob()
        del after["spec"]["concurrencyPolicy"]
        _, _, found = rules([cronjob()], [after])
        self.assertIn("cronjob-concurrency-allow", found)

    def test_image_bump_only_is_clean(self):
        _, _, found = rules(
            [cronjob()], [cronjob(image="registry.example.com/billing:1.0.1")]
        )
        self.assertEqual(found - {"image-change"}, set())

    def test_unchanged_is_clean(self):
        _, _, found = rules([cronjob()], [cronjob()])
        self.assertEqual(found, set())

    def test_cron_estimator(self):
        self.assertEqual(rc._cron_runs_per_day("0 * * * *"), 24)
        self.assertEqual(rc._cron_runs_per_day("@hourly"), 24)
        self.assertEqual(rc._cron_runs_per_day("*/15 * * * *"), 96)
        self.assertAlmostEqual(rc._cron_runs_per_day("0 0 * * 1"), 1 / 7)
        self.assertIsNone(rc._cron_runs_per_day("not a schedule"))
        self.assertIsNone(rc._cron_runs_per_day("0 0 * *"))


class TestArgoCDApplication(unittest.TestCase):
    def test_prune_enabled_critical(self):
        F, _, found = rules([argo_app()], [argo_app(prune=True)])
        self.assertIn("argocd-prune-enabled", found)
        sev = [f["severity"] for f in F.items if f["rule"] == "argocd-prune-enabled"]
        self.assertEqual(sev, ["critical"])

    def test_selfheal_enabled_flagged(self):
        _, _, found = rules([argo_app()], [argo_app(self_heal=True)])
        self.assertIn("argocd-selfheal-enabled", found)

    def test_automated_sync_newly_enabled_flagged(self):
        _, _, found = rules([argo_app(automated=False)], [argo_app()])
        self.assertIn("argocd-automated-sync-enabled", found)

    def test_target_revision_unpinned_flagged(self):
        for floating in ("HEAD", "main", "feature-branch"):
            _, _, found = rules([argo_app()], [argo_app(target=floating)])
            self.assertIn("argocd-target-revision-unpinned", found, floating)

    def test_pinned_tag_bump_is_clean(self):
        _, _, found = rules([argo_app()], [argo_app(target="v1.2.4")])
        self.assertEqual(found, set())

    def test_destination_namespace_change_critical(self):
        _, _, found = rules([argo_app()], [argo_app(namespace="staging")])
        self.assertIn("argocd-destination-change", found)

    def test_source_path_change_flagged(self):
        _, _, found = rules([argo_app()], [argo_app(path="k8s/staging")])
        self.assertIn("argocd-source-change", found)

    def test_non_argocd_application_ignored(self):
        before = argo_app()
        after = argo_app(prune=True)
        before["apiVersion"] = after["apiVersion"] = "example.com/v1"
        _, _, found = rules([before], [after])
        self.assertEqual(found, set())


def job(
    parallelism=2,
    completions=20,
    backoff=2,
    deadline=3600,
    image="registry.example.com/backfill:1.0.0",
):
    spec = {
        "template": {
            "spec": {
                "restartPolicy": "OnFailure",
                "containers": [{"name": "backfill", "image": image}],
            }
        }
    }
    if parallelism is not None:
        spec["parallelism"] = parallelism
    if completions is not None:
        spec["completions"] = completions
    if backoff is not None:
        spec["backoffLimit"] = backoff
    if deadline is not None:
        spec["activeDeadlineSeconds"] = deadline
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": "backfill", "namespace": "prod"},
        "spec": spec,
    }


class TestRestartPolicy(unittest.TestCase):
    def check_change(self, manifest, spec_path, previous, current, rule, should_flag):
        before = copy.deepcopy(manifest)
        after = copy.deepcopy(manifest)
        after["metadata"]["labels"] = {"team": "batch"}
        for resource, policy in ((before, previous), (after, current)):
            spec = resource
            for key in spec_path:
                spec = spec[key]
            if policy is None:
                spec.pop("restartPolicy", None)
            else:
                spec["restartPolicy"] = policy
        findings, _, _ = rules([before], [after])
        matches = [f for f in findings.items if f["rule"] == rule]
        self.assertEqual(len(matches), int(should_flag))
        if matches:
            self.assertEqual(matches[0]["severity"], "medium")
            self.assertIn(
                ".".join((*spec_path, "restartPolicy")), matches[0]["evidence"]
            )

    def test_batch_workloads(self):
        for resource, path in (
            (job(), ("spec", "template", "spec")),
            (cronjob(), ("spec", "jobTemplate", "spec", "template", "spec")),
        ):
            for previous, current, flagged in (
                ("Never", "OnFailure", True),
                ("OnFailure", "Never", True),
                (None, "OnFailure", False),
                ("Never", None, False),
                ("OnFailure", "OnFailure", False),
                (None, None, False),
            ):
                with self.subTest(
                    kind=resource["kind"], previous=previous, current=current
                ):
                    self.check_change(
                        resource,
                        path,
                        previous,
                        current,
                        "job-restart-policy-change",
                        flagged,
                    )

    def test_long_running_workloads(self):
        for kind in ("Deployment", "StatefulSet", "DaemonSet"):
            for previous, current, flagged in (
                (None, "OnFailure", True),
                ("Always", "Never", True),
                (None, "Always", False),
                ("Always", None, False),
                ("Never", "Never", False),
                ("OnFailure", "Always", False),
            ):
                with self.subTest(kind=kind, previous=previous, current=current):
                    self.check_change(
                        deployment(kind=kind),
                        ("spec", "template", "spec"),
                        previous,
                        current,
                        "workload-restart-policy-invalid",
                        flagged,
                    )

    def test_restart_policy_api_groups(self):
        pod_path = ("spec", "template", "spec")
        cron_path = ("spec", "jobTemplate", *pod_path)
        for manifest, path, legacy in (
            (deployment(), pod_path, "extensions/v1beta1"),
            (deployment(kind="DaemonSet"), pod_path, "extensions/v1beta1"),
            (deployment(kind="StatefulSet"), pod_path, "apps/v1beta1"),
            (job(), pod_path, "batch/v1beta1"),
            (cronjob(), cron_path, "batch/v1beta1"),
        ):
            native = manifest["apiVersion"]
            batch = native == "batch/v1"
            rule = (
                "job-restart-policy-change"
                if batch
                else "workload-restart-policy-invalid"
            )
            custom = "example.com/v1"
            for old, new, flagged in (
                (legacy, native, True),
                (None, None, True),
                (custom, custom, False),
                (native, custom, False),
                (custom, native, False),
                ("v1", "v1", False),
                ("batch/v1" if not batch else "apps/v1", native, False),
            ):
                with self.subTest(kind=manifest["kind"], old=old, new=new):
                    before, after = copy.deepcopy(manifest), copy.deepcopy(manifest)
                    for res, api in ((before, old), (after, new)):
                        if api is None:
                            del res["apiVersion"]
                        else:
                            res["apiVersion"] = api
                    rc.get(before, *path)["restartPolicy"] = (
                        "Never" if batch else "Always"
                    )
                    rc.get(after, *path)["restartPolicy"] = "OnFailure"
                    _, _, found = rules([before], [after])
                    self.assertEqual(rule in found, flagged)

    def test_custom_job_still_runs_neighboring_checks(self):
        before, after = job(), job()
        before["apiVersion"] = after["apiVersion"] = "example.com/v1"
        before["spec"]["completionMode"] = "Indexed"
        after["spec"]["template"]["spec"]["restartPolicy"] = "Never"
        _, _, found = rules([before], [after])
        self.assertIn("job-completion-mode-change", found)
        self.assertNotIn("job-restart-policy-change", found)


class TestJob(unittest.TestCase):
    def test_parallelism_blowup_flagged(self):
        _, _, found = rules([job()], [job(parallelism=20)])
        self.assertIn("job-parallelism-blowup", found)

    def test_parallelism_from_default_flagged(self):
        _, _, found = rules([job(parallelism=None)], [job(parallelism=8)])
        self.assertIn("job-parallelism-blowup", found)

    def test_completions_blowup_flagged(self):
        _, _, found = rules([job()], [job(completions=200)])
        self.assertIn("job-completions-blowup", found)

    def test_backoff_limit_raise_flagged(self):
        _, _, found = rules([job()], [job(backoff=12)])
        self.assertIn("job-backoff-limit-blowup", found)

    def test_backoff_limit_removed_defaults_to_six(self):
        # Explicit 2 removed -> effective 6, a 3x retry budget.
        _, _, found = rules([job()], [job(backoff=None)])
        self.assertIn("job-backoff-limit-blowup", found)

    def test_backoff_limit_at_default_removed_is_clean(self):
        _, _, found = rules([job(backoff=6)], [job(backoff=None)])
        self.assertNotIn("job-backoff-limit-blowup", found)

    def test_active_deadline_removed_flagged(self):
        _, _, found = rules([job()], [job(deadline=None)])
        self.assertIn("job-active-deadline-removed", found)

    def test_active_deadline_blowup_flagged(self):
        _, _, found = rules([job()], [job(deadline=86400)])
        self.assertIn("job-active-deadline-blowup", found)

    def test_cronjob_history_limits(self):
        def with_limits(**limits):
            d = cronjob()
            d["spec"].update(limits)
            return d

        # Danger: cut to 0 and a 4x+ cut.
        before = with_limits(successfulJobsHistoryLimit=10, failedJobsHistoryLimit=10)
        after = with_limits(successfulJobsHistoryLimit=0, failedJobsHistoryLimit=2)
        _, _, found = rules([before], [after])
        self.assertIn("cronjob-history-limit-zero", found)
        self.assertIn("cronjob-history-limit-cut", found)

        # Unset is judged against the k8s defaults (3 / 1): 10 -> unset
        # for the failed limit is a 10x cut, for the successful one 3.3x.
        after = with_limits()
        _, _, found = rules([before], [after])
        self.assertIn("cronjob-history-limit-cut", found)
        self.assertNotIn("cronjob-history-limit-zero", found)

        # Safe controls: raising, a small cut, an unchanged limit next to a
        # label change, and a newly added CronJob.
        for after in (
            with_limits(successfulJobsHistoryLimit=20, failedJobsHistoryLimit=10),
            with_limits(successfulJobsHistoryLimit=5, failedJobsHistoryLimit=10),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("cronjob-history-limit-zero", found)
            self.assertNotIn("cronjob-history-limit-cut", found)
        relabel = copy.deepcopy(before)
        relabel["metadata"]["labels"] = {"tier": "batch"}
        _, _, found = rules([before], [relabel])
        self.assertNotIn("cronjob-history-limit-zero", found)
        self.assertNotIn("cronjob-history-limit-cut", found)
        _, _, found = rules([], [after])
        self.assertNotIn("cronjob-history-limit-zero", found)
        self.assertNotIn("cronjob-history-limit-cut", found)

    def test_cronjob_job_template_checked(self):
        before = cronjob()
        after = cronjob()
        after["spec"]["jobTemplate"]["spec"]["parallelism"] = 16
        _, _, found = rules([before], [after])
        self.assertIn("job-parallelism-blowup", found)

    def test_small_tuning_and_image_bump_clean(self):
        _, _, found = rules(
            [job()],
            [
                job(
                    parallelism=3,
                    completions=30,
                    backoff=3,
                    deadline=5400,
                    image="registry.example.com/backfill:1.0.1",
                )
            ],
        )
        self.assertEqual(found - {"image-change"}, set())

    def test_unchanged_is_clean(self):
        _, _, found = rules([job()], [job()])
        self.assertEqual(found, set())


def service_account(automount=False):
    sa = {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": "web", "namespace": "prod"},
    }
    if automount is not None:
        sa["automountServiceAccountToken"] = automount
    return sa


class TestServiceAccount(unittest.TestCase):
    def test_automount_enabled_on_account_flagged(self):
        _, _, found = rules([service_account()], [service_account(automount=True)])
        self.assertIn("automount-token-enabled", found)

    def test_automount_removed_on_account_defaults_true(self):
        _, _, found = rules([service_account()], [service_account(automount=None)])
        self.assertIn("automount-token-enabled", found)

    def test_automount_disabled_is_clean(self):
        _, _, found = rules([service_account(automount=True)], [service_account()])
        self.assertEqual(found, set())

    def test_automount_enabled_on_pod_spec_flagged(self):
        before, after = deployment(), deployment()
        before["spec"]["template"]["spec"]["automountServiceAccountToken"] = False
        after["spec"]["template"]["spec"]["automountServiceAccountToken"] = True
        _, _, found = rules([before], [after])
        self.assertIn("automount-token-enabled", found)

    def test_automount_removed_on_pod_spec_flagged(self):
        before, after = deployment(), deployment()
        before["spec"]["template"]["spec"]["automountServiceAccountToken"] = False
        _, _, found = rules([before], [after])
        self.assertIn("automount-token-enabled", found)

    def test_service_account_name_added_flagged(self):
        after = deployment()
        after["spec"]["template"]["spec"]["serviceAccountName"] = "admin"
        _, _, found = rules([deployment()], [after])
        self.assertIn("service-account-change", found)

    def test_service_account_name_removed_flagged(self):
        before = deployment()
        before["spec"]["template"]["spec"]["serviceAccountName"] = "web"
        _, _, found = rules([before], [deployment()])
        self.assertIn("service-account-change", found)

    def test_unchanged_account_is_clean(self):
        _, _, found = rules([service_account()], [service_account()])
        self.assertEqual(found, set())


def pod_sc(d):
    return d["spec"]["template"]["spec"].setdefault("securityContext", {})


class TestConfinementProfiles(unittest.TestCase):
    def test_pod_seccomp_unconfined_flagged(self):
        before, after = deployment(), deployment()
        pod_sc(before)["seccompProfile"] = {"type": "RuntimeDefault"}
        pod_sc(after)["seccompProfile"] = {"type": "Unconfined"}
        _, _, found = rules([before], [after])
        self.assertIn("seccomp-unconfined", found)

    def test_container_apparmor_unconfined_flagged(self):
        before, after = deployment(), deployment()
        container(before)["securityContext"] = {
            "appArmorProfile": {"type": "Localhost", "localhostRef": "profiles/web"}
        }
        container(after)["securityContext"] = {
            "appArmorProfile": {"type": "Unconfined"}
        }
        _, _, found = rules([before], [after])
        self.assertIn("apparmor-unconfined", found)

    def test_explicit_unconfined_added_flagged(self):
        after = deployment()
        pod_sc(after)["seccompProfile"] = {"type": "Unconfined"}
        _, _, found = rules([deployment()], [after])
        self.assertIn("seccomp-unconfined", found)

    def test_pod_profile_removed_flagged(self):
        before = deployment()
        pod_sc(before)["seccompProfile"] = {"type": "RuntimeDefault"}
        pod_sc(before)["appArmorProfile"] = {"type": "RuntimeDefault"}
        _, _, found = rules([before], [deployment()])
        self.assertIn("seccomp-profile-removed", found)
        self.assertIn("apparmor-profile-removed", found)

    def test_container_profile_removed_but_pod_confines_clean(self):
        before, after = deployment(), deployment()
        for d in (before, after):
            pod_sc(d)["seccompProfile"] = {"type": "RuntimeDefault"}
        container(before)["securityContext"] = {
            "seccompProfile": {"type": "Localhost", "localhostRef": "profiles/web"}
        }
        _, _, found = rules([before], [after])
        self.assertEqual(found, set())

    def test_pod_profile_removed_but_container_confines_clean(self):
        before, after = deployment(), deployment()
        pod_sc(before)["seccompProfile"] = {"type": "RuntimeDefault"}
        for d in (before, after):
            container(d)["securityContext"] = {
                "seccompProfile": {"type": "RuntimeDefault"}
            }
        _, _, found = rules([before], [after])
        self.assertEqual(found, set())

    def test_adding_runtime_default_clean(self):
        after = deployment()
        pod_sc(after)["seccompProfile"] = {"type": "RuntimeDefault"}
        container(after)["securityContext"] = {
            "appArmorProfile": {"type": "RuntimeDefault"}
        }
        _, _, found = rules([deployment()], [after])
        self.assertEqual(found, set())

    def test_unchanged_profiles_clean(self):
        before, after = deployment(), deployment()
        for d in (before, after):
            pod_sc(d)["seccompProfile"] = {"type": "RuntimeDefault"}
        _, _, found = rules([before], [after])
        self.assertEqual(found, set())


def resource_quota(hard=None):
    return {
        "apiVersion": "v1",
        "kind": "ResourceQuota",
        "metadata": {"name": "team-quota", "namespace": "prod"},
        "spec": {
            "hard": hard
            if hard is not None
            else {"limits.cpu": "20", "requests.memory": "64Gi", "pods": "50"}
        },
    }


class TestResourceQuota(unittest.TestCase):
    def test_hard_entry_removed_flagged(self):
        after = resource_quota({"limits.cpu": "20", "requests.memory": "64Gi"})
        _, _, found = rules([resource_quota()], [after])
        self.assertIn("resourcequota-hard-removed", found)

    def test_hard_limit_blowup_flagged(self):
        after = resource_quota(
            {"limits.cpu": "200", "requests.memory": "64Gi", "pods": "50"}
        )
        _, _, found = rules([resource_quota()], [after])
        self.assertIn("resourcequota-hard-blowup", found)

    def test_memory_quantity_blowup_flagged(self):
        after = resource_quota(
            {"limits.cpu": "20", "requests.memory": "512Gi", "pods": "50"}
        )
        _, _, found = rules([resource_quota()], [after])
        self.assertIn("resourcequota-hard-blowup", found)

    def test_count_blowup_flagged(self):
        after = resource_quota(
            {"limits.cpu": "20", "requests.memory": "64Gi", "pods": "250"}
        )
        _, _, found = rules([resource_quota()], [after])
        self.assertIn("resourcequota-hard-blowup", found)

    def test_small_raise_clean(self):
        after = resource_quota(
            {"limits.cpu": "24", "requests.memory": "80Gi", "pods": "60"}
        )
        _, _, found = rules([resource_quota()], [after])
        self.assertEqual(found, set())

    def test_unchanged_quota_clean(self):
        _, _, found = rules([resource_quota()], [resource_quota()])
        self.assertEqual(found, set())

    def test_hard_cpu_cut_flagged(self):
        after = resource_quota(
            {"limits.cpu": "2", "requests.memory": "64Gi", "pods": "50"}
        )
        findings, _, found = rules([resource_quota()], [after])
        self.assertEqual(found, {"resourcequota-hard-cut"})
        evidence = " ".join(str(f) for f in findings.items)
        self.assertIn("team-quota", evidence)
        self.assertIn("spec.hard.limits.cpu: 20 -> 2", evidence)

    def test_memory_quantity_cut_flagged(self):
        after = resource_quota(
            {"limits.cpu": "20", "requests.memory": "8Gi", "pods": "50"}
        )
        _, _, found = rules([resource_quota()], [after])
        self.assertEqual(found, {"resourcequota-hard-cut"})

    def test_count_cut_flagged(self):
        after = resource_quota(
            {"limits.cpu": "20", "requests.memory": "64Gi", "pods": "10"}
        )
        _, _, found = rules([resource_quota()], [after])
        self.assertEqual(found, {"resourcequota-hard-cut"})

    def test_cut_to_zero_flagged(self):
        after = resource_quota(
            {"limits.cpu": "20", "requests.memory": "64Gi", "pods": "0"}
        )
        findings, _, found = rules([resource_quota()], [after])
        self.assertEqual(found, {"resourcequota-hard-cut"})
        self.assertIn("cut to zero", " ".join(str(f) for f in findings.items))

    def test_cpu_unit_change_cut_flagged(self):
        # 20 cores -> 4000m is 4 cores: a 5x cut hidden by the unit.
        after = resource_quota(
            {"limits.cpu": "4000m", "requests.memory": "64Gi", "pods": "50"}
        )
        _, _, found = rules([resource_quota()], [after])
        self.assertEqual(found, {"resourcequota-hard-cut"})

    def test_small_cut_clean(self):
        after = resource_quota(
            {"limits.cpu": "10", "requests.memory": "32Gi", "pods": "20"}
        )
        _, _, found = rules([resource_quota()], [after])
        self.assertEqual(found, set())

    def test_same_value_new_unit_clean(self):
        after = resource_quota(
            {"limits.cpu": "20000m", "requests.memory": "65536Mi", "pods": 50}
        )
        _, _, found = rules([resource_quota()], [after])
        self.assertEqual(found, set())

    def test_new_quota_clean(self):
        _, _, found = rules([], [resource_quota({"pods": "1"})])
        self.assertNotIn("resourcequota-hard-cut", found)

    def test_unchanged_quota_label_change_clean(self):
        after = resource_quota()
        after["metadata"]["labels"] = {"team": "payments"}
        _, _, found = rules([resource_quota()], [after])
        self.assertEqual(found, set())

    def _scoped(self, selector):
        q = resource_quota()
        if selector is not None:
            q["spec"]["scopeSelector"] = selector
        return q

    def test_scope_selector_removed_flagged(self):
        sel = {
            "matchExpressions": [
                {
                    "scopeName": "PriorityClass",
                    "operator": "In",
                    "values": ["high"],
                }
            ]
        }
        _, _, found = rules([self._scoped(sel)], [self._scoped(None)])
        self.assertEqual(found, {"resourcequota-scope-widened"})

    def test_scope_selector_emptied_flagged(self):
        sel = {"matchLabels": {"team": "payments"}}
        _, _, found = rules([self._scoped(sel)], [self._scoped({})])
        self.assertEqual(found, {"resourcequota-scope-widened"})

    def test_scope_selector_added_flagged(self):
        sel = {"matchLabels": {"team": "payments"}}
        for before_sel in (None, {}):
            F, _, found = rules([self._scoped(before_sel)], [self._scoped(sel)])
            self.assertEqual(found, {"resourcequota-scope-added"})
            item = next(i for i in F.items if i["rule"] == "resourcequota-scope-added")
            self.assertEqual(item["severity"], "medium")
            self.assertIn("ResourceQuota/prod/team-quota", item["evidence"])
            self.assertIn("payments", item["evidence"])

    def test_scope_selector_unchanged_clean(self):
        sel = {"matchLabels": {"team": "payments"}}
        after = self._scoped(sel)
        after["metadata"]["labels"] = {"team": "payments"}
        _, _, unchanged = rules([self._scoped(sel)], [after])
        self.assertEqual(unchanged, set())
        _, _, new = rules([], [self._scoped(sel)])
        self.assertNotIn("resourcequota-scope-changed", new)
        self.assertNotIn("resourcequota-scope-added", new)

    def test_scope_selector_changed_flagged(self):
        before_sel = {"matchLabels": {"team": "payments"}}
        after_sel = {"matchLabels": {"team": "checkout"}}
        F, _, found = rules([self._scoped(before_sel)], [self._scoped(after_sel)])
        self.assertEqual(found, {"resourcequota-scope-changed"})
        item = next(i for i in F.items if i["rule"] == "resourcequota-scope-changed")
        self.assertEqual(item["severity"], "medium")
        self.assertIn("ResourceQuota/prod/team-quota", item["evidence"])
        self.assertIn("payments", item["evidence"])
        self.assertIn("checkout", item["evidence"])

    def test_scope_selector_match_expressions_changed_flagged(self):
        before_sel = {
            "matchExpressions": [
                {"scopeName": "PriorityClass", "operator": "In", "values": ["high"]}
            ]
        }
        after_sel = {
            "matchExpressions": [
                {"scopeName": "PriorityClass", "operator": "In", "values": ["low"]}
            ]
        }
        _, _, found = rules([self._scoped(before_sel)], [self._scoped(after_sel)])
        self.assertEqual(found, {"resourcequota-scope-changed"})

    def _with_scopes(self, scopes):
        q = resource_quota()
        if scopes is not None:
            q["spec"]["scopes"] = scopes
        return q

    def test_scopes_removed_emptied_or_entry_dropped_flagged(self):
        for after_scopes in (None, [], ["NotTerminating"]):
            _, _, found = rules(
                [self._with_scopes(["BestEffort", "NotTerminating"])],
                [self._with_scopes(after_scopes)],
            )
            self.assertEqual(found, {"resourcequota-scopes-widened"})

    def test_scopes_newly_added_flagged(self):
        for before_scopes in (None, []):
            F, _, found = rules(
                [self._with_scopes(before_scopes)],
                [self._with_scopes(["NotTerminating"])],
            )
            self.assertEqual(found, {"resourcequota-scopes-added"})
            item = next(i for i in F.items if i["rule"] == "resourcequota-scopes-added")
            self.assertEqual(item["severity"], "medium")
            self.assertIn("ResourceQuota/prod/team-quota", item["evidence"])
            self.assertIn("spec.scopes: unset -> NotTerminating", item["evidence"])

    def test_scopes_entry_added_flagged(self):
        F, _, found = rules(
            [self._with_scopes(["BestEffort"])],
            [self._with_scopes(["BestEffort", "NotTerminating"])],
        )
        self.assertEqual(found, {"resourcequota-scopes-narrowed"})
        item = next(i for i in F.items if i["rule"] == "resourcequota-scopes-narrowed")
        self.assertEqual(item["severity"], "medium")
        self.assertIn("ResourceQuota/prod/team-quota", item["evidence"])
        self.assertIn("added NotTerminating", item["evidence"])

    def test_scopes_unchanged_or_reordered_clean(self):
        after = self._with_scopes(["BestEffort"])
        after["metadata"]["labels"] = {"team": "payments"}
        _, _, unchanged = rules([self._with_scopes(["BestEffort"])], [after])
        self.assertEqual(unchanged, set())
        _, _, reordered = rules(
            [self._with_scopes(["BestEffort", "NotTerminating"])],
            [self._with_scopes(["NotTerminating", "BestEffort"])],
        )
        self.assertEqual(reordered, set())
        _, _, new = rules([], [self._with_scopes(["BestEffort"])])
        self.assertNotIn("resourcequota-scopes-widened", new)
        self.assertNotIn("resourcequota-scopes-added", new)
        self.assertNotIn("resourcequota-scopes-narrowed", new)

    def test_hard_bound_added_flagged(self):
        before = resource_quota({"pods": "50"})
        after = resource_quota({"pods": "50", "limits.cpu": "4"})
        F, _, found = rules([before], [after])
        self.assertEqual(found, {"resourcequota-hard-added"})
        item = next(i for i in F.items if i["rule"] == "resourcequota-hard-added")
        self.assertEqual(item["severity"], "medium")
        self.assertIn("ResourceQuota/prod/team-quota", item["evidence"])
        self.assertIn("spec.hard.limits.cpu: unset -> 4 (new bound)", item["evidence"])

    def test_hard_bound_added_safe_controls_clean(self):
        before = resource_quota({"pods": "50", "limits.cpu": "8"})
        # Raising/cutting/removing existing bounds do not double-report resourcequota-hard-added.
        _, _, raised = rules(
            [before], [resource_quota({"pods": "50", "limits.cpu": "32"})]
        )
        self.assertEqual(raised, {"resourcequota-hard-blowup"})
        _, _, cut = rules([before], [resource_quota({"pods": "50", "limits.cpu": "2"})])
        self.assertEqual(cut, {"resourcequota-hard-cut"})
        _, _, removed = rules([before], [resource_quota({"pods": "50"})])
        self.assertEqual(removed, {"resourcequota-hard-removed"})
        # Newly added ResourceQuota stays clean.
        _, _, new = rules([], [resource_quota({"pods": "50", "limits.cpu": "4"})])
        self.assertNotIn("resourcequota-hard-added", new)
        # Unchanged quota with label change stays clean.
        labeled = resource_quota({"pods": "50", "limits.cpu": "8"})
        labeled["metadata"]["labels"] = {"team": "payments"}
        _, _, unchanged = rules([before], [labeled])
        self.assertEqual(unchanged, set())


class TestHostNamespaces(unittest.TestCase):
    def _with_pod_field(self, field, value):
        d = deployment()
        d["spec"]["template"]["spec"][field] = value
        return d

    def test_host_pid_ipc_and_share_process_namespace_flagged_on_flip(self):
        for field, expected_rule, expected_sev in (
            ("hostPID", "host-pid-enabled", "high"),
            ("hostIPC", "host-ipc-enabled", "high"),
            ("shareProcessNamespace", "share-process-namespace-enabled", "medium"),
        ):
            with self.subTest(field=field):
                F, _, found = rules([deployment()], [self._with_pod_field(field, True)])
                self.assertIn(expected_rule, found)
                matched = [item for item in F.items if item["rule"] == expected_rule]
                self.assertEqual(matched[0]["severity"], expected_sev)

    def test_already_true_or_disabled_stays_clean(self):
        for field in ("hostPID", "hostIPC", "shareProcessNamespace"):
            with self.subTest(field=field):
                already = self._with_pod_field(field, True)
                disabled = self._with_pod_field(field, False)
                _, _, stay_true = rules([already], [already])
                _, _, turn_off = rules([already], [disabled])
                self.assertEqual(stay_true, set())
                self.assertEqual(turn_off, set())

    def test_unchanged_and_pinned_image_bump_stay_clean(self):
        _, _, unchanged = rules([deployment()], [deployment()])
        self.assertEqual(unchanged, set())
        bumped = deployment()
        container(bumped)["image"] = "registry.example.com/web:1.0.1"
        _, _, bump_rules = rules([deployment()], [bumped])
        self.assertEqual(bump_rules, {"image-change"})


def limit_range(entries=None):
    return {
        "apiVersion": "v1",
        "kind": "LimitRange",
        "metadata": {"name": "team-limits", "namespace": "prod"},
        "spec": {
            "limits": entries
            if entries is not None
            else [
                {
                    "type": "Container",
                    "default": {"cpu": "500m", "memory": "512Mi"},
                    "defaultRequest": {"cpu": "100m", "memory": "128Mi"},
                    "max": {"cpu": "2", "memory": "4Gi"},
                },
                {"type": "Pod", "max": {"cpu": "4"}},
            ]
        },
    }


class TestLimitRange(unittest.TestCase):
    def _with_min(self, container_min=None, pod_min=None):
        entries = limit_range()["spec"]["limits"]
        if container_min is not None:
            entries[0]["min"] = container_min
        if pod_min is not None:
            entries[1]["min"] = pod_min
        return limit_range(entries)

    def test_min_raised_4x_flagged(self):
        F, _, found = rules(
            [self._with_min({"cpu": "100m"})], [self._with_min({"cpu": "500m"})]
        )
        self.assertEqual(found, {"limitrange-min-raised"})
        evidence = " ".join(
            str(i) for i in F.items if i["rule"] == "limitrange-min-raised"
        )
        self.assertIn("LimitRange/prod/team-limits", evidence)
        self.assertIn("[type=Container].min.cpu: 100m -> 500m (5.0x)", evidence)

    def test_min_memory_quantity_raised_flagged(self):
        _, _, found = rules(
            [self._with_min({"memory": "64Mi"})], [self._with_min({"memory": "1Gi"})]
        )
        self.assertEqual(found, {"limitrange-min-raised"})

    def test_min_newly_added_flagged(self):
        F, _, found = rules([limit_range()], [self._with_min(pod_min={"cpu": "1"})])
        self.assertEqual(found, {"limitrange-min-raised"})
        evidence = " ".join(str(i) for i in F.items)
        self.assertIn("[type=Pod].min.cpu: unset -> 1 (new floor)", evidence)

    def test_min_small_raise_or_lowered_clean(self):
        before = self._with_min({"cpu": "100m", "memory": "64Mi"})
        for after in (
            self._with_min({"cpu": "200m", "memory": "64Mi"}),
            self._with_min({"cpu": "50m", "memory": "64Mi"}),
        ):
            _, _, found = rules([before], [after])
            self.assertEqual(found, set())

    def test_min_cut_4x_flagged(self):
        F, _, found = rules(
            [self._with_min({"cpu": "400m", "memory": "512Mi"})],
            [self._with_min({"cpu": "50m", "memory": "512Mi"})],
        )
        self.assertEqual(found, {"limitrange-min-cut"})
        item = next(i for i in F.items if i["rule"] == "limitrange-min-cut")
        self.assertEqual(item["severity"], "medium")
        self.assertIn(
            "[type=Container].min.cpu: 400m -> 50m (8.0x lower)", item["evidence"]
        )

    def test_min_removed_flagged(self):
        before = self._with_min({"cpu": "100m", "memory": "64Mi"})
        for after in (self._with_min({"cpu": "100m"}), limit_range()):
            F, _, found = rules([before], [after])
            self.assertEqual(found, {"limitrange-min-removed"})
            item = next(i for i in F.items if i["rule"] == "limitrange-min-removed")
            self.assertEqual(item["severity"], "medium")
            self.assertIn("LimitRange/prod/team-limits", item["evidence"])
            evidence = " ".join(
                i["evidence"] for i in F.items if i["rule"] == "limitrange-min-removed"
            )
            self.assertIn("[type=Container].min.memory: 64Mi -> removed", evidence)

    def test_unchanged_with_label_change_clean(self):
        after = self._with_min({"cpu": "100m"})
        after["metadata"]["labels"] = {"team": "payments"}
        _, _, found = rules([self._with_min({"cpu": "100m"})], [after])
        self.assertEqual(found, set())

    def test_new_limitrange_with_min_clean(self):
        _, _, found = rules([], [self._with_min({"cpu": "1"})])
        self.assertNotIn("limitrange-min-raised", found)

    def test_entry_removed_flagged_high(self):
        after = limit_range([{"type": "Pod", "max": {"cpu": "4"}}])
        F, _, found = rules([limit_range()], [after])
        self.assertIn("limitrange-entry-removed", found)
        matched = [i for i in F.items if i["rule"] == "limitrange-entry-removed"]
        self.assertEqual(matched[0]["severity"], "high")

    def test_entry_added_flagged_medium(self):
        entries = limit_range()["spec"]["limits"] + [
            {"type": "PersistentVolumeClaim", "max": {"storage": "10Gi"}}
        ]
        F, _, found = rules([limit_range()], [limit_range(entries)])
        self.assertEqual(found, {"limitrange-entry-added"})
        item = next(i for i in F.items if i["rule"] == "limitrange-entry-added")
        self.assertEqual(item["severity"], "medium")
        self.assertIn("LimitRange/prod/team-limits", item["evidence"])
        self.assertIn("entry type=PersistentVolumeClaim added", item["evidence"])

    def test_entry_added_safe_controls_clean(self):
        # Entry removed: only the removed rule, no double-report.
        after = limit_range([{"type": "Pod", "max": {"cpu": "4"}}])
        _, _, found = rules([limit_range()], [after])
        self.assertNotIn("limitrange-entry-added", found)
        # Existing entry tuned, wholly new LimitRange, label-only change.
        entries = limit_range()["spec"]["limits"]
        entries[0]["max"] = {"cpu": "3", "memory": "6Gi"}
        _, _, tuned = rules([limit_range()], [limit_range(entries)])
        self.assertEqual(tuned, set())
        _, _, new = rules([], [limit_range()])
        self.assertNotIn("limitrange-entry-added", new)
        labelled = limit_range()
        labelled["metadata"]["labels"] = {"team": "payments"}
        _, _, label_only = rules([limit_range()], [labelled])
        self.assertEqual(label_only, set())

    def test_max_removed_and_blowup_flagged(self):
        entries = limit_range()["spec"]["limits"]
        entries[0]["max"] = {"cpu": "16"}  # 8x raise, memory ceiling gone
        _, _, found = rules([limit_range()], [limit_range(entries)])
        self.assertIn("limitrange-max-blowup", found)
        self.assertIn("limitrange-max-removed", found)

    def test_default_and_default_request_removed_flagged(self):
        entries = limit_range()["spec"]["limits"]
        del entries[0]["default"]
        entries[0]["defaultRequest"] = {"cpu": "100m"}
        _, _, found = rules([limit_range()], [limit_range(entries)])
        self.assertIn("limitrange-default-removed", found)

    def test_small_raise_and_unchanged_clean(self):
        entries = limit_range()["spec"]["limits"]
        entries[0]["max"] = {"cpu": "3", "memory": "6Gi"}
        _, _, found = rules([limit_range()], [limit_range(entries)])
        self.assertEqual(found, set())
        _, _, unchanged = rules([limit_range()], [limit_range()])
        self.assertEqual(unchanged, set())

    def _with_ratio(self, ratio):
        entries = limit_range()["spec"]["limits"]
        if ratio is not None:
            entries[0]["maxLimitRequestRatio"] = ratio
        return limit_range(entries)

    def test_ratio_raised_4x_flagged(self):
        _, _, found = rules(
            [self._with_ratio({"cpu": 4})], [self._with_ratio({"cpu": 100})]
        )
        self.assertEqual(found, {"limitrange-ratio-raised"})

    def test_ratio_removed_flagged(self):
        _, _, found = rules([self._with_ratio({"cpu": 4})], [self._with_ratio(None)])
        self.assertEqual(found, {"limitrange-ratio-raised"})

    def test_ratio_small_raise_and_lowering_clean(self):
        _, _, small = rules(
            [self._with_ratio({"cpu": 4})], [self._with_ratio({"cpu": 6})]
        )
        self.assertEqual(small, set())
        _, _, lowered = rules(
            [self._with_ratio({"cpu": 8})], [self._with_ratio({"cpu": 4})]
        )
        self.assertEqual(lowered, set())

    def _with_defaults(self, default=None, default_request=None):
        entries = limit_range()["spec"]["limits"]
        if default is not None:
            entries[0]["default"] = default
        if default_request is not None:
            entries[0]["defaultRequest"] = default_request
        return limit_range(entries)

    def test_default_raised_4x_flagged(self):
        F, _, found = rules(
            [limit_range()],
            [self._with_defaults(default={"cpu": "4", "memory": "512Mi"})],
        )
        self.assertEqual(found, {"limitrange-default-raised"})
        evidence = " ".join(str(i) for i in F.items)
        self.assertIn("[type=Container].default.cpu: 500m -> 4 (8.0x)", evidence)

    def test_default_request_raised_4x_flagged(self):
        _, _, found = rules(
            [limit_range()],
            [self._with_defaults(default_request={"cpu": "1", "memory": "128Mi"})],
        )
        self.assertEqual(found, {"limitrange-default-raised"})

    def test_default_small_raise_and_lowering_clean(self):
        _, _, small = rules(
            [limit_range()],
            [self._with_defaults(default={"cpu": "1", "memory": "512Mi"})],
        )
        self.assertEqual(small, set())
        _, _, lowered = rules(
            [limit_range()],
            [self._with_defaults(default={"cpu": "250m", "memory": "512Mi"})],
        )
        self.assertEqual(lowered, set())
        _, _, new = rules([], [limit_range()])
        self.assertNotIn("limitrange-default-raised", new)

    def _with_max(self, container_max=None, pod_max=None):
        entries = limit_range()["spec"]["limits"]
        if container_max is not None:
            entries[0]["max"] = container_max
        if pod_max is not None:
            entries[1]["max"] = pod_max
        return limit_range(entries)

    def test_max_cut_4x_flagged(self):
        F, _, found = rules(
            [self._with_max({"cpu": "8", "memory": "4Gi"})],
            [self._with_max({"cpu": "1", "memory": "4Gi"})],
        )
        self.assertEqual(found, {"limitrange-max-cut"})
        item = next(i for i in F.items if i["rule"] == "limitrange-max-cut")
        self.assertEqual(item["severity"], "medium")
        self.assertIn("LimitRange/prod/team-limits", item["evidence"])
        self.assertIn("[type=Container].max.cpu: 8 -> 1 (8.0x lower)", item["evidence"])
        # Exact 4x boundary (4Gi -> 1Gi) also fires.
        _, _, exact_4x = rules(
            [self._with_max({"cpu": "8", "memory": "4Gi"})],
            [self._with_max({"cpu": "8", "memory": "1Gi"})],
        )
        self.assertEqual(exact_4x, {"limitrange-max-cut"})

    def test_max_cut_safe_controls_clean(self):
        before = self._with_max({"cpu": "8", "memory": "4Gi"})
        # Small cut (8 -> 4) stays clean.
        _, _, small_cut = rules(
            [before], [self._with_max({"cpu": "4", "memory": "4Gi"})]
        )
        self.assertEqual(small_cut, set())
        # Raising max (8 -> 12) stays clean.
        _, _, small_raise = rules(
            [before], [self._with_max({"cpu": "12", "memory": "4Gi"})]
        )
        self.assertEqual(small_raise, set())
        # Removing max only fires limitrange-max-removed, no double-report.
        _, _, removed = rules([before], [self._with_max({"memory": "4Gi"})])
        self.assertEqual(removed, {"limitrange-max-removed"})
        # Unchanged LimitRange with label change stays clean.
        labeled = self._with_max({"cpu": "8", "memory": "4Gi"})
        labeled["metadata"]["labels"] = {"team": "payments"}
        _, _, unchanged = rules([before], [labeled])
        self.assertEqual(unchanged, set())
        # Newly added LimitRange stays clean.
        _, _, new = rules([], [self._with_max({"cpu": "1", "memory": "1Gi"})])
        self.assertNotIn("limitrange-max-cut", new)

    def test_max_added_flagged(self):
        before_entries = [
            {"type": "Container", "default": {"cpu": "500m"}},
            {"type": "Pod", "max": {"cpu": "4"}},
        ]
        after_entries = [
            {"type": "Container", "default": {"cpu": "500m"}, "max": {"cpu": "1"}},
            {"type": "Pod", "max": {"cpu": "4", "memory": "8Gi"}},
        ]
        F, _, found = rules([limit_range(before_entries)], [limit_range(after_entries)])
        self.assertEqual(found, {"limitrange-max-added"})
        items = [i for i in F.items if i["rule"] == "limitrange-max-added"]
        self.assertEqual(len(items), 2)
        self.assertTrue(all(i["severity"] == "medium" for i in items))
        evidence = " ".join(i["evidence"] for i in items)
        self.assertIn("LimitRange/prod/team-limits", evidence)
        self.assertIn("[type=Container].max.cpu: unset -> 1 (new ceiling)", evidence)
        self.assertIn("[type=Pod].max.memory: unset -> 8Gi (new ceiling)", evidence)

    def test_max_added_safe_controls_clean(self):
        before = self._with_max({"cpu": "4", "memory": "4Gi"})
        # Raising/cutting/removing existing max does not double-report limitrange-max-added.
        _, _, raised = rules([before], [self._with_max({"cpu": "16", "memory": "4Gi"})])
        self.assertEqual(raised, {"limitrange-max-blowup"})
        _, _, cut = rules([before], [self._with_max({"cpu": "1", "memory": "4Gi"})])
        self.assertEqual(cut, {"limitrange-max-cut"})
        _, _, removed = rules([before], [self._with_max({"memory": "4Gi"})])
        self.assertEqual(removed, {"limitrange-max-removed"})
        # Wholly new entry type: only limitrange-entry-added (#201).
        with_pvc = limit_range(
            limit_range()["spec"]["limits"]
            + [{"type": "PersistentVolumeClaim", "max": {"storage": "10Gi"}}]
        )
        _, _, new_entry = rules([limit_range()], [with_pvc])
        self.assertEqual(new_entry, {"limitrange-entry-added"})
        # Wholly new LimitRange stays clean.
        _, _, new_lr = rules([], [limit_range()])
        self.assertNotIn("limitrange-max-added", new_lr)
        # Unchanged LimitRange with label change stays clean.
        labeled = self._with_max({"cpu": "4", "memory": "4Gi"})
        labeled["metadata"]["labels"] = {"team": "payments"}
        _, _, unchanged = rules([before], [labeled])
        self.assertEqual(unchanged, set())

    def test_ratio_cut_4x_flagged(self):
        F, _, found = rules(
            [self._with_ratio({"cpu": 16})], [self._with_ratio({"cpu": 2})]
        )
        self.assertEqual(found, {"limitrange-ratio-cut"})
        item = next(i for i in F.items if i["rule"] == "limitrange-ratio-cut")
        self.assertEqual(item["severity"], "medium")
        self.assertIn("LimitRange/prod/team-limits", item["evidence"])
        self.assertIn(
            "[type=Container].maxLimitRequestRatio.cpu: 16 -> 2 (8.0x lower)",
            item["evidence"],
        )
        # Exact 4x boundary also fires, as does a cut to zero.
        _, _, exact_4x = rules(
            [self._with_ratio({"cpu": 16})], [self._with_ratio({"cpu": 4})]
        )
        self.assertEqual(exact_4x, {"limitrange-ratio-cut"})
        _, _, zero = rules(
            [self._with_ratio({"cpu": 16})], [self._with_ratio({"cpu": 0})]
        )
        self.assertEqual(zero, {"limitrange-ratio-cut"})

    def test_ratio_cut_safe_controls_clean(self):
        before = self._with_ratio({"cpu": 16})
        # Small cut (16 -> 8) stays clean.
        _, _, small_cut = rules([before], [self._with_ratio({"cpu": 8})])
        self.assertEqual(small_cut, set())
        # Raising the ratio only fires limitrange-ratio-raised.
        _, _, raised = rules([before], [self._with_ratio({"cpu": 64})])
        self.assertEqual(raised, {"limitrange-ratio-raised"})
        # Removing the ratio only fires limitrange-ratio-raised.
        _, _, removed = rules([before], [self._with_ratio(None)])
        self.assertEqual(removed, {"limitrange-ratio-raised"})
        # Wholly new entry type: only limitrange-entry-added (#201).
        with_pvc = limit_range(
            limit_range()["spec"]["limits"]
            + [{"type": "PersistentVolumeClaim", "max": {"storage": "10Gi"}}]
        )
        _, _, new_entry = rules([limit_range()], [with_pvc])
        self.assertEqual(new_entry, {"limitrange-entry-added"})
        # Wholly new LimitRange stays clean.
        _, _, new_lr = rules([], [self._with_ratio({"cpu": 2})])
        self.assertNotIn("limitrange-ratio-cut", new_lr)
        # Unchanged LimitRange with label change stays clean.
        labeled = self._with_ratio({"cpu": 16})
        labeled["metadata"]["labels"] = {"team": "payments"}
        _, _, unchanged = rules([before], [labeled])
        self.assertEqual(unchanged, set())

    def test_ratio_added_flagged(self):
        before_entries = [
            {"type": "Container", "max": {"cpu": "2", "memory": "2Gi"}},
            {"type": "Pod", "max": {"cpu": "4"}},
        ]
        after_entries = [
            {
                "type": "Container",
                "max": {"cpu": "2", "memory": "2Gi"},
                "maxLimitRequestRatio": {"cpu": "2"},
            },
            {"type": "Pod", "max": {"cpu": "4"}},
        ]
        F, _, found = rules([limit_range(before_entries)], [limit_range(after_entries)])
        self.assertEqual(found, {"limitrange-ratio-added"})
        item = next(i for i in F.items if i["rule"] == "limitrange-ratio-added")
        self.assertEqual(item["severity"], "medium")
        self.assertIn("LimitRange/prod/team-limits", item["evidence"])
        self.assertIn(
            "[type=Container].maxLimitRequestRatio.cpu: unset -> 2 (new ratio)",
            item["evidence"],
        )

    def test_ratio_added_safe_controls_clean(self):
        before = self._with_ratio({"cpu": 8})
        # Raising/lowering/removing existing ratios do not double-report limitrange-ratio-added.
        _, _, raised = rules([before], [self._with_ratio({"cpu": 32})])
        self.assertEqual(raised, {"limitrange-ratio-raised"})
        _, _, small_lower = rules([before], [self._with_ratio({"cpu": 4})])
        self.assertEqual(small_lower, set())
        _, _, removed = rules([before], [self._with_ratio(None)])
        self.assertEqual(removed, {"limitrange-ratio-raised"})
        # Wholly new entry type: only limitrange-entry-added (#201).
        with_pvc = limit_range(
            limit_range()["spec"]["limits"]
            + [
                {
                    "type": "PersistentVolumeClaim",
                    "max": {"storage": "10Gi"},
                    "maxLimitRequestRatio": {"storage": "2"},
                }
            ]
        )
        _, _, new_entry = rules([limit_range()], [with_pvc])
        self.assertEqual(new_entry, {"limitrange-entry-added"})
        # Wholly new LimitRange stays clean.
        _, _, new_lr = rules([], [self._with_ratio({"cpu": 2})])
        self.assertNotIn("limitrange-ratio-added", new_lr)
        # Unchanged LimitRange with label change stays clean.
        labeled = self._with_ratio({"cpu": 8})
        labeled["metadata"]["labels"] = {"team": "payments"}
        _, _, unchanged = rules([before], [labeled])
        self.assertEqual(unchanged, set())

    def test_default_cut_4x_flagged(self):
        F, _, found = rules(
            [limit_range()],
            [self._with_defaults(default={"cpu": "100m", "memory": "512Mi"})],
        )
        self.assertEqual(found, {"limitrange-default-cut"})
        item = next(i for i in F.items if i["rule"] == "limitrange-default-cut")
        self.assertEqual(item["severity"], "medium")
        self.assertIn("LimitRange/prod/team-limits", item["evidence"])
        self.assertIn(
            "[type=Container].default.cpu: 500m -> 100m (5.0x lower)",
            item["evidence"],
        )
        # defaultRequest cuts fire too, including the exact 4x boundary.
        _, _, req = rules(
            [limit_range()],
            [self._with_defaults(default_request={"cpu": "25m", "memory": "128Mi"})],
        )
        self.assertEqual(req, {"limitrange-default-cut"})
        # A cut to zero fires.
        _, _, zero = rules(
            [limit_range()],
            [self._with_defaults(default={"cpu": "0", "memory": "512Mi"})],
        )
        self.assertEqual(zero, {"limitrange-default-cut"})

    def test_default_cut_safe_controls_clean(self):
        # Small cut (500m -> 250m) stays clean.
        _, _, small_cut = rules(
            [limit_range()],
            [self._with_defaults(default={"cpu": "250m", "memory": "512Mi"})],
        )
        self.assertEqual(small_cut, set())
        # Raising the default only fires limitrange-default-raised.
        _, _, raised = rules(
            [limit_range()],
            [self._with_defaults(default={"cpu": "4", "memory": "512Mi"})],
        )
        self.assertEqual(raised, {"limitrange-default-raised"})
        # Removing the default only fires limitrange-default-removed.
        entries = limit_range()["spec"]["limits"]
        del entries[0]["default"]
        _, _, removed = rules([limit_range()], [limit_range(entries)])
        self.assertEqual(removed, {"limitrange-default-removed"})
        # Wholly new entry type: only limitrange-entry-added (#201).
        with_pvc = limit_range(
            limit_range()["spec"]["limits"]
            + [{"type": "PersistentVolumeClaim", "max": {"storage": "10Gi"}}]
        )
        _, _, new_entry = rules([limit_range()], [with_pvc])
        self.assertEqual(new_entry, {"limitrange-entry-added"})
        # Wholly new LimitRange stays clean.
        _, _, new_lr = rules([], [limit_range()])
        self.assertNotIn("limitrange-default-cut", new_lr)
        # Unchanged LimitRange with label change stays clean.
        labeled = limit_range()
        labeled["metadata"]["labels"] = {"team": "payments"}
        _, _, unchanged = rules([limit_range()], [labeled])
        self.assertEqual(unchanged, set())

    def test_default_added_flagged(self):
        before_entries = [
            {"type": "Container", "max": {"cpu": "2", "memory": "2Gi"}},
            {"type": "Pod", "max": {"cpu": "4"}},
        ]
        after_entries = [
            {
                "type": "Container",
                "max": {"cpu": "2", "memory": "2Gi"},
                "default": {"cpu": "2"},
                "defaultRequest": {"cpu": "1"},
            },
            {"type": "Pod", "max": {"cpu": "4"}},
        ]
        F, _, found = rules([limit_range(before_entries)], [limit_range(after_entries)])
        self.assertEqual(found, {"limitrange-default-added"})
        items = [i for i in F.items if i["rule"] == "limitrange-default-added"]
        self.assertEqual(len(items), 2)
        self.assertTrue(all(i["severity"] == "medium" for i in items))
        evidence = " ".join(i["evidence"] for i in items)
        self.assertIn("LimitRange/prod/team-limits", evidence)
        self.assertIn(
            "[type=Container].default.cpu: unset -> 2 (new default)", evidence
        )
        self.assertIn(
            "[type=Container].defaultRequest.cpu: unset -> 1 (new default)", evidence
        )

    def test_default_added_safe_controls_clean(self):
        # Raising/cutting/removing existing defaults does not double-report limitrange-default-added.
        _, _, raised = rules(
            [limit_range()],
            [self._with_defaults(default={"cpu": "4", "memory": "512Mi"})],
        )
        self.assertEqual(raised, {"limitrange-default-raised"})
        _, _, small_lower = rules(
            [limit_range()],
            [self._with_defaults(default={"cpu": "250m", "memory": "512Mi"})],
        )
        self.assertEqual(small_lower, set())
        entries = limit_range()["spec"]["limits"]
        del entries[0]["default"]
        _, _, removed = rules([limit_range()], [limit_range(entries)])
        self.assertEqual(removed, {"limitrange-default-removed"})
        # Wholly new entry type: only limitrange-entry-added (#201).
        with_pvc = limit_range(
            limit_range()["spec"]["limits"]
            + [{"type": "PersistentVolumeClaim", "default": {"storage": "1Gi"}}]
        )
        _, _, new_entry = rules([limit_range()], [with_pvc])
        self.assertEqual(new_entry, {"limitrange-entry-added"})
        # Wholly new LimitRange stays clean.
        _, _, new_lr = rules([], [limit_range()])
        self.assertNotIn("limitrange-default-added", new_lr)
        # Unchanged LimitRange with label change stays clean.
        labeled = limit_range()
        labeled["metadata"]["labels"] = {"team": "payments"}
        _, _, unchanged = rules([limit_range()], [labeled])
        self.assertEqual(unchanged, set())


class TestPodSpecFields(unittest.TestCase):
    def _with(self, fields):
        d = deployment()
        d["spec"]["template"]["spec"].update(fields)
        return d

    def test_dns_policy_away_from_cluster_first_flagged(self):
        for after_value in ("Default", "None"):
            with self.subTest(after=after_value):
                _, _, found = rules(
                    [self._with({"dnsPolicy": "ClusterFirst"})],
                    [self._with({"dnsPolicy": after_value})],
                )
                self.assertIn("dns-policy-change", found)
        # Unset means ClusterFirst, so setting Default from unset fires too.
        _, _, found = rules([deployment()], [self._with({"dnsPolicy": "Default"})])
        self.assertIn("dns-policy-change", found)

    def test_dns_policy_noop_removal_clean(self):
        _, _, found = rules([self._with({"dnsPolicy": "ClusterFirst"})], [deployment()])
        self.assertEqual(found, set())

    def test_runtime_class_removed_or_changed_flagged(self):
        before = self._with({"runtimeClassName": "gvisor"})
        _, _, removed = rules([before], [deployment()])
        self.assertIn("runtime-class-change", removed)
        _, _, changed = rules([before], [self._with({"runtimeClassName": "runc"})])
        self.assertIn("runtime-class-change", changed)
        _, _, added = rules([deployment()], [before])
        self.assertEqual(added, set())

    def test_priority_class_removed_and_system_lowered_flagged(self):
        _, _, removed = rules(
            [self._with({"priorityClassName": "high-priority"})], [deployment()]
        )
        self.assertIn("priority-class-removed", removed)
        _, _, lowered = rules(
            [self._with({"priorityClassName": "system-cluster-critical"})],
            [self._with({"priorityClassName": "low-priority"})],
        )
        self.assertIn("priority-class-lowered", lowered)

    def test_unchanged_fields_clean(self):
        fields = {
            "dnsPolicy": "ClusterFirst",
            "runtimeClassName": "gvisor",
            "priorityClassName": "high-priority",
        }
        _, _, found = rules([self._with(fields)], [self._with(fields)])
        self.assertEqual(found, set())


class TestTopologySpreadAndShutdown(unittest.TestCase):
    def _with(self, fields, prestop=False):
        d = deployment()
        d["spec"]["template"]["spec"].update(fields)
        if prestop:
            container(d)["lifecycle"] = {
                "preStop": {"exec": {"command": ["/bin/sh", "-c", "sleep 10"]}}
            }
        return d

    def _spread(self, key="topology.kubernetes.io/zone", skew=1, when="DoNotSchedule"):
        return [{"maxSkew": skew, "topologyKey": key, "whenUnsatisfiable": when}]

    def test_topology_spread_entry_removed_flagged(self):
        before = self._with({"topologySpreadConstraints": self._spread()})
        _, _, found = rules([before], [deployment()])
        self.assertIn("topology-spread-removed", found)

    def test_topology_spread_schedule_anyway_flagged(self):
        before = self._with({"topologySpreadConstraints": self._spread()})
        for after_entry in (
            self._spread(when="ScheduleAnyway"),
            [{"maxSkew": 1, "topologyKey": "topology.kubernetes.io/zone"}],
        ):
            with self.subTest(after=after_entry):
                after = self._with({"topologySpreadConstraints": after_entry})
                _, _, found = rules([before], [after])
                self.assertIn("topology-spread-schedule-anyway", found)

    def test_topology_spread_max_skew_sharp_raise_flagged(self):
        before = self._with({"topologySpreadConstraints": self._spread(skew=1)})
        after = self._with({"topologySpreadConstraints": self._spread(skew=10)})
        _, _, found = rules([before], [after])
        self.assertIn("topology-spread-max-skew-raised", found)

    def test_termination_grace_period_sharp_cut_flagged(self):
        before = self._with({"terminationGracePeriodSeconds": 60})
        for after_value in (0, 5):
            with self.subTest(after=after_value):
                after = self._with({"terminationGracePeriodSeconds": after_value})
                _, _, found = rules([before], [after])
                self.assertIn("termination-grace-period-cut", found)
        # Unset means the 30s default, so setting 5 from unset fires too.
        _, _, found = rules(
            [deployment()], [self._with({"terminationGracePeriodSeconds": 5})]
        )
        self.assertIn("termination-grace-period-cut", found)

    def test_prestop_hook_removed_flagged(self):
        before = self._with({}, prestop=True)
        _, _, found = rules([before], [deployment()])
        self.assertIn("prestop-hook-removed", found)
        _, _, added = rules([deployment()], [before])
        self.assertEqual(added, set())

    def test_small_trims_and_unchanged_clean(self):
        fields = {
            "topologySpreadConstraints": self._spread(skew=1),
            "terminationGracePeriodSeconds": 60,
        }
        after_fields = {
            "topologySpreadConstraints": self._spread(skew=2),
            "terminationGracePeriodSeconds": 45,
        }
        _, _, found = rules(
            [self._with(fields, prestop=True)],
            [self._with(after_fields, prestop=True)],
        )
        self.assertEqual(found, set())
        _, _, unchanged = rules(
            [self._with(fields, prestop=True)], [self._with(fields, prestop=True)]
        )
        self.assertEqual(unchanged, set())


class TestPullPolicyAndDnsOverrides(unittest.TestCase):
    def _with(self, pod_fields=None, container_fields=None):
        d = deployment()
        if pod_fields:
            d["spec"]["template"]["spec"].update(pod_fields)
        if container_fields:
            container(d).update(container_fields)
        return d

    def test_pull_policy_weakening_flagged(self):
        for before, after in (
            ("Always", "IfNotPresent"),
            ("Always", "Never"),
            ("IfNotPresent", "Never"),
        ):
            with self.subTest(before=before, after=after):
                _, _, found = rules(
                    [self._with(container_fields={"imagePullPolicy": before})],
                    [self._with(container_fields={"imagePullPolicy": after})],
                )
                self.assertIn("image-pull-policy-weakened", found)
        # Removing an explicit Always on a pinned tag weakens to the
        # IfNotPresent default, so it fires too.
        _, _, found = rules(
            [self._with(container_fields={"imagePullPolicy": "Always"})],
            [deployment()],
        )
        self.assertIn("image-pull-policy-weakened", found)

    def test_pull_policy_strengthening_and_digest_clean(self):
        _, _, found = rules(
            [self._with(container_fields={"imagePullPolicy": "IfNotPresent"})],
            [self._with(container_fields={"imagePullPolicy": "Always"})],
        )
        self.assertEqual(found, set())
        # Digest-pinned: weakening to IfNotPresent is safe, the cached
        # image is byte-identical. Never still fires (cache-miss pods).
        digest = "registry.example.com/web@sha256:" + "a" * 64
        before = self._with(
            container_fields={"image": digest, "imagePullPolicy": "Always"}
        )
        after = self._with(
            container_fields={"image": digest, "imagePullPolicy": "IfNotPresent"}
        )
        _, _, found = rules([before], [after])
        self.assertEqual(found, set())
        never = self._with(
            container_fields={"image": digest, "imagePullPolicy": "Never"}
        )
        _, _, found = rules([before], [never])
        self.assertIn("image-pull-policy-weakened", found)

    def test_host_aliases_added_or_changed_flagged(self):
        alias = [{"ip": "10.0.0.9", "hostnames": ["payments.prod.svc"]}]
        _, _, found = rules([deployment()], [self._with({"hostAliases": alias})])
        self.assertIn("host-aliases-change", found)
        moved = [{"ip": "10.0.0.10", "hostnames": ["payments.prod.svc"]}]
        _, _, found = rules(
            [self._with({"hostAliases": alias})],
            [self._with({"hostAliases": moved})],
        )
        self.assertIn("host-aliases-change", found)
        # Removal restores normal resolution; unchanged stays clean.
        _, _, found = rules([self._with({"hostAliases": alias})], [deployment()])
        self.assertEqual(found, set())
        _, _, found = rules(
            [self._with({"hostAliases": alias})],
            [self._with({"hostAliases": alias})],
        )
        self.assertEqual(found, set())

    def test_dns_nameservers_change_flagged(self):
        before = self._with({"dnsConfig": {"nameservers": ["10.96.0.10"]}})
        after = self._with({"dnsConfig": {"nameservers": ["8.8.8.8"]}})
        _, _, found = rules([before], [after])
        self.assertIn("dns-nameservers-change", found)
        # Setting nameservers from unset fires too.
        _, _, found = rules([deployment()], [after])
        self.assertIn("dns-nameservers-change", found)
        same = self._with({"dnsConfig": {"nameservers": ["10.96.0.10"]}})
        _, _, found = rules([before], [same])
        self.assertEqual(found, set())


class TestReadOnlyRootAndPullSecrets(unittest.TestCase):
    def _with(self, pod_fields=None, container_fields=None):
        d = deployment()
        if pod_fields:
            d["spec"]["template"]["spec"].update(pod_fields)
        if container_fields:
            container(d).update(container_fields)
        return d

    def _readonly(self, value):
        return self._with(
            container_fields={"securityContext": {"readOnlyRootFilesystem": value}}
        )

    def test_readonly_root_weakening_flagged(self):
        # true -> false, and true -> removed (unset defaults to false).
        _, _, found = rules([self._readonly(True)], [self._readonly(False)])
        self.assertIn("readonly-root-filesystem-weakened", found)
        _, _, found = rules([self._readonly(True)], [deployment()])
        self.assertIn("readonly-root-filesystem-weakened", found)

    def test_readonly_root_strengthening_and_unchanged_clean(self):
        _, _, found = rules([self._readonly(False)], [self._readonly(True)])
        self.assertEqual(found, set())
        _, _, found = rules([deployment()], [self._readonly(True)])
        self.assertEqual(found, set())
        _, _, found = rules([self._readonly(True)], [self._readonly(True)])
        self.assertEqual(found, set())

    def test_pull_secret_removed_flagged(self):
        both = [{"name": "regcred"}, {"name": "backup-cred"}]
        one = [{"name": "regcred"}]
        _, _, found = rules(
            [self._with({"imagePullSecrets": both})],
            [self._with({"imagePullSecrets": one})],
        )
        self.assertIn("image-pull-secret-removed", found)
        # Removing the whole list fires too.
        _, _, found = rules([self._with({"imagePullSecrets": one})], [deployment()])
        self.assertIn("image-pull-secret-removed", found)

    def test_pull_secret_added_and_unchanged_clean(self):
        one = [{"name": "regcred"}]
        both = [{"name": "regcred"}, {"name": "backup-cred"}]
        _, _, found = rules(
            [self._with({"imagePullSecrets": one})],
            [self._with({"imagePullSecrets": both})],
        )
        self.assertEqual(found, set())
        _, _, found = rules([deployment()], [self._with({"imagePullSecrets": one})])
        self.assertEqual(found, set())
        _, _, found = rules(
            [self._with({"imagePullSecrets": both})],
            [self._with({"imagePullSecrets": both})],
        )
        self.assertEqual(found, set())


class TestHostPortAndRunAsNonRoot(unittest.TestCase):
    def _with_ports(self, ports):
        d = deployment()
        container(d)["ports"] = ports
        return d

    def _with_sc(self, pod_value="unset", container_value="unset"):
        d = deployment()
        if pod_value != "unset":
            pod_sc(d)["runAsNonRoot"] = pod_value
        if container_value != "unset":
            container(d)["securityContext"] = {"runAsNonRoot": container_value}
        return d

    def test_host_port_added_or_changed_flagged(self):
        _, _, found = rules(
            [deployment()],
            [self._with_ports([{"containerPort": 8080, "hostPort": 30080}])],
        )
        self.assertIn("host-port-binding", found)
        # Changing an existing hostPort value fires too.
        _, _, found = rules(
            [self._with_ports([{"containerPort": 8080, "hostPort": 30080}])],
            [self._with_ports([{"containerPort": 8080, "hostPort": 30081}])],
        )
        self.assertIn("host-port-binding", found)

    def test_host_port_removed_unchanged_and_pinned_bump_clean(self):
        bound = [{"containerPort": 8080, "hostPort": 30080}]
        _, _, found = rules([self._with_ports(bound)], [deployment()])
        self.assertEqual(found, set())
        _, _, found = rules([self._with_ports(bound)], [self._with_ports(bound)])
        self.assertEqual(found, set())
        bumped = self._with_ports(bound)
        container(bumped)["image"] = "registry.example.com/web:1.0.1"
        _, _, found = rules([self._with_ports(bound)], [bumped])
        self.assertNotIn("host-port-binding", found)

    def test_run_as_non_root_weakening_flagged(self):
        # Container level: true -> false, and true -> removed.
        _, _, found = rules(
            [self._with_sc(container_value=True)],
            [self._with_sc(container_value=False)],
        )
        self.assertIn("run-as-non-root-weakened", found)
        _, _, found = rules([self._with_sc(container_value=True)], [deployment()])
        self.assertIn("run-as-non-root-weakened", found)
        # Pod level: true -> false, and true -> removed.
        _, _, found = rules(
            [self._with_sc(pod_value=True)], [self._with_sc(pod_value=False)]
        )
        self.assertIn("run-as-non-root-weakened", found)
        _, _, found = rules([self._with_sc(pod_value=True)], [deployment()])
        self.assertIn("run-as-non-root-weakened", found)
        # An explicit container false overrides a pod true.
        _, _, found = rules(
            [self._with_sc(pod_value=True)],
            [self._with_sc(pod_value=True, container_value=False)],
        )
        self.assertIn("run-as-non-root-weakened", found)

    def test_run_as_non_root_other_level_still_sets_it_clean(self):
        # Pod guarantee removed, container still sets it.
        _, _, found = rules(
            [self._with_sc(pod_value=True, container_value=True)],
            [self._with_sc(container_value=True)],
        )
        self.assertEqual(found, set())
        # Container guarantee removed, pod still sets it.
        _, _, found = rules(
            [self._with_sc(pod_value=True, container_value=True)],
            [self._with_sc(pod_value=True)],
        )
        self.assertEqual(found, set())
        # Pod set false, container true: effective setting unchanged.
        _, _, found = rules(
            [self._with_sc(pod_value=True, container_value=True)],
            [self._with_sc(pod_value=False, container_value=True)],
        )
        self.assertEqual(found, set())

    def test_run_as_non_root_strengthening_and_unchanged_clean(self):
        _, _, found = rules(
            [self._with_sc(pod_value=False)], [self._with_sc(pod_value=True)]
        )
        self.assertEqual(found, set())
        _, _, found = rules(
            [self._with_sc(container_value=False)],
            [self._with_sc(container_value=True)],
        )
        self.assertEqual(found, set())
        _, _, found = rules(
            [self._with_sc(pod_value=True)], [self._with_sc(pod_value=True)]
        )
        self.assertEqual(found, set())


class TestFsGroupSupplementalGroupsProcMount(unittest.TestCase):
    def _with_pod_sc(self, **fields):
        d = deployment()
        pod_sc(d).update(fields)
        return d

    def _with_proc_mount(self, value="unset"):
        d = deployment()
        if value != "unset":
            container(d)["securityContext"] = {"procMount": value}
        return d

    def test_fsgroup_changed_or_removed_flagged(self):
        _, _, found = rules(
            [self._with_pod_sc(fsGroup=2000)], [self._with_pod_sc(fsGroup=3000)]
        )
        self.assertIn("fsgroup-change", found)
        _, _, found = rules([self._with_pod_sc(fsGroup=2000)], [deployment()])
        self.assertIn("fsgroup-change", found)
        # fsGroup 0 is a real value, not unset.
        _, _, found = rules([self._with_pod_sc(fsGroup=0)], [deployment()])
        self.assertIn("fsgroup-change", found)

    def test_fsgroup_root_group_flagged(self):
        # Added where unset: root group, not the generic change.
        _, _, found = rules([deployment()], [self._with_pod_sc(fsGroup=0)])
        self.assertIn("fsgroup-root-group", found)
        self.assertNotIn("fsgroup-change", found)
        # Non-zero -> 0: root-group finding only, no double-report.
        _, _, found = rules(
            [self._with_pod_sc(fsGroup=2000)], [self._with_pod_sc(fsGroup=0)]
        )
        self.assertIn("fsgroup-root-group", found)
        self.assertNotIn("fsgroup-change", found)
        # Staying 0 and leaving 0 for a dedicated group: leaving
        # is the generic change, staying is clean.
        _, _, found = rules(
            [self._with_pod_sc(fsGroup=0)], [self._with_pod_sc(fsGroup=0)]
        )
        self.assertEqual(found, set())
        _, _, found = rules(
            [self._with_pod_sc(fsGroup=0)], [self._with_pod_sc(fsGroup=2000)]
        )
        self.assertIn("fsgroup-change", found)
        self.assertNotIn("fsgroup-root-group", found)

    def test_supplemental_root_group_added_flagged_high(self):
        report, _, found = rules(
            [self._with_pod_sc(supplementalGroups=[1000])],
            [self._with_pod_sc(supplementalGroups=[1000, 0])],
        )
        self.assertIn("supplemental-root-group-added", found)
        self.assertNotIn("supplemental-group-added", found)
        sev = {f["rule"]: f["severity"] for f in report.items}
        self.assertEqual(sev["supplemental-root-group-added"], "high")
        # Root plus a normal group: both findings, partitioned.
        _, _, found = rules(
            [deployment()],
            [self._with_pod_sc(supplementalGroups=[0, 2000])],
        )
        self.assertIn("supplemental-root-group-added", found)
        self.assertIn("supplemental-group-added", found)
        # Root group already present / removed stays clean.
        _, _, found = rules(
            [self._with_pod_sc(supplementalGroups=[0, 1000])],
            [self._with_pod_sc(supplementalGroups=[0, 1000])],
        )
        self.assertEqual(found, set())
        _, _, found = rules(
            [self._with_pod_sc(supplementalGroups=[0, 1000])],
            [self._with_pod_sc(supplementalGroups=[1000])],
        )
        self.assertEqual(found, set())

    def test_supplemental_group_added_flagged(self):
        _, _, found = rules(
            [self._with_pod_sc(supplementalGroups=[1000])],
            [self._with_pod_sc(supplementalGroups=[1000, 2000])],
        )
        self.assertIn("supplemental-group-added", found)
        _, _, found = rules(
            [deployment()], [self._with_pod_sc(supplementalGroups=[2000])]
        )
        self.assertIn("supplemental-group-added", found)

    def test_group_ownership_safe_controls_clean(self):
        # fsGroup added where unset.
        _, _, found = rules([deployment()], [self._with_pod_sc(fsGroup=2000)])
        self.assertEqual(found, set())
        # Supplemental group removed, fsGroup unchanged.
        _, _, found = rules(
            [self._with_pod_sc(fsGroup=2000, supplementalGroups=[1000, 2000])],
            [self._with_pod_sc(fsGroup=2000, supplementalGroups=[1000])],
        )
        self.assertEqual(found, set())
        # Pinned patch bump with group fields unchanged.
        bumped = self._with_pod_sc(fsGroup=2000, supplementalGroups=[1000])
        container(bumped)["image"] = "registry.example.com/web:1.0.1"
        _, _, found = rules(
            [self._with_pod_sc(fsGroup=2000, supplementalGroups=[1000])], [bumped]
        )
        self.assertNotIn("fsgroup-change", found)
        self.assertNotIn("supplemental-group-added", found)

    def test_supplemental_groups_policy_merge_flagged(self):
        for after in (
            self._with_pod_sc(supplementalGroupsPolicy="Merge"),
            deployment(),  # unset defaults to Merge
        ):
            F, _, found = rules(
                [self._with_pod_sc(supplementalGroupsPolicy="Strict")], [after]
            )
            self.assertIn("supplemental-groups-policy-merge", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["supplemental-groups-policy-merge"], "medium")

    def test_supplemental_groups_policy_safe_controls_clean(self):
        for before, after in (
            # Landing on Strict tightens: clean.
            (
                self._with_pod_sc(supplementalGroupsPolicy="Merge"),
                self._with_pod_sc(supplementalGroupsPolicy="Strict"),
            ),
            (deployment(), self._with_pod_sc(supplementalGroupsPolicy="Strict")),
            # Spelling the Merge default where unset: clean.
            (deployment(), self._with_pod_sc(supplementalGroupsPolicy="Merge")),
            # Unchanged on either value: clean.
            (
                self._with_pod_sc(supplementalGroupsPolicy="Strict"),
                self._with_pod_sc(supplementalGroupsPolicy="Strict"),
            ),
            (
                self._with_pod_sc(supplementalGroupsPolicy="Merge"),
                self._with_pod_sc(supplementalGroupsPolicy="Merge"),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertEqual(found, set())

    def test_proc_mount_unmasked_flagged(self):
        _, _, found = rules([deployment()], [self._with_proc_mount("Unmasked")])
        self.assertIn("proc-mount-unmasked", found)
        _, _, found = rules(
            [self._with_proc_mount("Default")], [self._with_proc_mount("Unmasked")]
        )
        self.assertIn("proc-mount-unmasked", found)

    def test_proc_mount_safe_controls_clean(self):
        _, _, found = rules(
            [self._with_proc_mount("Unmasked")], [self._with_proc_mount("Default")]
        )
        self.assertEqual(found, set())
        _, _, found = rules([self._with_proc_mount("Default")], [deployment()])
        self.assertEqual(found, set())
        _, _, found = rules(
            [self._with_proc_mount("Unmasked")], [self._with_proc_mount("Unmasked")]
        )
        self.assertEqual(found, set())
        bumped = self._with_proc_mount("Default")
        container(bumped)["image"] = "registry.example.com/web:1.0.1"
        _, _, found = rules([self._with_proc_mount("Default")], [bumped])
        self.assertNotIn("proc-mount-unmasked", found)


class TestHostUsersWeakened(unittest.TestCase):
    def _with_host_users(self, value="unset"):
        d = deployment()
        if value != "unset":
            d["spec"]["template"]["spec"]["hostUsers"] = value
        return d

    def test_host_users_weakened_flagged(self):
        F1, _, found = rules(
            [self._with_host_users(False)], [self._with_host_users(True)]
        )
        self.assertIn("host-users-weakened", found)
        self.assertEqual(F1.items[0]["severity"], "medium")
        self.assertIn("false -> true", F1.items[0]["evidence"])

        F2, _, found = rules([self._with_host_users(False)], [deployment()])
        self.assertIn("host-users-weakened", found)
        self.assertEqual(F2.items[0]["severity"], "medium")
        self.assertIn("removed (defaults to true)", F2.items[0]["evidence"])

    def test_host_users_safe_controls_clean(self):
        _, _, found = rules(
            [self._with_host_users(True)], [self._with_host_users(False)]
        )
        self.assertEqual(found, set())
        _, _, found = rules([deployment()], [self._with_host_users(False)])
        self.assertEqual(found, set())
        _, _, found = rules(
            [self._with_host_users(False)], [self._with_host_users(False)]
        )
        self.assertEqual(found, set())
        _, _, found = rules(
            [self._with_host_users(True)], [self._with_host_users(True)]
        )
        self.assertEqual(found, set())
        bumped = self._with_host_users(False)
        container(bumped)["image"] = "registry.example.com/web:1.0.1"
        _, _, found = rules([self._with_host_users(False)], [bumped])
        self.assertNotIn("host-users-weakened", found)


class TestWindowsHostProcess(unittest.TestCase):
    def _with_host_process(
        self, container_value="unset", pod_value="unset", init=False
    ):
        d = deployment()
        if pod_value != "unset":
            pod_sc(d)["windowsOptions"] = {"hostProcess": pod_value}
        target = container(d)
        if init:
            target = copy.deepcopy(target)
            target["name"] = "setup"
            d["spec"]["template"]["spec"]["initContainers"] = [target]
        if container_value != "unset":
            target["securityContext"] = {
                "windowsOptions": {"hostProcess": container_value}
            }
        return d

    def test_container_host_process_enabled_flagged(self):
        F, _, found = rules(
            [deployment()], [self._with_host_process(container_value=True)]
        )
        self.assertIn("windows-host-process-enabled", found)
        self.assertEqual(F.items[0]["severity"], "high")
        self.assertIn("'web': unset -> true", F.items[0]["evidence"])
        _, _, found = rules(
            [self._with_host_process(container_value=False)],
            [self._with_host_process(container_value=True)],
        )
        self.assertIn("windows-host-process-enabled", found)

    def test_init_container_host_process_enabled_flagged(self):
        _, _, found = rules(
            [self._with_host_process(init=True)],
            [self._with_host_process(container_value=True, init=True)],
        )
        self.assertIn("windows-host-process-enabled", found)

    def test_pod_host_process_enabled_flagged(self):
        # Pod-level windowsOptions is the default for every
        # container, so turning it on there fires too.
        F, _, found = rules([deployment()], [self._with_host_process(pod_value=True)])
        self.assertIn("windows-host-process-enabled", found)
        self.assertIn("'web': unset -> true", F.items[0]["evidence"])
        # Removing a container-level false under a pod-level true
        # turns it on for that container.
        _, _, found = rules(
            [self._with_host_process(container_value=False, pod_value=True)],
            [self._with_host_process(pod_value=True)],
        )
        self.assertIn("windows-host-process-enabled", found)

    def test_new_sidecar_and_init_host_process_flagged(self):
        # A container added to an existing workload has no before
        # entry; hostProcess on it is newly enabled, not invisible.
        sidecar = deployment()
        sidecar["spec"]["template"]["spec"]["containers"].append(
            {
                "name": "agent",
                "image": "registry.example.com/agent:1.0.0",
                "securityContext": {"windowsOptions": {"hostProcess": True}},
            }
        )
        F, _, found = rules([deployment()], [sidecar])
        self.assertIn("windows-host-process-enabled", found)
        self.assertIn("'agent': unset -> true", F.items[0]["evidence"])
        # Same for a newly added init container.
        _, _, found = rules(
            [deployment()],
            [self._with_host_process(container_value=True, init=True)],
        )
        self.assertIn("windows-host-process-enabled", found)
        # A new sidecar without hostProcess stays clean.
        plain = deployment()
        plain["spec"]["template"]["spec"]["containers"].append(
            {"name": "agent", "image": "registry.example.com/agent:1.0.0"}
        )
        _, _, found = rules([deployment()], [plain])
        self.assertNotIn("windows-host-process-enabled", found)

    def test_host_process_safe_controls_clean(self):
        # Turning it off, at either level.
        _, _, found = rules(
            [self._with_host_process(container_value=True)],
            [self._with_host_process(container_value=False)],
        )
        self.assertEqual(found, set())
        _, _, found = rules([self._with_host_process(pod_value=True)], [deployment()])
        self.assertEqual(found, set())
        # Unchanged true, with a label change next to it.
        relabelled = self._with_host_process(container_value=True)
        relabelled["spec"]["template"]["metadata"]["labels"]["tier"] = "api"
        _, _, found = rules(
            [self._with_host_process(container_value=True)], [relabelled]
        )
        self.assertNotIn("windows-host-process-enabled", found)
        # An explicit container false overrides a pod-level true.
        _, _, found = rules(
            [deployment()],
            [self._with_host_process(container_value=False, pod_value=True)],
        )
        self.assertEqual(found, set())
        # A newly added workload stays clean.
        _, _, found = rules([], [self._with_host_process(container_value=True)])
        self.assertNotIn("windows-host-process-enabled", found)


class TestSchedulingGatesAndPreemption(unittest.TestCase):
    def _pod(self, gates=None, preemption=None):
        d = deployment()
        ps = d["spec"]["template"]["spec"]
        if gates is not None:
            ps["schedulingGates"] = [{"name": g} for g in gates]
        if preemption is not None:
            ps["preemptionPolicy"] = preemption
        return d

    def test_scheduling_gate_added_flagged(self):
        F, _, found = rules([self._pod()], [self._pod(gates=["example.com/quota"])])
        self.assertIn("scheduling-gate-added", found)
        self.assertEqual(F.items[0]["severity"], "medium")
        self.assertIn("example.com/quota", F.items[0]["evidence"])

        _, _, found = rules(
            [self._pod(gates=["example.com/quota"])],
            [self._pod(gates=["example.com/quota", "example.com/approval"])],
        )
        self.assertIn("scheduling-gate-added", found)

    def test_preemption_policy_never_flagged(self):
        F, _, found = rules([self._pod()], [self._pod(preemption="Never")])
        self.assertIn("preemption-policy-never", found)
        self.assertEqual(F.items[0]["severity"], "medium")
        self.assertIn("unset -> Never", F.items[0]["evidence"])

        F, _, found = rules(
            [self._pod(preemption="PreemptLowerPriority")],
            [self._pod(preemption="Never")],
        )
        self.assertIn("preemption-policy-never", found)
        self.assertIn("PreemptLowerPriority -> Never", F.items[0]["evidence"])

    def test_preemption_policy_never_to_preempt_lower_priority_flagged(self):
        F, _, found = rules(
            [self._pod(preemption="Never")],
            [self._pod(preemption="PreemptLowerPriority")],
        )
        self.assertIn("preemption-policy-preempt-lower-priority", found)
        self.assertNotIn("preemption-policy-never", found)
        self.assertEqual(F.items[0]["severity"], "medium")
        self.assertIn("Never -> PreemptLowerPriority", F.items[0]["evidence"])

        F, _, found = rules([self._pod(preemption="Never")], [self._pod()])
        self.assertIn("preemption-policy-preempt-lower-priority", found)
        self.assertNotIn("preemption-policy-never", found)
        self.assertEqual(F.items[0]["severity"], "medium")
        self.assertIn("Never -> unset", F.items[0]["evidence"])

    def test_scheduling_safe_controls_clean(self):
        _, _, found = rules([self._pod(gates=["example.com/quota"])], [self._pod()])
        self.assertEqual(found, set())
        _, _, found = rules(
            [self._pod(gates=["example.com/quota"])],
            [self._pod(gates=["example.com/quota"])],
        )
        self.assertEqual(found, set())
        # Removing explicit PreemptLowerPriority is a no-op (unset is the same).
        _, _, found = rules(
            [self._pod(preemption="PreemptLowerPriority")], [self._pod()]
        )
        self.assertEqual(found, set())
        _, _, found = rules(
            [self._pod(preemption="Never")], [self._pod(preemption="Never")]
        )
        self.assertEqual(found, set())
        labeled = self._pod(preemption="Never")
        labeled["metadata"]["labels"] = {"team": "platform"}
        _, _, found = rules([self._pod(preemption="Never")], [labeled])
        self.assertEqual(found, set())
        # Newly added workload stays clean.
        _, _, found = rules([], [self._pod(preemption="PreemptLowerPriority")])
        self.assertNotIn("preemption-policy-preempt-lower-priority", found)
        bumped = self._pod(gates=["example.com/quota"], preemption="Never")
        container(bumped)["image"] = "registry.example.com/web:1.0.1"
        _, _, found = rules(
            [self._pod(gates=["example.com/quota"], preemption="Never")], [bumped]
        )
        self.assertNotIn("scheduling-gate-added", found)
        self.assertNotIn("preemption-policy-never", found)
        self.assertNotIn("preemption-policy-preempt-lower-priority", found)


class TestRolloutTiming(unittest.TestCase):
    def _workload(self, min_ready=None, deadline=None, kind="Deployment"):
        d = deployment()
        d["kind"] = kind
        if min_ready is not None:
            d["spec"]["minReadySeconds"] = min_ready
        if deadline is not None:
            d["spec"]["progressDeadlineSeconds"] = deadline
        return d

    def test_min_ready_seconds_lowered_or_removed_flagged(self):
        F, _, found = rules(
            [self._workload(min_ready=30)], [self._workload(min_ready=0)]
        )
        self.assertIn("min-ready-seconds-lowered", found)
        self.assertEqual(F.items[0]["severity"], "medium")
        self.assertIn("spec.minReadySeconds: 30 -> 0", F.items[0]["evidence"])

        F, _, found = rules([self._workload(min_ready=30)], [self._workload()])
        self.assertIn("min-ready-seconds-lowered", found)
        self.assertIn(
            "spec.minReadySeconds: 30 -> removed (defaults to 0)",
            F.items[0]["evidence"],
        )

        _, _, found = rules(
            [self._workload(min_ready=30, kind="StatefulSet")],
            [self._workload(min_ready=10, kind="StatefulSet")],
        )
        self.assertIn("min-ready-seconds-lowered", found)

    def test_progress_deadline_removed_flagged(self):
        F, _, found = rules([self._workload(deadline=600)], [self._workload()])
        self.assertIn("progress-deadline-removed", found)
        self.assertEqual(F.items[0]["severity"], "medium")
        self.assertIn(
            "spec.progressDeadlineSeconds: 600 -> removed", F.items[0]["evidence"]
        )

    def test_rollout_timing_safe_controls_clean(self):
        # minReadySeconds raised, set from unset, or unchanged.
        for before, after in (
            (self._workload(min_ready=10), self._workload(min_ready=30)),
            (self._workload(), self._workload(min_ready=30)),
            (self._workload(min_ready=0), self._workload()),
            (self._workload(min_ready=30), self._workload(min_ready=30)),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("min-ready-seconds-lowered", found)
        # progressDeadlineSeconds set, raised, lowered, or unchanged:
        # only removal is flagged.
        for before, after in (
            (self._workload(), self._workload(deadline=600)),
            (self._workload(deadline=600), self._workload(deadline=1800)),
            (self._workload(deadline=600), self._workload(deadline=300)),
            (self._workload(deadline=600), self._workload(deadline=600)),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("progress-deadline-removed", found)
        # Pinned patch bump next to unchanged values.
        bumped = self._workload(min_ready=30, deadline=600)
        container(bumped)["image"] = "registry.example.com/web:1.0.1"
        _, _, found = rules([self._workload(min_ready=30, deadline=600)], [bumped])
        self.assertNotIn("min-ready-seconds-lowered", found)
        self.assertNotIn("progress-deadline-removed", found)


class TestStatefulSetDaemonSetRollout(unittest.TestCase):
    def _sts(self, policy=None, partition=None):
        d = deployment()
        d["kind"] = "StatefulSet"
        del d["spec"]["strategy"]
        if policy is not None:
            d["spec"]["podManagementPolicy"] = policy
        if partition is not None:
            d["spec"]["updateStrategy"] = {
                "type": "RollingUpdate",
                "rollingUpdate": {"partition": partition},
            }
        return d

    def _ds(self, strategy_type=None, max_unavailable=None):
        d = deployment()
        d["kind"] = "DaemonSet"
        del d["spec"]["strategy"]
        del d["spec"]["replicas"]
        if strategy_type is not None or max_unavailable is not None:
            strategy = {}
            if strategy_type is not None:
                strategy["type"] = strategy_type
            if max_unavailable is not None:
                strategy["rollingUpdate"] = {"maxUnavailable": max_unavailable}
            d["spec"]["updateStrategy"] = strategy
        return d

    def test_pod_management_policy_parallel_flagged(self):
        for before in (self._sts(), self._sts(policy="OrderedReady")):
            F, _, found = rules([before], [self._sts(policy="Parallel")])
            self.assertIn("pod-management-policy-parallel", found)
            self.assertEqual(F.items[0]["severity"], "medium")

    def test_statefulset_partition_raised_flagged(self):
        F, _, found = rules([self._sts(partition=1)], [self._sts(partition=3)])
        self.assertIn("statefulset-partition-raised", found)
        self.assertIn("partition: 1 -> 3", F.items[0]["evidence"])

    def test_statefulset_safe_controls_clean(self):
        for before, after in (
            (self._sts(policy="Parallel"), self._sts(policy="OrderedReady")),
            (self._sts(policy="OrderedReady"), self._sts()),
            (self._sts(partition=3), self._sts(partition=1)),
            (self._sts(), self._sts(partition=2)),
            (
                self._sts(policy="Parallel", partition=2),
                self._sts(policy="Parallel", partition=2),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("pod-management-policy-parallel", found)
            self.assertNotIn("statefulset-partition-raised", found)
        bumped = self._sts(policy="OrderedReady", partition=1)
        container(bumped)["image"] = "registry.example.com/web:1.0.1"
        _, _, found = rules([self._sts(policy="OrderedReady", partition=1)], [bumped])
        self.assertNotIn("pod-management-policy-parallel", found)
        self.assertNotIn("statefulset-partition-raised", found)

    def test_daemonset_ondelete_flagged(self):
        for before in (self._ds(), self._ds(strategy_type="RollingUpdate")):
            F, _, found = rules([before], [self._ds(strategy_type="OnDelete")])
            self.assertIn("daemonset-update-ondelete", found)
            self.assertEqual(F.items[0]["severity"], "medium")

    def test_daemonset_max_unavailable_raised_flagged(self):
        for before, after in (
            (self._ds(), self._ds(max_unavailable=10)),
            (self._ds(max_unavailable=1), self._ds(max_unavailable=5)),
            (self._ds(max_unavailable="10%"), self._ds(max_unavailable="50%")),
            (self._ds(), self._ds(max_unavailable="50%")),
        ):
            _, _, found = rules([before], [after])
            self.assertIn("daemonset-max-unavailable-raised", found)

    def test_daemonset_safe_controls_clean(self):
        for before, after in (
            (
                self._ds(strategy_type="OnDelete"),
                self._ds(strategy_type="RollingUpdate"),
            ),
            (self._ds(max_unavailable=1), self._ds(max_unavailable=2)),
            (self._ds(max_unavailable=2), self._ds(max_unavailable=5)),
            (self._ds(max_unavailable="10%"), self._ds(max_unavailable="20%")),
            (self._ds(max_unavailable="50%"), self._ds(max_unavailable="10%")),
            (self._ds(max_unavailable=10), self._ds(max_unavailable=10)),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("daemonset-update-ondelete", found)
            self.assertNotIn("daemonset-max-unavailable-raised", found)
        bumped = self._ds(strategy_type="RollingUpdate", max_unavailable=1)
        container(bumped)["image"] = "registry.example.com/web:1.0.1"
        _, _, found = rules(
            [self._ds(strategy_type="RollingUpdate", max_unavailable=1)], [bumped]
        )
        self.assertNotIn("daemonset-update-ondelete", found)
        self.assertNotIn("daemonset-max-unavailable-raised", found)


class TestPdbHpaBehavior(unittest.TestCase):
    def _pdb(self, policy=None, labels=None):
        d = {
            "kind": "PodDisruptionBudget",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"minAvailable": 2},
        }
        if policy is not None:
            d["spec"]["unhealthyPodEvictionPolicy"] = policy
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def _hpa(self, behavior=None, labels=None):
        d = {
            "kind": "HorizontalPodAutoscaler",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"minReplicas": 2, "maxReplicas": 10},
        }
        if behavior is not None:
            d["spec"]["behavior"] = behavior
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_pdb_unhealthy_eviction_always_allow_flagged(self):
        for before in (self._pdb(), self._pdb(policy="IfHealthyBudget")):
            F, _, found = rules([before], [self._pdb(policy="AlwaysAllow")])
            self.assertIn("pdb-unhealthy-eviction-always-allow", found)
            self.assertEqual(F.items[0]["severity"], "medium")

    def test_pdb_unhealthy_eviction_safe_controls_clean(self):
        for before, after in (
            (self._pdb(), self._pdb(policy="IfHealthyBudget")),
            (self._pdb(policy="AlwaysAllow"), self._pdb()),
            (
                self._pdb(policy="AlwaysAllow"),
                self._pdb(policy="IfHealthyBudget"),
            ),
            (
                self._pdb(policy="AlwaysAllow"),
                self._pdb(policy="AlwaysAllow", labels={"team": "web"}),
            ),
            (self._pdb(), self._pdb(labels={"team": "web"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("pdb-unhealthy-eviction-always-allow", found)

    def test_hpa_stabilization_window_cut_flagged(self):
        cases = (
            # Newly set low against the 300s default.
            (self._hpa(), {"scaleDown": {"stabilizationWindowSeconds": 0}}),
            (self._hpa(), {"scaleDown": {"stabilizationWindowSeconds": 59}}),
            (
                self._hpa({"scaleDown": {"stabilizationWindowSeconds": 300}}),
                {"scaleDown": {"stabilizationWindowSeconds": 30}},
            ),
            (
                self._hpa({"scaleDown": {"stabilizationWindowSeconds": 120}}),
                {"scaleDown": {"stabilizationWindowSeconds": 10}},
            ),
        )
        for before, behavior in cases:
            F, _, found = rules([before], [self._hpa(behavior)])
            self.assertIn("hpa-scale-down-stabilization-cut", found)
            self.assertEqual(F.items[0]["severity"], "medium")

    def test_hpa_scale_up_disabled_flagged(self):
        for before in (
            self._hpa(),
            self._hpa({"scaleUp": {"selectPolicy": "Max"}}),
            self._hpa({"scaleUp": {"selectPolicy": "Min"}}),
        ):
            F, _, found = rules(
                [before], [self._hpa({"scaleUp": {"selectPolicy": "Disabled"}})]
            )
            self.assertIn("hpa-scale-up-disabled", found)
            self.assertEqual(F.items[0]["severity"], "medium")

    def test_hpa_scale_down_select_policy_disabled_flagged(self):
        for before in (
            self._hpa(),  # unset defaults to Max
            self._hpa({"scaleDown": {"selectPolicy": "Max"}}),
            self._hpa({"scaleDown": {"selectPolicy": "Min"}}),
        ):
            F, _, found = rules(
                [before],
                [self._hpa({"scaleDown": {"selectPolicy": "Disabled"}})],
            )
            self.assertIn("hpa-scale-down-select-policy-disabled", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["hpa-scale-down-select-policy-disabled"], "medium")

    def test_hpa_scale_down_select_policy_safe_controls_clean(self):
        for before, after in (
            # Already Disabled, label-only change.
            (
                self._hpa({"scaleDown": {"selectPolicy": "Disabled"}}),
                self._hpa(
                    {"scaleDown": {"selectPolicy": "Disabled"}},
                    labels={"team": "web"},
                ),
            ),
            # Re-enabling scale-down.
            (
                self._hpa({"scaleDown": {"selectPolicy": "Disabled"}}),
                self._hpa({"scaleDown": {"selectPolicy": "Max"}}),
            ),
            (
                self._hpa({"scaleDown": {"selectPolicy": "Disabled"}}),
                self._hpa(),
            ),
            # Max/Min transitions stay enabled.
            (
                self._hpa({"scaleDown": {"selectPolicy": "Max"}}),
                self._hpa({"scaleDown": {"selectPolicy": "Min"}}),
            ),
            (
                self._hpa({"scaleDown": {"selectPolicy": "Min"}}),
                self._hpa({"scaleDown": {"selectPolicy": "Max"}}),
            ),
            (self._hpa(), self._hpa(labels={"team": "web"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("hpa-scale-down-select-policy-disabled", found)

    def test_hpa_scale_up_policy_value_cut_flagged(self):
        def behavior(value, ptype="Pods", period=15):
            return {
                "scaleUp": {
                    "policies": [
                        {"type": ptype, "value": value, "periodSeconds": period}
                    ]
                }
            }

        for before, after in (
            (behavior(8), behavior(2)),  # exactly 4x
            (behavior(100, "Percent", 60), behavior(10, "Percent", 60)),
            (behavior(4), behavior(0)),
        ):
            F, _, found = rules([self._hpa(before)], [self._hpa(after)])
            self.assertIn("hpa-scale-up-policy-cut", found)
            self.assertEqual(F.items[0]["severity"], "medium")

    def test_hpa_scale_down_policy_value_cut_flagged(self):
        def behavior(value, ptype="Pods", period=15):
            return {
                "scaleDown": {
                    "policies": [
                        {"type": ptype, "value": value, "periodSeconds": period}
                    ]
                }
            }

        for before, after in (
            (behavior(8), behavior(2)),  # exactly 4x
            (behavior(50, "Percent", 60), behavior(10, "Percent", 60)),
            (behavior(4), behavior(0)),
        ):
            F, _, found = rules([self._hpa(before)], [self._hpa(after)])
            self.assertIn("hpa-scale-down-policy-cut", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["hpa-scale-down-policy-cut"], "medium")

    def test_hpa_scale_down_policy_safe_controls_clean(self):
        def behavior(value, ptype="Pods", period=15):
            return {
                "scaleDown": {
                    "policies": [
                        {"type": ptype, "value": value, "periodSeconds": period}
                    ]
                }
            }

        for before, after in (
            (self._hpa(behavior(2)), self._hpa(behavior(8))),  # raised
            (self._hpa(behavior(8)), self._hpa(behavior(3))),  # under 4x cut
            (self._hpa(behavior(8)), self._hpa(behavior(8))),  # unchanged
            # Same value, different type/period: not the same policy.
            (self._hpa(behavior(8)), self._hpa(behavior(1, "Percent", 15))),
            (self._hpa(behavior(8)), self._hpa(behavior(1, "Pods", 60))),
            (self._hpa(), self._hpa(labels={"team": "web"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("hpa-scale-down-policy-cut", found)

    def test_hpa_scale_up_stabilization_raised_flagged(self):
        def window(seconds):
            return {"scaleUp": {"stabilizationWindowSeconds": seconds}}

        for before, after in (
            (self._hpa(), self._hpa(window(600))),  # unset defaults to 0
            (self._hpa(window(0)), self._hpa(window(300))),
            (self._hpa(window(60)), self._hpa(window(600))),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("hpa-scale-up-stabilization-raised", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["hpa-scale-up-stabilization-raised"], "medium")

    def test_hpa_scale_up_stabilization_safe_controls_clean(self):
        def window(seconds):
            return {"scaleUp": {"stabilizationWindowSeconds": seconds}}

        for before, after in (
            (self._hpa(), self._hpa(window(60))),  # small delay
            (self._hpa(), self._hpa(window(299))),  # under five minutes
            (self._hpa(window(300)), self._hpa(window(300))),  # unchanged
            (self._hpa(window(300)), self._hpa(window(450))),  # under +300
            (self._hpa(window(600)), self._hpa()),  # removed, back to 0
            (self._hpa(window(600)), self._hpa(window(0))),  # lowered
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("hpa-scale-up-stabilization-raised", found)

    def test_hpa_scale_down_stabilization_raised_flagged(self):
        def window(seconds):
            return {"scaleDown": {"stabilizationWindowSeconds": seconds}}

        for before, after in (
            (self._hpa(window(300)), self._hpa(window(3600))),
            (self._hpa(), self._hpa(window(900))),  # unset defaults to 300
            (self._hpa(), self._hpa(window(3600))),
            (self._hpa(window(0)), self._hpa(window(900))),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("hpa-scale-down-stabilization-raised", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["hpa-scale-down-stabilization-raised"], "medium")

    def test_hpa_scale_down_stabilization_raised_safe_controls_clean(self):
        def window(seconds):
            return {"scaleDown": {"stabilizationWindowSeconds": seconds}}

        for before, after in (
            (self._hpa(window(300)), self._hpa(window(600))),  # under +600 and < 900
            (self._hpa(window(100)), self._hpa(window(700))),  # +600 but < 900
            (self._hpa(window(300)), self._hpa(window(899))),  # under 900
            (self._hpa(window(600)), self._hpa(window(900))),  # under +600
            (self._hpa(window(3600)), self._hpa(window(3600))),  # unchanged
            (self._hpa(window(300)), self._hpa(window(300))),  # unchanged
            (self._hpa(window(3600)), self._hpa()),  # removed, back to 300
            (self._hpa(window(3600)), self._hpa(window(900))),  # lowered
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("hpa-scale-down-stabilization-raised", found)

    def test_hpa_behavior_safe_controls_clean(self):
        def window(seconds):
            return {"scaleDown": {"stabilizationWindowSeconds": seconds}}

        def policy(value, ptype="Pods", period=15):
            return {
                "scaleUp": {
                    "policies": [
                        {"type": ptype, "value": value, "periodSeconds": period}
                    ]
                }
            }

        for before, after in (
            (self._hpa(window(60)), self._hpa(window(300))),  # raised
            (self._hpa(), self._hpa(window(300))),  # explicit default
            (self._hpa(), self._hpa(window(60))),  # at the floor
            (self._hpa(window(30)), self._hpa()),  # removed, back to 300
            (self._hpa(window(30)), self._hpa(window(30))),  # unchanged
            (
                self._hpa({"scaleUp": {"selectPolicy": "Disabled"}}),
                self._hpa({"scaleUp": {"selectPolicy": "Max"}}),
            ),
            (self._hpa(policy(2)), self._hpa(policy(8))),  # value raised
            (self._hpa(policy(8)), self._hpa(policy(3))),  # under 4x cut
            # Same value, different type/period: not the same policy.
            (self._hpa(policy(8)), self._hpa(policy(1, "Percent", 15))),
            (self._hpa(policy(8)), self._hpa(policy(1, "Pods", 60))),
            (self._hpa(), self._hpa(labels={"team": "web"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("hpa-scale-down-stabilization-cut", found)
            self.assertNotIn("hpa-scale-up-disabled", found)
            self.assertNotIn("hpa-scale-up-policy-cut", found)


class TestStorageClass(unittest.TestCase):
    def _sc(self, **over):
        d = {
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {"name": "fast-ssd"},
            "provisioner": "ebs.csi.aws.com",
            "parameters": {"type": "gp3"},
        }
        d.update(over)
        return d

    def test_reclaim_policy_retain_to_delete_flagged(self):
        for after in (
            self._sc(reclaimPolicy="Delete"),
            self._sc(),  # removed: unset defaults to Delete
        ):
            F, _, found = rules([self._sc(reclaimPolicy="Retain")], [after])
            self.assertIn("storageclass-reclaim-policy-delete", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["storageclass-reclaim-policy-delete"], "high")

    def test_volume_expansion_disabled_flagged(self):
        for after in (
            self._sc(allowVolumeExpansion=False),
            self._sc(),  # removed: unset defaults to false
        ):
            F, _, found = rules([self._sc(allowVolumeExpansion=True)], [after])
            self.assertIn("storageclass-volume-expansion-disabled", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["storageclass-volume-expansion-disabled"], "medium")

    def test_parameters_change_flagged(self):
        for after in (
            self._sc(parameters={"type": "gp2"}),
            self._sc(parameters={"type": "gp3", "iops": "4000"}),
            self._sc(parameters={}),
        ):
            F, _, found = rules([self._sc()], [after])
            self.assertIn("storageclass-parameters-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["storageclass-parameters-change"], "medium")

    def test_parameters_safe_controls_clean(self):
        for before, after in (
            (self._sc(), self._sc()),
            (self._sc(parameters={}), self._sc(parameters={})),
            (self._sc(), self._sc(labels={"team": "storage"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("storageclass-parameters-change", found)

    def test_volume_binding_mode_change_flagged(self):
        for before, after in (
            (
                self._sc(volumeBindingMode="WaitForFirstConsumer"),
                self._sc(volumeBindingMode="Immediate"),
            ),
            # Removed: unset defaults to Immediate, same flip.
            (self._sc(volumeBindingMode="WaitForFirstConsumer"), self._sc()),
            (
                self._sc(volumeBindingMode="Immediate"),
                self._sc(volumeBindingMode="WaitForFirstConsumer"),
            ),
            (self._sc(), self._sc(volumeBindingMode="WaitForFirstConsumer")),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("storageclass-volume-binding-mode-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["storageclass-volume-binding-mode-change"], "medium")

    def test_volume_binding_mode_safe_controls_clean(self):
        for before, after in (
            # Unset already means Immediate: spelling it out is clean.
            (self._sc(), self._sc(volumeBindingMode="Immediate")),
            (
                self._sc(volumeBindingMode="WaitForFirstConsumer"),
                self._sc(volumeBindingMode="WaitForFirstConsumer"),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("storageclass-volume-binding-mode-change", found)
        # Newly added StorageClass stays clean.
        _, _, new = rules([], [self._sc(volumeBindingMode="Immediate")])
        self.assertNotIn("storageclass-volume-binding-mode-change", new)

    def test_mount_options_change_flagged(self):
        for before, after in (
            # Option removed entirely.
            (self._sc(mountOptions=["noatime"]), self._sc()),
            # Option added where none were set.
            (self._sc(), self._sc(mountOptions=["noatime"])),
            # One option swapped for another.
            (
                self._sc(mountOptions=["noatime", "nodiratime"]),
                self._sc(mountOptions=["noatime", "sync"]),
            ),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("storageclass-mount-options-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["storageclass-mount-options-change"], "medium")

    def test_mount_options_safe_controls_clean(self):
        for before, after in (
            # Unchanged, and reordered (order carries no meaning).
            (
                self._sc(mountOptions=["noatime", "nodiratime"]),
                self._sc(mountOptions=["noatime", "nodiratime"]),
            ),
            (
                self._sc(mountOptions=["noatime", "nodiratime"]),
                self._sc(mountOptions=["nodiratime", "noatime"]),
            ),
            # Label-only change.
            (
                self._sc(mountOptions=["noatime"]),
                self._sc(
                    mountOptions=["noatime"],
                    metadata={"name": "fast-ssd", "labels": {"team": "storage"}},
                ),
            ),
            (self._sc(), self._sc(mountOptions=[])),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("storageclass-mount-options-change", found)
        # Newly added StorageClass stays clean.
        _, _, new = rules([], [self._sc(mountOptions=["noatime"])])
        self.assertNotIn("storageclass-mount-options-change", new)

    def test_allowed_topologies_change_flagged(self):
        def topo(zone):
            return [
                {
                    "matchLabelExpressions": [
                        {"key": "topology.kubernetes.io/zone", "values": [zone]}
                    ]
                }
            ]

        for before, after in (
            # Zone swapped, constraint removed, constraint added.
            (
                self._sc(allowedTopologies=topo("us-west-2a")),
                self._sc(allowedTopologies=topo("us-east-1a")),
            ),
            (self._sc(allowedTopologies=topo("us-west-2a")), self._sc()),
            (self._sc(), self._sc(allowedTopologies=topo("us-west-2a"))),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("storageclass-allowed-topologies-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["storageclass-allowed-topologies-change"], "medium")

    def test_allowed_topologies_safe_controls_clean(self):
        def topo(values):
            return [
                {
                    "matchLabelExpressions": [
                        {"key": "topology.kubernetes.io/zone", "values": values}
                    ]
                }
            ]

        for before, after in (
            # Unchanged, and reordered zone values (order is inert).
            (
                self._sc(allowedTopologies=topo(["us-west-2a", "us-west-2b"])),
                self._sc(allowedTopologies=topo(["us-west-2a", "us-west-2b"])),
            ),
            (
                self._sc(allowedTopologies=topo(["us-west-2a", "us-west-2b"])),
                self._sc(allowedTopologies=topo(["us-west-2b", "us-west-2a"])),
            ),
            # Label-only change.
            (
                self._sc(allowedTopologies=topo(["us-west-2a"])),
                self._sc(
                    allowedTopologies=topo(["us-west-2a"]),
                    metadata={"name": "fast-ssd", "labels": {"team": "storage"}},
                ),
            ),
            (self._sc(), self._sc(allowedTopologies=[])),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("storageclass-allowed-topologies-change", found)
        # Newly added StorageClass stays clean.
        _, _, new = rules([], [self._sc(allowedTopologies=topo(["us-west-2a"]))])
        self.assertNotIn("storageclass-allowed-topologies-change", new)

    def test_storage_class_safe_controls_clean(self):
        for before, after in (
            # Delete -> Retain is the safe direction.
            (self._sc(reclaimPolicy="Delete"), self._sc(reclaimPolicy="Retain")),
            (self._sc(), self._sc(reclaimPolicy="Retain")),
            # Expansion enabled.
            (self._sc(), self._sc(allowVolumeExpansion=True)),
            (
                self._sc(allowVolumeExpansion=False),
                self._sc(allowVolumeExpansion=True),
            ),
            # Parameter change (clean for reclaim/expansion rules).
            (
                self._sc(reclaimPolicy="Retain", allowVolumeExpansion=True),
                self._sc(
                    reclaimPolicy="Retain",
                    allowVolumeExpansion=True,
                    parameters={"type": "gp3", "iops": "4000"},
                ),
            ),
            (self._sc(reclaimPolicy="Retain"), self._sc(reclaimPolicy="Retain")),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("storageclass-reclaim-policy-delete", found)
            self.assertNotIn("storageclass-volume-expansion-disabled", found)


class TestDeletionProtection(unittest.TestCase):
    def _svc(self, finalizers=None, owner_refs=None, labels=None):
        d = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"type": "LoadBalancer", "ports": [{"port": 443}]},
        }
        if finalizers is not None:
            d["metadata"]["finalizers"] = finalizers
        if owner_refs is not None:
            d["metadata"]["ownerReferences"] = owner_refs
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def _ref(self, **over):
        r = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "name": "web",
            "uid": "uid-1",
            "blockOwnerDeletion": True,
        }
        r.update(over)
        return r

    def test_finalizer_removed_flagged_and_named(self):
        before = self._svc(
            finalizers=["service.kubernetes.io/load-balancer-cleanup", "keep.me/x"]
        )
        after = self._svc(finalizers=["keep.me/x"])
        F, _, found = rules([before], [after])
        self.assertIn("finalizer-removed", found)
        item = [i for i in F.items if i["rule"] == "finalizer-removed"][0]
        self.assertEqual(item["severity"], "medium")
        self.assertIn("service.kubernetes.io/load-balancer-cleanup", item["evidence"])
        self.assertNotIn("keep.me/x", item["evidence"])
        # All finalizers removed at once.
        _, _, found = rules([before], [self._svc()])
        self.assertIn("finalizer-removed", found)

    def test_owner_reference_removed_flagged(self):
        F, _, found = rules([self._svc(owner_refs=[self._ref()])], [self._svc()])
        self.assertIn("owner-reference-removed", found)
        item = [i for i in F.items if i["rule"] == "owner-reference-removed"][0]
        self.assertEqual(item["severity"], "medium")
        self.assertIn("Deployment/web", item["evidence"])
        # Matched by kind+name when uid is absent on both sides.
        ref = self._ref()
        del ref["uid"]
        _, _, found = rules([self._svc(owner_refs=[ref])], [self._svc()])
        self.assertIn("owner-reference-removed", found)

    def test_block_owner_deletion_flipped_off_flagged(self):
        for after_ref in (
            self._ref(blockOwnerDeletion=False),
            {k: v for k, v in self._ref().items() if k != "blockOwnerDeletion"},
        ):
            _, _, found = rules(
                [self._svc(owner_refs=[self._ref()])],
                [self._svc(owner_refs=[after_ref])],
            )
            self.assertIn("owner-reference-removed", found)

    def test_deletion_protection_safe_controls_clean(self):
        for before, after in (
            # Finalizer added.
            (self._svc(), self._svc(finalizers=["keep.me/x"])),
            (
                self._svc(finalizers=["a.example.com/x"]),
                self._svc(finalizers=["a.example.com/x", "b.example.com/y"]),
            ),
            # OwnerReference added.
            (self._svc(), self._svc(owner_refs=[self._ref()])),
            # Both unchanged next to an unrelated label change.
            (
                self._svc(finalizers=["keep.me/x"], owner_refs=[self._ref()]),
                self._svc(
                    finalizers=["keep.me/x"],
                    owner_refs=[self._ref()],
                    labels={"team": "web"},
                ),
            ),
            # blockOwnerDeletion turned on.
            (
                self._svc(owner_refs=[self._ref(blockOwnerDeletion=False)]),
                self._svc(owner_refs=[self._ref()]),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("finalizer-removed", found)
            self.assertNotIn("owner-reference-removed", found)
        # Brand-new object with neither field: only resource-created.
        _, _, found = rules([], [self._svc()])
        self.assertNotIn("finalizer-removed", found)
        self.assertNotIn("owner-reference-removed", found)
        # Both unchanged next to a pinned patch bump.
        before = deployment()
        before["metadata"]["finalizers"] = ["keep.me/x"]
        before["metadata"]["ownerReferences"] = [self._ref()]
        after = copy.deepcopy(before)
        container(after)["image"] = "registry.example.com/web:1.0.1"
        _, _, found = rules([before], [after])
        self.assertNotIn("finalizer-removed", found)
        self.assertNotIn("owner-reference-removed", found)


class TestStatefulSetIdentity(unittest.TestCase):
    def _sts(self, service_name=None, retention=None, image=None):
        d = deployment()
        d["kind"] = "StatefulSet"
        del d["spec"]["strategy"]
        if service_name is not None:
            d["spec"]["serviceName"] = service_name
        if retention is not None:
            d["spec"]["persistentVolumeClaimRetentionPolicy"] = retention
        if image is not None:
            container(d)["image"] = image
        return d

    def test_service_name_change_flagged(self):
        for after in (self._sts(service_name="db-v2"), self._sts()):
            F, _, found = rules([self._sts(service_name="db")], [after])
            self.assertIn("statefulset-service-name-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["statefulset-service-name-change"], "high")

    def test_retention_policy_delete_flagged(self):
        for before, after in (
            (
                self._sts(retention={"whenDeleted": "Retain"}),
                self._sts(retention={"whenDeleted": "Delete"}),
            ),
            (
                self._sts(),
                self._sts(retention={"whenScaled": "Delete"}),
            ),
            (
                self._sts(retention={"whenScaled": "Retain"}),
                self._sts(retention={"whenDeleted": "Delete", "whenScaled": "Delete"}),
            ),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("pvc-retention-policy-delete", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["pvc-retention-policy-delete"], "high")

    def test_statefulset_identity_safe_controls_clean(self):
        for before, after in (
            # Setting serviceName where unset stays clean.
            (self._sts(), self._sts(service_name="db")),
            (self._sts(service_name="db"), self._sts(service_name="db")),
            # Returning to Retain / removing Delete stays clean.
            (
                self._sts(retention={"whenDeleted": "Delete"}),
                self._sts(retention={"whenDeleted": "Retain"}),
            ),
            (
                self._sts(retention={"whenScaled": "Delete"}),
                self._sts(),
            ),
            (
                self._sts(service_name="db", retention={"whenDeleted": "Retain"}),
                self._sts(
                    service_name="db",
                    retention={"whenDeleted": "Retain"},
                    image="registry.example.com/web:1.0.1",
                ),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("statefulset-service-name-change", found)
            self.assertNotIn("pvc-retention-policy-delete", found)

    def test_identity_rules_only_fire_for_statefulset(self):
        before = deployment()
        before["spec"]["serviceName"] = "db"
        before["spec"]["persistentVolumeClaimRetentionPolicy"] = {
            "whenDeleted": "Retain"
        }
        after = deployment()
        after["spec"]["serviceName"] = "db-v2"
        after["spec"]["persistentVolumeClaimRetentionPolicy"] = {
            "whenDeleted": "Delete"
        }
        _, _, found = rules([before], [after])
        self.assertNotIn("statefulset-service-name-change", found)
        self.assertNotIn("pvc-retention-policy-delete", found)


class TestServiceExternalName(unittest.TestCase):
    def _svc(self, external_name=None, labels=None):
        d = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "db", "namespace": "prod"},
            "spec": {"type": "ExternalName", "ports": [{"port": 5432}]},
        }
        if external_name is not None:
            d["spec"]["externalName"] = external_name
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_external_name_change_flagged(self):
        for after in (
            self._svc(external_name="db2.example.com"),
            self._svc(),
        ):
            F, _, found = rules([self._svc(external_name="db.example.com")], [after])
            self.assertIn("service-external-name-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["service-external-name-change"], "high")

    def test_external_name_safe_controls_clean(self):
        for before, after in (
            # Setting it where unset (converting) stays clean.
            (self._svc(), self._svc(external_name="db.example.com")),
            (
                self._svc(external_name="db.example.com"),
                self._svc(external_name="db.example.com", labels={"team": "data"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("service-external-name-change", found)

    def test_external_name_only_fires_for_service(self):
        before = deployment()
        before["spec"]["externalName"] = "db.example.com"
        after = deployment()
        after["spec"]["externalName"] = "db2.example.com"
        _, _, found = rules([before], [after])
        self.assertNotIn("service-external-name-change", found)


class TestPersistentVolumeReclaimPolicy(unittest.TestCase):
    def _pv(self, policy=None, labels=None):
        d = {
            "apiVersion": "v1",
            "kind": "PersistentVolume",
            "metadata": {"name": "data-pv"},
            "spec": {"capacity": {"storage": "500Gi"}},
        }
        if policy is not None:
            d["spec"]["persistentVolumeReclaimPolicy"] = policy
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_retain_to_delete_flagged(self):
        for after in (
            self._pv(policy="Delete"),
            self._pv(),  # removed: unset defaults to Delete
        ):
            F, _, found = rules([self._pv(policy="Retain")], [after])
            self.assertIn("persistent-volume-reclaim-policy-delete", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["persistent-volume-reclaim-policy-delete"], "high")

    def test_pv_reclaim_safe_controls_clean(self):
        for before, after in (
            # Returning to Retain is the safe direction.
            (self._pv(policy="Delete"), self._pv(policy="Retain")),
            (self._pv(), self._pv(policy="Retain")),
            # Label change next to an unchanged Retain.
            (
                self._pv(policy="Retain"),
                self._pv(policy="Retain", labels={"team": "data"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("persistent-volume-reclaim-policy-delete", found)

    def test_pv_reclaim_only_fires_for_persistent_volume(self):
        before = deployment()
        before["spec"]["persistentVolumeReclaimPolicy"] = "Retain"
        after = deployment()
        after["spec"]["persistentVolumeReclaimPolicy"] = "Delete"
        _, _, found = rules([before], [after])
        self.assertNotIn("persistent-volume-reclaim-policy-delete", found)


class TestServiceClusterIP(unittest.TestCase):
    def _svc(self, cluster_ip=None, labels=None):
        d = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"type": "ClusterIP", "ports": [{"port": 80}]},
        }
        if cluster_ip is not None:
            d["spec"]["clusterIP"] = cluster_ip
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_cluster_ip_change_flagged(self):
        for before, after in (
            (self._svc("10.0.0.10"), self._svc("10.0.0.11")),
            (self._svc("10.0.0.10"), self._svc()),  # removal reallocates
            # Headless transitions both ways change what DNS returns
            # and whether a virtual IP exists at all.
            (self._svc("None"), self._svc("10.0.0.10")),
            (self._svc("10.0.0.10"), self._svc("None")),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("service-cluster-ip-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["service-cluster-ip-change"], "high")

    def test_cluster_ips_change(self):
        before = self._svc()
        before["spec"]["clusterIPs"] = ["10.0.0.10", "2001:db8::1"]
        for new in (["10.0.0.10", "2001:db8::2"], ["10.0.0.10"], None):
            with self.subTest(new=new):
                after = self._svc()
                if new is not None:
                    after["spec"]["clusterIPs"] = new
                F, _, _ = rules([before], [after])
                severity = {item["rule"]: item["severity"] for item in F.items}
                self.assertEqual(severity.get("service-cluster-ips-change"), "high")

    def test_cluster_ips_safe_controls(self):
        pinned = self._svc()
        pinned["spec"]["clusterIPs"] = ["10.0.0.10", "2001:db8::1"]
        labeled = copy.deepcopy(pinned)
        labeled["metadata"]["labels"] = {"team": "web"}
        other = deployment()
        other["spec"]["clusterIPs"] = ["10.0.0.10"]
        for before, after in (
            (self._svc(), pinned),
            (pinned, labeled),
            (other, deployment()),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("service-cluster-ips-change", found)

    def test_cluster_ip_safe_controls_clean(self):
        for before, after in (
            # Pinning the allocated address where unset stays clean.
            (self._svc(), self._svc("10.0.0.10")),
            (self._svc(), self._svc("None")),
            # Label change next to an unchanged clusterIP.
            (
                self._svc("10.0.0.10"),
                self._svc("10.0.0.10", labels={"team": "web"}),
            ),
            (self._svc("None"), self._svc("None", labels={"team": "web"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("service-cluster-ip-change", found)

    def test_cluster_ip_only_fires_for_service(self):
        before = deployment()
        before["spec"]["clusterIP"] = "10.0.0.10"
        after = deployment()
        after["spec"]["clusterIP"] = "10.0.0.11"
        _, _, found = rules([before], [after])
        self.assertNotIn("service-cluster-ip-change", found)


class TestServiceInternalTraffic(unittest.TestCase):
    def _svc(self, labels=None, **spec):
        d = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"type": "ClusterIP", "ports": [{"port": 80}]},
        }
        d["spec"].update(spec)
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_internal_traffic_policy_change(self):
        for before, after in (
            (
                self._svc(internalTrafficPolicy="Cluster"),
                self._svc(internalTrafficPolicy="Local"),
            ),
            (
                self._svc(internalTrafficPolicy="Local"),
                self._svc(internalTrafficPolicy="Cluster"),
            ),
            (self._svc(internalTrafficPolicy="Local"), self._svc()),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("service-internal-traffic-policy-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["service-internal-traffic-policy-change"], "medium")

    def test_traffic_distribution_change(self):
        for before, after in (
            (
                self._svc(trafficDistribution="PreferClose"),
                self._svc(trafficDistribution="PreferSameZone"),
            ),
            (self._svc(trafficDistribution="PreferClose"), self._svc()),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("service-traffic-distribution-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["service-traffic-distribution-change"], "medium")

    def test_safe_controls_clean(self):
        other = deployment()
        other["spec"]["internalTrafficPolicy"] = "Local"
        other["spec"]["trafficDistribution"] = "PreferClose"
        for before, after in (
            # Setting either field where unset stays clean.
            (self._svc(), self._svc(internalTrafficPolicy="Local")),
            (self._svc(), self._svc(trafficDistribution="PreferClose")),
            # Label change next to unchanged values.
            (
                self._svc(
                    internalTrafficPolicy="Local",
                    trafficDistribution="PreferClose",
                ),
                self._svc(
                    labels={"team": "web"},
                    internalTrafficPolicy="Local",
                    trafficDistribution="PreferClose",
                ),
            ),
            # Non-Service kinds are ignored.
            (other, deployment()),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("service-internal-traffic-policy-change", found)
            self.assertNotIn("service-traffic-distribution-change", found)


class TestIngressTlsSecret(unittest.TestCase):
    def _ingress(self, tls=None, labels=None):
        d = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "Ingress",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {
                "rules": [{"host": "example.com"}],
                "tls": tls
                if tls is not None
                else [{"hosts": ["example.com"], "secretName": "web-tls"}],
            },
        }
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_tls_secret_change_and_removal_flagged(self):
        for after in (
            self._ingress(tls=[{"hosts": ["example.com"], "secretName": "other-tls"}]),
            # secretName removed: controller default certificate.
            self._ingress(tls=[{"hosts": ["example.com"]}]),
            # The entry for the host disappears while another remains.
            self._ingress(
                tls=[{"hosts": ["api.example.com"], "secretName": "api-tls"}]
            ),
        ):
            F, _, found = rules([self._ingress()], [after])
            self.assertIn("ingress-tls-secret-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["ingress-tls-secret-change"], "high")

    def test_tls_secret_matched_by_hosts(self):
        before = self._ingress(
            tls=[
                {"hosts": ["example.com"], "secretName": "web-tls"},
                {"hosts": ["api.example.com"], "secretName": "api-tls"},
            ]
        )
        # Reordered entries with the same host-to-secret mapping.
        after = self._ingress(
            tls=[
                {"hosts": ["api.example.com"], "secretName": "api-tls"},
                {"hosts": ["example.com"], "secretName": "web-tls"},
            ]
        )
        _, _, found = rules([before], [after])
        self.assertNotIn("ingress-tls-secret-change", found)
        # Only the api entry's secret changes.
        after["spec"]["tls"][0]["secretName"] = "other-tls"
        F, _, found = rules([before], [after])
        self.assertIn("ingress-tls-secret-change", found)
        evidence = [
            i["evidence"] for i in F.items if i["rule"] == "ingress-tls-secret-change"
        ]
        self.assertEqual(len(evidence), 1)
        self.assertIn("api.example.com", evidence[0])
        self.assertNotIn("hosts=example.com", evidence[0])

    def test_tls_secret_safe_controls_clean(self):
        for before, after in (
            # secretName added where unset.
            (
                self._ingress(tls=[{"hosts": ["example.com"]}]),
                self._ingress(),
            ),
            # A new TLS entry added alongside the existing one.
            (
                self._ingress(),
                self._ingress(
                    tls=[
                        {"hosts": ["example.com"], "secretName": "web-tls"},
                        {"hosts": ["api.example.com"], "secretName": "api-tls"},
                    ]
                ),
            ),
            # Unrelated label change.
            (self._ingress(), self._ingress(labels={"team": "web"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("ingress-tls-secret-change", found)

    def test_whole_tls_removal_not_double_flagged(self):
        after = self._ingress()
        del after["spec"]["tls"]
        _, _, found = rules([self._ingress()], [after])
        self.assertIn("ingress-tls-removed", found)
        self.assertNotIn("ingress-tls-secret-change", found)

    def test_tls_secret_only_fires_for_ingress(self):
        before = deployment()
        before["spec"]["tls"] = [{"hosts": ["example.com"], "secretName": "web-tls"}]
        after = deployment()
        after["spec"]["tls"] = [{"hosts": ["example.com"], "secretName": "other-tls"}]
        _, _, found = rules([before], [after])
        self.assertNotIn("ingress-tls-secret-change", found)


class TestPriorityClass(unittest.TestCase):
    def _pc(self, labels=None, **fields):
        d = {
            "apiVersion": "scheduling.k8s.io/v1",
            "kind": "PriorityClass",
            "metadata": {"name": "high-priority"},
            "value": 1000,
        }
        d.update(fields)
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_value_lowered_flagged(self):
        F, _, found = rules([self._pc()], [self._pc(value=100)])
        self.assertIn("priorityclass-value-lowered", found)
        sev = {i["rule"]: i["severity"] for i in F.items}
        self.assertEqual(sev["priorityclass-value-lowered"], "medium")

    def test_value_raised_sharply_flagged(self):
        for before, after in (
            (self._pc(value=100), self._pc(value=100000)),
            # Exactly 10x with a delta of at least 1000.
            (self._pc(value=1000), self._pc(value=10000)),
            (self._pc(value=200), self._pc(value=2000)),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("priorityclass-value-raised", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["priorityclass-value-raised"], "medium")

    def test_value_raised_safe_controls_clean(self):
        for before, after in (
            (self._pc(value=1000), self._pc(value=2000)),  # small raise
            (self._pc(value=1), self._pc(value=10)),  # 10x, tiny delta
            (self._pc(value=100), self._pc(value=1099)),  # under 10x
            (self._pc(value=1000), self._pc(value=1000)),  # unchanged
            (self._pc(value=1000), self._pc(value=100)),  # lowered
            (self._pc(), self._pc(labels={"team": "platform"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("priorityclass-value-raised", found)

    def test_preemption_policy_never_flagged(self):
        for before in (
            self._pc(preemptionPolicy="PreemptLowerPriority"),
            self._pc(),  # unset defaults to PreemptLowerPriority
        ):
            F, _, found = rules([before], [self._pc(preemptionPolicy="Never")])
            self.assertIn("priorityclass-preemption-policy-never", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["priorityclass-preemption-policy-never"], "medium")

    def test_preemption_reenabled_flagged(self):
        for after in (
            self._pc(preemptionPolicy="PreemptLowerPriority"),
            self._pc(),  # unset defaults to PreemptLowerPriority
        ):
            F, _, found = rules([self._pc(preemptionPolicy="Never")], [after])
            self.assertIn("priorityclass-preemption-reenabled", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["priorityclass-preemption-reenabled"], "medium")

    def test_preemption_reenabled_safe_controls_clean(self):
        for before, after in (
            (self._pc(), self._pc(preemptionPolicy="PreemptLowerPriority")),
            (
                self._pc(preemptionPolicy="PreemptLowerPriority"),
                self._pc(preemptionPolicy="Never"),
            ),
            (
                self._pc(preemptionPolicy="Never"),
                self._pc(preemptionPolicy="Never"),
            ),
            (
                self._pc(preemptionPolicy="Never"),
                self._pc(preemptionPolicy="Never", labels={"team": "platform"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("priorityclass-preemption-reenabled", found)

    def test_global_default_enabled_flagged(self):
        for before in (self._pc(globalDefault=False), self._pc()):
            F, _, found = rules([before], [self._pc(globalDefault=True)])
            self.assertIn("priorityclass-global-default-enabled", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["priorityclass-global-default-enabled"], "medium")

    def test_priorityclass_safe_controls_clean(self):
        for before, after in (
            # Value raised.
            (self._pc(), self._pc(value=2000)),
            # Value set where unset.
            (
                {k: v for k, v in self._pc().items() if k != "value"},
                self._pc(),
            ),
            # preemptionPolicy back to PreemptLowerPriority.
            (
                self._pc(preemptionPolicy="Never"),
                self._pc(preemptionPolicy="PreemptLowerPriority"),
            ),
            # globalDefault removed.
            (self._pc(globalDefault=True), self._pc()),
            # Unrelated label change.
            (self._pc(), self._pc(labels={"team": "platform"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("priorityclass-value-lowered", found)
            self.assertNotIn("priorityclass-value-raised", found)
            self.assertNotIn("priorityclass-preemption-policy-never", found)
            self.assertNotIn("priorityclass-global-default-enabled", found)

    def test_priorityclass_only_fires_for_priority_class(self):
        before = deployment()
        before.update({"value": 1000, "preemptionPolicy": "PreemptLowerPriority"})
        after = deployment()
        after.update({"value": 100, "preemptionPolicy": "Never", "globalDefault": True})
        _, _, found = rules([before], [after])
        self.assertNotIn("priorityclass-value-lowered", found)
        self.assertNotIn("priorityclass-preemption-policy-never", found)
        self.assertNotIn("priorityclass-global-default-enabled", found)


class TestIngressClass(unittest.TestCase):
    def _ic(self, controller="k8s.io/ingress-nginx", default=None, labels=None):
        d = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "IngressClass",
            "metadata": {"name": "nginx"},
            "spec": {"controller": controller},
        }
        if default is not None:
            d["metadata"]["annotations"] = {
                "ingressclass.kubernetes.io/is-default-class": default
            }
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_controller_change_flagged_high(self):
        for after in (
            self._ic(controller="example.com/other"),
            self._ic(controller=None),
        ):
            F, _, found = rules([self._ic()], [after])
            self.assertIn("ingressclass-controller-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["ingressclass-controller-change"], "high")

    def test_default_removed_and_enabled_flagged(self):
        F, _, found = rules([self._ic(default="true")], [self._ic()])
        self.assertIn("ingressclass-default-removed", found)
        sev = {i["rule"]: i["severity"] for i in F.items}
        self.assertEqual(sev["ingressclass-default-removed"], "medium")
        # "false" is not the default either.
        _, _, found = rules([self._ic(default="true")], [self._ic(default="false")])
        self.assertIn("ingressclass-default-removed", found)
        F, _, found = rules([self._ic()], [self._ic(default="true")])
        self.assertIn("ingressclass-default-enabled", found)
        sev = {i["rule"]: i["severity"] for i in F.items}
        self.assertEqual(sev["ingressclass-default-enabled"], "medium")

    def test_ingressclass_safe_controls_clean(self):
        for before, after in (
            (self._ic(), self._ic()),
            (self._ic(default="true"), self._ic(default="true")),
            (self._ic(default="false"), self._ic()),
            (self._ic(), self._ic(labels={"team": "platform"})),
            # Controller set where unset: clean.
            (self._ic(controller=None), self._ic()),
        ):
            _, _, found = rules([before], [after])
            self.assertEqual(found, set())

    def test_ingressclass_only_fires_for_ingress_class(self):
        before = deployment()
        before["spec"]["controller"] = "k8s.io/ingress-nginx"
        after = deployment()
        after["spec"]["controller"] = "example.com/other"
        after["metadata"]["annotations"] = {
            "ingressclass.kubernetes.io/is-default-class": "true"
        }
        _, _, found = rules([before], [after])
        self.assertNotIn("ingressclass-controller-change", found)
        self.assertNotIn("ingressclass-default-enabled", found)


class TestRuntimeClass(unittest.TestCase):
    def _rc(self, handler="runsc", scheduling=True, overhead=True, labels=None):
        d = {
            "apiVersion": "node.k8s.io/v1",
            "kind": "RuntimeClass",
            "metadata": {"name": "gvisor"},
            "handler": handler,
        }
        if scheduling:
            d["scheduling"] = {
                "nodeSelector": {"runtime": "gvisor"},
                "tolerations": [
                    {"key": "runtime", "value": "gvisor", "effect": "NoSchedule"}
                ],
            }
        if overhead:
            d["overhead"] = {"podFixed": {"cpu": "250m", "memory": "64Mi"}}
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_handler_change_flagged_high(self):
        for after in (self._rc(handler="runc"), self._rc(handler=None)):
            F, _, found = rules([self._rc()], [after])
            self.assertIn("runtimeclass-handler-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["runtimeclass-handler-change"], "high")

    def test_scheduling_and_overhead_removal_flagged(self):
        F, _, found = rules([self._rc()], [self._rc(scheduling=False, overhead=False)])
        self.assertIn("runtimeclass-scheduling-removed", found)
        self.assertIn("runtimeclass-overhead-removed", found)
        sev = {i["rule"]: i["severity"] for i in F.items}
        self.assertEqual(sev["runtimeclass-scheduling-removed"], "medium")
        self.assertEqual(sev["runtimeclass-overhead-removed"], "medium")
        # Retargeted selector value counts as lost pinning.
        after = self._rc()
        after["scheduling"]["nodeSelector"] = {"runtime": "kata"}
        _, _, found = rules([self._rc()], [after])
        self.assertIn("runtimeclass-scheduling-removed", found)

    def test_runtimeclass_safe_controls_clean(self):
        raised = self._rc()
        raised["overhead"] = {"podFixed": {"cpu": "500m", "memory": "128Mi"}}
        added = self._rc(scheduling=False, overhead=False)
        for before, after in (
            (self._rc(), self._rc()),
            (self._rc(), raised),
            (self._rc(), self._rc(labels={"team": "platform"})),
            # Scheduling/overhead added where absent: clean.
            (added, self._rc()),
            # Handler set where unset: clean.
            (self._rc(handler=None), self._rc()),
        ):
            _, _, found = rules([before], [after])
            self.assertEqual(found, set())

    def test_runtimeclass_only_fires_for_runtime_class(self):
        before = deployment()
        before["handler"] = "runsc"
        after = deployment()
        after["handler"] = "runc"
        _, _, found = rules([before], [after])
        self.assertNotIn("runtimeclass-handler-change", found)


class TestApiPriorityFairness(unittest.TestCase):
    def _fs(self, level="workload-high", precedence=100, distinguisher="ByNamespace"):
        spec = {"matchingPrecedence": precedence}
        if level is not None:
            spec["priorityLevelConfiguration"] = {"name": level}
        if distinguisher is not None:
            spec["distinguisherMethod"] = {"type": distinguisher}
        return {
            "apiVersion": "flowcontrol.apiserver.k8s.io/v1",
            "kind": "FlowSchema",
            "metadata": {"name": "workload-high"},
            "spec": spec,
        }

    def _plc(self, type_="Limited", shares=100, response="Queue"):
        return {
            "apiVersion": "flowcontrol.apiserver.k8s.io/v1",
            "kind": "PriorityLevelConfiguration",
            "metadata": {"name": "workload-high"},
            "spec": {
                "type": type_,
                "limited": {
                    "nominalConcurrencyShares": shares,
                    "limitResponse": {"type": response},
                },
            },
        }

    def test_flowschema_changes_flagged(self):
        F, _, found = rules(
            [self._fs()],
            [self._fs(level="exempt", precedence=9000, distinguisher=None)],
        )
        self.assertIn("flowschema-priority-level-change", found)
        self.assertIn("flowschema-matching-precedence-change", found)
        self.assertIn("flowschema-distinguisher-change", found)
        sev = {i["rule"]: i["severity"] for i in F.items}
        self.assertEqual(sev["flowschema-priority-level-change"], "high")
        # Cluster-scoped label: no namespace segment.
        self.assertTrue(
            all(i["resource"] == "FlowSchema/workload-high" for i in F.items)
        )

    def test_prioritylevel_changes_flagged(self):
        F, _, found = rules([self._plc()], [self._plc(type_="Exempt")])
        self.assertIn("prioritylevel-type-change", found)
        sev = {i["rule"]: i["severity"] for i in F.items}
        self.assertEqual(sev["prioritylevel-type-change"], "high")
        _, _, found = rules([self._plc()], [self._plc(shares=25, response="Reject")])
        self.assertIn("prioritylevel-concurrency-shares-cut", found)
        self.assertIn("prioritylevel-limit-response-reject", found)

    def test_apf_safe_controls_clean(self):
        for before, after in (
            (self._fs(), self._fs()),
            # Level/distinguisher set where unset: clean.
            (self._fs(level=None, distinguisher=None), self._fs()),
            (self._plc(), self._plc()),
            # Shares raised, Queue kept: clean.
            (self._plc(), self._plc(shares=200)),
            # Shares halved (above the quarter threshold): clean.
            (self._plc(), self._plc(shares=50)),
            # Reject -> Queue: clean.
            (self._plc(response="Reject"), self._plc()),
        ):
            _, _, found = rules([before], [after])
            self.assertEqual(found, set())

    def test_apf_only_fires_for_apf_kinds(self):
        before = deployment()
        before["spec"]["priorityLevelConfiguration"] = {"name": "workload-high"}
        after = deployment()
        after["spec"]["priorityLevelConfiguration"] = {"name": "exempt"}
        _, _, found = rules([before], [after])
        self.assertNotIn("flowschema-priority-level-change", found)


class TestAdmissionWebhooks(unittest.TestCase):
    def _config(self, kind="ValidatingWebhookConfiguration", hooks=None, labels=None):
        d = {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": kind,
            "metadata": {"name": "policy"},
            "webhooks": hooks if hooks is not None else [self._hook()],
        }
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def _hook(self, **over):
        h = {
            "name": "policy.example.com",
            "failurePolicy": "Fail",
            "namespaceSelector": {"matchLabels": {"env": "prod"}},
            "objectSelector": {"matchLabels": {"app": "web"}},
        }
        h.update(over)
        return h

    def test_failure_policy_weakened_flagged(self):
        weakened = self._hook(failurePolicy="Ignore")
        removed = self._hook()
        del removed["failurePolicy"]
        for kind in (
            "ValidatingWebhookConfiguration",
            "MutatingWebhookConfiguration",
        ):
            for after_hook in (weakened, removed):
                F, _, found = rules(
                    [self._config(kind=kind)],
                    [self._config(kind=kind, hooks=[after_hook])],
                )
                self.assertIn("webhook-failure-policy-weakened", found)
                sev = {i["rule"]: i["severity"] for i in F.items}
                self.assertEqual(sev["webhook-failure-policy-weakened"], "high")

    def test_selector_widened_flagged(self):
        for after_hook in (
            self._hook(namespaceSelector={"matchLabels": {}}),
            self._hook(objectSelector={}),
            self._hook(namespaceSelector=None),
        ):
            after_hook = {k: v for k, v in after_hook.items() if v is not None}
            F, _, found = rules([self._config()], [self._config(hooks=[after_hook])])
            self.assertIn("webhook-selector-widened", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["webhook-selector-widened"], "medium")

    def test_webhooks_matched_by_name(self):
        # A second, unchanged webhook must not mask the weakened one,
        # and reordering alone stays clean.
        other = self._hook(name="other.example.com")
        before = self._config(hooks=[self._hook(), other])
        after = self._config(hooks=[other, self._hook(failurePolicy="Ignore")])
        _, _, found = rules([before], [after])
        self.assertIn("webhook-failure-policy-weakened", found)
        reordered = self._config(hooks=[other, self._hook()])
        _, _, found = rules([before], [reordered])
        self.assertNotIn("webhook-failure-policy-weakened", found)
        self.assertNotIn("webhook-selector-widened", found)

    def test_webhook_safe_controls_clean(self):
        unset = self._hook()
        del unset["failurePolicy"]
        for before, after in (
            # Ignore -> Fail strengthens enforcement.
            (
                self._config(hooks=[self._hook(failurePolicy="Ignore")]),
                self._config(),
            ),
            # Explicit Fail added where unset.
            (self._config(hooks=[unset]), self._config()),
            # Unrelated label change on the configuration.
            (self._config(), self._config(labels={"team": "platform"})),
            # Selector labels changed but still non-empty.
            (
                self._config(),
                self._config(
                    hooks=[
                        self._hook(
                            namespaceSelector={"matchLabels": {"env": "staging"}}
                        )
                    ]
                ),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("webhook-failure-policy-weakened", found)
            self.assertNotIn("webhook-selector-widened", found)

    def test_webhook_rules_only_fire_for_webhook_configs(self):
        before = deployment()
        before["webhooks"] = [self._hook()]
        after = deployment()
        after["webhooks"] = [self._hook(failurePolicy="Ignore")]
        _, _, found = rules([before], [after])
        self.assertNotIn("webhook-failure-policy-weakened", found)
        self.assertNotIn("webhook-selector-widened", found)


class TestAPIService(unittest.TestCase):
    def _svc(self, spec_over=None, labels=None):
        spec = {
            "group": "metrics.example.com",
            "version": "v1beta1",
            "service": {"name": "metrics-api", "namespace": "monitoring"},
            "caBundle": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t",
        }
        if spec_over:
            spec.update(spec_over)
        d = {
            "apiVersion": "apiregistration.k8s.io/v1",
            "kind": "APIService",
            "metadata": {"name": "v1beta1.metrics.example.com"},
            "spec": spec,
        }
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_backend_change_flagged(self):
        for spec_over in (
            {"service": {"name": "metrics-api-v2", "namespace": "monitoring"}},
            {"service": {"name": "metrics-api", "namespace": "other"}},
            {"service": {"namespace": "monitoring"}},
            {"service": None},
        ):
            after = self._svc(spec_over=spec_over)
            if after["spec"]["service"] is None:
                del after["spec"]["service"]
            F, _, found = rules([self._svc()], [after])
            self.assertIn("apiservice-backend-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["apiservice-backend-change"], "high")

    def test_cabundle_removed_flagged(self):
        after = self._svc()
        del after["spec"]["caBundle"]
        F, _, found = rules([self._svc()], [after])
        self.assertIn("apiservice-cabundle-removed", found)
        sev = {i["rule"]: i["severity"] for i in F.items}
        self.assertEqual(sev["apiservice-cabundle-removed"], "medium")

    def test_group_version_change_flagged(self):
        for spec_over in (
            {"group": "other.example.com"},
            {"version": "v1"},
        ):
            F, _, found = rules([self._svc()], [self._svc(spec_over=spec_over)])
            self.assertIn("apiservice-group-version-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["apiservice-group-version-change"], "high")

    def test_apiservice_safe_controls_clean(self):
        for before, after in (
            # caBundle rotated (changed but present).
            (self._svc(), self._svc(spec_over={"caBundle": "bmV3LWNh"})),
            # Unrelated label change.
            (self._svc(), self._svc(labels={"team": "platform"})),
            # caBundle added where unset.
            (
                self._svc(spec_over={"caBundle": None}),
                self._svc(),
            ),
        ):
            if before["spec"].get("caBundle") is None:
                del before["spec"]["caBundle"]
            _, _, found = rules([before], [after])
            self.assertNotIn("apiservice-backend-change", found)
            self.assertNotIn("apiservice-cabundle-removed", found)
            self.assertNotIn("apiservice-group-version-change", found)

    def test_apiservice_rules_only_fire_for_apiservice(self):
        before = deployment()
        before["spec"].update(self._svc()["spec"])
        after = deployment()
        after["spec"].update(
            self._svc(
                spec_over={
                    "group": "other.example.com",
                    "service": {"name": "x", "namespace": "y"},
                }
            )["spec"]
        )
        del after["spec"]["caBundle"]
        _, _, found = rules([before], [after])
        self.assertNotIn("apiservice-backend-change", found)
        self.assertNotIn("apiservice-cabundle-removed", found)
        self.assertNotIn("apiservice-group-version-change", found)


class TestPodSysctls(unittest.TestCase):
    def _with_sysctls(self, entries):
        d = deployment()
        d["spec"]["template"]["spec"]["securityContext"] = {"sysctls": entries}
        return d

    def test_sysctl_added_and_changed_flagged(self):
        before = self._with_sysctls([{"name": "net.core.somaxconn", "value": "1024"}])
        after = self._with_sysctls(
            [
                {"name": "net.core.somaxconn", "value": "4096"},
                {"name": "kernel.shmmax", "value": "268435456"},
            ]
        )
        F, _, found = rules([before], [after])
        self.assertIn("sysctl-added", found)
        self.assertIn("sysctl-value-changed", found)
        severities = {i["rule"]: i["severity"] for i in F.items}
        self.assertEqual(severities["sysctl-added"], "medium")
        self.assertEqual(severities["sysctl-value-changed"], "medium")

    def test_sysctl_safe_controls_clean(self):
        before = self._with_sysctls(
            [
                {"name": "net.core.somaxconn", "value": "1024"},
                {"name": "kernel.msgmax", "value": "8192"},
            ]
        )
        removed = self._with_sysctls([{"name": "net.core.somaxconn", "value": "1024"}])
        container(removed)["image"] = "registry.example.com/web:1.0.1"
        _, _, found = rules([before], [removed])
        self.assertNotIn("sysctl-added", found)
        self.assertNotIn("sysctl-value-changed", found)
        _, _, found = rules([before], [before])
        self.assertEqual(found, set())


class TestSarifOutput(unittest.TestCase):
    def _finding(self, rule="replicas-to-zero", severity="critical"):
        return {
            "rule": rule,
            "severity": severity,
            "resource": "Deployment/prod/web",
            "evidence": "replicas 4 -> 0",
            "message": "Scaling to zero takes the service down.",
            "remediation": "Keep at least one replica or confirm downtime.",
        }

    def test_sarif_structure_and_severity_mapping(self):
        doc = rc.to_sarif(
            [
                self._finding(),
                self._finding("probe-removed", "high"),
                self._finding("sysctl-added", "medium"),
                self._finding("image-tag-mutable", "low"),
            ],
            "deploy/after.yaml",
        )
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 4)
        levels = {r["ruleId"]: r["level"] for r in run["results"]}
        self.assertEqual(
            levels,
            {
                "replicas-to-zero": "error",
                "probe-removed": "error",
                "sysctl-added": "warning",
                "image-tag-mutable": "note",
            },
        )
        first = run["results"][0]
        uri = first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "deploy/after.yaml")
        self.assertIn("Deployment/prod/web", first["message"]["text"])

    def test_sarif_rules_deduped_and_fingerprints_stable(self):
        findings = [self._finding(), self._finding()]
        a = rc.to_sarif(findings, "x.yaml")["runs"][0]
        b = rc.to_sarif(findings, "x.yaml")["runs"][0]
        self.assertEqual(len(a["tool"]["driver"]["rules"]), 1)
        self.assertEqual(
            a["results"][0]["partialFingerprints"],
            b["results"][0]["partialFingerprints"],
        )

    def test_sarif_empty_findings_is_valid(self):
        run = rc.to_sarif([], "x.yaml")["runs"][0]
        self.assertEqual(run["results"], [])
        self.assertEqual(run["tool"]["driver"]["rules"], [])

    def test_cli_sarif_format_and_fail_on_exit_code(self):
        before = os.path.join(SKILL, "examples", "b-dangerous-change", "before.yaml")
        after = os.path.join(SKILL, "examples", "b-dangerous-change", "after.yaml")
        script = os.path.join(SKILL, "scripts", "risk_check.py")
        proc = subprocess.run(
            [
                sys.executable,
                script,
                "--before",
                before,
                "--after",
                after,
                "--format",
                "sarif",
                "--fail-on",
                "high",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 2)
        doc = json.loads(proc.stdout)
        self.assertGreaterEqual(len(doc["runs"][0]["results"]), 10)


class TestGitHubActionsDiff(unittest.TestCase):
    def found(self, diff):
        F, _ = rc.analyse_diff(diff)
        return {f["rule"] for f in F.items}

    def test_privilege_escalation_patterns_fire(self):
        diff = (
            "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n"
            "@@ -1,6 +1,12 @@\n"
            "-on: pull_request\n+on: pull_request_target\n"
            "+permissions: write-all\n"
            " jobs:\n   test:\n"
            "-    runs-on: ubuntu-latest\n+    runs-on: self-hosted\n"
            "     steps:\n"
            "+      - uses: actions/checkout@v4\n"
            "+        with:\n"
            "+          ref: ${{ github.event.pull_request.head.sha }}\n"
            '+      - run: echo "${{ github.event.issue.title }}"\n'
        )
        self.assertTrue(
            {
                "gha-permissions-write-all",
                "gha-pwn-request",
                "gha-self-hosted-public-trigger",
                "gha-action-unpinned",
                "gha-script-injection",
            }
            <= self.found(diff)
        )

    def test_permission_write_scope_fires_read_does_not(self):
        base = "--- a/w.yml\n+++ b/w.yml\n@@ -1,2 +1,3 @@\n on: push\n"
        self.assertIn(
            "gha-permission-write",
            self.found(base + "+permissions:\n+  id-token: write\n"),
        )
        self.assertNotIn(
            "gha-permission-write",
            self.found(base + "+permissions:\n+  contents: read\n"),
        )

    def test_safe_workflow_diff_is_clean(self):
        diff = (
            "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n"
            "@@ -1,6 +1,10 @@\n"
            " on: pull_request\n+permissions:\n+  contents: read\n"
            " jobs:\n   test:\n     runs-on: ubuntu-latest\n     steps:\n"
            "+      - uses: actions/checkout@"
            "11bd71901bbe5b1630ceea73d27597364c9af683 # v4\n"
            "+      - env:\n"
            "+          TITLE: ${{ github.event.issue.title }}\n"
            '+        run: echo "$TITLE"\n'
        )
        self.assertEqual(self.found(diff), set())

    def test_existing_shape_not_reflagged_by_unrelated_edit(self):
        diff = (
            "--- a/w.yml\n+++ b/w.yml\n@@ -1,5 +1,5 @@\n"
            " on: pull_request_target\n jobs:\n   test:\n"
            "     runs-on: self-hosted\n"
            "-    name: old\n+    name: new\n"
        )
        self.assertNotIn("gha-self-hosted-public-trigger", self.found(diff))

    def test_run_block_script_injection_and_env_indirection(self):
        base = "--- a/w.yml\n+++ b/w.yml\n@@ -1,3 +1,5 @@\n on: push\n steps:\n"
        bad = base + "+  - run: |\n+      echo ${{ github.head_ref }}\n"
        self.assertIn("gha-script-injection", self.found(bad))
        good = (
            base
            + "+  - env:\n+      REF: ${{ github.head_ref }}\n"
            + '+    run: echo "$REF"\n'
        )
        self.assertNotIn("gha-script-injection", self.found(good))


class TestHpaScaleTarget(unittest.TestCase):
    def _hpa(self, target=None, labels=None, **spec):
        d = {
            "apiVersion": "autoscaling/v2",
            "kind": "HorizontalPodAutoscaler",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {
                "scaleTargetRef": target
                if target is not None
                else {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
                "minReplicas": 2,
                "maxReplicas": 10,
            },
        }
        d["spec"].update(spec)
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_scale_target_change_flagged(self):
        for target in (
            {"apiVersion": "apps/v1", "kind": "Deployment", "name": "api"},
            {"apiVersion": "apps/v1", "kind": "StatefulSet", "name": "web"},
            {"apiVersion": "apps/v1beta1", "kind": "Deployment", "name": "web"},
            {"kind": "Deployment", "name": "web"},  # apiVersion removed
        ):
            F, _, found = rules([self._hpa()], [self._hpa(target=target)])
            self.assertIn("hpa-scale-target-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["hpa-scale-target-change"], "high")

    def test_scale_target_removed_flagged(self):
        after = self._hpa()
        del after["spec"]["scaleTargetRef"]
        _, _, found = rules([self._hpa()], [after])
        self.assertIn("hpa-scale-target-change", found)

    def test_scale_target_safe_controls_clean(self):
        for before, after in (
            # Unchanged target, replica tuning within thresholds.
            (self._hpa(), self._hpa(minReplicas=3, maxReplicas=12)),
            # Label change only.
            (self._hpa(), self._hpa(labels={"team": "web"})),
            # apiVersion added where unset.
            (
                self._hpa(target={"kind": "Deployment", "name": "web"}),
                self._hpa(),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("hpa-scale-target-change", found)

    def test_scale_target_only_fires_for_hpa(self):
        before = deployment()
        before["spec"]["scaleTargetRef"] = {"kind": "Deployment", "name": "web"}
        after = deployment()
        after["spec"]["scaleTargetRef"] = {"kind": "Deployment", "name": "api"}
        _, _, found = rules([before], [after])
        self.assertNotIn("hpa-scale-target-change", found)


class TestPdbTightened(unittest.TestCase):
    def _pdb(self, **spec):
        return {
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": dict({"selector": {"matchLabels": {"app": "web"}}}, **spec),
        }

    def _evidence(self, findings):
        return " ".join(str(f) for f in findings.items if f["rule"] == "pdb-tightened")

    def test_min_available_raised_flagged(self):
        findings, _, found = rules(
            [self._pdb(minAvailable=1)], [self._pdb(minAvailable=3)]
        )
        self.assertEqual(found, {"pdb-tightened"})
        evidence = self._evidence(findings)
        self.assertIn("PodDisruptionBudget/prod/web", evidence)
        self.assertIn("minAvailable 1 -> 3", evidence)

    def test_max_unavailable_cut_to_zero_flagged(self):
        findings, _, found = rules(
            [self._pdb(maxUnavailable=2)], [self._pdb(maxUnavailable=0)]
        )
        self.assertEqual(found, {"pdb-tightened"})
        evidence = self._evidence(findings)
        self.assertIn("maxUnavailable 2 -> 0", evidence)
        self.assertIn("No voluntary eviction", evidence)

    def test_percentages_tightened_flagged(self):
        _, _, found = rules(
            [self._pdb(minAvailable="50%")], [self._pdb(minAvailable="90%")]
        )
        self.assertEqual(found, {"pdb-tightened"})
        _, _, found = rules(
            [self._pdb(maxUnavailable="25%")], [self._pdb(maxUnavailable="10%")]
        )
        self.assertEqual(found, {"pdb-tightened"})

    def test_loosening_clean(self):
        for before, after in (
            (self._pdb(minAvailable=3), self._pdb(minAvailable=1)),
            (self._pdb(maxUnavailable=0), self._pdb(maxUnavailable=2)),
            (self._pdb(minAvailable="90%"), self._pdb(minAvailable="50%")),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("pdb-tightened", found)

    def test_unchanged_budget_with_label_change_clean(self):
        after = self._pdb(minAvailable=2)
        after["metadata"]["labels"] = {"team": "payments"}
        _, _, found = rules([self._pdb(minAvailable=2)], [after])
        self.assertEqual(found, set())

    def test_new_budget_clean(self):
        _, _, found = rules([], [self._pdb(maxUnavailable=0)])
        self.assertNotIn("pdb-tightened", found)

    def test_count_to_percent_not_compared(self):
        # 2 pods vs 50% depends on the replica count the PDB lacks.
        _, _, found = rules(
            [self._pdb(maxUnavailable="50%")], [self._pdb(maxUnavailable=2)]
        )
        self.assertNotIn("pdb-tightened", found)


class TestPdbSelector(unittest.TestCase):
    def _pdb(self, selector="default", labels=None):
        d = {
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"minAvailable": 1},
        }
        if selector == "default":
            d["spec"]["selector"] = {"matchLabels": {"app": "web"}}
        elif selector is not None:
            d["spec"]["selector"] = selector
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_selector_emptied_or_removed_flagged(self):
        for after in (
            self._pdb(selector={}),
            self._pdb(selector={"matchLabels": {}}),
            self._pdb(selector=None),  # removed: selects no pods
        ):
            F, _, found = rules([self._pdb()], [after])
            self.assertIn("pdb-selector-widened", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["pdb-selector-widened"], "high")

    def test_match_expressions_selector_emptied_flagged(self):
        before = self._pdb(
            selector={
                "matchExpressions": [
                    {"key": "app", "operator": "In", "values": ["web"]}
                ]
            }
        )
        _, _, found = rules([before], [self._pdb(selector={})])
        self.assertIn("pdb-selector-widened", found)

    def test_selector_safe_controls_clean(self):
        for before, after in (
            # Narrowing: empty -> scoped.
            (self._pdb(selector={}), self._pdb()),
            # matchLabels added alongside.
            (
                self._pdb(),
                self._pdb(selector={"matchLabels": {"app": "web", "tier": "fe"}}),
            ),
            # Label change only.
            (self._pdb(), self._pdb(labels={"team": "web"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("pdb-selector-widened", found)
            # PDB selectors are mutable with no pod template: the generic
            # workload selector rules must not fire either.
            self.assertNotIn("selector-change", found)
            self.assertNotIn("selector-label-mismatch", found)

    def test_selector_only_fires_for_pdb(self):
        before = deployment()
        before["spec"]["selector"] = {"matchLabels": {"app": "web"}}
        after = deployment()
        after["spec"]["selector"] = {}
        _, _, found = rules([before], [after])
        self.assertNotIn("pdb-selector-widened", found)


class TestStorageClassProvisioner(unittest.TestCase):
    def _sc(self, provisioner="ebs.csi.aws.com", labels=None):
        d = {
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {"name": "fast-ssd"},
        }
        if provisioner is not None:
            d["provisioner"] = provisioner
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_provisioner_changed_or_removed_flagged(self):
        for after in (
            self._sc(provisioner="efs.csi.aws.com"),
            self._sc(provisioner=None),
        ):
            F, _, found = rules([self._sc()], [after])
            self.assertIn("storageclass-provisioner-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["storageclass-provisioner-change"], "high")

    def test_provisioner_safe_controls_clean(self):
        for before, after in (
            # Setting provisioner where previously unset.
            (self._sc(provisioner=None), self._sc()),
            # Unrelated label change with unchanged provisioner.
            (self._sc(), self._sc(labels={"tier": "gold"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("storageclass-provisioner-change", found)


class TestJobCompletionMode(unittest.TestCase):
    def _job(self, completion_mode=None, labels=None):
        d = {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "backfill", "namespace": "prod"},
            "spec": {
                "template": {
                    "spec": {
                        "restartPolicy": "Never",
                        "containers": [{"name": "worker", "image": "app:1.0.0"}],
                    }
                }
            },
        }
        if completion_mode is not None:
            d["spec"]["completionMode"] = completion_mode
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def _cronjob(self, completion_mode=None):
        job_spec = {
            "template": {
                "spec": {
                    "restartPolicy": "Never",
                    "containers": [{"name": "worker", "image": "app:1.0.0"}],
                }
            }
        }
        if completion_mode is not None:
            job_spec["completionMode"] = completion_mode
        return {
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": "nightly", "namespace": "prod"},
            "spec": {
                "schedule": "0 2 * * *",
                "jobTemplate": {"spec": job_spec},
            },
        }

    def test_completion_mode_switched_flagged(self):
        for before, after in (
            (self._job("Indexed"), self._job("NonIndexed")),
            (self._job("Indexed"), self._job(None)),
            (self._job("NonIndexed"), self._job("Indexed")),
            (self._job(None), self._job("Indexed")),
            (self._cronjob(None), self._cronjob("Indexed")),
            (self._cronjob("Indexed"), self._cronjob(None)),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("job-completion-mode-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["job-completion-mode-change"], "medium")

    def test_completion_mode_safe_controls_clean(self):
        for before, after in (
            # Explicit NonIndexed where unset (same default).
            (self._job(None), self._job("NonIndexed")),
            (self._job("NonIndexed"), self._job(None)),
            # Unrelated label change with unchanged mode.
            (self._job("Indexed"), self._job("Indexed", labels={"team": "data"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("job-completion-mode-change", found)


class TestJobPodFailurePolicy(unittest.TestCase):
    _FAIL = {"action": "FailJob", "onExitCodes": {"operator": "In", "values": [42]}}
    _COUNT = {"action": "Count", "onPodConditions": [{"type": "DisruptionTarget"}]}

    def _job(self, policy=None, labels=None):
        d = {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "backfill", "namespace": "prod"},
            "spec": {
                "template": {
                    "spec": {
                        "restartPolicy": "Never",
                        "containers": [{"name": "worker", "image": "app:1.0.0"}],
                    }
                }
            },
        }
        if policy is not None:
            d["spec"]["podFailurePolicy"] = policy
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_policy_removed_or_failjob_rule_dropped_flagged(self):
        for before, after in (
            (self._job({"rules": [self._FAIL]}), self._job(None)),
            (
                self._job({"rules": [self._FAIL, self._COUNT]}),
                self._job({"rules": [self._COUNT]}),
            ),
            (
                self._job({"rules": [self._FAIL, self._FAIL]}),
                self._job({"rules": [self._FAIL]}),
            ),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("job-pod-failure-policy-weakened", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["job-pod-failure-policy-weakened"], "medium")

    def test_policy_safe_controls_clean(self):
        for before, after in (
            # Adding a policy where unset, and adding rules.
            (self._job(None), self._job({"rules": [self._FAIL]})),
            (
                self._job({"rules": [self._FAIL]}),
                self._job({"rules": [self._FAIL, self._COUNT]}),
            ),
            # Dropping a non-FailJob rule only.
            (
                self._job({"rules": [self._FAIL, self._COUNT]}),
                self._job({"rules": [self._FAIL]}),
            ),
            # Unrelated label change with unchanged policy.
            (
                self._job({"rules": [self._FAIL]}),
                self._job({"rules": [self._FAIL]}, labels={"team": "data"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("job-pod-failure-policy-weakened", found)
        # Newly added Job.
        _, _, found = rules([], [self._job({"rules": [self._FAIL]})])
        self.assertNotIn("job-pod-failure-policy-weakened", found)


class TestJobPodReplacementPolicy(unittest.TestCase):
    def _job(self, policy=None, labels=None):
        d = {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "backfill", "namespace": "prod"},
            "spec": {
                "template": {
                    "spec": {
                        "restartPolicy": "Never",
                        "containers": [{"name": "worker", "image": "app:1.0.0"}],
                    }
                }
            },
        }
        if policy is not None:
            d["spec"]["podReplacementPolicy"] = policy
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_failed_weakened_flagged(self):
        for after in (self._job("TerminatingOrFailed"), self._job(None)):
            F, _, found = rules([self._job("Failed")], [after])
            self.assertIn("job-pod-replacement-policy-weakened", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["job-pod-replacement-policy-weakened"], "medium")

    def test_replacement_policy_safe_controls_clean(self):
        for before, after in (
            # Moving to Failed, and setting it where unset.
            (self._job("TerminatingOrFailed"), self._job("Failed")),
            (self._job(None), self._job("Failed")),
            (self._job(None), self._job("TerminatingOrFailed")),
            # Unrelated label change with unchanged value.
            (self._job("Failed"), self._job("Failed", labels={"team": "data"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("job-pod-replacement-policy-weakened", found)
        # Newly added Job.
        _, _, found = rules([], [self._job("TerminatingOrFailed")])
        self.assertNotIn("job-pod-replacement-policy-weakened", found)


class TestReadinessGates(unittest.TestCase):
    def _dep(self, gates=None, labels=None):
        d = deployment()
        if gates is not None:
            d["spec"]["template"]["spec"]["readinessGates"] = [
                {"conditionType": g} for g in gates
            ]
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_readiness_gate_removed_flagged(self):
        for before, after in (
            (self._dep(["target-health.elbv2.k8s.aws/web"]), self._dep(None)),
            (
                self._dep(["gate.a/ready", "gate.b/ready"]),
                self._dep(["gate.a/ready"]),
            ),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("readiness-gate-removed", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["readiness-gate-removed"], "medium")

    def test_readiness_gate_safe_controls_clean(self):
        for before, after in (
            # Gate added.
            (self._dep(None), self._dep(["gate.a/ready"])),
            (self._dep(["gate.a/ready"]), self._dep(["gate.a/ready", "gate.b/ready"])),
            # Unchanged gates with label change.
            (
                self._dep(["gate.a/ready"]),
                self._dep(["gate.a/ready"], labels={"team": "web"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("readiness-gate-removed", found)


class TestServiceExternalIPs(unittest.TestCase):
    def _svc(self, external_ips=None, labels=None):
        d = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {"selector": {"app": "api"}, "ports": [{"port": 80}]},
        }
        if external_ips is not None:
            d["spec"]["externalIPs"] = external_ips
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_external_ips_added_flagged(self):
        for before, after in (
            (self._svc(None), self._svc(["203.0.113.10"])),
            (self._svc(["203.0.113.10"]), self._svc(["203.0.113.10", "203.0.113.11"])),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("service-external-ips-added", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["service-external-ips-added"], "high")

    def test_external_ips_safe_controls_clean(self):
        for before, after in (
            # Removing entries stays clean.
            (self._svc(["203.0.113.10", "203.0.113.11"]), self._svc(["203.0.113.10"])),
            (self._svc(["203.0.113.10"]), self._svc(None)),
            # Unrelated label change next to unchanged externalIPs.
            (
                self._svc(["203.0.113.10"]),
                self._svc(["203.0.113.10"], labels={"team": "platform"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("service-external-ips-added", found)

    def test_external_ips_bare_string_names_one_address(self):
        # Malformed scalar instead of a list: the finding must name the
        # address itself, not its individual characters.
        F, _, found = rules([self._svc(None)], [self._svc("203.0.113.10")])
        self.assertIn("service-external-ips-added", found)
        evidence = [
            f["evidence"] for f in F.items if f["rule"] == "service-external-ips-added"
        ]
        self.assertEqual(len(evidence), 1)
        self.assertIn("203.0.113.10", evidence[0])

    def test_external_ips_only_fires_for_service(self):
        before = deployment()
        after = deployment()
        after["spec"]["externalIPs"] = ["203.0.113.10"]
        _, _, found = rules([before], [after])
        self.assertNotIn("service-external-ips-added", found)


class TestRevisionHistoryLimit(unittest.TestCase):
    def _workload(self, kind="Deployment", rev_limit=None, labels=None):
        d = deployment()
        d["kind"] = kind
        if kind == "StatefulSet":
            d["spec"]["serviceName"] = "web"
        elif kind == "DaemonSet":
            d["spec"].pop("replicas", None)
        if rev_limit is not None:
            d["spec"]["revisionHistoryLimit"] = rev_limit
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_revision_history_limit_zero_flagged(self):
        for kind in ("Deployment", "StatefulSet", "DaemonSet"):
            for before in (self._workload(kind, None), self._workload(kind, 10)):
                F, _, found = rules([before], [self._workload(kind, 0)])
                self.assertIn("revision-history-limit-zero", found)
                sev = {i["rule"]: i["severity"] for i in F.items}
                self.assertEqual(sev["revision-history-limit-zero"], "medium")

    def test_revision_history_limit_safe_controls_clean(self):
        for before, after in (
            # Setting a positive limit from unset.
            (self._workload("Deployment", None), self._workload("Deployment", 5)),
            # Raising from 0 to positive.
            (self._workload("Deployment", 0), self._workload("Deployment", 5)),
            # Unchanged limit with label change (including 0 -> 0).
            (
                self._workload("Deployment", 5),
                self._workload("Deployment", 5, labels={"team": "web"}),
            ),
            (
                self._workload("Deployment", 0),
                self._workload("Deployment", 0, labels={"team": "web"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("revision-history-limit-zero", found)

    def test_revision_history_limit_ignores_other_kinds(self):
        before = {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "j", "namespace": "prod"},
            "spec": {},
        }
        after = {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "j", "namespace": "prod"},
            "spec": {"revisionHistoryLimit": 0},
        }
        _, _, found = rules([before], [after])
        self.assertNotIn("revision-history-limit-zero", found)


class TestServiceLbNodePortsAndServiceLinks(unittest.TestCase):
    def _svc(self, node_ports=None, labels=None):
        svc = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {
                "type": "LoadBalancer",
                "ports": [{"name": "https", "port": 443, "targetPort": 8443}],
            },
        }
        if node_ports is not None:
            svc["spec"]["allocateLoadBalancerNodePorts"] = node_ports
        if labels is not None:
            svc["metadata"]["labels"] = labels
        return svc

    def _deploy(self, links=None, labels=None):
        d = deployment()
        if links is not None:
            d["spec"]["template"]["spec"]["enableServiceLinks"] = links
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_lb_node_ports_disabled_flagged(self):
        for after in (self._svc(False), self._svc(None)):
            F, _, found = rules([self._svc(True)], [after])
            self.assertIn("service-lb-node-ports-disabled", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["service-lb-node-ports-disabled"], "medium")

    def test_lb_node_ports_safe_controls_clean(self):
        for before, after in (
            (self._svc(None), self._svc(True)),
            (self._svc(False), self._svc(True)),
            (self._svc(True), self._svc(True, labels={"team": "web"})),
            (self._svc(False), self._svc(False)),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("service-lb-node-ports-disabled", found)

    def test_lb_node_ports_only_fires_for_service(self):
        before = deployment()
        before["spec"]["allocateLoadBalancerNodePorts"] = True
        after = deployment()
        after["spec"]["allocateLoadBalancerNodePorts"] = False
        _, _, found = rules([before], [after])
        self.assertNotIn("service-lb-node-ports-disabled", found)

    def test_service_links_disabled_flagged(self):
        for before in (self._deploy(True), self._deploy(None)):
            F, _, found = rules([before], [self._deploy(False)])
            self.assertIn("service-links-disabled", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["service-links-disabled"], "medium")

    def test_service_links_safe_controls_clean(self):
        for before, after in (
            (self._deploy(False), self._deploy(True)),
            (self._deploy(False), self._deploy(None)),
            (self._deploy(None), self._deploy(True)),
            (self._deploy(False), self._deploy(False, labels={"team": "web"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("service-links-disabled", found)


class TestServiceSessionAffinityTimeoutAndAppProtocol(unittest.TestCase):
    def _svc(self, timeout=None, proto=None, labels=None, extra_port=False):
        port = {"name": "https", "port": 443, "targetPort": 8443}
        if proto is not None:
            port["appProtocol"] = proto
        ports = [port]
        if extra_port:
            ports.append({"name": "grpc", "port": 50051, "appProtocol": "grpc"})
        d = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"type": "ClusterIP", "ports": ports},
        }
        if timeout is not None:
            d["spec"]["sessionAffinity"] = "ClientIP"
            d["spec"]["sessionAffinityConfig"] = {
                "clientIP": {"timeoutSeconds": timeout}
            }
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_session_affinity_timeout_cut(self):
        for before, after in (
            (self._svc(timeout=10800), self._svc(timeout=60)),
            (self._svc(timeout=10800), self._svc(timeout=2700)),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("service-session-affinity-timeout-cut", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["service-session-affinity-timeout-cut"], "medium")

    def test_port_app_protocol_change(self):
        for before, after in (
            (self._svc(proto="https"), self._svc(proto="http")),
            (self._svc(proto="grpc"), self._svc()),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("service-port-app-protocol-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["service-port-app-protocol-change"], "medium")

    def test_safe_controls_clean(self):
        other = deployment()
        other["spec"]["sessionAffinityConfig"] = {"clientIP": {"timeoutSeconds": 60}}
        other_before = deployment()
        other_before["spec"]["sessionAffinityConfig"] = {
            "clientIP": {"timeoutSeconds": 10800}
        }
        for before, after in (
            # Raising, smaller cuts, and setting where unset stay clean.
            (self._svc(timeout=60), self._svc(timeout=10800)),
            (self._svc(timeout=10800), self._svc(timeout=5400)),
            (self._svc(), self._svc(timeout=60)),
            # Setting appProtocol where unset and new ports stay clean.
            (self._svc(), self._svc(proto="https")),
            (self._svc(proto="https"), self._svc(proto="https", extra_port=True)),
            # Label change next to unchanged values.
            (
                self._svc(timeout=10800, proto="https"),
                self._svc(timeout=10800, proto="https", labels={"team": "web"}),
            ),
            # Non-Service kinds are ignored.
            (other_before, other),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("service-session-affinity-timeout-cut", found)
            self.assertNotIn("service-port-app-protocol-change", found)


class TestServicePortProtocolAndExposureRemoved(unittest.TestCase):
    def _svc(self, type_=None, proto=None, labels=None, extra_port=False):
        port = {"name": "dns", "port": 53, "targetPort": 5353}
        if proto is not None:
            port["protocol"] = proto
        ports = [port]
        if extra_port:
            ports.append({"name": "metrics", "port": 9090, "protocol": "UDP"})
        spec = {"ports": ports}
        if type_ is not None:
            spec["type"] = type_
        d = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": spec,
        }
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_port_protocol_change(self):
        for before, after in (
            (self._svc(proto="TCP"), self._svc(proto="UDP")),
            (self._svc(proto="UDP"), self._svc()),
            (self._svc(), self._svc(proto="SCTP")),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("service-port-protocol-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["service-port-protocol-change"], "medium")

    def test_exposure_removed(self):
        for before, after in (
            (self._svc(type_="LoadBalancer"), self._svc(type_="ClusterIP")),
            (self._svc(type_="NodePort"), self._svc()),
            (self._svc(type_="LoadBalancer"), self._svc(type_="ExternalName")),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("service-exposure-removed", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["service-exposure-removed"], "medium")

    def test_safe_controls_clean(self):
        other = deployment()
        other["spec"]["type"] = "ClusterIP"
        other_before = deployment()
        other_before["spec"]["type"] = "LoadBalancer"
        for before, after in (
            # Explicit TCP removal / setting TCP where unset is a no-op.
            (self._svc(proto="TCP"), self._svc()),
            (self._svc(), self._svc(proto="TCP")),
            (self._svc(proto="UDP"), self._svc(proto="UDP", extra_port=True)),
            # Unchanged / upgraded exposure stays clean for this rule.
            (self._svc(type_="ClusterIP"), self._svc(type_="ClusterIP")),
            (
                self._svc(type_="LoadBalancer", proto="UDP"),
                self._svc(type_="LoadBalancer", proto="UDP", labels={"team": "web"}),
            ),
            # Non-Service kinds are ignored.
            (other_before, other),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("service-port-protocol-change", found)
            self.assertNotIn("service-exposure-removed", found)

    def test_lb_nodeport_move_not_double_fired(self):
        _, _, found = rules(
            [self._svc(type_="LoadBalancer")], [self._svc(type_="NodePort")]
        )
        self.assertIn("service-exposure-change", found)
        self.assertNotIn("service-exposure-removed", found)


class TestContainerResizePolicyRestart(unittest.TestCase):
    def _with_resize(self, policies, labels=None, extra_container=None):
        d = deployment()
        if policies is not None:
            container(d)["resizePolicy"] = policies
        if labels is not None:
            d["metadata"]["labels"] = labels
        if extra_container is not None:
            d["spec"]["template"]["spec"]["containers"].append(extra_container)
        return d

    def test_resize_policy_restart_flagged(self):
        # NotRequired -> RestartContainer
        F1, _, found = rules(
            [
                self._with_resize(
                    [{"resourceName": "cpu", "restartPolicy": "NotRequired"}]
                )
            ],
            [
                self._with_resize(
                    [{"resourceName": "cpu", "restartPolicy": "RestartContainer"}]
                )
            ],
        )
        self.assertIn("container-resize-policy-restart", found)
        self.assertEqual(F1.items[0]["severity"], "medium")
        self.assertIn("NotRequired -> RestartContainer", F1.items[0]["evidence"])

        # unset -> RestartContainer
        F2, _, found = rules(
            [self._with_resize(None)],
            [
                self._with_resize(
                    [{"resourceName": "memory", "restartPolicy": "RestartContainer"}]
                )
            ],
        )
        self.assertIn("container-resize-policy-restart", found)
        self.assertIn("(unset) -> RestartContainer", F2.items[0]["evidence"])

    def test_resize_policy_safe_controls_clean(self):
        # Moving back to NotRequired or removing policy stays clean.
        _, _, found = rules(
            [
                self._with_resize(
                    [{"resourceName": "cpu", "restartPolicy": "RestartContainer"}]
                )
            ],
            [
                self._with_resize(
                    [{"resourceName": "cpu", "restartPolicy": "NotRequired"}]
                )
            ],
        )
        self.assertEqual(found, set())
        _, _, found = rules(
            [
                self._with_resize(
                    [{"resourceName": "cpu", "restartPolicy": "RestartContainer"}]
                )
            ],
            [self._with_resize(None)],
        )
        self.assertEqual(found, set())

        # Staying NotRequired or RestartContainer, and label changes stay clean.
        _, _, found = rules(
            [
                self._with_resize(
                    [{"resourceName": "cpu", "restartPolicy": "NotRequired"}]
                )
            ],
            [
                self._with_resize(
                    [{"resourceName": "cpu", "restartPolicy": "NotRequired"}],
                    labels={"env": "prod"},
                )
            ],
        )
        self.assertEqual(found, set())
        _, _, found = rules(
            [
                self._with_resize(
                    [{"resourceName": "cpu", "restartPolicy": "RestartContainer"}]
                )
            ],
            [
                self._with_resize(
                    [{"resourceName": "cpu", "restartPolicy": "RestartContainer"}]
                )
            ],
        )
        self.assertEqual(found, set())

        # Newly added container with RestartContainer stays clean.
        _, _, found = rules(
            [self._with_resize(None)],
            [
                self._with_resize(
                    None,
                    extra_container={
                        "name": "sidecar",
                        "image": "registry.example.com/sidecar:1.0.0",
                        "resizePolicy": [
                            {"resourceName": "cpu", "restartPolicy": "RestartContainer"}
                        ],
                    },
                )
            ],
        )


class TestTopologySpreadMinDomainsLowered(unittest.TestCase):
    def _with_spread(self, constraints, labels=None):
        d = deployment()
        if constraints is not None:
            d["spec"]["template"]["spec"]["topologySpreadConstraints"] = constraints
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_min_domains_lowered_or_removed_flagged(self):
        base = [
            {
                "topologyKey": "topology.kubernetes.io/zone",
                "maxSkew": 1,
                "whenUnsatisfiable": "DoNotSchedule",
                "minDomains": 3,
            }
        ]
        lowered = [
            {
                "topologyKey": "topology.kubernetes.io/zone",
                "maxSkew": 1,
                "whenUnsatisfiable": "DoNotSchedule",
                "minDomains": 1,
            }
        ]
        removed = [
            {
                "topologyKey": "topology.kubernetes.io/zone",
                "maxSkew": 1,
                "whenUnsatisfiable": "DoNotSchedule",
            }
        ]
        F1, _, found = rules([self._with_spread(base)], [self._with_spread(lowered)])
        self.assertIn("topology-spread-min-domains-lowered", found)
        self.assertEqual(F1.items[0]["severity"], "medium")
        self.assertIn("3 -> 1", F1.items[0]["evidence"])

        F2, _, found = rules([self._with_spread(base)], [self._with_spread(removed)])
        self.assertIn("topology-spread-min-domains-lowered", found)
        self.assertIn("3 -> removed", F2.items[0]["evidence"])

    def test_min_domains_safe_controls_clean(self):
        c2 = [
            {
                "topologyKey": "topology.kubernetes.io/zone",
                "maxSkew": 1,
                "whenUnsatisfiable": "DoNotSchedule",
                "minDomains": 2,
            }
        ]
        c4 = [
            {
                "topologyKey": "topology.kubernetes.io/zone",
                "maxSkew": 1,
                "whenUnsatisfiable": "DoNotSchedule",
                "minDomains": 4,
            }
        ]
        unset = [
            {
                "topologyKey": "topology.kubernetes.io/zone",
                "maxSkew": 1,
                "whenUnsatisfiable": "DoNotSchedule",
            }
        ]
        # Raising, setting where unset, label changes, and newly added constraints stay clean.
        _, _, found = rules([self._with_spread(c2)], [self._with_spread(c4)])
        self.assertEqual(found, set())
        _, _, found = rules([self._with_spread(unset)], [self._with_spread(c2)])
        self.assertEqual(found, set())
        _, _, found = rules(
            [self._with_spread(c2)], [self._with_spread(c2, labels={"env": "prod"})]
        )
        self.assertEqual(found, set())
        _, _, found = rules([self._with_spread(None)], [self._with_spread(c2)])
        self.assertEqual(found, set())


class TestCronJobTimeZone(unittest.TestCase):
    def _cronjob(self, tz=None, labels=None):
        d = {
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": "nightly-report", "namespace": "prod"},
            "spec": {
                "schedule": "0 2 * * *",
                "jobTemplate": {
                    "spec": {
                        "template": {
                            "spec": {
                                "restartPolicy": "OnFailure",
                                "containers": [
                                    {"name": "worker", "image": "app:1.0.0"}
                                ],
                            }
                        }
                    }
                },
            },
        }
        if tz is not None:
            d["spec"]["timeZone"] = tz
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_timezone_changed_or_removed_flagged(self):
        F1, _, found = rules(
            [self._cronjob("UTC")], [self._cronjob("America/New_York")]
        )
        self.assertIn("cronjob-timezone-change", found)
        sev1 = {i["rule"]: i["severity"] for i in F1.items}
        self.assertEqual(sev1["cronjob-timezone-change"], "medium")
        self.assertIn("UTC -> America/New_York", F1.items[0]["evidence"])

        F2, _, found = rules([self._cronjob("UTC")], [self._cronjob(None)])
        self.assertIn("cronjob-timezone-change", found)
        sev2 = {i["rule"]: i["severity"] for i in F2.items}
        self.assertEqual(sev2["cronjob-timezone-change"], "medium")
        self.assertIn("UTC -> removed", F2.items[0]["evidence"])

    def test_timezone_safe_controls_clean(self):
        for before, after in (
            # Setting timeZone where unset stays clean.
            (self._cronjob(None), self._cronjob("UTC")),
            # Unrelated label change with unchanged timeZone stays clean.
            (
                self._cronjob("UTC"),
                self._cronjob("UTC", labels={"team": "analytics"}),
            ),
            # Unchanged unset timeZone with label change stays clean.
            (
                self._cronjob(None),
                self._cronjob(None, labels={"team": "analytics"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("cronjob-timezone-change", found)
        # Newly added CronJob stays clean.
        _, _, found = rules([], [self._cronjob("America/New_York")])
        self.assertNotIn("cronjob-timezone-change", found)


class TestJobManualSelector(unittest.TestCase):
    def _job(self, manual=None, labels=None):
        d = {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "backfill", "namespace": "prod"},
            "spec": {
                "template": {
                    "spec": {
                        "restartPolicy": "Never",
                        "containers": [{"name": "worker", "image": "app:1.0.0"}],
                    }
                }
            },
        }
        if manual is not None:
            d["spec"]["manualSelector"] = manual
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_manual_selector_enabled_flagged(self):
        for before in (self._job(False), self._job(None)):
            F, _, found = rules([before], [self._job(True)])
            self.assertIn("job-manual-selector-enabled", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["job-manual-selector-enabled"], "medium")

    def test_manual_selector_safe_controls_clean(self):
        for before, after in (
            # Turning off or removing manualSelector stays clean.
            (self._job(True), self._job(False)),
            (self._job(True), self._job(None)),
            (self._job(None), self._job(False)),
            (self._job(False), self._job(None)),
            # Unrelated label changes next to an unchanged value stay clean.
            (self._job(True), self._job(True, labels={"team": "data"})),
            (self._job(False), self._job(False, labels={"team": "data"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("job-manual-selector-enabled", found)
        # Newly added Job stays clean.
        _, _, found = rules([], [self._job(True)])
        self.assertNotIn("job-manual-selector-enabled", found)


class TestJobSuccessPolicy(unittest.TestCase):
    def _job(self, policy=None, labels=None, cron=False):
        spec = {
            "completions": 10,
            "parallelism": 2,
            "completionMode": "Indexed",
            "template": {
                "spec": {
                    "restartPolicy": "Never",
                    "containers": [{"name": "worker", "image": "app:1.0.0"}],
                }
            },
        }
        if policy is not None:
            spec["successPolicy"] = policy
        if cron:
            d = {
                "apiVersion": "batch/v1",
                "kind": "CronJob",
                "metadata": {"name": "nightly", "namespace": "prod"},
                "spec": {"schedule": "0 2 * * *", "jobTemplate": {"spec": spec}},
            }
        else:
            d = {
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {"name": "backfill", "namespace": "prod"},
                "spec": spec,
            }
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_success_policy_removed_or_shrunk_flagged(self):
        two = {"rules": [{"succeededIndexes": "0-4"}, {"succeededCount": 5}]}
        one = {"rules": [{"succeededIndexes": "0-4"}]}
        for before, after in (
            (self._job(two), self._job(None)),
            (self._job(two), self._job(one)),
            (self._job(two, cron=True), self._job(None, cron=True)),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("job-success-policy-weakened", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["job-success-policy-weakened"], "medium")

    def test_success_policy_safe_controls_clean(self):
        two = {"rules": [{"succeededIndexes": "0-4"}, {"succeededCount": 5}]}
        one = {"rules": [{"succeededIndexes": "0-4"}]}
        for before, after in (
            (self._job(None), self._job(two)),
            (self._job(one), self._job(two)),
            (self._job(two), self._job(two, labels={"team": "data"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("job-success-policy-weakened", found)
        _, _, found = rules([], [self._job(two)])
        self.assertNotIn("job-success-policy-weakened", found)


class TestDeploymentPaused(unittest.TestCase):
    def _deploy(self, paused=None, labels=None):
        d = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {
                "replicas": 3,
                "selector": {"matchLabels": {"app": "api"}},
                "template": {
                    "metadata": {"labels": {"app": "api"}},
                    "spec": {"containers": [{"name": "api", "image": "app:1.0.0"}]},
                },
            },
        }
        if paused is not None:
            d["spec"]["paused"] = paused
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_paused_enabled_flagged(self):
        for before in (self._deploy(False), self._deploy(None)):
            F, _, found = rules([before], [self._deploy(True)])
            self.assertIn("deployment-paused", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["deployment-paused"], "medium")

    def test_paused_safe_controls_clean(self):
        for before, after in (
            (self._deploy(True), self._deploy(False)),
            (self._deploy(True), self._deploy(None)),
            (self._deploy(None), self._deploy(False)),
            (self._deploy(False), self._deploy(None)),
            (self._deploy(True), self._deploy(True, labels={"team": "api"})),
            (self._deploy(False), self._deploy(False, labels={"team": "api"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("deployment-paused", found)
        _, _, found = rules([], [self._deploy(True)])
        self.assertNotIn("deployment-paused", found)


class TestJobSuspended(unittest.TestCase):
    def _job(self, suspend=None, labels=None, cron=False):
        spec = {
            "completions": 10,
            "parallelism": 2,
            "template": {
                "spec": {
                    "restartPolicy": "Never",
                    "containers": [{"name": "worker", "image": "app:1.0.0"}],
                }
            },
        }
        if suspend is not None:
            spec["suspend"] = suspend
        if cron:
            d = {
                "apiVersion": "batch/v1",
                "kind": "CronJob",
                "metadata": {"name": "nightly", "namespace": "prod"},
                "spec": {"schedule": "0 2 * * *", "jobTemplate": {"spec": spec}},
            }
        else:
            d = {
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {"name": "backfill", "namespace": "prod"},
                "spec": spec,
            }
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_suspend_enabled_flagged(self):
        for before, after in (
            (self._job(False), self._job(True)),
            (self._job(None), self._job(True)),
            (self._job(False, cron=True), self._job(True, cron=True)),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("job-suspended", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["job-suspended"], "medium")

    def test_suspend_safe_controls_clean(self):
        for before, after in (
            (self._job(True), self._job(False)),
            (self._job(True), self._job(None)),
            (self._job(None), self._job(False)),
            (self._job(False), self._job(None)),
            (self._job(True), self._job(True, labels={"team": "data"})),
            (self._job(False), self._job(False, labels={"team": "data"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("job-suspended", found)
        _, _, found = rules([], [self._job(True)])
        self.assertNotIn("job-suspended", found)


class TestJobIndexFailureLimits(unittest.TestCase):
    def _job(self, per_index=None, max_failed=None, labels=None, cron=False):
        spec = {
            "completions": 10,
            "parallelism": 2,
            "completionMode": "Indexed",
            "template": {
                "spec": {
                    "restartPolicy": "Never",
                    "containers": [{"name": "worker", "image": "app:1.0.0"}],
                }
            },
        }
        if per_index is not None:
            spec["backoffLimitPerIndex"] = per_index
        if max_failed is not None:
            spec["maxFailedIndexes"] = max_failed
        if cron:
            d = {
                "apiVersion": "batch/v1",
                "kind": "CronJob",
                "metadata": {"name": "nightly", "namespace": "prod"},
                "spec": {"schedule": "0 2 * * *", "jobTemplate": {"spec": spec}},
            }
        else:
            d = {
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {"name": "backfill", "namespace": "prod"},
                "spec": spec,
            }
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_index_failure_limit_raised_or_removed_flagged(self):
        for before, after in (
            (self._job(per_index=2), self._job(per_index=8)),
            (self._job(max_failed=1), self._job(max_failed=6)),
            (self._job(per_index=2), self._job()),
            (self._job(max_failed=3), self._job()),
            (self._job(per_index=2, cron=True), self._job(per_index=10, cron=True)),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("job-index-failure-limit-raised", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["job-index-failure-limit-raised"], "medium")

    def test_index_failure_limit_safe_controls_clean(self):
        for before, after in (
            (self._job(), self._job(per_index=2, max_failed=1)),
            (
                self._job(per_index=8, max_failed=6),
                self._job(per_index=2, max_failed=1),
            ),
            (self._job(per_index=2), self._job(per_index=7)),
            (
                self._job(per_index=2, max_failed=1),
                self._job(per_index=2, max_failed=1, labels={"team": "data"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("job-index-failure-limit-raised", found)
        _, _, found = rules([], [self._job(per_index=8, max_failed=6)])
        self.assertNotIn("job-index-failure-limit-raised", found)


class TestSelinuxOptions(unittest.TestCase):
    def _deploy(self, pod_opts=None, container_opts=None, labels=None, init=False):
        container = {"name": "api", "image": "app:1.0.0"}
        if container_opts is not None:
            container["securityContext"] = {"seLinuxOptions": container_opts}
        spec = {"containers": [container]}
        if init:
            spec["initContainers"] = [dict(container, name="init")]
        if pod_opts is not None:
            spec["securityContext"] = {"seLinuxOptions": pod_opts}
        d = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {
                "replicas": 3,
                "selector": {"matchLabels": {"app": "api"}},
                "template": {
                    "metadata": {"labels": {"app": "api"}},
                    "spec": spec,
                },
            },
        }
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_selinux_weakened_flagged(self):
        opts = {"type": "container_t", "level": "s0:c123,c456"}
        for before, after in (
            (self._deploy(pod_opts=opts), self._deploy()),
            (self._deploy(container_opts=opts), self._deploy()),
            (
                self._deploy(pod_opts=opts),
                self._deploy(pod_opts=dict(opts, type="spc_t")),
            ),
            (
                self._deploy(container_opts=opts),
                self._deploy(container_opts=dict(opts, level="s0")),
            ),
            (
                self._deploy(container_opts=opts, init=True),
                self._deploy(init=True),
            ),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("selinux-options-weakened", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["selinux-options-weakened"], "medium")

    def test_selinux_safe_controls_clean(self):
        opts = {"type": "container_t", "level": "s0:c123,c456"}
        for before, after in (
            (self._deploy(), self._deploy(pod_opts=opts)),
            (self._deploy(), self._deploy(container_opts=opts)),
            # Removal at one level while the other still sets options.
            (
                self._deploy(pod_opts=opts, container_opts=opts),
                self._deploy(container_opts=opts),
            ),
            (
                self._deploy(pod_opts=opts, container_opts=opts),
                self._deploy(pod_opts=opts),
            ),
            (
                self._deploy(pod_opts=opts),
                self._deploy(pod_opts=opts, labels={"team": "api"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("selinux-options-weakened", found)
        _, _, found = rules([], [self._deploy(pod_opts=opts)])
        self.assertNotIn("selinux-options-weakened", found)


class TestEphemeralContainers(unittest.TestCase):
    def _deploy(self, ephemeral=None, labels=None, bare_pod=False):
        spec = {"containers": [{"name": "api", "image": "app:1.0.0"}]}
        if ephemeral is not None:
            spec["ephemeralContainers"] = [
                {"name": n, "image": "busybox:1.36"} for n in ephemeral
            ]
        if bare_pod:
            d = {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "api", "namespace": "prod"},
                "spec": spec,
            }
        else:
            d = {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "api", "namespace": "prod"},
                "spec": {
                    "replicas": 3,
                    "selector": {"matchLabels": {"app": "api"}},
                    "template": {
                        "metadata": {"labels": {"app": "api"}},
                        "spec": spec,
                    },
                },
            }
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_ephemeral_added_flagged(self):
        for before, after in (
            (self._deploy(), self._deploy(ephemeral=["debugger"])),
            (
                self._deploy(ephemeral=["debugger"]),
                self._deploy(ephemeral=["debugger", "shell"]),
            ),
            (
                self._deploy(bare_pod=True),
                self._deploy(ephemeral=["debugger"], bare_pod=True),
            ),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("ephemeral-container-added", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["ephemeral-container-added"], "medium")

    def test_ephemeral_safe_controls_clean(self):
        for before, after in (
            (self._deploy(ephemeral=["debugger"]), self._deploy()),
            (
                self._deploy(ephemeral=["debugger"]),
                self._deploy(ephemeral=["debugger"], labels={"team": "api"}),
            ),
            (self._deploy(), self._deploy(labels={"team": "api"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("ephemeral-container-added", found)
        _, _, found = rules([], [self._deploy(ephemeral=["debugger"])])
        self.assertNotIn("ephemeral-container-added", found)


class TestFsGroupChangePolicy(unittest.TestCase):
    def _deploy(self, policy=None, labels=None):
        spec = {"containers": [{"name": "api", "image": "app:1.0.0"}]}
        if policy is not None:
            spec["securityContext"] = {"fsGroup": 2000, "fsGroupChangePolicy": policy}
        d = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {
                "replicas": 3,
                "selector": {"matchLabels": {"app": "api"}},
                "template": {"metadata": {"labels": {"app": "api"}}, "spec": spec},
            },
        }
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_policy_always_flagged(self):
        for before, after in (
            (self._deploy("OnRootMismatch"), self._deploy("Always")),
            (self._deploy(), self._deploy("Always")),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("fsgroup-change-policy-always", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["fsgroup-change-policy-always"], "medium")

    def test_policy_safe_controls_clean(self):
        for before, after in (
            (self._deploy("Always"), self._deploy("OnRootMismatch")),
            (self._deploy("Always"), self._deploy()),
            (self._deploy("OnRootMismatch"), self._deploy()),
            (self._deploy("Always"), self._deploy("Always", labels={"team": "api"})),
            (self._deploy(), self._deploy(labels={"team": "api"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("fsgroup-change-policy-always", found)
        _, _, found = rules([], [self._deploy("Always")])
        self.assertNotIn("fsgroup-change-policy-always", found)


class TestTolerationAdded(unittest.TestCase):
    def _deploy(self, tolerations=None, labels=None):
        d = deployment()
        if tolerations is not None:
            d["spec"]["template"]["spec"]["tolerations"] = tolerations
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_toleration_added_flagged(self):
        tol = [
            {
                "key": "dedicated",
                "operator": "Equal",
                "value": "gpu",
                "effect": "NoSchedule",
            }
        ]
        F, _, found = rules([self._deploy()], [self._deploy(tol)])
        self.assertIn("toleration-added", found)
        sev = {i["rule"]: i["severity"] for i in F.items}
        self.assertEqual(sev["toleration-added"], "medium")
        # A second entry next to an unchanged one fires for the new one.
        tol2 = tol + [{"key": "team", "operator": "Exists", "effect": "NoExecute"}]
        _, _, found = rules([self._deploy(tol)], [self._deploy(tol2)])
        self.assertIn("toleration-added", found)
        # Same key with a different value is a new toleration.
        tol3 = [
            {
                "key": "dedicated",
                "operator": "Equal",
                "value": "cpu",
                "effect": "NoSchedule",
            }
        ]
        _, _, found = rules([self._deploy(tol)], [self._deploy(tol3)])
        self.assertIn("toleration-added", found)

    def test_wildcard_toleration_flagged(self):
        # Empty key + Exists tolerates every taint; named as wildcard.
        tol = [{"operator": "Exists"}]
        F, _, found = rules([self._deploy()], [self._deploy(tol)])
        self.assertIn("toleration-added", found)
        evidence = [i["evidence"] for i in F.items if i["rule"] == "toleration-added"][
            0
        ]
        self.assertIn("wildcard", evidence)

    def test_toleration_safe_controls_clean(self):
        tol = [{"key": "dedicated", "effect": "NoSchedule"}]
        for before, after in (
            # Removing one of two tolerations.
            (
                self._deploy(tol + [{"key": "team", "effect": "NoExecute"}]),
                self._deploy(tol),
            ),
            # Unchanged tolerations, label change next to them.
            (self._deploy(tol), self._deploy(tol, labels={"team": "api"})),
            (self._deploy(), self._deploy(labels={"team": "api"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("toleration-added", found)
        # A newly added workload stays clean.
        _, _, found = rules([], [self._deploy(tol)])
        self.assertNotIn("toleration-added", found)


class TestWindowsIdentityChange(unittest.TestCase):
    def _deploy(self, container_opts=None, pod_opts=None, labels=None, init=False):
        d = deployment()
        if pod_opts is not None:
            pod_sc(d)["windowsOptions"] = pod_opts
        target = container(d)
        if init:
            target = copy.deepcopy(target)
            target["name"] = "setup"
            d["spec"]["template"]["spec"]["initContainers"] = [target]
        if container_opts is not None:
            target["securityContext"] = {"windowsOptions": container_opts}
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_identity_added_changed_removed_flagged(self):
        cases = (
            (
                self._deploy(),
                self._deploy(container_opts={"runAsUserName": "ContainerUser"}),
            ),
            (
                self._deploy(container_opts={"runAsUserName": "ContainerUser"}),
                self._deploy(container_opts={"runAsUserName": "ContainerAdmin"}),
            ),
            (
                self._deploy(container_opts={"runAsUserName": "ContainerUser"}),
                self._deploy(),
            ),
            (
                self._deploy(),
                self._deploy(pod_opts={"gmsaCredentialSpecName": "web-gmsa"}),
            ),
            (
                self._deploy(pod_opts={"gmsaCredentialSpecName": "web-gmsa"}),
                self._deploy(pod_opts={"gmsaCredentialSpecName": "api-gmsa"}),
            ),
            (
                self._deploy(container_opts={"gmsaCredentialSpec": {"a": 1}}),
                self._deploy(container_opts={"gmsaCredentialSpec": {"a": 2}}),
            ),
        )
        for before, after in cases:
            F, _, found = rules([before], [after])
            self.assertIn("windows-identity-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["windows-identity-change"], "medium")

    def test_init_container_identity_flagged(self):
        _, _, found = rules(
            [self._deploy(init=True)],
            [
                self._deploy(
                    container_opts={"runAsUserName": "ContainerUser"}, init=True
                )
            ],
        )
        self.assertIn("windows-identity-change", found)

    def test_identity_safe_controls_clean(self):
        opts = {"runAsUserName": "ContainerUser"}
        for before, after in (
            # Unchanged values, label change next to them.
            (
                self._deploy(container_opts=opts),
                self._deploy(container_opts=opts, labels={"team": "api"}),
            ),
            (
                self._deploy(pod_opts=opts),
                self._deploy(pod_opts=opts, labels={"team": "api"}),
            ),
            # Pod value changes under an unchanged container override:
            # the effective identity did not move.
            (
                self._deploy(
                    container_opts=opts, pod_opts={"runAsUserName": "PodUser"}
                ),
                self._deploy(
                    container_opts=opts, pod_opts={"runAsUserName": "OtherPodUser"}
                ),
            ),
            (self._deploy(), self._deploy(labels={"team": "api"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("windows-identity-change", found)
        # A newly added workload stays clean.
        _, _, found = rules([], [self._deploy(container_opts=opts)])
        self.assertNotIn("windows-identity-change", found)


class TestPostStartAndInteractiveTerminal(unittest.TestCase):
    def _with(self, container_fields=None, init_fields=None):
        d = deployment()
        if container_fields:
            container(d).update(container_fields)
        if init_fields is not None:
            init = {"name": "init", "image": "registry.example.com/init:1.0.0"}
            init.update(init_fields)
            d["spec"]["template"]["spec"]["initContainers"] = [init]
        return d

    def _hook(self, cmd):
        return {"lifecycle": {"postStart": {"exec": {"command": cmd}}}}

    def test_poststart_removed_and_changed_flagged(self):
        before = self._with(self._hook(["/bin/sh", "-c", "migrate"]))
        _, _, removed = rules([before], [deployment()])
        self.assertIn("poststart-hook-removed", removed)
        after = self._with(self._hook(["/bin/sh", "-c", "warm-cache"]))
        _, _, changed = rules([before], [after])
        self.assertIn("poststart-hook-changed", changed)
        http_after = self._with(
            {"lifecycle": {"postStart": {"httpGet": {"path": "/register", "port": 80}}}}
        )
        _, _, swapped = rules([before], [http_after])
        self.assertIn("poststart-hook-changed", swapped)

    def test_poststart_init_container_and_addition_clean(self):
        before = self._with(init_fields=self._hook(["/bin/sh", "-c", "migrate"]))
        _, _, removed = rules([before], [self._with(init_fields={})])
        self.assertIn("poststart-hook-removed", removed)
        # Adding a hook where unset, and a newly added workload, stay clean.
        _, _, added = rules([deployment()], [self._with(self._hook(["/bin/true"]))])
        self.assertEqual(added, set())
        _, _, new = rules([], [self._with(self._hook(["/bin/true"]))])
        self.assertNotIn("poststart-hook-removed", new)
        self.assertNotIn("poststart-hook-changed", new)

    def test_stdin_tty_enabled_flagged(self):
        for fields in ({"stdin": True}, {"tty": True}, {"stdin": True, "tty": True}):
            with self.subTest(fields=fields):
                _, _, found = rules([deployment()], [self._with(fields)])
                self.assertIn("interactive-terminal-enabled", found)
        _, _, from_false = rules(
            [self._with({"stdin": False})], [self._with({"stdin": True})]
        )
        self.assertIn("interactive-terminal-enabled", from_false)
        _, _, init_found = rules(
            [self._with(init_fields={})], [self._with(init_fields={"tty": True})]
        )
        self.assertIn("interactive-terminal-enabled", init_found)

    def test_terminal_off_stdinonce_and_unchanged_clean(self):
        _, _, off = rules(
            [self._with({"stdin": True, "tty": True})],
            [self._with({"stdin": False})],
        )
        self.assertNotIn("interactive-terminal-enabled", off)
        # stdinOnce alone is out of scope; it does nothing without stdin.
        _, _, once = rules([deployment()], [self._with({"stdinOnce": True})])
        self.assertEqual(once, set())
        fields = {"stdin": True, **self._hook(["/bin/sh", "-c", "migrate"])}
        _, _, unchanged = rules([self._with(fields)], [self._with(fields)])
        self.assertEqual(unchanged, set())
        _, _, new = rules([], [self._with({"stdin": True, "tty": True})])
        self.assertNotIn("interactive-terminal-enabled", new)


class TestWorkingDirAndMountPropagation(unittest.TestCase):
    def _with(self, container_fields=None, init_fields=None, labels=None):
        d = deployment()
        if labels:
            d["metadata"]["labels"] = labels
        if container_fields:
            container(d).update(container_fields)
        if init_fields is not None:
            init = {"name": "init", "image": "registry.example.com/init:1.0.0"}
            init.update(init_fields)
            d["spec"]["template"]["spec"]["initContainers"] = [init]
        return d

    def _mount(self, prop=None, name="data", path="/data"):
        m = {"name": name, "mountPath": path}
        if prop is not None:
            m["mountPropagation"] = prop
        return {"volumeMounts": [m]}

    def test_workingdir_changed_removed_added_flagged(self):
        before = self._with({"workingDir": "/app"})
        for after in (
            self._with({"workingDir": "/srv"}),
            deployment(),
        ):
            _, _, found = rules([before], [after])
            self.assertIn("working-dir-change", found)
        # Adding one where unset moves the start directory too.
        _, _, added = rules([deployment()], [before])
        self.assertIn("working-dir-change", added)
        _, _, init_found = rules(
            [self._with(init_fields={"workingDir": "/app"})],
            [self._with(init_fields={"workingDir": "/srv"})],
        )
        self.assertIn("working-dir-change", init_found)

    def test_workingdir_safe_controls_clean(self):
        fields = {"workingDir": "/app"}
        _, _, unchanged = rules(
            [self._with(fields)],
            [self._with(fields, labels={"team": "api"})],
        )
        self.assertEqual(unchanged, set())
        _, _, new = rules([], [self._with(fields)])
        self.assertNotIn("working-dir-change", new)

    def test_mount_propagation_bidirectional_flagged(self):
        for before_fields in (
            self._mount(),
            self._mount("None"),
            self._mount("HostToContainer"),
            {},
        ):
            _, _, found = rules(
                [self._with(before_fields)],
                [self._with(self._mount("Bidirectional"))],
            )
            self.assertIn("mount-propagation-bidirectional", found)
        _, _, init_found = rules(
            [self._with(init_fields=self._mount("HostToContainer"))],
            [self._with(init_fields=self._mount("Bidirectional"))],
        )
        self.assertIn("mount-propagation-bidirectional", init_found)

    def test_mount_propagation_safe_controls_clean(self):
        # Switching away from Bidirectional, and unchanged, stay clean.
        _, _, away = rules(
            [self._with(self._mount("Bidirectional"))],
            [self._with(self._mount("HostToContainer"))],
        )
        self.assertNotIn("mount-propagation-bidirectional", away)
        fields = self._mount("Bidirectional")
        _, _, unchanged = rules(
            [self._with(fields)],
            [self._with(fields, labels={"team": "api"})],
        )
        self.assertEqual(unchanged, set())
        _, _, new = rules([], [self._with(fields)])
        self.assertNotIn("mount-propagation-bidirectional", new)


class TestStopSignalAndVolumeSubpath(unittest.TestCase):
    def _with(self, container_fields=None, init_fields=None, labels=None):
        d = deployment()
        if labels:
            d["metadata"]["labels"] = labels
        if container_fields:
            container(d).update(container_fields)
        if init_fields is not None:
            init = {"name": "init", "image": "registry.example.com/init:1.0.0"}
            init.update(init_fields)
            d["spec"]["template"]["spec"]["initContainers"] = [init]
        return d

    def _stop(self, signal=None):
        if signal is None:
            return {}
        return {"lifecycle": {"stopSignal": signal}}

    def _mount(self, sub=None, expr=None, name="data", path="/data"):
        m = {"name": name, "mountPath": path}
        if sub is not None:
            m["subPath"] = sub
        if expr is not None:
            m["subPathExpr"] = expr
        return {"volumeMounts": [m]}

    def test_stop_signal_changed_removed_added_flagged(self):
        before = self._with(self._stop("SIGTERM"))
        for after in (self._with(self._stop("SIGQUIT")), deployment()):
            _, _, found = rules([before], [after])
            self.assertIn("stop-signal-change", found)
        # Adding one where unset overrides the image default too.
        _, _, added = rules([deployment()], [before])
        self.assertIn("stop-signal-change", added)
        _, _, init_found = rules(
            [self._with(init_fields=self._stop("SIGTERM"))],
            [self._with(init_fields=self._stop("SIGINT"))],
        )
        self.assertIn("stop-signal-change", init_found)

    def test_stop_signal_safe_controls_clean(self):
        fields = self._stop("SIGTERM")
        _, _, unchanged = rules(
            [self._with(fields)],
            [self._with(fields, labels={"team": "api"})],
        )
        self.assertEqual(unchanged, set())
        _, _, new = rules([], [self._with(fields)])
        self.assertNotIn("stop-signal-change", new)

    def test_volume_subpath_changed_added_removed_flagged(self):
        cases = (
            (self._mount(sub="v1"), self._mount(sub="v2")),
            (self._mount(), self._mount(sub="v1")),
            (self._mount(sub="v1"), self._mount()),
            (self._mount(expr="$(POD_NAME)"), self._mount(expr="$(NODE_NAME)")),
            (self._mount(), self._mount(expr="$(POD_NAME)")),
        )
        for before_fields, after_fields in cases:
            _, _, found = rules([self._with(before_fields)], [self._with(after_fields)])
            self.assertIn("volume-subpath-change", found)
        _, _, init_found = rules(
            [self._with(init_fields=self._mount(sub="v1"))],
            [self._with(init_fields=self._mount(sub="v2"))],
        )
        self.assertIn("volume-subpath-change", init_found)

    def test_volume_subpath_safe_controls_clean(self):
        fields = self._mount(sub="v1")
        _, _, unchanged = rules(
            [self._with(fields)],
            [self._with(fields, labels={"team": "api"})],
        )
        self.assertEqual(unchanged, set())
        # A wholly new mount with a subPath is a deliberate new mount.
        _, _, new_mount = rules([deployment()], [self._with(fields)])
        self.assertNotIn("volume-subpath-change", new_mount)
        _, _, new = rules([], [self._with(fields)])
        self.assertNotIn("volume-subpath-change", new)


class TestVolumeMountWritableAndPortProtocol(unittest.TestCase):
    def _with(self, container_fields=None, init_fields=None, labels=None):
        d = deployment()
        if labels:
            d["metadata"]["labels"] = labels
        if container_fields:
            container(d).update(container_fields)
        if init_fields is not None:
            init = {"name": "init", "image": "registry.example.com/init:1.0.0"}
            init.update(init_fields)
            d["spec"]["template"]["spec"]["initContainers"] = [init]
        return d

    def _mount(self, read_only="unset"):
        m = {"name": "config", "mountPath": "/etc/config"}
        if read_only != "unset":
            m["readOnly"] = read_only
        return {"volumeMounts": [m]}

    def _ports(self, *specs):
        ports = []
        for number, protocol in specs:
            p = {"containerPort": number}
            if protocol is not None:
                p["protocol"] = protocol
            ports.append(p)
        return {"ports": ports}

    def test_readonly_dropped_flagged(self):
        for after in (self._mount(False), self._mount()):
            _, _, found = rules([self._with(self._mount(True))], [self._with(after)])
            self.assertIn("volume-mount-writable", found)
        _, _, init_found = rules(
            [self._with(init_fields=self._mount(True))],
            [self._with(init_fields=self._mount(False))],
        )
        self.assertIn("volume-mount-writable", init_found)

    def test_readonly_safe_controls_clean(self):
        fields = self._mount(True)
        _, _, unchanged = rules(
            [self._with(fields)],
            [self._with(fields, labels={"team": "api"})],
        )
        self.assertEqual(unchanged, set())
        # Tightening to readOnly, and a wholly new writable mount,
        # are deliberate and stay clean.
        _, _, tightened = rules([self._with(self._mount(False))], [self._with(fields)])
        self.assertNotIn("volume-mount-writable", tightened)
        _, _, new_mount = rules([deployment()], [self._with(self._mount(False))])
        self.assertNotIn("volume-mount-writable", new_mount)
        _, _, new = rules([], [self._with(self._mount(False))])
        self.assertNotIn("volume-mount-writable", new)

    def _recursive(self, value="unset"):
        m = {"name": "config", "mountPath": "/etc/config", "readOnly": True}
        if value != "unset":
            m["recursiveReadOnly"] = value
        return {"volumeMounts": [m]}

    def test_recursive_readonly_weakened_flagged(self):
        cases = (
            ("Enabled", "IfPossible"),
            ("Enabled", "Disabled"),
            ("Enabled", "unset"),
            ("IfPossible", "Disabled"),
            ("IfPossible", "unset"),
        )
        for before, after in cases:
            _, _, found = rules(
                [self._with(self._recursive(before))],
                [self._with(self._recursive(after))],
            )
            self.assertIn("volume-mount-recursive-readonly-weakened", found)
        _, _, init_found = rules(
            [self._with(init_fields=self._recursive("Enabled"))],
            [self._with(init_fields=self._recursive("Disabled"))],
        )
        self.assertIn("volume-mount-recursive-readonly-weakened", init_found)

    def test_recursive_readonly_safe_controls_clean(self):
        rule = "volume-mount-recursive-readonly-weakened"
        fields = self._recursive("Enabled")
        _, _, unchanged = rules(
            [self._with(fields)],
            [self._with(fields, labels={"team": "api"})],
        )
        self.assertEqual(unchanged, set())
        # Strengthening, spelling the Disabled default out, a wholly
        # new mount, and a new workload stay clean.
        for before, after in (
            ("Disabled", "Enabled"),
            ("IfPossible", "Enabled"),
            ("unset", "Disabled"),
        ):
            _, _, found = rules(
                [self._with(self._recursive(before))],
                [self._with(self._recursive(after))],
            )
            self.assertNotIn(rule, found)
        _, _, new_mount = rules([deployment()], [self._with(fields)])
        self.assertNotIn(rule, new_mount)
        _, _, new = rules([], [self._with(self._recursive("Disabled"))])
        self.assertNotIn(rule, new)

    def test_port_protocol_switched_flagged(self):
        cases = (
            (self._ports((8080, None)), self._ports((8080, "UDP"))),
            (self._ports((53, "UDP")), self._ports((53, "TCP"))),
            (self._ports((53, "TCP")), self._ports((53, "SCTP"))),
        )
        for before_fields, after_fields in cases:
            _, _, found = rules([self._with(before_fields)], [self._with(after_fields)])
            self.assertIn("container-port-protocol-change", found)
        _, _, init_found = rules(
            [self._with(init_fields=self._ports((8080, "TCP")))],
            [self._with(init_fields=self._ports((8080, "UDP")))],
        )
        self.assertIn("container-port-protocol-change", init_found)

    def test_port_protocol_safe_controls_clean(self):
        fields = self._ports((8080, "TCP"))
        _, _, unchanged = rules(
            [self._with(fields)],
            [self._with(fields, labels={"team": "api"})],
        )
        self.assertEqual(unchanged, set())
        # Explicit TCP replacing unset is the same protocol.
        _, _, explicit = rules(
            [self._with(self._ports((8080, None)))], [self._with(fields)]
        )
        self.assertNotIn("container-port-protocol-change", explicit)
        # Dual TCP+UDP on one number, and adding a UDP entry next
        # to TCP, are not protocol switches.
        dual = self._ports((53, "TCP"), (53, "UDP"))
        _, _, dual_unchanged = rules([self._with(dual)], [self._with(dual)])
        self.assertNotIn("container-port-protocol-change", dual_unchanged)
        _, _, added = rules([self._with(self._ports((53, "TCP")))], [self._with(dual)])
        self.assertNotIn("container-port-protocol-change", added)
        _, _, new = rules([], [self._with(self._ports((53, "UDP")))])
        self.assertNotIn("container-port-protocol-change", new)


class TestTerminationMessageAndProjectedSources(unittest.TestCase):
    def _with(self, container_fields=None, init_fields=None, volumes=None, labels=None):
        d = deployment()
        if labels:
            d["metadata"]["labels"] = labels
        if container_fields:
            container(d).update(container_fields)
        if init_fields is not None:
            init = {"name": "init", "image": "registry.example.com/init:1.0.0"}
            init.update(init_fields)
            d["spec"]["template"]["spec"]["initContainers"] = [init]
        if volumes is not None:
            d["spec"]["template"]["spec"]["volumes"] = volumes
        return d

    def _projected(self, *sources):
        return [{"name": "bundle", "projected": {"sources": list(sources)}}]

    def test_termination_message_changed_flagged(self):
        cases = (
            ({}, {"terminationMessagePolicy": "FallbackToLogsOnError"}),
            (
                {"terminationMessagePolicy": "FallbackToLogsOnError"},
                {"terminationMessagePolicy": "File"},
            ),
            ({}, {"terminationMessagePath": "/tmp/term"}),
            ({"terminationMessagePath": "/tmp/term"}, {}),
            (
                {"terminationMessagePath": "/tmp/a"},
                {"terminationMessagePath": "/tmp/b"},
            ),
        )
        for before_fields, after_fields in cases:
            _, _, found = rules([self._with(before_fields)], [self._with(after_fields)])
            self.assertIn("termination-message-change", found)
        _, _, init_found = rules(
            [self._with(init_fields={})],
            [
                self._with(
                    init_fields={"terminationMessagePolicy": "FallbackToLogsOnError"}
                )
            ],
        )
        self.assertIn("termination-message-change", init_found)

    def test_termination_message_safe_controls_clean(self):
        fields = {"terminationMessagePolicy": "FallbackToLogsOnError"}
        _, _, unchanged = rules(
            [self._with(fields)], [self._with(fields, labels={"team": "api"})]
        )
        self.assertEqual(unchanged, set())
        # Spelling either default out is the same behaviour.
        for explicit in (
            {"terminationMessagePolicy": "File"},
            {"terminationMessagePath": "/dev/termination-log"},
        ):
            _, _, found = rules([self._with({})], [self._with(explicit)])
            self.assertNotIn("termination-message-change", found)
        _, _, new = rules([], [self._with(fields)])
        self.assertNotIn("termination-message-change", new)

    def test_projected_source_swapped_or_removed_flagged(self):
        secret = {"secret": {"name": "tls"}}
        cases = (
            (self._projected(secret), self._projected({"secret": {"name": "tls-v2"}})),
            (
                self._projected({"configMap": {"name": "cfg"}}, secret),
                self._projected(secret),
            ),
            (
                self._projected(
                    {"serviceAccountToken": {"path": "token", "audience": "api"}}
                ),
                self._projected(
                    {"serviceAccountToken": {"path": "token", "audience": "other"}}
                ),
            ),
            (
                self._projected(
                    {
                        "downwardAPI": {
                            "items": [
                                {
                                    "path": "labels",
                                    "fieldRef": {"fieldPath": "metadata.labels"},
                                }
                            ]
                        }
                    }
                ),
                self._projected(
                    {
                        "downwardAPI": {
                            "items": [
                                {
                                    "path": "name",
                                    "fieldRef": {"fieldPath": "metadata.name"},
                                }
                            ]
                        }
                    }
                ),
            ),
            # Projected volume replaced by a plain secret volume.
            (
                self._projected(secret),
                [{"name": "bundle", "secret": {"secretName": "tls"}}],
            ),
        )
        for before_vols, after_vols in cases:
            _, _, found = rules(
                [self._with(volumes=before_vols)], [self._with(volumes=after_vols)]
            )
            self.assertIn("projected-volume-source-change", found)

    def test_projected_source_safe_controls_clean(self):
        vols = self._projected({"secret": {"name": "tls"}})
        _, _, unchanged = rules(
            [self._with(volumes=vols)],
            [self._with(volumes=vols, labels={"team": "api"})],
        )
        self.assertEqual(unchanged, set())
        # An added source and a wholly new projected volume are
        # deliberate new files and stay clean for this rule.
        added = self._projected(
            {"secret": {"name": "tls"}}, {"configMap": {"name": "cfg"}}
        )
        _, _, added_found = rules(
            [self._with(volumes=vols)], [self._with(volumes=added)]
        )
        self.assertNotIn("projected-volume-source-change", added_found)
        _, _, new_vol = rules([self._with()], [self._with(volumes=vols)])
        self.assertNotIn("projected-volume-source-change", new_vol)
        _, _, new = rules([], [self._with(volumes=vols)])
        self.assertNotIn("projected-volume-source-change", new)


class TestProbePeriodAndVolumeDefaultMode(unittest.TestCase):
    def _with(self, probe=None, init_probe=None, volumes=None, labels=None):
        d = deployment()
        if labels:
            d["metadata"]["labels"] = labels
        if probe is not None:
            container(d)["readinessProbe"] = probe
        if init_probe is not None:
            d["spec"]["template"]["spec"]["initContainers"] = [
                {
                    "name": "init",
                    "image": "registry.example.com/init:1.0.0",
                    "readinessProbe": init_probe,
                }
            ]
        if volumes is not None:
            d["spec"]["template"]["spec"]["volumes"] = volumes
        return d

    def _probe(self, **fields):
        probe = {"httpGet": {"path": "/readyz", "port": 8080}}
        probe.update(fields)
        return probe

    def test_probe_period_stretched_flagged(self):
        cases = (
            (self._probe(), self._probe(periodSeconds=30)),
            (self._probe(periodSeconds=5), self._probe(periodSeconds=15)),
            (
                self._probe(initialDelaySeconds=30),
                self._probe(initialDelaySeconds=90),
            ),
            (self._probe(), self._probe(initialDelaySeconds=120)),
        )
        for before_probe, after_probe in cases:
            _, _, found = rules(
                [self._with(probe=before_probe)], [self._with(probe=after_probe)]
            )
            self.assertIn("probe-period-stretched", found)
        _, _, init_found = rules(
            [self._with(init_probe=self._probe())],
            [self._with(init_probe=self._probe(periodSeconds=60))],
        )
        self.assertIn("probe-period-stretched", init_found)

    def test_probe_period_safe_controls_clean(self):
        # Spelling the period default out and small raises are clean.
        for after_probe in (
            self._probe(periodSeconds=10),
            self._probe(periodSeconds=15),
            self._probe(initialDelaySeconds=30),
        ):
            _, _, found = rules(
                [self._with(probe=self._probe())], [self._with(probe=after_probe)]
            )
            self.assertNotIn("probe-period-stretched", found)
        # 3x but under the 30s floor for initialDelaySeconds.
        _, _, small = rules(
            [self._with(probe=self._probe(initialDelaySeconds=5))],
            [self._with(probe=self._probe(initialDelaySeconds=15))],
        )
        self.assertNotIn("probe-period-stretched", small)
        probe = self._probe(periodSeconds=10)
        _, _, unchanged = rules(
            [self._with(probe=probe)],
            [self._with(probe=probe, labels={"team": "api"})],
        )
        self.assertEqual(unchanged, set())
        _, _, new = rules([], [self._with(probe=self._probe(periodSeconds=60))])
        self.assertNotIn("probe-period-stretched", new)

    def test_volume_default_mode_widened_flagged(self):
        def vol(source):
            return [{"name": "creds", **source}]

        cases = (
            # Decimal mode values as Kubernetes stores them.
            (
                vol({"secret": {"secretName": "tls", "defaultMode": 256}}),
                vol({"secret": {"secretName": "tls", "defaultMode": 511}}),
            ),
            # Octal-digit notation (0644 -> 0777 as parsed ints).
            (
                vol({"configMap": {"name": "cfg", "defaultMode": 644}}),
                vol({"configMap": {"name": "cfg", "defaultMode": 777}}),
            ),
            # Adding a wider mode where unset (0644) fires.
            (
                vol({"secret": {"secretName": "tls"}}),
                vol({"secret": {"secretName": "tls", "defaultMode": 0o666}}),
            ),
            # Removing a narrower mode reverts to 0644 and fires.
            (
                vol({"secret": {"secretName": "tls", "defaultMode": 0o400}}),
                vol({"secret": {"secretName": "tls"}}),
            ),
            (
                vol(
                    {
                        "projected": {
                            "defaultMode": 0o400,
                            "sources": [{"secret": {"name": "tls"}}],
                        }
                    }
                ),
                vol(
                    {
                        "projected": {
                            "defaultMode": 0o444,
                            "sources": [{"secret": {"name": "tls"}}],
                        }
                    }
                ),
            ),
        )
        for before_vols, after_vols in cases:
            _, _, found = rules(
                [self._with(volumes=before_vols)], [self._with(volumes=after_vols)]
            )
            self.assertIn("volume-default-mode-widened", found)

    def test_volume_default_mode_safe_controls_clean(self):
        def vol(source):
            return [{"name": "creds", **source}]

        cases = (
            # Narrowing.
            (
                vol({"secret": {"secretName": "tls", "defaultMode": 0o644}}),
                vol({"secret": {"secretName": "tls", "defaultMode": 0o400}}),
            ),
            # Explicit 0644 replacing unset.
            (
                vol({"secret": {"secretName": "tls"}}),
                vol({"secret": {"secretName": "tls", "defaultMode": 420}}),
            ),
            # Removing a wider mode reverts to narrower 0644.
            (
                vol({"secret": {"secretName": "tls", "defaultMode": 0o777}}),
                vol({"secret": {"secretName": "tls"}}),
            ),
            # Source-kind swap is volume-source-change, not this rule.
            (
                vol({"secret": {"secretName": "tls", "defaultMode": 0o400}}),
                vol({"configMap": {"name": "cfg", "defaultMode": 0o777}}),
            ),
        )
        for before_vols, after_vols in cases:
            _, _, found = rules(
                [self._with(volumes=before_vols)], [self._with(volumes=after_vols)]
            )
            self.assertNotIn("volume-default-mode-widened", found)
        vols = vol({"secret": {"secretName": "tls", "defaultMode": 0o400}})
        _, _, unchanged = rules(
            [self._with(volumes=vols)],
            [self._with(volumes=vols, labels={"team": "api"})],
        )
        self.assertEqual(unchanged, set())
        _, _, new = rules(
            [],
            [
                self._with(
                    volumes=vol({"secret": {"secretName": "tls", "defaultMode": 0o777}})
                )
            ],
        )
        self.assertNotIn("volume-default-mode-widened", new)


class TestProbeSuccessThresholdAndTimeout(unittest.TestCase):
    def _with(
        self, probe_field="readinessProbe", probe=None, init_probe=None, labels=None
    ):
        d = deployment()
        if labels:
            d["metadata"]["labels"] = labels
        if probe is not None:
            container(d)[probe_field] = probe
        if init_probe is not None:
            d["spec"]["template"]["spec"]["initContainers"] = [
                {
                    "name": "init",
                    "image": "registry.example.com/init:1.0.0",
                    "readinessProbe": init_probe,
                }
            ]
        return d

    def _probe(self, **fields):
        probe = {"httpGet": {"path": "/readyz", "port": 8080}}
        probe.update(fields)
        return probe

    def _found(self, before_probe, after_probe, probe_field="readinessProbe"):
        _, _, found = rules(
            [self._with(probe_field, before_probe)],
            [self._with(probe_field, after_probe)],
        )
        return found

    def test_success_threshold_raised_flagged(self):
        for before_probe, after_probe in (
            (self._probe(), self._probe(successThreshold=3)),
            (self._probe(successThreshold=2), self._probe(successThreshold=6)),
        ):
            self.assertIn(
                "probe-success-threshold-raised", self._found(before_probe, after_probe)
            )
        _, _, init_found = rules(
            [self._with(init_probe=self._probe())],
            [self._with(init_probe=self._probe(successThreshold=5))],
        )
        self.assertIn("probe-success-threshold-raised", init_found)

    def test_success_threshold_safe_controls_clean(self):
        # Spelling the default out, a small raise, and lowering stay clean.
        for before_probe, after_probe in (
            (self._probe(), self._probe(successThreshold=1)),
            (self._probe(), self._probe(successThreshold=2)),
            (self._probe(successThreshold=6), self._probe()),
        ):
            self.assertNotIn(
                "probe-success-threshold-raised", self._found(before_probe, after_probe)
            )
        # Liveness/startup must stay 1 (API validation rejects anything
        # else), so the rule does not judge them.
        for probe_field in ("livenessProbe", "startupProbe"):
            self.assertNotIn(
                "probe-success-threshold-raised",
                self._found(
                    self._probe(), self._probe(successThreshold=3), probe_field
                ),
            )

    def test_timeout_cut_flagged(self):
        for before_probe, after_probe in (
            (self._probe(timeoutSeconds=5), self._probe(timeoutSeconds=1)),
            (self._probe(timeoutSeconds=9), self._probe(timeoutSeconds=3)),
            # Removing an explicit timeout falls back to 1s.
            (self._probe(timeoutSeconds=10), self._probe()),
        ):
            self.assertIn("probe-timeout-cut", self._found(before_probe, after_probe))
        for probe_field in ("livenessProbe", "startupProbe"):
            self.assertIn(
                "probe-timeout-cut",
                self._found(
                    self._probe(timeoutSeconds=6),
                    self._probe(timeoutSeconds=2),
                    probe_field,
                ),
            )
        _, _, init_found = rules(
            [self._with(init_probe=self._probe(timeoutSeconds=3))],
            [self._with(init_probe=self._probe(timeoutSeconds=1))],
        )
        self.assertIn("probe-timeout-cut", init_found)

    def test_timeout_safe_controls_clean(self):
        for before_probe, after_probe in (
            (self._probe(), self._probe(timeoutSeconds=1)),
            (self._probe(timeoutSeconds=2), self._probe(timeoutSeconds=1)),
            (self._probe(timeoutSeconds=5), self._probe(timeoutSeconds=2)),
            (self._probe(timeoutSeconds=1), self._probe(timeoutSeconds=10)),
        ):
            self.assertNotIn(
                "probe-timeout-cut", self._found(before_probe, after_probe)
            )

    def test_unchanged_and_new_workload_clean(self):
        probe = self._probe(successThreshold=3, timeoutSeconds=1)
        _, _, unchanged = rules(
            [self._with(probe=probe)],
            [self._with(probe=probe, labels={"team": "api"})],
        )
        self.assertEqual(unchanged, set())
        _, _, new = rules([], [self._with(probe=probe)])
        self.assertNotIn("probe-success-threshold-raised", new)
        self.assertNotIn("probe-timeout-cut", new)


class TestEmptyDirSizeLimitAndHostPath(unittest.TestCase):
    def _with(self, volumes=None, labels=None):
        d = deployment()
        if labels:
            d["metadata"]["labels"] = labels
        if volumes is not None:
            d["spec"]["template"]["spec"]["volumes"] = volumes
        return d

    def _found(self, before_volumes, after_volumes):
        _, _, found = rules([self._with(before_volumes)], [self._with(after_volumes)])
        return found

    def test_emptydir_sizelimit_removed_or_raised_flagged(self):
        def scratch(**ed):
            return [{"name": "scratch", "emptyDir": ed}]

        for before, after in (
            (scratch(sizeLimit="1Gi"), scratch()),
            # `emptyDir:` with no fields parses as None, meaning {}.
            (scratch(sizeLimit="1Gi"), [{"name": "scratch", "emptyDir": None}]),
            (scratch(sizeLimit="1Gi"), scratch(sizeLimit="4Gi")),
            (scratch(sizeLimit="500Mi"), scratch(sizeLimit="4Gi")),
        ):
            self.assertIn("emptydir-sizelimit-removed", self._found(before, after))

    def test_emptydir_sizelimit_safe_controls_clean(self):
        def scratch(**ed):
            return [{"name": "scratch", "emptyDir": ed}]

        for before, after in (
            # Lowering and a small raise stay clean.
            (scratch(sizeLimit="2Gi"), scratch(sizeLimit="1Gi")),
            (scratch(sizeLimit="1Gi"), scratch(sizeLimit="2Gi")),
            # A medium change alone is not judged by this rule.
            (
                scratch(sizeLimit="1Gi"),
                scratch(sizeLimit="1Gi", medium="Memory"),
            ),
        ):
            self.assertNotIn("emptydir-sizelimit-removed", self._found(before, after))
        # A wholly new volume stays clean.
        _, _, new_vol = rules([self._with([])], [self._with(scratch())])
        self.assertNotIn("emptydir-sizelimit-removed", new_vol)

    def test_hostpath_added_or_retargeted_flagged(self):
        def vol(src):
            return [dict(name="data", **src)]

        for before, after in (
            (vol({"emptyDir": {}}), vol({"hostPath": {"path": "/etc"}})),
            (
                vol({"hostPath": {"path": "/srv/data"}}),
                vol({"hostPath": {"path": "/etc"}}),
            ),
            (
                vol({"hostPath": {"path": "/srv/data", "type": "Directory"}}),
                vol(
                    {
                        "hostPath": {
                            "path": "/srv/data",
                            "type": "DirectoryOrCreate",
                        }
                    }
                ),
            ),
        ):
            self.assertIn("hostpath-volume-added", self._found(before, after))

    def test_hostpath_safe_controls_clean(self):
        def vol(src):
            return [dict(name="data", **src)]

        # Removing hostPath stays clean for this rule.
        self.assertNotIn(
            "hostpath-volume-added",
            self._found(
                vol({"hostPath": {"path": "/srv/data"}}),
                vol({"emptyDir": {}}),
            ),
        )
        # Unchanged volumes next to a label change: no findings at all.
        volumes = [
            {"name": "scratch", "emptyDir": {"sizeLimit": "1Gi"}},
            {"name": "data", "hostPath": {"path": "/srv/data"}},
        ]
        _, _, unchanged = rules(
            [self._with(volumes)],
            [self._with(volumes, labels={"team": "api"})],
        )
        self.assertEqual(unchanged, set())
        # A newly added workload stays clean.
        _, _, new = rules([], [self._with(volumes)])
        self.assertNotIn("hostpath-volume-added", new)
        self.assertNotIn("emptydir-sizelimit-removed", new)


class TestCsiVolumeAndAffinityRequiredTerms(unittest.TestCase):
    def _with(self, volumes=None, affinity=None, labels=None):
        d = deployment()
        if labels:
            d["metadata"]["labels"] = labels
        ps = d["spec"]["template"]["spec"]
        if volumes is not None:
            ps["volumes"] = volumes
        if affinity is not None:
            ps["affinity"] = affinity
        return d

    def _found(self, before, after):
        _, _, found = rules([before], [after])
        return found

    def test_csi_retargeted_flagged(self):
        def vol(src):
            return [dict(name="data", **src)]

        csi = {"csi": {"driver": "ebs.csi.aws.com", "volumeHandle": "vol-1"}}
        for before, after in (
            (vol({"emptyDir": {}}), vol(csi)),
            (
                vol(csi),
                vol(
                    {
                        "csi": {
                            "driver": "ebs.csi.aws.com",
                            "volumeHandle": "vol-2",
                        }
                    }
                ),
            ),
            (
                vol(csi),
                vol(
                    {
                        "csi": {
                            "driver": "efs.csi.aws.com",
                            "volumeHandle": "vol-1",
                        }
                    }
                ),
            ),
            # Dropping the handle retargets to the driver default.
            (vol(csi), vol({"csi": {"driver": "ebs.csi.aws.com"}})),
        ):
            self.assertIn(
                "csi-volume-retargeted",
                self._found(self._with(before), self._with(after)),
            )

    def test_csi_safe_controls_clean(self):
        def vol(src):
            return [dict(name="data", **src)]

        csi = {"csi": {"driver": "ebs.csi.aws.com", "volumeHandle": "vol-1"}}
        # Removing the csi source, a readOnly flip, and a
        # volumeAttributes change are not judged by this rule.
        for after in (
            vol({"emptyDir": {}}),
            vol(
                {
                    "csi": {
                        "driver": "ebs.csi.aws.com",
                        "volumeHandle": "vol-1",
                        "readOnly": True,
                    }
                }
            ),
            vol(
                {
                    "csi": {
                        "driver": "ebs.csi.aws.com",
                        "volumeHandle": "vol-1",
                        "volumeAttributes": {"type": "gp3"},
                    }
                }
            ),
        ):
            self.assertNotIn(
                "csi-volume-retargeted",
                self._found(self._with(vol(csi)), self._with(after)),
            )
        # Unchanged CSI volume next to a label change: no findings.
        unchanged = self._found(
            self._with(vol(csi)),
            self._with(vol(csi), labels={"team": "api"}),
        )
        self.assertEqual(unchanged, set())
        # A wholly new CSI volume / workload stays clean.
        _, _, new_vol = rules([self._with([])], [self._with(vol(csi))])
        self.assertNotIn("csi-volume-retargeted", new_vol)
        _, _, new = rules([], [self._with(vol(csi))])
        self.assertNotIn("csi-volume-retargeted", new)

    def test_affinity_required_terms_removed_flagged(self):
        node_required = {
            "nodeAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": {
                    "nodeSelectorTerms": [
                        {
                            "matchExpressions": [
                                {
                                    "key": "topology.kubernetes.io/zone",
                                    "operator": "In",
                                    "values": ["us-west-2a"],
                                }
                            ]
                        }
                    ]
                },
                "preferredDuringSchedulingIgnoredDuringExecution": [
                    {"weight": 50, "preference": {"matchExpressions": []}}
                ],
            }
        }
        node_preferred_only = {
            "nodeAffinity": {
                "preferredDuringSchedulingIgnoredDuringExecution": [
                    {"weight": 50, "preference": {"matchExpressions": []}}
                ]
            }
        }
        anti_required = {
            "podAntiAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": [
                    {"topologyKey": "kubernetes.io/hostname"}
                ],
                "preferredDuringSchedulingIgnoredDuringExecution": [
                    {
                        "weight": 100,
                        "podAffinityTerm": {
                            "topologyKey": "topology.kubernetes.io/zone"
                        },
                    }
                ],
            }
        }
        anti_empty_required = {
            "podAntiAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": [],
                "preferredDuringSchedulingIgnoredDuringExecution": [
                    {
                        "weight": 100,
                        "podAffinityTerm": {
                            "topologyKey": "topology.kubernetes.io/zone"
                        },
                    }
                ],
            }
        }
        for before, after in (
            (node_required, node_preferred_only),
            (anti_required, anti_empty_required),
        ):
            self.assertIn(
                "affinity-required-terms-removed",
                self._found(self._with(affinity=before), self._with(affinity=after)),
            )

    def test_affinity_required_terms_safe_controls_clean(self):
        preferred_only = {
            "nodeAffinity": {
                "preferredDuringSchedulingIgnoredDuringExecution": [
                    {"weight": 50, "preference": {"matchExpressions": []}}
                ]
            }
        }
        required = {
            "nodeAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": {
                    "nodeSelectorTerms": [{"matchExpressions": []}]
                }
            }
        }
        # Adding required terms stays clean.
        self.assertNotIn(
            "affinity-required-terms-removed",
            self._found(
                self._with(affinity=preferred_only),
                self._with(affinity=required),
            ),
        )
        # Term-level edits inside a retained required block are
        # not judged.
        edited = {
            "nodeAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": {
                    "nodeSelectorTerms": [
                        {
                            "matchExpressions": [
                                {
                                    "key": "topology.kubernetes.io/zone",
                                    "operator": "In",
                                    "values": ["us-west-2b"],
                                }
                            ]
                        }
                    ]
                }
            }
        }
        self.assertNotIn(
            "affinity-required-terms-removed",
            self._found(self._with(affinity=required), self._with(affinity=edited)),
        )
        # Whole-block removal is affinity-removed, not this rule.
        whole = self._found(self._with(affinity=required), self._with(affinity={}))
        self.assertIn("affinity-removed", whole)
        self.assertNotIn("affinity-required-terms-removed", whole)
        # Unchanged affinity next to a label change: no findings.
        unchanged = self._found(
            self._with(affinity=required),
            self._with(affinity=required, labels={"team": "api"}),
        )
        self.assertEqual(unchanged, set())
        # A newly added workload stays clean.
        _, _, new = rules([], [self._with(affinity=preferred_only)])
        self.assertNotIn("affinity-required-terms-removed", new)


class TestPodAffinityAndVolumeClaimTemplates(unittest.TestCase):
    def _with_affinity(self, affinity, labels=None):
        d = deployment()
        if labels:
            d["metadata"]["labels"] = labels
        d["spec"]["template"]["spec"]["affinity"] = affinity
        return d

    def _found(self, before, after):
        _, _, found = rules([before], [after])
        return found

    def test_pod_affinity_removal_flagged(self):
        required = {
            "podAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": [
                    {"topologyKey": "topology.kubernetes.io/zone"}
                ],
                "preferredDuringSchedulingIgnoredDuringExecution": [
                    {
                        "weight": 100,
                        "podAffinityTerm": {"topologyKey": "kubernetes.io/hostname"},
                    }
                ],
            }
        }
        preferred_only = {
            "podAffinity": {
                "preferredDuringSchedulingIgnoredDuringExecution": [
                    {
                        "weight": 100,
                        "podAffinityTerm": {"topologyKey": "kubernetes.io/hostname"},
                    }
                ]
            }
        }
        # Required terms dropped, block remains.
        self.assertIn(
            "affinity-required-terms-removed",
            self._found(
                self._with_affinity(required),
                self._with_affinity(preferred_only),
            ),
        )
        # Whole podAffinity block removed.
        whole = self._found(self._with_affinity(required), self._with_affinity({}))
        self.assertIn("affinity-removed", whole)
        self.assertNotIn("affinity-required-terms-removed", whole)

    def test_pod_affinity_safe_controls_clean(self):
        preferred_only = {
            "podAffinity": {
                "preferredDuringSchedulingIgnoredDuringExecution": [
                    {
                        "weight": 100,
                        "podAffinityTerm": {"topologyKey": "kubernetes.io/hostname"},
                    }
                ]
            }
        }
        required = {
            "podAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": [
                    {"topologyKey": "topology.kubernetes.io/zone"}
                ]
            }
        }
        # Adding required terms / preferred-only changes stay clean.
        for before, after in (
            (preferred_only, required),
            (preferred_only, preferred_only),
        ):
            self.assertNotIn(
                "affinity-required-terms-removed",
                self._found(self._with_affinity(before), self._with_affinity(after)),
            )
        # Unchanged affinity next to a label change: no findings.
        unchanged = self._found(
            self._with_affinity(required),
            self._with_affinity(required, labels={"team": "api"}),
        )
        self.assertEqual(unchanged, set())
        # A newly added workload stays clean.
        _, _, new = rules([], [self._with_affinity(preferred_only)])
        self.assertNotIn("affinity-required-terms-removed", new)
        self.assertNotIn("affinity-removed", new)

    def _statefulset(self, templates, labels=None):
        d = deployment()
        d["kind"] = "StatefulSet"
        d["spec"]["serviceName"] = "web"
        if labels:
            d["metadata"]["labels"] = labels
        if templates is not None:
            d["spec"]["volumeClaimTemplates"] = templates
        return d

    def _template(self, storage="10Gi", storage_class="gp3", modes=None):
        return {
            "metadata": {"name": "data"},
            "spec": {
                "accessModes": modes or ["ReadWriteOnce"],
                "storageClassName": storage_class,
                "resources": {"requests": {"storage": storage}},
            },
        }

    def test_volume_claim_template_change_flagged(self):
        base = [self._template()]
        for after in (
            [self._template(storage="5Gi")],  # shrink
            [self._template(storage="20Gi")],  # grow: still immutable
            [self._template(storage_class="gp2")],
            [self._template(modes=["ReadWriteMany"])],
            [],  # template removed
            base + [dict(self._template(), metadata={"name": "logs"})],
        ):
            self.assertIn(
                "volume-claim-template-change",
                self._found(self._statefulset(base), self._statefulset(after)),
            )
        # Adding the first template to an existing StatefulSet is
        # also an immutable-field change.
        self.assertIn(
            "volume-claim-template-change",
            self._found(self._statefulset(None), self._statefulset(base)),
        )
        # Evidence names the template and the shrink.
        F, _, _ = rules(
            [self._statefulset(base)],
            [self._statefulset([self._template(storage="5Gi")])],
        )
        evidence = [
            f["evidence"]
            for f in F.items
            if f["rule"] == "volume-claim-template-change"
        ]
        self.assertTrue(any("template data" in e and "shrinks" in e for e in evidence))

    def test_volume_claim_template_safe_controls_clean(self):
        base = [self._template()]
        # Unchanged template next to a label change: no findings.
        unchanged = self._found(
            self._statefulset(base),
            self._statefulset(base, labels={"team": "api"}),
        )
        self.assertEqual(unchanged, set())
        # A newly added StatefulSet with templates stays clean.
        _, _, new = rules([], [self._statefulset(base)])
        self.assertNotIn("volume-claim-template-change", new)


class TestRunAsRootGroupAndEphemeralStorage(unittest.TestCase):
    def _found(self, before, after):
        _, _, found = rules([before], [after])
        return found

    def _with_group(self, group, pod_group=None, init=False, labels=None):
        d = deployment()
        if labels:
            d["metadata"]["labels"] = labels
        spec = d["spec"]["template"]["spec"]
        if pod_group is not None:
            spec["securityContext"] = {"runAsGroup": pod_group}
        if group is not None:
            container(d)["securityContext"] = {"runAsGroup": group}
        if init:
            spec["initContainers"] = [
                {
                    "name": "init",
                    "image": "registry.example.com/init:1.0.0",
                    "securityContext": {"runAsGroup": group},
                }
            ]
            container(d).pop("securityContext", None)
        return d

    def test_run_as_root_group_flagged(self):
        # Container level: non-zero -> 0 and unset -> 0.
        self.assertIn(
            "run-as-root-group",
            self._found(self._with_group(1000), self._with_group(0)),
        )
        self.assertIn(
            "run-as-root-group",
            self._found(self._with_group(None), self._with_group(0)),
        )
        # Pod level applies to containers without an override.
        self.assertIn(
            "run-as-root-group",
            self._found(
                self._with_group(None, pod_group=1000),
                self._with_group(None, pod_group=0),
            ),
        )
        # Removing a container override under a pod-level 0 fires.
        self.assertIn(
            "run-as-root-group",
            self._found(
                self._with_group(1000, pod_group=0),
                self._with_group(None, pod_group=0),
            ),
        )
        # Init containers are covered.
        self.assertIn(
            "run-as-root-group",
            self._found(
                self._with_group(1000, init=True), self._with_group(0, init=True)
            ),
        )

    def test_run_as_root_group_safe_controls_clean(self):
        # Staying 0, moving between non-zero groups, pod 0 under an
        # unchanged non-zero container override, label-only change.
        for before, after in (
            (self._with_group(0), self._with_group(0, labels={"team": "api"})),
            (self._with_group(1000), self._with_group(2000)),
            (
                self._with_group(1000, pod_group=1000),
                self._with_group(1000, pod_group=0),
            ),
            (self._with_group(1000), self._with_group(None)),
        ):
            self.assertNotIn("run-as-root-group", self._found(before, after))
        # A newly added workload running as group 0 stays clean.
        _, _, new = rules([], [self._with_group(0)])
        self.assertNotIn("run-as-root-group", new)

    def _with_ephemeral(self, request=None, limit=None, labels=None, init=False):
        d = deployment()
        if labels:
            d["metadata"]["labels"] = labels
        target = container(d)
        if init:
            init_c = {
                "name": "init",
                "image": "registry.example.com/init:1.0.0",
                "resources": {"requests": {}, "limits": {}},
            }
            d["spec"]["template"]["spec"]["initContainers"] = [init_c]
            target = init_c
        if request is not None:
            target["resources"]["requests"]["ephemeral-storage"] = request
        if limit is not None:
            target["resources"]["limits"]["ephemeral-storage"] = limit
        return d

    def test_ephemeral_storage_cut_flagged(self):
        # Removed request, removed limit, 4x cut, >4x cut (Gi/Mi/G).
        for before, after in (
            (self._with_ephemeral(request="4Gi"), self._with_ephemeral()),
            (self._with_ephemeral(limit="4Gi"), self._with_ephemeral()),
            (
                self._with_ephemeral(request="4Gi"),
                self._with_ephemeral(request="1Gi"),
            ),
            (
                self._with_ephemeral(limit="8Gi"),
                self._with_ephemeral(limit="512Mi"),
            ),
            (
                self._with_ephemeral(request="4G", init=True),
                self._with_ephemeral(request="1G", init=True),
            ),
        ):
            found = self._found(before, after)
            self.assertIn("ephemeral-storage-cut", found)
            # No double-report from the generic resource rules.
            self.assertNotIn("resource-limits-removed", found)
            self.assertNotIn("resource-requests-removed", found)
            self.assertNotIn("resource-limits-halved", found)
            self.assertNotIn("resource-requests-halved", found)

    def test_ephemeral_storage_safe_controls_clean(self):
        # Raising, small cuts under 4x, unchanged next to a label
        # change, and a newly added workload all stay clean.
        for before, after in (
            (
                self._with_ephemeral(request="1Gi", limit="2Gi"),
                self._with_ephemeral(request="4Gi", limit="8Gi"),
            ),
            (
                self._with_ephemeral(request="4Gi"),
                self._with_ephemeral(request="2Gi"),
            ),
            (
                self._with_ephemeral(request="4Gi", limit="4Gi"),
                self._with_ephemeral(
                    request="4Gi", limit="4Gi", labels={"team": "api"}
                ),
            ),
        ):
            self.assertNotIn("ephemeral-storage-cut", self._found(before, after))
        _, _, new = rules([], [self._with_ephemeral(request="1Gi")])
        self.assertNotIn("ephemeral-storage-cut", new)


class TestPodOverhead(unittest.TestCase):
    def _dep(self, overhead=None, labels=None):
        d = deployment()
        if overhead is not None:
            d["spec"]["template"]["spec"]["overhead"] = overhead
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_overhead_added_or_raised_4x_flagged(self):
        F1, _, found = rules(
            [self._dep(None)],
            [self._dep({"cpu": "2", "memory": "4Gi"})],
        )
        self.assertIn("pod-overhead-raised", found)
        sev1 = {i["rule"]: i["severity"] for i in F1.items}
        self.assertEqual(sev1["pod-overhead-raised"], "medium")

        F2, _, found = rules(
            [self._dep({"cpu": "250m", "memory": "256Mi"})],
            [self._dep({"cpu": "1", "memory": "256Mi"})],
        )
        self.assertIn("pod-overhead-raised", found)
        sev2 = {i["rule"]: i["severity"] for i in F2.items}
        self.assertEqual(sev2["pod-overhead-raised"], "medium")
        self.assertIn("overhead.cpu", F2.items[0]["evidence"])

    def test_overhead_safe_controls_clean(self):
        for before, after in (
            # Removing or lowering overhead stays clean.
            (self._dep({"cpu": "2", "memory": "4Gi"}), self._dep(None)),
            (
                self._dep({"cpu": "2", "memory": "4Gi"}),
                self._dep({"cpu": "1", "memory": "2Gi"}),
            ),
            # Small raise under 4x stays clean.
            (
                self._dep({"cpu": "250m", "memory": "256Mi"}),
                self._dep({"cpu": "500m", "memory": "512Mi"}),
            ),
            # Unchanged overhead next to a label change stays clean.
            (
                self._dep({"cpu": "500m", "memory": "512Mi"}),
                self._dep({"cpu": "500m", "memory": "512Mi"}, labels={"team": "infra"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("pod-overhead-raised", found)
        # Newly added workload stays clean.
        _, _, new = rules([], [self._dep({"cpu": "2", "memory": "4Gi"})])
        self.assertNotIn("pod-overhead-raised", new)


class TestPodResourceClaims(unittest.TestCase):
    def _dep(self, claims=None, labels=None):
        d = deployment()
        if claims is not None:
            d["spec"]["template"]["spec"]["resourceClaims"] = claims
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_resource_claim_added_changed_or_dropped_flagged(self):
        claim_a = [{"name": "gpu", "resourceClaimTemplateName": "gpu-template"}]
        claim_b = [{"name": "gpu", "resourceClaimTemplateName": "gpu-h100-template"}]
        claim_named = [{"name": "gpu", "resourceClaimName": "shared-gpu"}]
        claim_dropped = [{"name": "gpu"}]

        for before, after in (
            (self._dep(None), self._dep(claim_a)),
            (self._dep(claim_a), self._dep(claim_b)),
            (self._dep(claim_a), self._dep(claim_named)),
            (self._dep(claim_a), self._dep(claim_dropped)),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("pod-resource-claims-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["pod-resource-claims-change"], "medium")

    def test_resource_claims_safe_controls_clean(self):
        claim_a = [{"name": "gpu", "resourceClaimTemplateName": "gpu-template"}]
        for before, after in (
            # Removing a claim stays clean.
            (self._dep(claim_a), self._dep(None)),
            (self._dep(claim_a), self._dep([])),
            # Unchanged claim next to a label change stays clean.
            (self._dep(claim_a), self._dep(claim_a, labels={"team": "ml"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("pod-resource-claims-change", found)
        # Newly added workload stays clean.
        _, _, new = rules([], [self._dep(claim_a)])
        self.assertNotIn("pod-resource-claims-change", new)


class TestPodActiveDeadlineSeconds(unittest.TestCase):
    def _dep(self, deadline=None, labels=None):
        d = deployment()
        if deadline is not None:
            d["spec"]["template"]["spec"]["activeDeadlineSeconds"] = deadline
        if labels is not None:
            d["metadata"]["labels"] = labels
        return d

    def test_pod_active_deadline_removed_or_raised_4x_flagged(self):
        for before, after in (
            # Removed where set.
            (self._dep(600), self._dep()),
            # Raised exactly 4x.
            (self._dep(300), self._dep(1200)),
            # Raised more than 4x.
            (self._dep(300), self._dep(3600)),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("pod-active-deadline-relaxed", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["pod-active-deadline-relaxed"], "medium")

    def test_pod_active_deadline_safe_controls_clean(self):
        for before, after in (
            # Adding a deadline where unset stays clean.
            (self._dep(), self._dep(600)),
            # Lowering a deadline stays clean.
            (self._dep(600), self._dep(300)),
            # Small raise (< 4x) stays clean.
            (self._dep(300), self._dep(1199)),
            # Unchanged deadline next to a label change stays clean.
            (self._dep(600), self._dep(600, labels={"team": "platform"})),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("pod-active-deadline-relaxed", found)
        # Newly added workload stays clean.
        _, _, new = rules([], [self._dep(600)])
        self.assertNotIn("pod-active-deadline-relaxed", new)


class TestSecretTypeAndServiceAccountPullSecrets(unittest.TestCase):
    def _secret(self, type_=None, labels=None):
        s = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "web-tls", "namespace": "prod"},
            "stringData": {"tls.crt": "x", "tls.key": "y"},
        }
        if type_ is not None:
            s["type"] = type_
        if labels is not None:
            s["metadata"]["labels"] = labels
        return s

    def _sa(self, pull=None, labels=None):
        sa = {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": "web", "namespace": "prod"},
        }
        if pull is not None:
            sa["imagePullSecrets"] = [{"name": n} for n in pull]
        if labels is not None:
            sa["metadata"]["labels"] = labels
        return sa

    def test_secret_type_change_flagged(self):
        for before, after in (
            (self._secret("kubernetes.io/tls"), self._secret("Opaque")),
            (self._secret("kubernetes.io/tls"), self._secret()),
            (self._secret(), self._secret("kubernetes.io/tls")),
            (
                self._secret("bootstrap.kubernetes.io/token"),
                self._secret("Opaque"),
            ),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("secret-type-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["secret-type-change"], "medium")

    def test_secret_type_safe_controls_clean(self):
        for before, after in (
            # Unset -> Opaque spells out the default; reverse too.
            (self._secret(), self._secret("Opaque")),
            (self._secret("Opaque"), self._secret()),
            # Unchanged type next to a label change stays clean.
            (
                self._secret("kubernetes.io/tls"),
                self._secret("kubernetes.io/tls", labels={"team": "ml"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("secret-type-change", found)
        # Newly added Secret stays clean.
        _, _, new = rules([], [self._secret("kubernetes.io/tls")])
        self.assertNotIn("secret-type-change", new)

    def test_serviceaccount_pull_secret_removed_flagged(self):
        for before, after in (
            (self._sa(["regcred"]), self._sa()),
            (self._sa(["regcred", "other"]), self._sa(["other"])),
            (self._sa(["regcred"]), self._sa([])),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("serviceaccount-pull-secret-removed", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["serviceaccount-pull-secret-removed"], "medium")

    def test_serviceaccount_pull_secret_safe_controls_clean(self):
        for before, after in (
            # Entries added stay clean.
            (self._sa(), self._sa(["regcred"])),
            (self._sa(["regcred"]), self._sa(["regcred", "other"])),
            # Unchanged account next to a label change stays clean.
            (
                self._sa(["regcred"]),
                self._sa(["regcred"], labels={"team": "ml"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("serviceaccount-pull-secret-removed", found)
        # Newly added ServiceAccount stays clean.
        _, _, new = rules([], [self._sa(["regcred"])])
        self.assertNotIn("serviceaccount-pull-secret-removed", new)


class TestNamespacePsaAndRoleBindingRoleRef(unittest.TestCase):
    def _ns(self, level=None, labels=None):
        meta = {"name": "prod"}
        merged = dict(labels or {})
        if level is not None:
            merged["pod-security.kubernetes.io/enforce"] = level
        if merged:
            meta["labels"] = merged
        return {"apiVersion": "v1", "kind": "Namespace", "metadata": meta}

    def _binding(self, kind="Role", name="reader", subjects=None, labels=None):
        b = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "web-read", "namespace": "prod"},
            "subjects": subjects
            or [{"kind": "ServiceAccount", "name": "web", "namespace": "prod"}],
        }
        if name is not None:
            b["roleRef"] = {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": kind,
                "name": name,
            }
        if labels is not None:
            b["metadata"]["labels"] = labels
        return b

    def test_namespace_psa_enforce_weakened_flagged(self):
        for before, after in (
            (self._ns("restricted"), self._ns("privileged")),
            (self._ns("restricted"), self._ns("baseline")),
            (self._ns("baseline"), self._ns("privileged")),
            (self._ns("restricted"), self._ns()),
            (self._ns("baseline"), self._ns(labels={"team": "ml"})),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("namespace-psa-enforce-weakened", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["namespace-psa-enforce-weakened"], "high")

    def test_namespace_psa_safe_controls_clean(self):
        for before, after in (
            # Strengthening stays clean.
            (self._ns("privileged"), self._ns("baseline")),
            (self._ns("baseline"), self._ns("restricted")),
            # Adding the gate where unset stays clean.
            (self._ns(), self._ns("restricted")),
            # privileged gates nothing, so dropping it stays clean.
            (self._ns("privileged"), self._ns()),
            # Unchanged enforce next to a label change stays clean.
            (
                self._ns("restricted"),
                self._ns("restricted", labels={"team": "ml"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("namespace-psa-enforce-weakened", found)
        # Newly added Namespace stays clean.
        _, _, new = rules([], [self._ns("privileged")])
        self.assertNotIn("namespace-psa-enforce-weakened", new)

    def test_namespace_psa_warn_audit_weakened_flagged(self):
        p = "pod-security.kubernetes.io/"
        # Both labels weakened at once: one finding per label.
        F, _, found = rules(
            [
                self._ns(
                    "restricted",
                    labels={p + "warn": "restricted", p + "audit": "restricted"},
                )
            ],
            [
                self._ns(
                    "restricted",
                    labels={p + "warn": "privileged", p + "audit": "baseline"},
                )
            ],
        )
        self.assertIn("namespace-psa-warn-audit-weakened", found)
        hits = [i for i in F.items if i["rule"] == "namespace-psa-warn-audit-weakened"]
        self.assertEqual(len(hits), 2)
        self.assertTrue(all(i["severity"] == "medium" for i in hits))
        # Removal while set fires for either label.
        for mode in ("warn", "audit"):
            _, _, found = rules([self._ns(labels={p + mode: "baseline"})], [self._ns()])
            self.assertIn("namespace-psa-warn-audit-weakened", found)

    def test_namespace_psa_warn_audit_safe_controls_clean(self):
        p = "pod-security.kubernetes.io/"
        for before, after in (
            # Enforce weakened alone: only the enforce rule fires.
            (
                self._ns("restricted", labels={p + "warn": "restricted"}),
                self._ns("privileged", labels={p + "warn": "restricted"}),
            ),
            # Tightening warn/audit stays clean.
            (
                self._ns(labels={p + "warn": "baseline", p + "audit": "privileged"}),
                self._ns(labels={p + "warn": "restricted", p + "audit": "baseline"}),
            ),
            # privileged warns on nothing, so dropping it stays clean.
            (self._ns(labels={p + "warn": "privileged"}), self._ns()),
            # Unchanged warn/audit next to a label change stays clean.
            (
                self._ns(labels={p + "warn": "restricted"}),
                self._ns(labels={p + "warn": "restricted", "team": "ml"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("namespace-psa-warn-audit-weakened", found)
        # Newly added Namespace stays clean.
        _, _, new = rules([], [self._ns(labels={p + "warn": "privileged"})])
        self.assertNotIn("namespace-psa-warn-audit-weakened", new)

    def test_namespace_psa_enforce_version_downgraded_flagged(self):
        vkey = {"pod-security.kubernetes.io/enforce-version": "v1.30"}
        for after_version in ("v1.25", "v1.29"):
            F, _, found = rules(
                [self._ns("restricted", labels=vkey)],
                [
                    self._ns(
                        "restricted",
                        labels={
                            "pod-security.kubernetes.io/enforce-version": after_version
                        },
                    )
                ],
            )
            self.assertEqual(found, {"namespace-psa-enforce-version-downgraded"})
            item = F.items[0]
            self.assertEqual(item["severity"], "medium")
            self.assertIn(
                "enforce-version: v1.30 -> %s" % after_version, item["evidence"]
            )
        # latest -> pinned older version is also a downgrade.
        _, _, found = rules(
            [
                self._ns(
                    "baseline",
                    labels={"pod-security.kubernetes.io/enforce-version": "latest"},
                )
            ],
            [self._ns("baseline", labels=vkey)],
        )
        self.assertEqual(found, {"namespace-psa-enforce-version-downgraded"})
        # Unset means latest, so newly pinning an older version
        # where the gate already existed is also a downgrade.
        _, _, found = rules(
            [self._ns("restricted")],
            [
                self._ns(
                    "restricted",
                    labels={"pod-security.kubernetes.io/enforce-version": "v1.25"},
                )
            ],
        )
        self.assertEqual(found, {"namespace-psa-enforce-version-downgraded"})

    def test_namespace_psa_enforce_version_safe_controls_clean(self):
        vkey = "pod-security.kubernetes.io/enforce-version"
        for before, after in (
            # Upgrade and pinning latest stay clean.
            (
                self._ns("restricted", labels={vkey: "v1.25"}),
                self._ns("restricted", labels={vkey: "v1.30"}),
            ),
            (
                self._ns("restricted", labels={vkey: "v1.30"}),
                self._ns("restricted", labels={vkey: "latest"}),
            ),
            # Removing the label defaults to latest: an upgrade.
            (self._ns("restricted", labels={vkey: "v1.25"}), self._ns("restricted")),
            # Adding the gate itself with an older pin strengthens.
            (self._ns(), self._ns("restricted", labels={vkey: "v1.25"})),
            # privileged gates nothing, so its version is inert.
            (
                self._ns("privileged", labels={vkey: "v1.30"}),
                self._ns("privileged", labels={vkey: "v1.25"}),
            ),
            # Unchanged version next to a label change stays clean.
            (
                self._ns("restricted", labels={vkey: "v1.30"}),
                self._ns("restricted", labels={vkey: "v1.30", "team": "ml"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("namespace-psa-enforce-version-downgraded", found)

    def test_namespace_psa_warn_audit_version_downgraded_flagged(self):
        p = "pod-security.kubernetes.io/"
        for mode in ("warn", "audit"):
            F, _, found = rules(
                [
                    self._ns(
                        labels={p + mode: "restricted", p + mode + "-version": "v1.30"}
                    )
                ],
                [
                    self._ns(
                        labels={p + mode: "restricted", p + mode + "-version": "v1.25"}
                    )
                ],
            )
            self.assertEqual(found, {"namespace-psa-warn-audit-version-downgraded"})
            item = F.items[0]
            self.assertEqual(item["severity"], "medium")
            self.assertIn(mode + "-version: v1.30 -> v1.25", item["evidence"])
            # Unset means latest, so newly pinning an older version
            # where the gate already existed is also a downgrade.
            _, _, found = rules(
                [self._ns(labels={p + mode: "baseline"})],
                [
                    self._ns(
                        labels={p + mode: "baseline", p + mode + "-version": "v1.25"}
                    )
                ],
            )
            self.assertEqual(found, {"namespace-psa-warn-audit-version-downgraded"})
        # Both labels downgraded: one finding per label.
        F, _, found = rules(
            [
                self._ns(
                    labels={
                        p + "warn": "restricted",
                        p + "warn-version": "v1.30",
                        p + "audit": "restricted",
                        p + "audit-version": "v1.30",
                    }
                )
            ],
            [
                self._ns(
                    labels={
                        p + "warn": "restricted",
                        p + "warn-version": "v1.25",
                        p + "audit": "restricted",
                        p + "audit-version": "v1.25",
                    }
                )
            ],
        )
        hits = [
            i
            for i in F.items
            if i["rule"] == "namespace-psa-warn-audit-version-downgraded"
        ]
        self.assertEqual(len(hits), 2)

    def test_namespace_psa_warn_audit_version_safe_controls_clean(self):
        p = "pod-security.kubernetes.io/"
        for before, after in (
            # Upgrade and pin removal (back to latest) stay clean.
            (
                self._ns(
                    labels={p + "warn": "restricted", p + "warn-version": "v1.25"}
                ),
                self._ns(
                    labels={p + "warn": "restricted", p + "warn-version": "v1.30"}
                ),
            ),
            (
                self._ns(
                    labels={p + "audit": "restricted", p + "audit-version": "v1.25"}
                ),
                self._ns(labels={p + "audit": "restricted"}),
            ),
            # Adding the gate itself with an older pin strengthens.
            (
                self._ns(),
                self._ns(
                    labels={p + "warn": "restricted", p + "warn-version": "v1.25"}
                ),
            ),
            # privileged/unset gates nothing, so its version is inert.
            (
                self._ns(
                    labels={p + "warn": "privileged", p + "warn-version": "v1.30"}
                ),
                self._ns(
                    labels={p + "warn": "privileged", p + "warn-version": "v1.25"}
                ),
            ),
            (
                self._ns(labels={p + "audit-version": "v1.30"}),
                self._ns(labels={p + "audit-version": "v1.25"}),
            ),
            # Unchanged version next to a label change stays clean.
            (
                self._ns(
                    labels={p + "warn": "restricted", p + "warn-version": "v1.30"}
                ),
                self._ns(
                    labels={
                        p + "warn": "restricted",
                        p + "warn-version": "v1.30",
                        "team": "ml",
                    }
                ),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("namespace-psa-warn-audit-version-downgraded", found)
        # Newly added Namespace stays clean.
        _, _, new = rules(
            [],
            [self._ns(labels={p + "warn": "restricted", p + "warn-version": "v1.25"})],
        )
        self.assertNotIn("namespace-psa-warn-audit-version-downgraded", new)

    def test_rolebinding_roleref_change_flagged(self):
        for before, after in (
            (self._binding(name="reader"), self._binding(name="admin")),
            (
                self._binding(kind="Role", name="reader"),
                self._binding(kind="ClusterRole", name="reader"),
            ),
            (self._binding(name="reader"), self._binding(name=None)),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("rolebinding-roleref-change", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["rolebinding-roleref-change"], "high")
        # Repointing at cluster-admin is the critical rule only, no
        # double-report from the generic roleRef rule.
        _, _, found = rules(
            [self._binding(name="reader")],
            [self._binding(kind="ClusterRole", name="cluster-admin")],
        )
        self.assertIn("rbac-cluster-admin-binding", found)
        self.assertNotIn("rolebinding-roleref-change", found)

    def test_rolebinding_roleref_safe_controls_clean(self):
        for before, after in (
            # Unchanged binding next to a label change stays clean.
            (
                self._binding(),
                self._binding(labels={"team": "ml"}),
            ),
            # Subjects-only change is rbac-subjects-added, not roleRef.
            (
                self._binding(),
                self._binding(
                    subjects=[
                        {
                            "kind": "ServiceAccount",
                            "name": "web",
                            "namespace": "prod",
                        },
                        {
                            "kind": "ServiceAccount",
                            "name": "api",
                            "namespace": "prod",
                        },
                    ]
                ),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("rolebinding-roleref-change", found)
        # Newly added binding stays clean.
        _, _, new = rules([], [self._binding(name="admin")])
        self.assertNotIn("rolebinding-roleref-change", new)


class TestPodRunAsUserAndRbacSubjectsRemoved(unittest.TestCase):
    def _found(self, before, after):
        _, _, found = rules([before], [after])
        return found

    def _with_user(self, user, pod_user=None, init=False, labels=None):
        d = deployment()
        if labels:
            d["metadata"]["labels"] = labels
        spec = d["spec"]["template"]["spec"]
        if pod_user is not None:
            spec["securityContext"] = {"runAsUser": pod_user}
        if user is not None:
            container(d)["securityContext"] = {"runAsUser": user}
        if init:
            spec["initContainers"] = [
                {
                    "name": "init",
                    "image": "registry.example.com/init:1.0.0",
                    "securityContext": {"runAsUser": user},
                }
            ]
            container(d).pop("securityContext", None)
        return d

    def test_effective_run_as_root_flagged(self):
        for before, after in (
            (self._with_user(1000), self._with_user(0)),
            (self._with_user(None), self._with_user(0)),
            # Pod level applies to containers without an override.
            (
                self._with_user(None, pod_user=1000),
                self._with_user(None, pod_user=0),
            ),
            (self._with_user(None), self._with_user(None, pod_user=0)),
            # Removing a container override under a pod-level 0.
            (
                self._with_user(1000, pod_user=0),
                self._with_user(None, pod_user=0),
            ),
            # Init containers are covered.
            (self._with_user(1000, init=True), self._with_user(0, init=True)),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("run-as-root", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["run-as-root"], "high")
            # One aggregated finding, not one per level.
            self.assertEqual(sum(1 for i in F.items if i["rule"] == "run-as-root"), 1)

    def test_effective_run_as_root_safe_controls_clean(self):
        for before, after in (
            (self._with_user(0), self._with_user(0, labels={"team": "api"})),
            (self._with_user(1000), self._with_user(2000)),
            # Pod-level 0 under an unchanged non-zero override.
            (
                self._with_user(1000, pod_user=1000),
                self._with_user(1000, pod_user=0),
            ),
            (self._with_user(1000), self._with_user(None)),
        ):
            self.assertNotIn("run-as-root", self._found(before, after))
        _, _, new = rules([], [self._with_user(None, pod_user=0)])
        self.assertNotIn("run-as-root", new)

    def _binding(self, subjects, labels=None):
        b = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "web-read", "namespace": "prod"},
            "subjects": subjects,
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "reader",
            },
        }
        if labels is not None:
            b["metadata"]["labels"] = labels
        return b

    def test_rbac_subjects_removed_flagged(self):
        web = {"kind": "ServiceAccount", "name": "web", "namespace": "prod"}
        api = {"kind": "ServiceAccount", "name": "api", "namespace": "prod"}
        F, _, found = rules([self._binding([web, api])], [self._binding([web])])
        self.assertIn("rbac-subjects-removed", found)
        self.assertNotIn("rbac-subjects-added", found)
        sev = {i["rule"]: i["severity"] for i in F.items}
        self.assertEqual(sev["rbac-subjects-removed"], "medium")
        evidence = [
            i["evidence"] for i in F.items if i["rule"] == "rbac-subjects-removed"
        ]
        self.assertTrue(any("api" in e for e in evidence))

    def test_rbac_subjects_removed_safe_controls_clean(self):
        web = {"kind": "ServiceAccount", "name": "web", "namespace": "prod"}
        api = {"kind": "ServiceAccount", "name": "api", "namespace": "prod"}
        # Added only: the added rule, not the removed one.
        found = self._found(self._binding([web]), self._binding([web, api]))
        self.assertIn("rbac-subjects-added", found)
        self.assertNotIn("rbac-subjects-removed", found)
        # Unchanged next to a label change stays clean.
        self.assertEqual(
            self._found(
                self._binding([web]), self._binding([web], labels={"team": "ml"})
            ),
            set(),
        )
        _, _, new = rules([], [self._binding([web])])
        self.assertNotIn("rbac-subjects-removed", new)


class TestServiceAccountSecretAndClusterRoleAggregation(unittest.TestCase):
    def _sa(self, secrets=None, labels=None):
        sa = {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": "web", "namespace": "prod"},
        }
        if secrets is not None:
            sa["secrets"] = [{"name": n} for n in secrets]
        if labels is not None:
            sa["metadata"]["labels"] = labels
        return sa

    def test_serviceaccount_secret_removed_flagged(self):
        for before, after in (
            (self._sa(["web-token"]), self._sa()),
            (self._sa(["web-token", "other"]), self._sa(["other"])),
            (self._sa(["web-token"]), self._sa([])),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("serviceaccount-secret-removed", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["serviceaccount-secret-removed"], "medium")
            evidence = [
                i["evidence"]
                for i in F.items
                if i["rule"] == "serviceaccount-secret-removed"
            ]
            self.assertTrue(any("web-token" in e for e in evidence))

    def test_serviceaccount_secret_safe_controls_clean(self):
        for before, after in (
            # Entries added stay clean.
            (self._sa(), self._sa(["web-token"])),
            (self._sa(["web-token"]), self._sa(["web-token", "other"])),
            # Unchanged account next to a label change stays clean.
            (
                self._sa(["web-token"]),
                self._sa(["web-token"], labels={"team": "ml"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("serviceaccount-secret-removed", found)
        # Newly added ServiceAccount stays clean.
        _, _, new = rules([], [self._sa(["web-token"])])
        self.assertNotIn("serviceaccount-secret-removed", new)

    def _cluster_role(self, aggregated=True, labels=None):
        role = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "aggregate-reader"},
            "rules": [],
        }
        if aggregated:
            role["aggregationRule"] = {
                "clusterRoleSelectors": [
                    {"matchLabels": {"rbac.example.com/aggregate": "true"}}
                ]
            }
        if labels is not None:
            role["metadata"]["labels"] = labels
        return role

    def test_clusterrole_aggregation_removed_flagged(self):
        F, _, found = rules([self._cluster_role()], [self._cluster_role(False)])
        self.assertIn("clusterrole-aggregation-removed", found)
        sev = {i["rule"]: i["severity"] for i in F.items}
        self.assertEqual(sev["clusterrole-aggregation-removed"], "medium")
        evidence = [
            i["evidence"]
            for i in F.items
            if i["rule"] == "clusterrole-aggregation-removed"
        ]
        self.assertTrue(any("aggregate-reader" in e for e in evidence))

    def test_clusterrole_aggregation_safe_controls_clean(self):
        for before, after in (
            # aggregationRule added stays clean.
            (self._cluster_role(False), self._cluster_role()),
            # Unchanged role next to a label change stays clean.
            (
                self._cluster_role(),
                self._cluster_role(labels={"team": "ml"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("clusterrole-aggregation-removed", found)
        # Newly added ClusterRole stays clean.
        _, _, new = rules([], [self._cluster_role()])
        self.assertNotIn("clusterrole-aggregation-removed", new)


class TestRbacRulesAndNetworkPolicyRuleRemoved(unittest.TestCase):
    def _role(self, rules_list, labels=None):
        role = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "web", "namespace": "prod"},
            "rules": rules_list,
        }
        if labels is not None:
            role["metadata"]["labels"] = labels
        return role

    def test_rbac_rules_removed_flagged(self):
        keep = {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}
        drop = {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}
        F, _, found = rules([self._role([keep, drop])], [self._role([keep])])
        self.assertIn("rbac-rules-removed", found)
        self.assertNotIn("rbac-rules-added", found)
        sev = {i["rule"]: i["severity"] for i in F.items}
        self.assertEqual(sev["rbac-rules-removed"], "medium")
        evidence = [i["evidence"] for i in F.items if i["rule"] == "rbac-rules-removed"]
        self.assertTrue(any("secrets" in e for e in evidence))

    def test_rbac_rules_removed_safe_controls_clean(self):
        keep = {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}
        extra = {"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}
        _, _, found = rules([self._role([keep])], [self._role([keep, extra])])
        self.assertIn("rbac-rules-added", found)
        self.assertNotIn("rbac-rules-removed", found)
        _, _, found = rules(
            [self._role([keep])], [self._role([keep], labels={"team": "ml"})]
        )
        self.assertNotIn("rbac-rules-removed", found)
        _, _, new = rules([], [self._role([keep])])
        self.assertNotIn("rbac-rules-removed", new)

    def _policy(self, ingress=None, egress=None, labels=None):
        spec = {"podSelector": {"matchLabels": {"app": "web"}}}
        if ingress is not None:
            spec["ingress"] = ingress
        if egress is not None:
            spec["egress"] = egress
        pol = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": spec,
        }
        if labels is not None:
            pol["metadata"]["labels"] = labels
        return pol

    def test_networkpolicy_rule_removed_flagged(self):
        scrape = {"from": [{"podSelector": {"matchLabels": {"app": "prom"}}}]}
        api = {"from": [{"podSelector": {"matchLabels": {"app": "api"}}}]}
        dns = {"to": [{"namespaceSelector": {"matchLabels": {"name": "dns"}}}]}
        for before, after in (
            (self._policy(ingress=[scrape, api]), self._policy(ingress=[api])),
            (self._policy(egress=[dns]), self._policy(egress=[])),
            (self._policy(egress=[dns]), self._policy()),
        ):
            F, _, found = rules([before], [after])
            self.assertIn("networkpolicy-rule-removed", found)
            sev = {i["rule"]: i["severity"] for i in F.items}
            self.assertEqual(sev["networkpolicy-rule-removed"], "medium")

    def test_networkpolicy_rule_removed_safe_controls_clean(self):
        scrape = {"from": [{"podSelector": {"matchLabels": {"app": "prom"}}}]}
        api = {"from": [{"podSelector": {"matchLabels": {"app": "api"}}}]}
        for before, after in (
            (self._policy(ingress=[api]), self._policy(ingress=[api, scrape])),
            (
                self._policy(ingress=[api]),
                self._policy(ingress=[api], labels={"team": "ml"}),
            ),
        ):
            _, _, found = rules([before], [after])
            self.assertNotIn("networkpolicy-rule-removed", found)
        _, _, new = rules([], [self._policy(ingress=[api])])
        self.assertNotIn("networkpolicy-rule-removed", new)


class TestFlowMappingColonValues(unittest.TestCase):
    def test_flow_value_with_url_colon(self):
        docs = rc.parse_yaml(
            "apiVersion: v1\n"
            "kind: ConfigMap\n"
            "metadata: {name: web, namespace: prod}\n"
            'data: {DATABASE_URL: postgres://db, FEATURE_X: "on"}\n'
        )
        self.assertEqual(sorted(docs["data"].keys()), ["DATABASE_URL", "FEATURE_X"])


class TestSchedulerNameChange(unittest.TestCase):
    def _workload(self, scheduler=None, labels=None, kind="Deployment"):
        pod = {"containers": [{"name": "web", "image": "app:1.0.0"}]}
        if scheduler is not None:
            pod["schedulerName"] = scheduler
        if kind == "Pod":
            res = {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "web", "namespace": "prod"},
                "spec": pod,
            }
        elif kind == "CronJob":
            res = {
                "apiVersion": "batch/v1",
                "kind": "CronJob",
                "metadata": {"name": "web", "namespace": "prod"},
                "spec": {
                    "schedule": "0 * * * *",
                    "jobTemplate": {
                        "spec": {
                            "template": {
                                "metadata": {"labels": {"app": "web"}},
                                "spec": pod,
                            }
                        }
                    },
                },
            }
        else:
            res = {
                "apiVersion": "apps/v1",
                "kind": kind,
                "metadata": {"name": "web", "namespace": "prod"},
                "spec": {
                    "replicas": 3,
                    "selector": {"matchLabels": {"app": "web"}},
                    "template": {
                        "metadata": {"labels": {"app": "web"}},
                        "spec": pod,
                    },
                },
            }
            if kind == "StatefulSet":
                res["spec"]["serviceName"] = "web"
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_scheduler_name_changed_or_removed_flagged(self):
        cases = (
            (self._workload("custom-a"), self._workload("custom-b")),
            (self._workload("custom-a"), self._workload()),
            (self._workload("custom-a"), self._workload("default-scheduler")),
            (self._workload(), self._workload("custom-a")),
            (self._workload("default-scheduler"), self._workload("custom-a")),
            (
                self._workload("custom-a", kind="StatefulSet"),
                self._workload("custom-b", kind="StatefulSet"),
            ),
            (
                self._workload("custom-a", kind="CronJob"),
                self._workload(kind="CronJob"),
            ),
            (
                self._workload(kind="Pod"),
                self._workload("custom-a", kind="Pod"),
            ),
            (
                self._workload("custom-a", kind="Pod"),
                self._workload(kind="Pod"),
            ),
        )
        for before, after in cases:
            with self.subTest(kind=before["kind"], before=before, after=after):
                F, _, found = rules([before], [after])
                self.assertIn("scheduler-name-change", found)
                sev = {i["rule"]: i["severity"] for i in F.items}
                self.assertEqual(sev["scheduler-name-change"], "medium")
                evidence = [
                    i["evidence"]
                    for i in F.items
                    if i["rule"] == "scheduler-name-change"
                ]
                self.assertTrue(any("schedulerName" in e for e in evidence))

    def test_scheduler_name_safe_controls_clean(self):
        for before, after in (
            (self._workload(), self._workload("default-scheduler")),
            (self._workload("default-scheduler"), self._workload()),
            (
                self._workload("custom-a"),
                self._workload("custom-a", labels={"team": "ml"}),
            ),
            (self._workload(), self._workload(labels={"team": "ml"})),
            (
                self._workload("custom-a", kind="Pod"),
                self._workload("custom-a", labels={"team": "ml"}, kind="Pod"),
            ),
        ):
            with self.subTest(before=before, after=after):
                _, _, found = rules([before], [after])
                self.assertNotIn("scheduler-name-change", found)
        _, _, new = rules([], [self._workload("custom-a")])
        self.assertNotIn("scheduler-name-change", new)
        _, _, new_pod = rules([], [self._workload("custom-a", kind="Pod")])
        self.assertNotIn("scheduler-name-change", new_pod)


class TestValidatingAdmissionPolicyFailurePolicy(unittest.TestCase):
    def _policy(self, failure_policy=None, labels=None):
        spec = {
            "validations": [
                {"expression": "object.spec.replicas <= 50"},
            ],
        }
        if failure_policy is not None:
            spec["failurePolicy"] = failure_policy
        res = {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": "limit-replicas"},
            "spec": spec,
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_failure_policy_weakened_flagged(self):
        for after in (self._policy("Ignore"), self._policy()):
            with self.subTest(after=after):
                F, _, found = rules([self._policy("Fail")], [after])
                self.assertIn("validating-admission-policy-failure-weakened", found)
                item = next(
                    i
                    for i in F.items
                    if i["rule"] == "validating-admission-policy-failure-weakened"
                )
                self.assertEqual(item["severity"], "medium")
                self.assertEqual(
                    item["resource"],
                    "ValidatingAdmissionPolicy/limit-replicas",
                )
                self.assertIn("Fail ->", item["evidence"])

    def test_safe_controls_clean(self):
        for before, after in (
            (self._policy("Ignore"), self._policy("Fail")),
            (self._policy(), self._policy("Fail")),
            (
                self._policy("Fail"),
                self._policy("Fail", labels={"team": "platform"}),
            ),
            (
                self._policy("Ignore"),
                self._policy("Ignore", labels={"team": "platform"}),
            ),
        ):
            with self.subTest(before=before, after=after):
                _, _, found = rules([before], [after])
                self.assertNotIn("validating-admission-policy-failure-weakened", found)
        _, _, added = rules([], [self._policy("Ignore")])
        self.assertNotIn("validating-admission-policy-failure-weakened", added)


class TestValidatingAdmissionPolicyBindingDenyRemoved(unittest.TestCase):
    RULE = "validating-admission-policy-binding-deny-removed"

    def _binding(self, actions=None, labels=None):
        spec = {"policyName": "limit-replicas"}
        if actions is not None:
            spec["validationActions"] = actions
        res = {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": "limit-replicas-binding"},
            "spec": spec,
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_deny_removed_flagged(self):
        for before, after in (
            (self._binding(["Deny"]), self._binding(["Warn"])),
            (self._binding(["Deny"]), self._binding(["Audit"])),
            (self._binding(["Deny", "Audit"]), self._binding(["Warn", "Audit"])),
            (self._binding(["Deny"]), self._binding([])),
            (self._binding(["Deny"]), self._binding()),
        ):
            with self.subTest(before=before, after=after):
                F, _, found = rules([before], [after])
                self.assertIn(self.RULE, found)
                item = next(i for i in F.items if i["rule"] == self.RULE)
                self.assertEqual(item["severity"], "medium")
                self.assertEqual(
                    item["resource"],
                    "ValidatingAdmissionPolicyBinding/limit-replicas-binding",
                )
                self.assertIn("validationActions", item["evidence"])

    def test_safe_controls_clean(self):
        for before, after in (
            (self._binding(["Warn"]), self._binding(["Deny"])),
            (self._binding(["Audit"]), self._binding(["Deny", "Audit"])),
            (self._binding(["Deny"]), self._binding(["Deny", "Audit"])),
            (self._binding(["Deny", "Audit"]), self._binding(["Deny"])),
            (self._binding(["Warn"]), self._binding(["Audit"])),
            (
                self._binding(["Deny"]),
                self._binding(["Deny"], labels={"team": "platform"}),
            ),
        ):
            with self.subTest(before=before, after=after):
                _, _, found = rules([before], [after])
                self.assertNotIn(self.RULE, found)
        _, _, added = rules([], [self._binding(["Warn"])])
        self.assertNotIn(self.RULE, added)


class TestRouteHostnamesChange(unittest.TestCase):
    RULE = "httproute-hostnames-change"

    def _route(self, kind, hosts=None):
        return {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": kind,
            "metadata": {"name": "api"},
            "spec": {"hostnames": hosts} if hosts is not None else {},
        }

    def test_removed_hosts(self):
        a, b = "a.example.com", "b.example.com"
        for kind in ("HTTPRoute", "GRPCRoute"):
            for hosts in ([b], [b, "c.example.com"], None):
                with self.subTest(kind=kind, hosts=hosts):
                    F, _, _ = rules(
                        [self._route(kind, [a, b])], [self._route(kind, hosts)]
                    )
                    (item,) = [i for i in F.items if i["rule"] == self.RULE]
                    self.assertEqual(item["severity"], "high")
                    self.assertIn(a, item["evidence"])
                    self.assertEqual(b in item["evidence"], hosts is None)

    def test_safe_changes(self):
        a, b = "a.example.com", "b.example.com"
        for kind in ("HTTPRoute", "GRPCRoute"):
            base = self._route(kind, [a, b])
            labeled = self._route(kind, [a, b])
            labeled["metadata"]["labels"] = {"env": "test"}
            for after in (
                base,
                labeled,
                self._route(kind, [b, a]),
                self._route(kind, [a, b, "c.example.com"]),
            ):
                self.assertNotIn(self.RULE, rules([base], [after])[2])
            self.assertNotIn(self.RULE, rules([], [base])[2])
        self.assertNotIn(
            self.RULE,
            rules([self._route("TLSRoute", [a])], [self._route("TLSRoute")])[2],
        )


class TestHTTPRouteBackendChange(unittest.TestCase):
    def _route(self, backend_refs, labels=None):
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {
                "rules": [
                    {
                        "backendRefs": backend_refs,
                    }
                ]
            },
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_backend_ref_changes_flagged(self):
        base = self._route([{"name": "api-v1", "port": 8080}])
        cases = (
            self._route([{"name": "api-v2", "port": 8080}]),
            self._route([{"name": "api-v1", "namespace": "canary", "port": 8080}]),
            self._route([{"name": "api-v1", "port": 9090}]),
            self._route(
                [
                    {"name": "api-v1", "port": 8080},
                    {"name": "api-v2", "port": 8080},
                ]
            ),
            self._route([]),
        )
        for after in cases:
            with self.subTest(after=after):
                F, _, found = rules([base], [after])
                self.assertIn("httproute-backend-change", found)
                item = next(
                    i for i in F.items if i["rule"] == "httproute-backend-change"
                )
                self.assertEqual(item["severity"], "high")
                self.assertEqual(item["resource"], "HTTPRoute/prod/api")
                self.assertIn("backendRefs", item["evidence"])

    def test_safe_controls_clean(self):
        base = self._route([{"name": "api-v1", "port": 8080}])
        for after in (
            self._route([{"name": "api-v1", "port": 8080}], labels={"tier": "edge"}),
            self._route([{"name": "api-v1", "port": 8080, "weight": 50}]),
        ):
            with self.subTest(after=after):
                _, _, found = rules([base], [after])
                self.assertNotIn("httproute-backend-change", found)
        _, _, added = rules([], [base])
        self.assertNotIn("httproute-backend-change", added)


class TestHTTPRouteTimeoutRaised(unittest.TestCase):
    RULE = "httproute-timeout-raised"

    def _route(self, timeouts=None, labels=None, extra_rules=None):
        rule = {"backendRefs": [{"name": "api-v1", "port": 8080}]}
        if timeouts is not None:
            rule["timeouts"] = timeouts
        spec_rules = [rule]
        if extra_rules:
            spec_rules.extend(extra_rules)
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {"rules": spec_rules},
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_removed_or_sharply_raised_timeouts_flagged(self):
        cases = (
            (
                "request-removed",
                self._route({"request": "10s"}),
                self._route(None),
                "timeouts.request",
            ),
            (
                "backendRequest-removed",
                self._route({"request": "10s", "backendRequest": "5s"}),
                self._route({"request": "10s"}),
                "timeouts.backendRequest",
            ),
            (
                "request-raised-4x",
                self._route({"request": "500ms"}),
                self._route({"request": "2s"}),
                "timeouts.request",
            ),
            (
                "request-raised-to-minutes",
                self._route({"request": "10s"}),
                self._route({"request": "1m"}),
                "timeouts.request",
            ),
            (
                "backendRequest-raised-compound",
                self._route({"backendRequest": "10s"}),
                self._route({"backendRequest": "1m30s"}),
                "timeouts.backendRequest",
            ),
            (
                "second-rule-raised",
                self._route(
                    {"request": "10s"},
                    extra_rules=[
                        {
                            "backendRefs": [{"name": "admin", "port": 8080}],
                            "timeouts": {"request": "5s"},
                        }
                    ],
                ),
                self._route(
                    {"request": "10s"},
                    extra_rules=[
                        {
                            "backendRefs": [{"name": "admin", "port": 8080}],
                            "timeouts": {"request": "20s"},
                        }
                    ],
                ),
                "rules[1].timeouts.request",
            ),
        )
        for name, before, after, needle in cases:
            with self.subTest(case=name):
                F, _, found = rules([before], [after])
                self.assertIn(self.RULE, found)
                item = next(i for i in F.items if i["rule"] == self.RULE)
                self.assertEqual(item["severity"], "medium")
                self.assertEqual(item["resource"], "HTTPRoute/prod/api")
                self.assertIn(needle, item["evidence"])

    def test_safe_controls_and_unparseable_durations_clean(self):
        base = self._route({"request": "10s", "backendRequest": "5s"})
        controls = (
            (
                "label-only",
                base,
                self._route(
                    {"request": "10s", "backendRequest": "5s"}, labels={"tier": "edge"}
                ),
            ),
            (
                "unchanged",
                base,
                self._route({"request": "10s", "backendRequest": "5s"}),
            ),
            ("lowered", base, self._route({"request": "5s", "backendRequest": "2s"})),
            (
                "set-where-unset",
                self._route(None),
                self._route({"request": "10s", "backendRequest": "5s"}),
            ),
            (
                "small-raise-below-4x",
                base,
                self._route({"request": "39s", "backendRequest": "19s"}),
            ),
            (
                "equivalent-unit",
                self._route({"request": "1000ms"}),
                self._route({"request": "1s"}),
            ),
            (
                "unparseable-after",
                base,
                self._route({"request": "not-a-duration", "backendRequest": "5s"}),
            ),
            (
                "unparseable-before",
                self._route({"request": "bogus"}),
                self._route({"request": "1m"}),
            ),
            (
                "negative-duration",
                base,
                self._route({"request": "-5s", "backendRequest": "5s"}),
            ),
        )
        for name, before, after in controls:
            with self.subTest(case=name):
                _, _, found = rules([before], [after])
                self.assertNotIn(self.RULE, found)

        # Newly added HTTPRoute stays clean.
        _, _, added = rules([], [base])
        self.assertNotIn(self.RULE, added)


class TestHTTPRouteMatchesWidened(unittest.TestCase):
    RULE = "httproute-matches-widened"

    def _route(self, matches=None, labels=None, extra_rules=None, kind="HTTPRoute"):
        rule = {"backendRefs": [{"name": "api-v1", "port": 8080}]}
        if matches is not None:
            rule["matches"] = matches
        spec_rules = [rule]
        if extra_rules:
            spec_rules.extend(extra_rules)
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": kind,
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {"rules": spec_rules},
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_match_entry_and_constraint_removals_flagged(self):
        full_match = {
            "path": {"type": "PathPrefix", "value": "/api"},
            "headers": [
                {"type": "Exact", "name": "X-Env", "value": "prod"},
                {"type": "Exact", "name": "X-Tier", "value": "gold"},
            ],
            "queryParams": [
                {"type": "Exact", "name": "version", "value": "2"},
                {"type": "Exact", "name": "region", "value": "us"},
            ],
            "method": "GET",
        }
        admin_match = {"path": {"type": "PathPrefix", "value": "/admin"}}
        cases = (
            (
                "matches-key-removed",
                self._route([full_match]),
                self._route(None),
                ("rules[0].matches[0] removed", "/api"),
            ),
            (
                "matches-emptied",
                self._route([admin_match]),
                self._route([]),
                ("rules[0].matches[0] removed", "/admin"),
            ),
            (
                "second-entry-removed",
                self._route([full_match, admin_match]),
                self._route([full_match]),
                ("rules[0].matches[1] removed", "/admin"),
            ),
            (
                "first-entry-removed",
                self._route([admin_match, full_match]),
                self._route([full_match]),
                ("rules[0].matches[0] removed", "/admin"),
            ),
            (
                "duplicate-entry-removed",
                self._route([admin_match, copy.deepcopy(admin_match)]),
                self._route([admin_match]),
                ("rules[0].matches[1] removed", "/admin"),
            ),
            (
                "path-constraint-removed",
                self._route(
                    [
                        {
                            "path": {"type": "PathPrefix", "value": "/api"},
                            "method": "GET",
                        }
                    ]
                ),
                self._route([{"method": "GET"}]),
                ("rules[0].matches[0] lost", "path", "/api"),
            ),
            (
                "sole-path-constraint-emptied",
                self._route([{"path": {"type": "PathPrefix", "value": "/api"}}]),
                self._route([{}]),
                ("rules[0].matches[0] lost", "path", "/api"),
            ),
            (
                "exact-path-type-dropped",
                self._route([{"path": {"type": "Exact", "value": "/api"}}]),
                self._route([{"path": {"value": "/api"}}]),
                ("path.type", "Exact"),
            ),
            (
                "exact-path-type-widened-to-prefix",
                self._route([{"path": {"type": "Exact", "value": "/api"}}]),
                self._route([{"path": {"type": "PathPrefix", "value": "/api"}}]),
                ("path.type", "Exact"),
            ),
            (
                "headers-constraint-removed",
                self._route(
                    [
                        {
                            "path": {"type": "PathPrefix", "value": "/api"},
                            "headers": [{"name": "X-Env", "value": "prod"}],
                        }
                    ]
                ),
                self._route([{"path": {"type": "PathPrefix", "value": "/api"}}]),
                ("headers", "X-Env"),
            ),
            (
                "single-header-item-removed",
                self._route([full_match]),
                self._route(
                    [
                        {
                            **full_match,
                            "headers": [
                                {"type": "Exact", "name": "X-Env", "value": "prod"}
                            ],
                        }
                    ]
                ),
                ("headers", "X-Tier"),
            ),
            (
                "queryparams-constraint-removed",
                self._route(
                    [
                        {
                            "path": {"type": "PathPrefix", "value": "/api"},
                            "queryParams": [{"name": "version", "value": "2"}],
                        }
                    ]
                ),
                self._route([{"path": {"type": "PathPrefix", "value": "/api"}}]),
                ("queryParams", "version"),
            ),
            (
                "single-queryparam-item-removed",
                self._route([full_match]),
                self._route(
                    [
                        {
                            **full_match,
                            "queryParams": [
                                {"type": "Exact", "name": "version", "value": "2"}
                            ],
                        }
                    ]
                ),
                ("queryParams", "region"),
            ),
            (
                "method-constraint-removed",
                self._route(
                    [
                        {
                            "path": {"type": "PathPrefix", "value": "/api"},
                            "method": "GET",
                        }
                    ]
                ),
                self._route([{"path": {"type": "PathPrefix", "value": "/api"}}]),
                ("method", "GET"),
            ),
            (
                "multiple-constraints-removed-single-finding",
                self._route([full_match]),
                self._route([{"path": {"type": "PathPrefix", "value": "/api"}}]),
                ("headers", "X-Env", "queryParams", "version", "method", "GET"),
            ),
            (
                "second-rule-widened",
                self._route(
                    [admin_match],
                    extra_rules=[
                        {
                            "matches": [
                                {
                                    "path": {"type": "PathPrefix", "value": "/v2"},
                                    "method": "POST",
                                }
                            ],
                            "backendRefs": [{"name": "api-v2", "port": 8080}],
                        }
                    ],
                ),
                self._route(
                    [admin_match],
                    extra_rules=[
                        {
                            "matches": [
                                {"path": {"type": "PathPrefix", "value": "/v2"}}
                            ],
                            "backendRefs": [{"name": "api-v2", "port": 8080}],
                        }
                    ],
                ),
                ("rules[1].matches[0] lost", "method", "POST"),
            ),
        )
        for name, before, after, needles in cases:
            with self.subTest(case=name):
                F, _, found = rules([before], [after])
                self.assertIn(self.RULE, found)
                items = [i for i in F.items if i["rule"] == self.RULE]
                self.assertEqual(len(items), 1)
                self.assertEqual(items[0]["severity"], "high")
                self.assertEqual(items[0]["resource"], "HTTPRoute/prod/api")
                for needle in needles:
                    self.assertIn(needle, items[0]["evidence"])

    def test_safe_controls_and_other_kinds_clean(self):
        base_match = {
            "path": {"type": "PathPrefix", "value": "/api"},
            "headers": [{"name": "X-Env", "value": "prod"}],
        }
        base = self._route([base_match])
        controls = (
            ("unchanged", base, copy.deepcopy(base)),
            (
                "label-only",
                base,
                self._route([copy.deepcopy(base_match)], labels={"tier": "edge"}),
            ),
            (
                "reordered-matches",
                self._route([base_match, {"path": {"value": "/admin"}}]),
                self._route([{"path": {"value": "/admin"}}, copy.deepcopy(base_match)]),
            ),
            (
                "reordered-headers",
                self._route(
                    [
                        {
                            "headers": [
                                {"name": "X-A", "value": "1"},
                                {"name": "X-B", "value": "2"},
                            ]
                        }
                    ]
                ),
                self._route(
                    [
                        {
                            "headers": [
                                {"name": "X-B", "value": "2"},
                                {"name": "X-A", "value": "1"},
                            ]
                        }
                    ]
                ),
            ),
            (
                "added-match-entry",
                base,
                self._route(
                    [
                        copy.deepcopy(base_match),
                        {"path": {"type": "PathPrefix", "value": "/v2"}},
                    ]
                ),
            ),
            (
                "added-method-constraint",
                base,
                self._route([{**base_match, "method": "GET"}]),
            ),
            (
                "added-header-constraint",
                base,
                self._route(
                    [
                        {
                            **base_match,
                            "headers": [
                                {"name": "X-Env", "value": "prod"},
                                {"name": "X-Tier", "value": "gold"},
                            ],
                        }
                    ]
                ),
            ),
            (
                "added-queryparam-constraint",
                base,
                self._route(
                    [
                        {
                            **base_match,
                            "queryParams": [{"name": "version", "value": "2"}],
                        }
                    ]
                ),
            ),
            (
                "narrowed-path-type-to-exact",
                base,
                self._route(
                    [
                        {
                            **base_match,
                            "path": {"type": "Exact", "value": "/api"},
                        }
                    ]
                ),
            ),
            (
                "header-name-case-only",
                base,
                self._route(
                    [
                        {
                            "path": {"type": "PathPrefix", "value": "/api"},
                            "headers": [{"name": "x-env", "value": "prod"}],
                        }
                    ]
                ),
            ),
            (
                "default-path-type-omitted",
                base,
                self._route(
                    [
                        {
                            "path": {"value": "/api"},
                            "headers": [{"name": "X-Env", "value": "prod"}],
                        }
                    ]
                ),
            ),
            (
                "no-matches-before-or-after",
                self._route(None),
                self._route(None, labels={"tier": "edge"}),
            ),
            (
                "matches-added-where-none-existed",
                self._route(None),
                copy.deepcopy(base),
            ),
            (
                "grpcroute-with-matches-removed",
                self._route(
                    [{"method": {"service": "acme.Users", "method": "Get"}}],
                    kind="GRPCRoute",
                ),
                self._route(None, kind="GRPCRoute"),
            ),
            (
                "custom-resource-with-matches-removed",
                self._route([copy.deepcopy(base_match)], kind="CustomRoute"),
                self._route(None, kind="CustomRoute"),
            ),
        )
        for name, before, after in controls:
            with self.subTest(case=name):
                _, _, found = rules([before], [after])
                self.assertNotIn(self.RULE, found)

        # Newly added HTTPRoute stays clean.
        _, _, added = rules([], [base])
        self.assertNotIn(self.RULE, added)


class TestGRPCRouteBackendChange(unittest.TestCase):
    def _route(self, backend_refs, labels=None, kind="GRPCRoute"):
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": kind,
            "metadata": {"name": "rpc", "namespace": "prod"},
            "spec": {
                "rules": [
                    {
                        "matches": [{"method": {"service": "acme.Users"}}],
                        "backendRefs": backend_refs,
                    }
                ]
            },
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_backend_ref_changes_flagged(self):
        base = self._route([{"name": "users-v1", "port": 50051}])
        cases = (
            self._route([{"name": "users-v2", "port": 50051}]),
            self._route([{"name": "users-v1", "namespace": "canary", "port": 50051}]),
            self._route([{"name": "users-v1", "port": 50052}]),
            self._route(
                [
                    {"name": "users-v1", "port": 50051},
                    {"name": "users-v2", "port": 50051},
                ]
            ),
            self._route([]),
        )
        for after in cases:
            with self.subTest(after=after):
                F, _, found = rules([base], [after])
                self.assertIn("grpcroute-backend-change", found)
                self.assertNotIn("httproute-backend-change", found)
                item = next(
                    i for i in F.items if i["rule"] == "grpcroute-backend-change"
                )
                self.assertEqual(item["severity"], "high")
                self.assertEqual(item["resource"], "GRPCRoute/prod/rpc")
                self.assertIn("backendRefs", item["evidence"])

    def test_safe_controls_clean(self):
        base = self._route([{"name": "users-v1", "port": 50051}])
        for after in (
            self._route([{"name": "users-v1", "port": 50051}], labels={"tier": "edge"}),
            self._route([{"name": "users-v1", "port": 50051, "weight": 50}]),
            self._route([{"name": "users-v1", "port": 50051}]),
        ):
            with self.subTest(after=after):
                _, _, found = rules([base], [after])
                self.assertNotIn("grpcroute-backend-change", found)
        _, _, added = rules([], [base])
        self.assertNotIn("grpcroute-backend-change", added)

    def test_httproute_change_does_not_fire_grpc_rule(self):
        before = self._route([{"name": "web-v1", "port": 80}], kind="HTTPRoute")
        after = self._route([{"name": "web-v2", "port": 80}], kind="HTTPRoute")
        _, _, found = rules([before], [after])
        self.assertIn("httproute-backend-change", found)
        self.assertNotIn("grpcroute-backend-change", found)


class TestTLSRouteBackendChange(unittest.TestCase):
    def _route(self, backend_refs, labels=None, kind="TLSRoute"):
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": kind,
            "metadata": {"name": "tls", "namespace": "prod"},
            "spec": {
                "hostnames": ["db.example.test"],
                "rules": [{"backendRefs": backend_refs}],
            },
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_backend_ref_changes_flagged(self):
        base = self._route([{"name": "db-v1", "port": 443}])
        cases = (
            self._route([{"name": "db-v2", "port": 443}]),
            self._route([{"name": "db-v1", "namespace": "canary", "port": 443}]),
            self._route([{"name": "db-v1", "port": 8443}]),
            self._route(
                [
                    {"name": "db-v1", "port": 443},
                    {"name": "db-v2", "port": 443},
                ]
            ),
            self._route([]),
        )
        for after in cases:
            with self.subTest(after=after):
                F, _, found = rules([base], [after])
                self.assertIn("tlsroute-backend-change", found)
                self.assertNotIn("httproute-backend-change", found)
                self.assertNotIn("grpcroute-backend-change", found)
                item = next(
                    i for i in F.items if i["rule"] == "tlsroute-backend-change"
                )
                self.assertEqual(item["severity"], "high")
                self.assertEqual(item["resource"], "TLSRoute/prod/tls")
                self.assertIn("backendRefs", item["evidence"])

    def test_safe_controls_clean(self):
        base = self._route([{"name": "db-v1", "port": 443}])
        for after in (
            self._route([{"name": "db-v1", "port": 443}], labels={"tier": "edge"}),
            self._route([{"name": "db-v1", "port": 443, "weight": 50}]),
            self._route([{"name": "db-v1", "port": 443}]),
        ):
            with self.subTest(after=after):
                _, _, found = rules([base], [after])
                self.assertNotIn("tlsroute-backend-change", found)
        _, _, added = rules([], [base])
        self.assertNotIn("tlsroute-backend-change", added)

    def test_other_route_kinds_do_not_fire_tls_rule(self):
        for kind, rule in (
            ("HTTPRoute", "httproute-backend-change"),
            ("GRPCRoute", "grpcroute-backend-change"),
        ):
            with self.subTest(kind=kind):
                before = self._route([{"name": "web-v1", "port": 80}], kind=kind)
                after = self._route([{"name": "web-v2", "port": 80}], kind=kind)
                _, _, found = rules([before], [after])
                self.assertIn(rule, found)
                self.assertNotIn("tlsroute-backend-change", found)


class TestTCPSRouteBackendChange(unittest.TestCase):
    def _route(self, backend_refs, labels=None, kind="TCPSRoute"):
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": kind,
            "metadata": {"name": "tcps", "namespace": "prod"},
            "spec": {
                "hostnames": ["db.example.test"],
                "rules": [{"backendRefs": backend_refs}],
            },
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_backend_ref_changes_flagged(self):
        base = self._route([{"name": "db-v1", "port": 5432}])
        cases = (
            self._route([{"name": "db-v2", "port": 5432}]),
            self._route([{"name": "db-v1", "namespace": "canary", "port": 5432}]),
            self._route([{"name": "db-v1", "port": 6432}]),
            self._route(
                [
                    {"name": "db-v1", "port": 5432},
                    {"name": "db-v2", "port": 5432},
                ]
            ),
            self._route([]),
        )
        for after in cases:
            with self.subTest(after=after):
                F, _, found = rules([base], [after])
                self.assertIn("tcpsroute-backend-change", found)
                self.assertNotIn("httproute-backend-change", found)
                self.assertNotIn("grpcroute-backend-change", found)
                self.assertNotIn("tlsroute-backend-change", found)
                item = next(
                    i for i in F.items if i["rule"] == "tcpsroute-backend-change"
                )
                self.assertEqual(item["severity"], "high")
                self.assertEqual(item["resource"], "TCPSRoute/prod/tcps")
                self.assertIn("backendRefs", item["evidence"])

    def test_safe_controls_clean(self):
        base = self._route([{"name": "db-v1", "port": 5432}])
        for after in (
            self._route([{"name": "db-v1", "port": 5432}], labels={"tier": "edge"}),
            self._route([{"name": "db-v1", "port": 5432, "weight": 50}]),
            self._route([{"name": "db-v1", "port": 5432}]),
        ):
            with self.subTest(after=after):
                _, _, found = rules([base], [after])
                self.assertNotIn("tcpsroute-backend-change", found)
        _, _, added = rules([], [base])
        self.assertNotIn("tcpsroute-backend-change", added)

    def test_other_route_kinds_do_not_fire_tcps_rule(self):
        for kind, rule in (
            ("HTTPRoute", "httproute-backend-change"),
            ("GRPCRoute", "grpcroute-backend-change"),
            ("TLSRoute", "tlsroute-backend-change"),
        ):
            with self.subTest(kind=kind):
                before = self._route([{"name": "web-v1", "port": 443}], kind=kind)
                after = self._route([{"name": "web-v2", "port": 443}], kind=kind)
                _, _, found = rules([before], [after])
                self.assertIn(rule, found)
                self.assertNotIn("tcpsroute-backend-change", found)


class TestGatewayAllowedRoutesWidened(unittest.TestCase):
    RULE = "gateway-allowed-routes-widened"

    def _listener(self, name="https", frm="Same", selector=None, port=443):
        listener = {"name": name, "port": port, "protocol": "HTTPS"}
        namespaces = {}
        if frm is not None:
            namespaces["from"] = frm
        if selector is not None:
            namespaces["selector"] = selector
        if namespaces:
            listener["allowedRoutes"] = {"namespaces": namespaces}
        return listener

    def _gateway(self, listeners, labels=None):
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "prod"},
            "spec": {"gatewayClassName": "example", "listeners": listeners},
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    SEL = {
        "matchLabels": {"team": "web"},
        "matchExpressions": [
            {"key": "env", "operator": "In", "values": ["prod"]},
        ],
    }

    def test_widening_flagged(self):
        sel_base = self._gateway([self._listener(frm="Selector", selector=self.SEL)])
        cases = (
            (
                self._gateway([self._listener(frm="Same")]),
                self._gateway([self._listener(frm="All")]),
            ),
            # A missing from is the API default Same.
            (
                self._gateway([self._listener(frm=None)]),
                self._gateway([self._listener(frm="All")]),
            ),
            (
                self._gateway([self._listener(frm="Same")]),
                self._gateway(
                    [
                        self._listener(
                            frm="Selector", selector={"matchLabels": {"team": "web"}}
                        )
                    ]
                ),
            ),
            (sel_base, self._gateway([self._listener(frm="All")])),
            # Selector removed, emptied, a label dropped, an expression changed.
            (sel_base, self._gateway([self._listener(frm="Selector")])),
            (sel_base, self._gateway([self._listener(frm="Selector", selector={})])),
            (
                sel_base,
                self._gateway(
                    [
                        self._listener(
                            frm="Selector",
                            selector={"matchExpressions": self.SEL["matchExpressions"]},
                        )
                    ]
                ),
            ),
            (
                sel_base,
                self._gateway(
                    [
                        self._listener(
                            frm="Selector",
                            selector={
                                "matchLabels": {"team": "web"},
                                "matchExpressions": [
                                    {
                                        "key": "env",
                                        "operator": "In",
                                        "values": ["prod", "dev"],
                                    },
                                ],
                            },
                        )
                    ]
                ),
            ),
        )
        for before, after in cases:
            with self.subTest(before=before, after=after):
                F, _, found = rules([before], [after])
                self.assertIn(self.RULE, found)
                item = next(i for i in F.items if i["rule"] == self.RULE)
                self.assertEqual(item["severity"], "medium")
                self.assertEqual(item["resource"], "Gateway/prod/edge")
                self.assertIn("listener https", item["evidence"])

    def test_listeners_matched_by_name(self):
        before = self._gateway(
            [
                self._listener(name="http", frm="All", port=80),
                self._listener(name="https", frm="Same"),
            ]
        )
        # Reordered, and only the https listener widens.
        after = self._gateway(
            [
                self._listener(name="https", frm="All"),
                self._listener(name="http", frm="All", port=80),
            ]
        )
        F, _, found = rules([before], [after])
        self.assertIn(self.RULE, found)
        item = next(i for i in F.items if i["rule"] == self.RULE)
        self.assertIn("listener https from Same -> All", item["evidence"])
        self.assertNotIn("listener http ", item["evidence"])
        # Pure reordering is clean.
        reordered = self._gateway(list(reversed(before["spec"]["listeners"])))
        _, _, found = rules([before], [reordered])
        self.assertNotIn(self.RULE, found)

    def test_safe_controls_clean(self):
        sel_base = self._gateway([self._listener(frm="Selector", selector=self.SEL)])
        all_base = self._gateway([self._listener(frm="All")])
        narrower_sel = dict(self.SEL, matchLabels={"team": "web", "tier": "edge"})
        cases = (
            # Narrowing.
            (all_base, self._gateway([self._listener(frm="Same")])),
            (all_base, sel_base),
            (sel_base, self._gateway([self._listener(frm="Same")])),
            (
                sel_base,
                self._gateway([self._listener(frm="Selector", selector=narrower_sel)]),
            ),
            # Label-only, unchanged, a missing from read as Same.
            (
                sel_base,
                self._gateway(
                    [self._listener(frm="Selector", selector=self.SEL)],
                    labels={"tier": "edge"},
                ),
            ),
            (sel_base, sel_base),
            (
                self._gateway([self._listener(frm=None)]),
                self._gateway([self._listener(frm="Same")]),
            ),
            # A newly added listener (Same or All) on an existing Gateway.
            (
                sel_base,
                self._gateway(
                    [
                        self._listener(frm="Selector", selector=self.SEL),
                        self._listener(name="admin", frm="Same", port=8443),
                    ]
                ),
            ),
        )
        for before, after in cases:
            with self.subTest(before=before, after=after):
                _, _, found = rules([before], [after])
                self.assertNotIn(self.RULE, found)
        _, _, added = rules([], [all_base])
        self.assertNotIn(self.RULE, added)


class TestL4RouteBackendChange(unittest.TestCase):
    RULES = {
        "TCPRoute": "tcproute-backend-change",
        "UDPRoute": "udproute-backend-change",
    }
    OTHER_RULES = (
        "httproute-backend-change",
        "grpcroute-backend-change",
        "tlsroute-backend-change",
    )

    def _route(self, kind, backend_refs, labels=None):
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": kind,
            "metadata": {"name": "l4", "namespace": "prod"},
            "spec": {"rules": [{"backendRefs": backend_refs}]},
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_backend_ref_changes_flagged(self):
        for kind, rule in self.RULES.items():
            other = next(r for k, r in self.RULES.items() if k != kind)
            base = self._route(kind, [{"name": "dns-v1", "port": 53}])
            cases = (
                self._route(kind, [{"name": "dns-v2", "port": 53}]),
                self._route(
                    kind, [{"name": "dns-v1", "namespace": "canary", "port": 53}]
                ),
                self._route(kind, [{"name": "dns-v1", "port": 5353}]),
                self._route(
                    kind,
                    [
                        {"name": "dns-v1", "port": 53},
                        {"name": "dns-v2", "port": 53},
                    ],
                ),
                self._route(kind, []),
            )
            for after in cases:
                with self.subTest(kind=kind, after=after):
                    F, _, found = rules([base], [after])
                    self.assertIn(rule, found)
                    self.assertNotIn(other, found)
                    for other_rule in self.OTHER_RULES:
                        self.assertNotIn(other_rule, found)
                    item = next(i for i in F.items if i["rule"] == rule)
                    self.assertEqual(item["severity"], "high")
                    self.assertEqual(item["resource"], "%s/prod/l4" % kind)
                    self.assertIn("backendRefs", item["evidence"])

    def test_safe_controls_clean(self):
        for kind, rule in self.RULES.items():
            base = self._route(kind, [{"name": "dns-v1", "port": 53}])
            for after in (
                self._route(
                    kind, [{"name": "dns-v1", "port": 53}], labels={"tier": "edge"}
                ),
                self._route(kind, [{"name": "dns-v1", "port": 53, "weight": 50}]),
                self._route(kind, [{"name": "dns-v1", "port": 53}]),
            ):
                with self.subTest(kind=kind, after=after):
                    _, _, found = rules([base], [after])
                    self.assertNotIn(rule, found)
            _, _, added = rules([], [base])
            self.assertNotIn(rule, added)

    def test_other_route_kinds_do_not_fire_l4_rules(self):
        for kind, rule in (
            ("HTTPRoute", "httproute-backend-change"),
            ("GRPCRoute", "grpcroute-backend-change"),
            ("TLSRoute", "tlsroute-backend-change"),
        ):
            with self.subTest(kind=kind):
                before = self._route(kind, [{"name": "web-v1", "port": 80}])
                after = self._route(kind, [{"name": "web-v2", "port": 80}])
                _, _, found = rules([before], [after])
                self.assertIn(rule, found)
                for l4_rule in self.RULES.values():
                    self.assertNotIn(l4_rule, found)


class TestGatewayListenerChanged(unittest.TestCase):
    RULE = "gateway-listener-changed"

    def _listener(
        self, name="https", port=443, protocol="HTTPS", hostname=None, **extra
    ):
        listener = {"name": name, "port": port, "protocol": protocol}
        if hostname is not None:
            listener["hostname"] = hostname
        listener.update(extra)
        return listener

    def _gateway(self, listeners, labels=None):
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "prod"},
            "spec": {"gatewayClassName": "example", "listeners": listeners},
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_listener_changes_flagged(self):
        base = self._gateway(
            [
                self._listener(hostname="www.example.test"),
                self._listener("http", 80, "HTTP"),
            ]
        )
        cases = (
            (
                self._listener(port=8443, hostname="www.example.test"),
                "port 443 -> 8443",
            ),
            (
                self._listener(protocol="TLS", hostname="www.example.test"),
                "protocol HTTPS -> TLS",
            ),
            (
                self._listener(hostname="api.example.test"),
                "hostname www.example.test -> api.example.test",
            ),
            (self._listener(), "hostname www.example.test -> (unset)"),
        )
        for changed, evidence in cases:
            with self.subTest(evidence=evidence):
                after = self._gateway([changed, self._listener("http", 80, "HTTP")])
                F, _, found = rules([base], [after])
                self.assertIn(self.RULE, found)
                item = next(f for f in F.items if f["rule"] == self.RULE)
                self.assertEqual(item["severity"], "high")
                self.assertEqual(item["resource"], "Gateway/prod/edge")
                self.assertIn("listener https " + evidence, item["evidence"])
                self.assertNotIn("listener http ", item["evidence"])
        # A hostname set where none was set narrows the listener but still
        # changes which routes match it.
        unset = self._gateway([self._listener()])
        F, _, found = rules(
            [unset], [self._gateway([self._listener(hostname="a.example.test")])]
        )
        self.assertIn(self.RULE, found)

    def test_removed_listener_flagged(self):
        base = self._gateway([self._listener(), self._listener("http", 80, "HTTP")])
        F, _, found = rules([base], [self._gateway([self._listener()])])
        self.assertIn(self.RULE, found)
        item = next(f for f in F.items if f["rule"] == self.RULE)
        self.assertIn("listener http removed", item["evidence"])

    def test_safe_controls_clean(self):
        base = self._gateway(
            [
                self._listener(hostname="www.example.test"),
                self._listener("http", 80, "HTTP"),
            ]
        )
        for after in (
            self._gateway(
                [
                    self._listener(hostname="www.example.test"),
                    self._listener("http", 80, "HTTP"),
                ],
                labels={"tier": "edge"},
            ),
            # Reordered listeners are matched by name.
            self._gateway(
                [
                    self._listener("http", 80, "HTTP"),
                    self._listener(hostname="www.example.test"),
                ]
            ),
            # A new listener beside the old ones.
            self._gateway(
                [
                    self._listener(hostname="www.example.test"),
                    self._listener("http", 80, "HTTP"),
                    self._listener("grpc", 9443, "HTTPS"),
                ]
            ),
            # allowedRoutes changes belong to another rule; tls config is not port/protocol/hostname.
            self._gateway(
                [
                    self._listener(
                        hostname="www.example.test",
                        tls={"certificateRefs": [{"name": "www-cert-v2"}]},
                    ),
                    self._listener("http", 80, "HTTP"),
                ]
            ),
            # Port written as a string is the same port.
            self._gateway(
                [
                    self._listener(port="443", hostname="www.example.test"),
                    self._listener("http", 80, "HTTP"),
                ]
            ),
        ):
            with self.subTest(after=after):
                _, _, found = rules([base], [after])
                self.assertNotIn(self.RULE, found)
        _, _, added = rules([], [base])
        self.assertNotIn(self.RULE, added)

    def test_other_kinds_with_listeners_do_not_fire(self):
        before = self._gateway([self._listener()])
        before["kind"] = "ListenerSet"
        after = self._gateway([self._listener(port=8443)])
        after["kind"] = "ListenerSet"
        _, _, found = rules([before], [after])
        self.assertNotIn(self.RULE, found)


class TestRouteParentRefs(unittest.TestCase):
    RULE = "route-parentrefs-change"
    KINDS = ("HTTPRoute", "GRPCRoute", "TLSRoute", "TCPRoute", "UDPRoute")

    def _route(self, kind, *refs):
        return {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": kind,
            "metadata": {"name": "api", "namespace": "apps"},
            "spec": {"parentRefs": list(refs)} if refs else {},
        }

    def test_changed_parent(self):
        ref = {"name": "edge", "sectionName": "public"}
        for kind in self.KINDS:
            base = self._route(kind, ref)
            for change in (
                {"name": "next"},
                {"sectionName": "private"},
                {"namespace": "other"},
                {"port": 443},
                {"group": ""},
                {"kind": "Service"},
            ):
                with self.subTest(kind=kind, change=change):
                    after = self._route(kind, {**ref, **change})
                    F, _, _ = rules([base], [after])
                    (item,) = [i for i in F.items if i["rule"] == self.RULE]
                    self.assertIn("edge", item["evidence"])
                    self.assertIn(
                        str(next(iter(change.values()))) or "''", item["evidence"]
                    )
            self.assertIn(self.RULE, rules([base], [self._route(kind)])[2])

    def test_safe_changes(self):
        a, b = {"name": "edge"}, {"name": "internal"}
        for kind in self.KINDS:
            base = self._route(kind, a)
            labeled = self._route(kind, a)
            labeled["metadata"]["labels"] = {"team": "test"}
            explicit = dict(
                a, namespace="apps", group="gateway.networking.k8s.io", kind="Gateway"
            )
            for after in (
                base,
                labeled,
                self._route(kind, explicit),
                self._route(kind, b, a),
            ):
                self.assertNotIn(self.RULE, rules([base], [after])[2])
            self.assertNotIn(self.RULE, rules([], [base])[2])
        self.assertNotIn(
            self.RULE, rules([self._route("Other", a)], [self._route("Other")])[2]
        )


class TestListenerSetListenerChanged(unittest.TestCase):
    RULE = "listenerset-listener-changed"

    def _listener(self, name="https", port=443, protocol="HTTPS", hostname=None):
        listener = {"name": name, "port": port, "protocol": protocol}
        if hostname is not None:
            listener["hostname"] = hostname
        return listener

    def _set(self, listeners=None, parent=None, labels=None):
        if listeners is None:
            listeners = [self._listener(hostname="a.example.test")]
        if parent is None:
            parent = {"name": "edge"}
        res = {
            "apiVersion": "gateway.networking.x-k8s.io/v1alpha1",
            "kind": "ListenerSet",
            "metadata": {"name": "team-a", "namespace": "prod"},
            "spec": {"parentRef": parent, "listeners": listeners},
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_listener_changes_flagged(self):
        base = self._set(
            [
                self._listener(hostname="a.example.test"),
                self._listener("http", 80, "HTTP"),
            ]
        )
        cases = (
            (
                self._set(
                    [
                        self._listener(port=8443, hostname="a.example.test"),
                        self._listener("http", 80, "HTTP"),
                    ]
                ),
                "listener https port 443 -> 8443",
            ),
            (
                self._set(
                    [
                        self._listener(protocol="TLS", hostname="a.example.test"),
                        self._listener("http", 80, "HTTP"),
                    ]
                ),
                "listener https protocol HTTPS -> TLS",
            ),
            (
                self._set([self._listener(), self._listener("http", 80, "HTTP")]),
                "listener https hostname a.example.test -> (unset)",
            ),
            (
                self._set(
                    [
                        self._listener(hostname="a.example.test"),
                        self._listener("http", 80, "HTTP", hostname="b.example.test"),
                    ]
                ),
                "listener http hostname (unset) -> b.example.test",
            ),
            (
                self._set([self._listener(hostname="a.example.test")]),
                "listener http removed",
            ),
            (
                self._set(base["spec"]["listeners"], parent={"name": "edge-v2"}),
                "parentRef prod/edge -> prod/edge-v2",
            ),
            (
                self._set(
                    base["spec"]["listeners"],
                    parent={"name": "edge", "namespace": "infra"},
                ),
                "parentRef prod/edge -> infra/edge",
            ),
        )
        for after, evidence in cases:
            with self.subTest(evidence=evidence):
                F, _, found = rules([base], [after])
                self.assertIn(self.RULE, found)
                item = next(f for f in F.items if f["rule"] == self.RULE)
                self.assertEqual(item["severity"], "high")
                self.assertEqual(item["resource"], "ListenerSet/prod/team-a")
                self.assertIn(evidence, item["evidence"])

    def test_safe_controls_clean(self):
        listeners = [
            self._listener(hostname="a.example.test"),
            self._listener("http", 80, "HTTP"),
        ]
        base = self._set(listeners)
        for after in (
            self._set(listeners, labels={"team": "a"}),
            self._set(listeners),
            # Listener reordering.
            self._set(list(reversed(listeners))),
            # A newly added listener.
            self._set(listeners + [self._listener("admin", 9443, "HTTPS")]),
            # The parent's namespace written out explicitly.
            self._set(listeners, parent={"name": "edge", "namespace": "prod"}),
        ):
            with self.subTest(after=after):
                _, _, found = rules([base], [after])
                self.assertNotIn(self.RULE, found)
        _, _, added = rules([], [base])
        self.assertNotIn(self.RULE, added)

    def test_gateway_rule_does_not_fire_on_listenerset(self):
        _, _, found = rules([self._set()], [self._set([self._listener(port=8443)])])
        self.assertIn(self.RULE, found)
        self.assertNotIn("gateway-listener-changed", found)

    def test_gateway_does_not_fire_this_rule(self):
        before = self._set()
        before["kind"] = "Gateway"
        after = self._set([self._listener(port=8443)])
        after["kind"] = "Gateway"
        _, _, found = rules([before], [after])
        self.assertIn("gateway-listener-changed", found)
        self.assertNotIn(self.RULE, found)


class TestListenerSetAllowedRoutesWidened(unittest.TestCase):
    RULE = "listenerset-allowed-routes-widened"
    GATEWAY_RULE = "gateway-allowed-routes-widened"
    SEL = TestGatewayAllowedRoutesWidened.SEL

    def _listener(self, name="https", frm="Same", selector=None, port=443):
        return TestGatewayAllowedRoutesWidened._listener(
            self, name=name, frm=frm, selector=selector, port=port
        )

    def _set(self, listeners, labels=None):
        res = {
            "apiVersion": "gateway.networking.x-k8s.io/v1alpha1",
            "kind": "ListenerSet",
            "metadata": {"name": "team-a", "namespace": "prod"},
            "spec": {"parentRef": {"name": "edge"}, "listeners": listeners},
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_widening_flagged(self):
        sel_base = self._set([self._listener(frm="Selector", selector=self.SEL)])
        cases = (
            (
                self._set([self._listener(frm="Same")]),
                self._set([self._listener(frm="All")]),
            ),
            # A missing from is the API default Same.
            (
                self._set([self._listener(frm=None)]),
                self._set([self._listener(frm="All")]),
            ),
            (
                self._set([self._listener(frm="Same")]),
                self._set(
                    [
                        self._listener(
                            frm="Selector", selector={"matchLabels": {"team": "web"}}
                        )
                    ]
                ),
            ),
            (sel_base, self._set([self._listener(frm="All")])),
            # Selector removed, emptied, a label dropped, an expression changed.
            (sel_base, self._set([self._listener(frm="Selector")])),
            (sel_base, self._set([self._listener(frm="Selector", selector={})])),
            (
                sel_base,
                self._set(
                    [
                        self._listener(
                            frm="Selector",
                            selector={"matchExpressions": self.SEL["matchExpressions"]},
                        )
                    ]
                ),
            ),
            (
                sel_base,
                self._set(
                    [
                        self._listener(
                            frm="Selector",
                            selector={
                                "matchLabels": {"team": "web"},
                                "matchExpressions": [
                                    {
                                        "key": "env",
                                        "operator": "In",
                                        "values": ["prod", "dev"],
                                    },
                                ],
                            },
                        )
                    ]
                ),
            ),
        )
        for before, after in cases:
            with self.subTest(before=before, after=after):
                F, _, found = rules([before], [after])
                self.assertIn(self.RULE, found)
                self.assertNotIn(self.GATEWAY_RULE, found)
                item = next(i for i in F.items if i["rule"] == self.RULE)
                self.assertEqual(item["severity"], "medium")
                self.assertEqual(item["resource"], "ListenerSet/prod/team-a")
                self.assertIn("listener https", item["evidence"])

    def test_listeners_matched_by_name(self):
        before = self._set(
            [
                self._listener(name="http", frm="All", port=80),
                self._listener(name="https", frm="Same"),
            ]
        )
        after = self._set(
            [
                self._listener(name="https", frm="All"),
                self._listener(name="http", frm="All", port=80),
            ]
        )
        F, _, found = rules([before], [after])
        item = next(i for i in F.items if i["rule"] == self.RULE)
        self.assertIn("listener https from Same -> All", item["evidence"])
        self.assertNotIn("listener http ", item["evidence"])
        reordered = self._set(list(reversed(before["spec"]["listeners"])))
        _, _, found = rules([before], [reordered])
        self.assertNotIn(self.RULE, found)

    def test_safe_controls_clean(self):
        sel_base = self._set([self._listener(frm="Selector", selector=self.SEL)])
        all_base = self._set([self._listener(frm="All")])
        narrower_sel = dict(self.SEL, matchLabels={"team": "web", "tier": "edge"})
        cases = (
            # Narrowing.
            (all_base, self._set([self._listener(frm="Same")])),
            (all_base, sel_base),
            (sel_base, self._set([self._listener(frm="Same")])),
            (
                sel_base,
                self._set([self._listener(frm="Selector", selector=narrower_sel)]),
            ),
            # Label-only, unchanged, a missing from read as Same.
            (
                sel_base,
                self._set(
                    [self._listener(frm="Selector", selector=self.SEL)],
                    labels={"tier": "edge"},
                ),
            ),
            (sel_base, sel_base),
            (
                self._set([self._listener(frm=None)]),
                self._set([self._listener(frm="Same")]),
            ),
            # A newly added listener (Same or All) on an existing ListenerSet.
            (
                sel_base,
                self._set(
                    [
                        self._listener(frm="Selector", selector=self.SEL),
                        self._listener(name="admin", frm="All", port=8443),
                    ]
                ),
            ),
        )
        for before, after in cases:
            with self.subTest(before=before, after=after):
                _, _, found = rules([before], [after])
                self.assertNotIn(self.RULE, found)
        _, _, added = rules([], [all_base])
        self.assertNotIn(self.RULE, added)

    def test_gateway_and_listenerset_rules_stay_apart(self):
        gateway_before = TestGatewayAllowedRoutesWidened._gateway(
            self, [self._listener(frm="Same")]
        )
        gateway_after = TestGatewayAllowedRoutesWidened._gateway(
            self, [self._listener(frm="All")]
        )
        _, _, found = rules([gateway_before], [gateway_after])
        self.assertIn(self.GATEWAY_RULE, found)
        self.assertNotIn(self.RULE, found)


class TestGatewayClassChange(unittest.TestCase):
    RULE = "gateway-class-change"

    def _gateway(self, class_name="example", labels=None):
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "prod"},
            "spec": {
                "listeners": [{"name": "https", "port": 443, "protocol": "HTTPS"}]
            },
        }
        if class_name is not None:
            res["spec"]["gatewayClassName"] = class_name
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_class_changes_flagged(self):
        cases = (
            ("example", "other", "example -> other"),
            ("example", None, "example -> (unset)"),
            ("example", "", "example -> (unset)"),
            # Setting a class where none was set hands the Gateway to
            # whichever controller watches that class, so it fires too.
            (None, "example", "(unset) -> example"),
        )
        for b_class, a_class, evidence in cases:
            with self.subTest(evidence=evidence):
                F, _, found = rules([self._gateway(b_class)], [self._gateway(a_class)])
                self.assertIn(self.RULE, found)
                item = next(f for f in F.items if f["rule"] == self.RULE)
                self.assertEqual(item["severity"], "high")
                self.assertEqual(item["resource"], "Gateway/prod/edge")
                self.assertIn("spec.gatewayClassName: " + evidence, item["evidence"])

    def test_safe_controls_clean(self):
        base = self._gateway()
        for after in (
            self._gateway(labels={"tier": "edge"}),
            self._gateway(),
        ):
            with self.subTest(after=after):
                _, _, found = rules([base], [after])
                self.assertNotIn(self.RULE, found)
        _, _, added = rules([], [base])
        self.assertNotIn(self.RULE, added)
        # Unset before and after, written as missing or empty.
        _, _, found = rules([self._gateway(None)], [self._gateway("")])
        self.assertNotIn(self.RULE, found)

    def test_other_rules_do_not_fire_on_class_change(self):
        _, _, found = rules([self._gateway()], [self._gateway("other")])
        self.assertNotIn("gateway-listener-changed", found)
        self.assertNotIn("gateway-allowed-routes-widened", found)

    def test_other_kinds_with_class_name_do_not_fire(self):
        before = self._gateway()
        before["kind"] = "ListenerSet"
        after = self._gateway("other")
        after["kind"] = "ListenerSet"
        _, _, found = rules([before], [after])
        self.assertNotIn(self.RULE, found)


class TestGatewayClassControllerChange(unittest.TestCase):
    RULE = "gatewayclass-controller-change"

    def _gatewayclass(self, controller="example.com/gateway", labels=None):
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": {"name": "example"},
            "spec": {},
        }
        if controller is not None:
            res["spec"]["controllerName"] = controller
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_controller_changes_flagged(self):
        cases = (
            (
                "example.com/gateway",
                "other.io/gateway",
                "example.com/gateway -> other.io/gateway",
            ),
            ("example.com/gateway", None, "example.com/gateway -> (unset)"),
            ("example.com/gateway", "", "example.com/gateway -> (unset)"),
            # Setting a controller where none was set hands every Gateway
            # on the class to whichever controller watches that name.
            (None, "example.com/gateway", "(unset) -> example.com/gateway"),
        )
        for b_ctrl, a_ctrl, evidence in cases:
            with self.subTest(evidence=evidence):
                F, _, found = rules(
                    [self._gatewayclass(b_ctrl)], [self._gatewayclass(a_ctrl)]
                )
                self.assertIn(self.RULE, found)
                item = next(f for f in F.items if f["rule"] == self.RULE)
                self.assertEqual(item["severity"], "high")
                # GatewayClass is cluster-scoped: no namespace in the label.
                self.assertEqual(item["resource"], "GatewayClass/example")
                self.assertIn("spec.controllerName: " + evidence, item["evidence"])

    def test_safe_controls_clean(self):
        base = self._gatewayclass()
        for after in (
            self._gatewayclass(labels={"tier": "edge"}),
            self._gatewayclass(),
        ):
            with self.subTest(after=after):
                _, _, found = rules([base], [after])
                self.assertNotIn(self.RULE, found)
        _, _, added = rules([], [base])
        self.assertNotIn(self.RULE, added)
        # Unset before and after, written as missing or empty.
        _, _, found = rules([self._gatewayclass(None)], [self._gatewayclass("")])
        self.assertNotIn(self.RULE, found)

    def test_other_kinds_with_controller_name_do_not_fire(self):
        before = self._gatewayclass()
        before["kind"] = "IngressClass"
        after = self._gatewayclass("other.io/gateway")
        after["kind"] = "IngressClass"
        _, _, found = rules([before], [after])
        self.assertNotIn(self.RULE, found)
        _, _, found = rules(
            [self._gatewayclass()], [self._gatewayclass("other.io/gateway")]
        )
        self.assertNotIn("gateway-class-change", found)


class TestGatewayClassParametersChange(unittest.TestCase):
    RULE = "gatewayclass-parameters-change"

    def _gatewayclass(
        self,
        params_ref=None,
        controller="example.com/gateway",
        labels=None,
        kind="GatewayClass",
    ):
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": kind,
            "metadata": {"name": "example"},
            "spec": {"controllerName": controller},
        }
        if params_ref is not None:
            res["spec"]["parametersRef"] = params_ref
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def _ref(
        self,
        group="example.com",
        kind="GatewayParameters",
        name="prod-params",
        namespace="gateway-system",
    ):
        ref = {"group": group, "kind": kind, "name": name}
        if namespace is not None:
            ref["namespace"] = namespace
        return ref

    def test_parameters_ref_changes_and_removal_flagged(self):
        base = self._gatewayclass(self._ref())
        cases = (
            ("group-changed", self._gatewayclass(self._ref(group="other.io"))),
            ("kind-changed", self._gatewayclass(self._ref(kind="ProxyConfig"))),
            ("name-changed", self._gatewayclass(self._ref(name="staging-params"))),
            (
                "namespace-changed",
                self._gatewayclass(self._ref(namespace="other-ns")),
            ),
            ("namespace-removed", self._gatewayclass(self._ref(namespace=None))),
            ("parametersRef-removed", self._gatewayclass(None)),
            ("parametersRef-emptied", self._gatewayclass({})),
        )
        for case_name, after in cases:
            with self.subTest(case=case_name):
                F, _, found = rules([base], [after])
                self.assertIn(self.RULE, found)
                self.assertNotIn("gatewayclass-controller-change", found)
                item = next(f for f in F.items if f["rule"] == self.RULE)
                self.assertEqual(item["severity"], "medium")
                self.assertEqual(item["resource"], "GatewayClass/example")
                self.assertIn("spec.parametersRef:", item["evidence"])

    def test_safe_controls_clean(self):
        base = self._gatewayclass(self._ref())
        for case_name, before, after in (
            (
                "label-only",
                base,
                self._gatewayclass(self._ref(), labels={"tier": "edge"}),
            ),
            ("unchanged", base, self._gatewayclass(self._ref())),
            ("set-where-unset", self._gatewayclass(None), base),
            ("set-from-empty", self._gatewayclass({}), base),
            (
                "controller-only-change",
                base,
                self._gatewayclass(self._ref(), controller="other.io/gateway"),
            ),
        ):
            with self.subTest(case=case_name):
                _, _, found = rules([before], [after])
                self.assertNotIn(self.RULE, found)

        # Newly added GatewayClass stays clean.
        _, _, added = rules([], [base])
        self.assertNotIn(self.RULE, added)

    def test_other_kinds_with_parameters_ref_do_not_fire(self):
        before = self._gatewayclass(self._ref(), kind="IngressClass")
        after = self._gatewayclass(self._ref(name="other-params"), kind="IngressClass")
        _, _, found = rules([before], [after])
        self.assertNotIn(self.RULE, found)
        self.assertNotIn("ingressclass-controller-change", found)


class TestReferenceGrantWidened(unittest.TestCase):
    RULE = "referencegrant-widened"

    def _grant(self, from_entries=None, to_entries=None, labels=None):
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1beta1",
            "kind": "ReferenceGrant",
            "metadata": {"name": "allow-api", "namespace": "prod"},
            "spec": {
                "from": from_entries
                if from_entries is not None
                else [
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "HTTPRoute",
                        "namespace": "frontend",
                    }
                ],
                "to": to_entries
                if to_entries is not None
                else [{"group": "", "kind": "Secret", "name": "tls-cert"}],
            },
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_widening_flagged(self):
        base = self._grant()
        cases = (
            # spec.from gains a namespace / kind; namespace retargeted.
            self._grant(
                from_entries=[
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "HTTPRoute",
                        "namespace": "frontend",
                    },
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "HTTPRoute",
                        "namespace": "partner",
                    },
                ]
            ),
            self._grant(
                from_entries=[
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "GRPCRoute",
                        "namespace": "frontend",
                    }
                ]
            ),
            self._grant(
                from_entries=[
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "HTTPRoute",
                        "namespace": "partner",
                    }
                ]
            ),
            # spec.to gains a kind; name dropped (all Secrets) or changed.
            self._grant(
                to_entries=[
                    {"group": "", "kind": "Secret", "name": "tls-cert"},
                    {"group": "", "kind": "Service"},
                ]
            ),
            self._grant(to_entries=[{"group": "", "kind": "Secret"}]),
            self._grant(to_entries=[{"group": "", "kind": "Secret", "name": "other"}]),
        )
        for after in cases:
            with self.subTest(after=after):
                F, _, found = rules([base], [after])
                self.assertIn(self.RULE, found)
                item = next(i for i in F.items if i["rule"] == self.RULE)
                self.assertEqual(item["severity"], "medium")
                self.assertEqual(item["resource"], "ReferenceGrant/prod/allow-api")
                self.assertTrue(
                    "spec.from" in item["evidence"] or "spec.to" in item["evidence"]
                )

    def test_safe_controls_clean(self):
        base = self._grant(
            from_entries=[
                {
                    "group": "gateway.networking.k8s.io",
                    "kind": "HTTPRoute",
                    "namespace": "frontend",
                },
                {
                    "group": "gateway.networking.k8s.io",
                    "kind": "HTTPRoute",
                    "namespace": "partner",
                },
            ],
            to_entries=[
                {"group": "", "kind": "Secret", "name": "tls-cert"},
                {"group": "", "kind": "Service"},
            ],
        )
        labelled = self._grant(
            from_entries=base["spec"]["from"],
            to_entries=base["spec"]["to"],
            labels={"team": "platform"},
        )
        reordered = self._grant(
            from_entries=list(reversed(base["spec"]["from"])),
            to_entries=list(reversed(base["spec"]["to"])),
        )
        for after in (
            self._grant(),  # narrowing: entries removed on both sides
            labelled,  # label-only
            reordered,
            base,  # unchanged
        ):
            with self.subTest(after=after):
                _, _, found = rules([base], [after])
                self.assertNotIn(self.RULE, found)
        # Pinning a to.name narrows an all-names grant.
        _, _, found = rules(
            [self._grant(to_entries=[{"group": "", "kind": "Secret"}])],
            [self._grant()],
        )
        self.assertNotIn(self.RULE, found)
        _, _, added = rules([], [base])
        self.assertNotIn(self.RULE, added)


class TestBackendTLSValidationWeakened(unittest.TestCase):
    RULE = "backend-tls-validation-weakened"

    def _ref(self, name):
        return {"group": "", "kind": "ConfigMap", "name": name}

    def _policy(
        self, hostname="api.example.test", refs=("ca-a",), system=False, labels=None
    ):
        validation = {}
        if hostname is not None:
            validation["hostname"] = hostname
        if refs:
            validation["caCertificateRefs"] = [self._ref(r) for r in refs]
        if system:
            validation["wellKnownCACertificates"] = "System"
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "BackendTLSPolicy",
            "metadata": {"name": "api-tls", "namespace": "prod"},
            "spec": {
                "targetRefs": [{"group": "", "kind": "Service", "name": "api"}],
                "validation": validation,
            },
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_weakening_flagged(self):
        base = self._policy(refs=("ca-a", "ca-b"))
        cases = (
            (
                self._policy(hostname="other.example.test", refs=("ca-a", "ca-b")),
                "validation.hostname api.example.test -> other.example.test",
            ),
            (
                self._policy(hostname=None, refs=("ca-a", "ca-b")),
                "validation.hostname api.example.test -> (unset)",
            ),
            (
                self._policy(refs=("ca-a",)),
                "caCertificateRefs entry ConfigMap/ca-b removed",
            ),
            (
                self._policy(refs=(), system=True),
                "validation switched to wellKnownCACertificates: System",
            ),
        )
        for after, evidence in cases:
            with self.subTest(evidence=evidence):
                F, _, found = rules([base], [after])
                self.assertIn(self.RULE, found)
                item = next(f for f in F.items if f["rule"] == self.RULE)
                self.assertEqual(item["severity"], "medium")
                self.assertEqual(item["resource"], "BackendTLSPolicy/prod/api-tls")
                self.assertIn(evidence, item["evidence"])

    def test_safe_controls_clean(self):
        base = self._policy()
        for before, after in (
            (base, self._policy(labels={"team": "api"})),
            (base, self._policy()),
            # Adding a CA ref narrows nothing it trusted before.
            (base, self._policy(refs=("ca-a", "ca-b"))),
            # Moving from system roots to pinned CA refs tightens trust.
            (self._policy(refs=(), system=True), base),
        ):
            with self.subTest(after=after):
                _, _, found = rules([before], [after])
                self.assertNotIn(self.RULE, found)
        _, _, added = rules([], [base])
        self.assertNotIn(self.RULE, added)

    def test_other_kinds_do_not_fire(self):
        before = self._policy()
        before["kind"] = "ClientTLSPolicy"
        after = self._policy(hostname="other.example.test", refs=())
        after["kind"] = "ClientTLSPolicy"
        _, _, found = rules([before], [after])
        self.assertNotIn(self.RULE, found)


class TestBackendTLSTargetChange(unittest.TestCase):
    RULE = "backend-tls-target-change"

    def _target(self, name, section=None):
        ref = {"group": "", "kind": "Service", "name": name}
        if section is not None:
            ref["sectionName"] = section
        return ref

    def _policy(self, targets=None, labels=None):
        if targets is None:
            targets = [self._target("api")]
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "BackendTLSPolicy",
            "metadata": {"name": "api-tls", "namespace": "prod"},
            "spec": {
                "targetRefs": targets,
                "validation": {
                    "hostname": "api.example.test",
                    "caCertificateRefs": [
                        {"group": "", "kind": "ConfigMap", "name": "ca-a"}
                    ],
                },
            },
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_target_changes_flagged(self):
        base = self._policy([self._target("api"), self._target("web")])
        cases = (
            # Removed.
            (
                self._policy([self._target("api")]),
                ["targetRefs entry Service/web removed"],
            ),
            # Renamed / repointed to another Service.
            (
                self._policy([self._target("api"), self._target("web-v2")]),
                [
                    "targetRefs entry Service/web removed",
                    "targetRefs entry Service/web-v2 added",
                ],
            ),
            # Repointed to one port of the same Service.
            (
                self._policy([self._target("api"), self._target("web", "https")]),
                [
                    "targetRefs entry Service/web removed",
                    "targetRefs entry Service/web:https added",
                ],
            ),
        )
        for after, evidence in cases:
            with self.subTest(evidence=evidence):
                F, _, found = rules([base], [after])
                self.assertIn(self.RULE, found)
                item = next(f for f in F.items if f["rule"] == self.RULE)
                self.assertEqual(item["severity"], "medium")
                self.assertEqual(item["resource"], "BackendTLSPolicy/prod/api-tls")
                for text in evidence:
                    self.assertIn(text, item["evidence"])

    def test_safe_controls_clean(self):
        base = self._policy([self._target("api"), self._target("web")])
        for after in (
            self._policy(
                [self._target("api"), self._target("web")], labels={"team": "api"}
            ),
            self._policy([self._target("api"), self._target("web")]),
            # Reordering targetRefs changes nothing.
            self._policy([self._target("web"), self._target("api")]),
            # Adding a target beside the existing ones keeps every old
            # backend validated and only widens where the policy applies.
            self._policy(
                [self._target("api"), self._target("web"), self._target("admin")]
            ),
        ):
            with self.subTest(after=after):
                _, _, found = rules([base], [after])
                self.assertNotIn(self.RULE, found)
        _, _, added = rules([], [base])
        self.assertNotIn(self.RULE, added)

    def test_validation_rule_does_not_fire_on_target_change(self):
        _, _, found = rules(
            [self._policy([self._target("api")])],
            [self._policy([self._target("api-v2")])],
        )
        self.assertIn(self.RULE, found)
        self.assertNotIn("backend-tls-validation-weakened", found)

    def test_other_kinds_with_target_refs_do_not_fire(self):
        before = self._policy([self._target("api")])
        before["kind"] = "HTTPRoute"
        after = self._policy([self._target("api-v2")])
        after["kind"] = "HTTPRoute"
        _, _, found = rules([before], [after])
        self.assertNotIn(self.RULE, found)


class TestNodeNamePinning(unittest.TestCase):
    def _workload(self, node_name=None, labels=None, kind="Deployment"):
        pod = {"containers": [{"name": "web", "image": "app:1.0.0"}]}
        if node_name is not None:
            pod["nodeName"] = node_name
        if kind == "Pod":
            res = {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "web", "namespace": "prod"},
                "spec": pod,
            }
        elif kind == "CronJob":
            res = {
                "apiVersion": "batch/v1",
                "kind": "CronJob",
                "metadata": {"name": "web", "namespace": "prod"},
                "spec": {
                    "schedule": "0 * * * *",
                    "jobTemplate": {
                        "spec": {
                            "template": {
                                "metadata": {"labels": {"app": "web"}},
                                "spec": pod,
                            }
                        }
                    },
                },
            }
        else:
            res = {
                "apiVersion": "apps/v1",
                "kind": kind,
                "metadata": {"name": "web", "namespace": "prod"},
                "spec": {
                    "replicas": 3,
                    "selector": {"matchLabels": {"app": "web"}},
                    "template": {
                        "metadata": {"labels": {"app": "web"}},
                        "spec": pod,
                    },
                },
            }
            if kind == "StatefulSet":
                res["spec"]["serviceName"] = "web"
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_node_name_added_or_changed_flagged(self):
        cases = (
            (self._workload(), self._workload("node-a")),
            (self._workload("node-a"), self._workload("node-b")),
            (
                self._workload(kind="StatefulSet"),
                self._workload("node-a", kind="StatefulSet"),
            ),
            (
                self._workload("node-a", kind="CronJob"),
                self._workload("node-b", kind="CronJob"),
            ),
            (self._workload(kind="Pod"), self._workload("node-a", kind="Pod")),
            (
                self._workload("node-a", kind="Pod"),
                self._workload("node-b", kind="Pod"),
            ),
        )
        for before, after in cases:
            with self.subTest(kind=before["kind"], before=before, after=after):
                F, _, found = rules([before], [after])
                self.assertIn("node-name-pinning", found)
                sev = {i["rule"]: i["severity"] for i in F.items}
                self.assertEqual(sev["node-name-pinning"], "medium")
                evidence = [
                    i["evidence"] for i in F.items if i["rule"] == "node-name-pinning"
                ]
                self.assertTrue(any("nodeName" in e for e in evidence))

    def test_node_name_safe_controls_clean(self):
        for before, after in (
            (self._workload("node-a"), self._workload()),
            (self._workload("node-a", kind="Pod"), self._workload(kind="Pod")),
            (
                self._workload("node-a"),
                self._workload("node-a", labels={"team": "ml"}),
            ),
            (self._workload(), self._workload(labels={"team": "ml"})),
            (
                self._workload("node-a", kind="Pod"),
                self._workload("node-a", labels={"team": "ml"}, kind="Pod"),
            ),
        ):
            with self.subTest(before=before, after=after):
                _, _, found = rules([before], [after])
                self.assertNotIn("node-name-pinning", found)
        _, _, new = rules([], [self._workload("node-a")])
        self.assertNotIn("node-name-pinning", new)
        _, _, new_pod = rules([], [self._workload("node-a", kind="Pod")])
        self.assertNotIn("node-name-pinning", new_pod)


class TestRouteFilterChange(unittest.TestCase):
    def _route(self, filters=None, labels=None, kind="HTTPRoute"):
        rule = {
            "backendRefs": [{"name": "api", "port": 8080}],
        }
        if filters is not None:
            rule["filters"] = filters
        res = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": kind,
            "metadata": {"name": "api-route", "namespace": "prod"},
            "spec": {"rules": [rule]},
        }
        if labels is not None:
            res["metadata"]["labels"] = labels
        return res

    def test_grpc_mirror_changes(self):
        def route(**backend):
            filters = (
                [{"type": "RequestMirror", "requestMirror": {"backendRef": backend}}]
                if backend
                else []
            )
            return self._route(filters, kind="GRPCRoute")

        target = {"name": "shadow", "namespace": "prod", "port": 8080}
        original = route(**target)
        for field in target:
            changed = route(**{**target, field: 9090 if field == "port" else "other"})
            with self.subTest(field=field):
                self._assert_grpc_mirror(original, changed)
        self._assert_grpc_mirror(route(), original)
        self._assert_grpc_mirror(original, route())

    def _assert_grpc_mirror(self, before, after):
        findings, _, found = rules([before], [after])
        self.assertNotIn("httproute-filter-change", found)
        items = [
            item for item in findings.items if item["rule"] == "grpcroute-filter-change"
        ]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["severity"], "high")
        self.assertIn("rules[0].filters RequestMirror", items[0]["evidence"])

    def test_grpc_mirror_controls(self):
        mirror = {
            "type": "RequestMirror",
            "requestMirror": {"backendRef": {"name": "shadow"}},
        }
        original = self._route([mirror], kind="GRPCRoute")
        _, _, found = rules([], [original])
        self.assertNotIn("grpcroute-filter-change", found)
        for after in (
            original,
            self._route([mirror], labels={"env": "test"}, kind="GRPCRoute"),
        ):
            self.assertNotIn("grpcroute-filter-change", rules([original], [after])[2])
        for header in ("requestHeaderModifier", "responseHeaderModifier"):
            modifier = {
                "type": header[0].upper() + header[1:],
                header: {"remove": ["x-test"]},
            }
            after = self._route([mirror, modifier], kind="GRPCRoute")
            self.assertNotIn("grpcroute-filter-change", rules([original], [after])[2])
        for kind in ("HTTPRoute", "Other"):
            found = rules([self._route(kind=kind)], [self._route([mirror], kind=kind)])[
                2
            ]
            self.assertNotIn("grpcroute-filter-change", found)
            if kind == "HTTPRoute":
                self.assertIn("httproute-filter-change", found)

    def test_mirror_added_changed_or_removed_flagged(self):
        mirror_a = {
            "type": "RequestMirror",
            "requestMirror": {"backendRef": {"name": "shadow-a", "port": 8080}},
        }
        mirror_b = {
            "type": "RequestMirror",
            "requestMirror": {"backendRef": {"name": "shadow-b", "port": 8080}},
        }
        for label_case, before, after in (
            ("mirror-added", self._route(), self._route([mirror_a])),
            ("mirror-changed", self._route([mirror_a]), self._route([mirror_b])),
            ("mirror-removed", self._route([mirror_a]), self._route([])),
        ):
            with self.subTest(case=label_case):
                F, _, found = rules([before], [after])
                self.assertIn("httproute-filter-change", found)
                items = [i for i in F.items if i["rule"] == "httproute-filter-change"]
                self.assertEqual(len(items), 1)
                self.assertEqual(items[0]["severity"], "high")
                self.assertIn("RequestMirror", items[0]["evidence"])

    def test_url_rewrite_and_request_redirect_changes_flagged(self):
        rw_v1 = {
            "type": "URLRewrite",
            "urlRewrite": {
                "hostname": "v1.internal",
                "path": {"type": "ReplacePrefixMatch", "replacePrefixMatch": "/v1"},
            },
        }
        rw_v2 = {
            "type": "URLRewrite",
            "urlRewrite": {
                "hostname": "v2.internal",
                "path": {"type": "ReplacePrefixMatch", "replacePrefixMatch": "/v2"},
            },
        }
        rd_https = {
            "type": "RequestRedirect",
            "requestRedirect": {
                "scheme": "https",
                "hostname": "app.example.com",
                "path": {"type": "ReplaceFullPath", "replaceFullPath": "/login"},
            },
        }
        rd_other = {
            "type": "RequestRedirect",
            "requestRedirect": {
                "scheme": "http",
                "hostname": "other.example.com",
                "path": {"type": "ReplaceFullPath", "replaceFullPath": "/signin"},
            },
        }
        for label_case, before, after, token in (
            (
                "rewrite-changed",
                self._route([rw_v1]),
                self._route([rw_v2]),
                "URLRewrite",
            ),
            ("rewrite-removed", self._route([rw_v1]), self._route([]), "URLRewrite"),
            (
                "redirect-changed",
                self._route([rd_https]),
                self._route([rd_other]),
                "RequestRedirect",
            ),
            (
                "redirect-removed",
                self._route([rd_https]),
                self._route([]),
                "RequestRedirect",
            ),
        ):
            with self.subTest(case=label_case):
                F, _, found = rules([before], [after])
                self.assertIn("httproute-filter-change", found)
                items = [i for i in F.items if i["rule"] == "httproute-filter-change"]
                self.assertEqual(len(items), 1)
                self.assertEqual(items[0]["severity"], "high")
                self.assertIn(token, items[0]["evidence"])

    def test_safe_controls_and_other_kinds_stay_clean(self):
        mirror_a = {
            "type": "RequestMirror",
            "requestMirror": {"backendRef": {"name": "shadow-a", "port": 8080}},
        }
        req_hdr = {
            "type": "RequestHeaderModifier",
            "requestHeaderModifier": {
                "set": [{"name": "X-Env", "value": "prod"}],
                "add": [{"name": "X-Trace", "value": "1"}],
            },
        }
        resp_hdr = {
            "type": "ResponseHeaderModifier",
            "responseHeaderModifier": {"remove": ["Server"]},
        }
        for label_case, before, after in (
            ("unchanged", self._route([mirror_a]), self._route([mirror_a])),
            (
                "label-only",
                self._route([mirror_a]),
                self._route([mirror_a], labels={"team": "edge"}),
            ),
            ("req-header-added", self._route(), self._route([req_hdr])),
            (
                "header-mod-changed",
                self._route([mirror_a, req_hdr]),
                self._route([mirror_a, resp_hdr]),
            ),
            ("header-mod-removed", self._route([req_hdr]), self._route([])),
            (
                "non-httproute-kind",
                self._route(kind="GRPCRoute"),
                self._route([mirror_a], kind="GRPCRoute"),
            ),
        ):
            with self.subTest(case=label_case):
                _, _, found = rules([before], [after])
                self.assertNotIn("httproute-filter-change", found)
        # Newly added HTTPRoute stays clean.
        _, _, new_found = rules([], [self._route([mirror_a])])
        self.assertNotIn("httproute-filter-change", new_found)
