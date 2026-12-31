# plugin-k8s-opres-policies

OPA/Rego policy bundle for the [plugin-kubernetes](https://github.com/compliance-framework/plugin-k8s) plugin.
Evaluates operational resilience (OpRes) compliance for Kubernetes workloads across single and multi-cluster deployments.

## Policies

### `k8s_az_coverage` — Kubernetes AZ Coverage Check

Verifies that application pods are distributed across the required Availability Zones and/or regions globally across all configured clusters.

Only pods that are active count. One that has ended (`Failed` or `Succeeded`) serves nothing, though Kubernetes can list it for a while. A `Pending` pod is in a zone as soon as it has a node. A job, a cron job or a single pod is skipped when all its pods have ended.

AZ discovery uses node labels:
- `topology.kubernetes.io/zone` (current standard)
- `failure-domain.beta.kubernetes.io/zone` (legacy fallback)

Region is taken from the cluster's `region` field in the plugin configuration (set explicitly for EKS clusters; optional for kubeconfig clusters).

App identity is derived from the pod label `app.kubernetes.io/name` by default, scoped per namespace.

---

## Policy Input Reference

All fields are passed via the `policy_input` config key in the CCF agent configuration and are merged into the Rego `input` document at the top level.

| Field | Type | Default | Description |
|---|---|---|---|
| `expected_azs` | `string[]` | `[]` | Explicit list of AZ names every app must be present in across all clusters |
| `expected_regions` | `string[]` | `[]` | Explicit list of region names every app must be present in across all clusters |
| `min_azs` | `number` | `0` | Minimum number of distinct AZs each app must span globally (0 = disabled) |
| `min_regions` | `number` | `0` | Minimum number of distinct regions each app must span globally (0 = disabled) |
| `app_label` | `string` | `"app.kubernetes.io/name"` | Pod label key used to identify the application name |

The plugin has to collect `nodes`, `pods` and `deployments`, with `deployments` alone as `main_resources`: the policy is evaluated for each main resource, and one that is a node always fails.

At least one criterion must be set (`expected_azs`, `expected_regions`, `min_azs`, or `min_regions`), otherwise a violation is raised.

### Criteria behaviour

- **`expected_azs`** and **`expected_regions`** are _membership_ checks — every discovered app must have at least one pod in each listed AZ/region. One violation is raised per app per missing AZ/region.
- **`min_azs`** and **`min_regions`** are _count_ checks — every discovered app must span at least N distinct AZs/regions globally across all clusters. One violation is raised per app that falls below the threshold, with the actual covered set listed in the message.
- All four criteria can be combined. Violations are raised independently per criterion.
- AZ/region counts are **global** — pods across all clusters are pooled. An app with pods in `us-east-1a` (cluster A) and `us-east-1b` (cluster B) spans 2 AZs globally.
- Clusters without a `region` set (e.g. local kubeconfig clusters) contribute AZs but **not** regions. Apps on such clusters will have `0` regions counted.

---

## Configuration Examples

### Minimum 2 AZs per app (single cluster)

```json
{
  "policy_input": "{\"min_azs\": 2}"
}
```

### Explicit required AZs (original behaviour)

```json
{
  "policy_input": "{\"expected_azs\": [\"us-east-1a\", \"us-east-1b\", \"us-east-1c\"]}"
}
```

### Minimum 2 regions (multi-cluster)

```json
{
  "policy_input": "{\"min_regions\": 2}"
}
```

### Required specific regions

```json
{
  "policy_input": "{\"expected_regions\": [\"us-east-1\", \"eu-west-1\"]}"
}
```

### Combined: minimum counts + required region

```json
{
  "policy_input": "{\"min_azs\": 3, \"min_regions\": 2, \"expected_regions\": [\"us-east-1\"]}"
}
```

This ensures every app:
- spans at least 3 distinct AZs globally
- spans at least 2 distinct regions globally
- is present in `us-east-1` specifically

### Custom app label

```json
{
  "policy_input": "{\"min_azs\": 2, \"app_label\": \"app\"}"
}
```

---

## Full CCF Agent Config Example

### Multi-cluster EKS (production)

```yaml
plugins:
  kubernetes:
    schedule: "*/5 * * * *"
    source: ghcr.io/compliance-framework/plugin-k8s:latest
    policies:
      - ghcr.io/compliance-framework/plugin-k8s-opres-policies:latest
    config:
      clusters: >
        [
          {"name":"prod-east","region":"us-east-1","cluster_name":"prod-east-eks"},
          {"name":"prod-west","region":"us-west-2","cluster_name":"prod-west-eks"},
          {"name":"prod-eu",  "region":"eu-west-1","cluster_name":"prod-eu-eks"}
        ]
      resources: '["nodes","pods","deployments"]'
      main_resources: '["deployments"]'
      policy_input: '{"min_azs":3,"min_regions":2,"expected_regions":["us-east-1","eu-west-1"]}'
    labels:
      environment: production
      team: platform
```

### Local kind cluster (development)

```yaml
plugins:
  kubernetes:
    schedule: "* * * * *"
    source: ghcr.io/compliance-framework/plugin-k8s:latest
    policies:
      - /policies/k8s_policies.tar.gz
    config:
      clusters: '[{"name":"kind","region":"local","provider":"kubeconfig","kubeconfig":"/kubeconfig","context":"kind-local"}]'
      resources: '["nodes","pods","deployments"]'
      main_resources: '["deployments"]'
      policy_input: '{"min_azs":1,"min_regions":1}'
    labels:
      environment: local
```

---

## When a cluster cannot be read

The policy skips when the plugin could not read one of the clusters, since pods of an application may run there. The run of the plugin then ends with an error that names the cluster, and the agent reports it. This needs the plugin's release after v0.2.5: an older one leaves such a cluster out without a word.

---

## Violations Reference

| Id | Violation | Trigger |
|---|---|---|
| `required_az_missing` | `App "X" has no pods in required AZ <az>` | App missing from an `expected_azs` entry |
| `required_region_missing` | `App "X" has no pods in required region <region>` | App missing from an `expected_regions` entry |
| `too_few_azs` | `App "X" spans only N AZ(s) (covered: [...]), minimum required is M` | App below `min_azs` threshold |
| `too_few_regions` | `App "X" spans only N region(s) (covered: [...]), minimum required is M` | App below `min_regions` threshold |
| `node_without_az` | `Cluster "C": pod "P" (app=X) on node "N" has no AZ label` | Pod's node has neither AZ label |
| `no_criteria` | `No compliance criteria configured in policy_input (...)` | None of the four criteria are set |
| `no_cluster_data` | `No cluster data available` | `input.clusters` is empty or missing |

---

## Add a policy

You need Go, git and [`opa`](https://www.openpolicyagent.org/docs/latest/#running-opa). Everything else is fetched for you.

1. Write `policies/my_policy.rego`, and tests for it in `policies/my_policy_test.rego`. `opa test policies` runs them. Give every
   violation an id: `violation[{"id": "too_few_replicas"}] if { ... }`.
2. `make scenarios POLICY=my_policy` writes three files into `scenarios/my_policy/`: `pass.yaml` and `fail.yaml`, on which the
   policy has to pass and to fail, and `unreadable.yaml`, in which the plugin cannot read the data.
3. Write what each `FILL_IN` in them asks for. The scenarios of the other policies are good examples.
4. `make check POLICY=my_policy` runs the policy on them, and says what to do when something is not as expected. `make check`
   runs all policies.
5. Open the pull request. CI runs the same check, and fails when a scenario is missing.

`opa test` uses inputs that somebody wrote by hand. `make check` takes them from
[plugin-k8s](https://github.com/compliance-framework/plugin-k8s): it runs the plugin with the real agent
against an emulator of the Kubernetes API, in the state that the scenario describes. So it finds a field with a wrong name.

You need a change in the plugin's repo only when your policy reads a type of resource that the emulator does not have yet, or a
field of `policy_input` that `e2e/plugin.yaml` there does not set. To try both
together, use `make check PLUGIN=../plugin-k8s`.

[The guide of the harness](https://github.com/compliance-framework/ccf-plugin-harness/blob/main/docs/policy-test.md) has more, such
as what to write when the data cannot be read.

### The version of the plugin

`scenarios/plugin.yaml` names the version of the plugin that the policies are checked with, a release or a full commit. To take a
new one, change it in a pull request of its own. CI then shows what that changes for the policies.

---

## Building

```bash
make test    # run OPA tests
make build   # outputs dist/bundle.tar.gz
```
