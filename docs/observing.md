# Reporting what runs

The generator renders what ArtefactFlow says should run. With observing switched on, it also tells ArtefactFlow what *does* run, so the deployment history an auditor sees is confirmed by the cluster and drift is visible.

## What it does

Every interval (`observe.interval`, 5 minutes by default), the plugin reads the Argo CD `Application` resources owned by the ApplicationSets the chart created, and for each one sends ArtefactFlow a report:

```json
{
  "producer": { "name": "argocd-generator", "version": "1.5.0" },
  "application": "sbom-checkout-service-1a2b3c",
  "sync_status": "synced",
  "health_status": "healthy",
  "images": ["registry.acme.example.com/acme/checkout-service:1.5.0"]
}
```

The images are Argo CD's own `status.summary.images`: what the live resources run. ArtefactFlow matches each image against the released SBOM versions of your organisation, by digest first (the digest an artefact version's purl names when the SBOM version is released) and then by repository and tag, and compares the result with the deployments recorded in the environment:

| Finding | What ArtefactFlow does |
| --- | --- |
| The recorded version runs | Confirms the deployment (`last_confirmed_at`). |
| A version runs and nothing of its SBOM is recorded there | Records it as a deployment with `origin: observed`. |
| Another version runs than the one recorded | Raises `deployment.drift.detected` (kind `version_mismatch`). The recorded deployment is left as it is: the generator keeps rendering what was declared, and Argo CD keeps converging on it. |
| An image no released SBOM version contains | Raises `deployment.drift.detected` (kind `unknown`). |

A report from an Application that is not synced or not healthy, or whose sync is still running, is accepted but not compared: a rollout in progress is not drift.

Reports are periodic, not sent once per sync, because an environment in ArtefactFlow can set **Not seen after (hours)**: an active deployment that no report confirmed for that long raises `deployment.drift.detected` (kind `missing`). Silence then means "not seen", never "nothing changed". Keep the interval well under the smallest threshold you set.

Drift events reach your alert channels like any other ArtefactFlow event. Each finding is announced once, and again a week later if it still stands.

## Switching it on

1. In ArtefactFlow, give the plugin's service account the **observe** permission on each environment it reports on (Settings, Service accounts, Environment permissions). It is a permission of its own: deploy does not include it, and it grants nothing else.
2. In the chart values:

   ```yaml
   observe:
     enabled: true
     interval: 5m
     # Narrow egress to your API server where you can.
     apiServerEgressCIDRs: ["10.0.0.1/32"]
     apiServerPort: 6443
   ```

The chart then mounts the pod's service-account token, grants it `get` and `list` on `applications.argoproj.io` in the release namespace (nothing else), and allows egress to the Kubernetes API. Every enabled entry in `applicationSets` is observed, and reported to its `environment`.

Outside the chart, run `argocd-gen serve` with `--observe-applicationsets production=production` (or `ARGOCD_OBSERVE_APPLICATIONSETS`), `--observe-interval 5m` and in-cluster credentials with the same read access.

## What is sent

The Application's name, its sync and health status and its image references. Nothing from the manifests, the values or the Application's annotations leaves the cluster.
