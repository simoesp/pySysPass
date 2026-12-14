# OpenShift deployment manifests (Decision 3 / UBI profile)

These manifests deploy the UBI-based backend image (`Dockerfile.ubi`) on
OpenShift using only the **restricted** SCC — no privileged SCC and no
fixed-UID exception.

## Files

| File | Purpose |
|------|---------|
| `serviceaccount.yaml` | ServiceAccount the pods run as |
| `deployment.yaml` | Backend deployment: non-root, read-only rootfs, liveness/readiness probes, mounted secrets at `/run/secrets`, PVC volumes for `/app/data` and `/app/backups` |
| `service.yaml` | ClusterIP service on port 8000 |
| `route.yaml` | Edge TLS-terminating Route (`syspass-backend.apps.example.com`) |
| `pvc.yaml` | PersistentVolumeClaims for data and backups |
| `job.yaml` | Alembic migration Job (`alembic upgrade head`) — runs under the coordinated schema-mutation lock from IMPL-035 |

## Restricted SCC

Bind the ServiceAccount to the restricted SCC (cluster-admin operation):

    oc adm policy add-scc-to-user restricted -z syspass-backend

The deployment's pod `securityContext` already satisfies the restricted SCC:
`runAsNonRoot: true`, `capabilities.drop: ["ALL"]`,
`allowPrivilegeEscalation: false`, `seccompProfile: RuntimeDefault`.

## Arbitrary runtime UID

The image accepts any UID assigned by `runAsUser: RunAsAny` because the
declared writable paths (`/app/data`, `/app/backups`, `/app/plugins`) are
world-writable. The deployment pins `runAsUser: 10001` by default but works
with any UID OpenShift assigns.

## SELinux

OpenShift runs containers with SELinux enforcing. The image ships SELinux
relabelled content (Red Hat UBI base) and does not require `--privileged` or
`selinuxDisabled`. No custom SELinux policy is needed.

## Secrets

Runtime secrets (`DATABASE_URL`, `SECRET_KEY`, `ENCRYPTION_KEY`) are injected
from the `syspass-secrets` secret via `secretKeyRef` and mounted read-only at
`/run/secrets`, which pydantic-settings reads through
`Settings.model_config["secrets_dir"]="/run/secrets"` (ADR-0017 V-02).

## Graceful shutdown

`terminationGracePeriodSeconds: 30` is set. SIGTERM graceful drain (a
`preStop` hook) is tracked in ADR-0015 as **not yet implemented** and is
intentionally not added here.

## Multi-replica

The PVCs use `ReadWriteOnce`, so they suit a single replica. Multi-replica
session/vault concurrency requires a `ReadWriteMany` storage class and is
out of scope for this foundation (see ADR-0015).
