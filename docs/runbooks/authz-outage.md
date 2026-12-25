# Runbook — authorization outage (OpenFGA down)

**Severity:** High (registry-wide). **Fail mode:** closed (by design).

The token service delegates every authorization decision to **OpenFGA**, asked through its AuthZEN 1.0 API. If OpenFGA is unreachable,
answers with an error or with a body that is not a decision, the service returns `503` and issues **no** token. Because the CNCF
`distribution` registry requires a valid token for every push and pull, an OpenFGA outage halts **all authenticated registry traffic** —
this is intentional (fail-closed; see [SECURITY.md](../../SECURITY.md) invariant 1 and [CLAUDE.md](../../CLAUDE.md) architectural
invariant 1). The service never fails open.

## Impact

- New `docker pull` / `docker push` (and CI image pulls) against the registry fail while OpenFGA is down.
- Already-issued tokens keep working until they expire (`TOKEN_TTL`, minutes), and the AuthZEN client keeps an allow for 30 seconds,
  so in-flight pulls may briefly succeed before clients re-request a token and hit the `503`.
- No data loss and no security exposure — a closed gate denies, it does not leak.

## Detection

- **Symptom from clients:** `docker` reports auth failures; CI image steps fail pulling/pushing.
- **Token service logs:** `503` responses with `"authz service unavailable"` and an `"authz check error"` line (`cmd/server/main.go`).
  An identity provider outage instead logs `"auth service unavailable"` — that is a *different* dependency (see "Not OpenFGA?" below).
- **Token service metrics:** `token_service_authz_checks_total{result="error"}` on the metrics port (`:9102`) rises while the outage lasts.
- **Token service health:** `GET /healthz` on the pod stays `200` (the service itself is up — it is the *dependency* that is down), so
  liveness/readiness probes do **not** flap. Diagnose by the `503` rate on `/token`, not by `/healthz`.
- **OpenFGA health:**
  ```bash
  kubectl -n auth get pods -l app=openfga
  kubectl -n auth logs deploy/openfga --tail=100
  kubectl -n auth port-forward svc/openfga 18091:8080 &
  curl -sS localhost:18091/healthz
  ```

## Immediate mitigation

1. **Confirm it is OpenFGA**, not the token service or the identity provider (see "Not OpenFGA?").
2. **Restore OpenFGA availability** — the fastest lever depending on cause:
   - Pod crashloop / OOM: `kubectl -n auth rollout restart deploy/openfga`; check resources/limits.
   - Bad config or image: roll back the last OpenFGA change (`kubectl -n auth rollout undo deploy/openfga`).
   - Its datastore down: OpenFGA keeps its store in the shared PostgreSQL tier (`database` namespace); restore that, then restart OpenFGA.
   - A new store: after a fresh start the store id changes; the token service's `OPENFGA_URL` must name the new one (the workspace's
     `k8s/scripts/openfga-store-id.sh`), or every check is an error.
   - Network: verify the workspace's `k8s/base/auth/networkpolicy-identity.yaml` still permits the token-service pod (`registry` namespace)
     → OpenFGA `:8080`; a bad NetworkPolicy edit can sever the path.
3. **Do not** work around the outage by bypassing OpenFGA (no allowlists, no fail-open patch) — that would grant unauthorized registry
   access. The correct posture during the outage is denied traffic.
4. Communicate: pushes/pulls are paused cluster-wide until OpenFGA recovers.

## Recovery validation

```bash
# OpenFGA ready again?
curl -sS localhost:18091/healthz        # -> {"status":"SERVING"}

# Token service issues tokens again (expect 200 with a JWT for an authorized client):
curl -sS -u "$CLIENT_ID:$CLIENT_SECRET" \
  "https://<token host>/token?service=<registry host>&scope=repository:<org>/<image>:pull"

# End-to-end:
docker pull <registry host>/<org>/<image>:<tag>
```

Token-service `503` rate on `/token` and the `result="error"` counter should stop rising.

## Not OpenFGA? (differential)

| Symptom | Likely cause | Where |
| --- | --- | --- |
| `503 "authz service unavailable"` | **OpenFGA** down, unreachable, or the store id is stale | this runbook |
| `503 "auth service unavailable"` | the **identity provider** (Keycloak) token endpoint down (credential validation) | `kubectl -n auth get pods -l app=keycloak` and its logs |
| `500` / panic / pod not ready | token-service itself (e.g. signing key mount) | token-service logs; see SECURITY.md "Signing-key custody" |
| `400 service mismatch` | client sent wrong `service` param | client misconfig, not an outage |

## Prevention

- Run OpenFGA with readiness probes and resource requests/limits to avoid OOM crashloops; more than one replica once the cluster has more
  than one node.
- Keep the PostgreSQL tier backed up (it holds the store).
- Gate changes to the identity NetworkPolicies in review — a NetworkPolicy regression is a common cause of an "OpenFGA is up but
  unreachable" outage. (There is no mutual-authentication policy on this hop; the NetworkPolicy and the pre-shared key are the controls.)
