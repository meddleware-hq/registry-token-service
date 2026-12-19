# registry-token-service

A minimal, security-critical token service that implements the
[CNCF Distribution registry token authentication specification](https://distribution.github.io/distribution/spec/auth/token/).
It sits in front of a Distribution (`registry:3`) instance and answers the token
requests Docker clients make during `docker push` / `docker pull`, delegating
**authentication** to [Ory Hydra](https://www.ory.sh/hydra/) and **authorization**
to [Ory Keto](https://www.ory.sh/keto/), then issuing short-lived RS256 JWTs the
registry validates directly.

- **Runtime base:** `scratch` (zero OS footprint, no shell, no package manager)
- **Language:** Go (stdlib + `golang-jwt` + `google/uuid`)
- **Non-root:** runs as UID/GID `65534`
- **License:** BSD Zero Clause ([0BSD](LICENSE))

> This is infrastructure glue with a small, sharp security surface. Read
> [SECURITY.md](SECURITY.md) before deploying — the invariants there are load-bearing.

## How it works

```
docker push registry.example.com/myorg/image
  → Registry: 401 WWW-Authenticate: Bearer realm=https://token.example.com/token, service=registry.example.com
  → Docker:   GET /token?service=registry.example.com&scope=repository:myorg/image:push
              Authorization: Basic base64(client_id:client_secret)
  → token-service:
      1. Validate client_id:client_secret via Hydra /oauth2/token (client_credentials)
      2. Check each requested action in Keto (Registry namespace, repo, relation)
      3. Sign an RS256 JWT whose access list = requested ∩ granted
  → Docker:   retry push with the Bearer JWT
  → Registry: verify JWT signature against the configured public key, allow/deny
```

The service is **stateless**: no sessions, no token cache, no refresh. Clients
transparently re-request tokens on expiry.

## Quick start

The service needs a ≥ 4096-bit RSA signing key and reachable Hydra + Keto endpoints.

```bash
# 1. Generate a signing key (the registry gets the matching public key).
openssl genrsa -out signing.key 4096
openssl rsa -in signing.key -pubout -out signing.pub.pem

# 2. Run the image (see .env.example for every variable).
docker run --rm -p 8080:8080 \
  -e TOKEN_ISSUER=https://token.example.com \
  -e TOKEN_SERVICE=registry.example.com \
  -e HYDRA_TOKEN_URL=http://hydra:4444/oauth2/token \
  -e KETO_READ_URL=http://keto:4466 \
  -v "$PWD/signing.key:/etc/token-service/signing.key:ro" \
  quay.io/meddleware/registry-token-service:latest
```

Point the Distribution registry's `auth.token` block at this service
(`realm: https://token.example.com/token`, `service`, `issuer`, and
`rootcertbundle` = the public key above).

## Configuration

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PORT` | no | `8080` | HTTP listen port |
| `TOKEN_ISSUER` | **yes** | — | `iss` claim (e.g. `https://token.example.com`) |
| `TOKEN_SERVICE` | **yes** | — | `aud` claim + registry service name |
| `TOKEN_TTL` | no | `300` | Token lifetime in seconds (an integer in the allowed range; out-of-range values are refused at start-up) |
| `RSA_PRIVATE_KEY_PATH` | no | `/etc/token-service/signing.key` | PEM RSA private key (≥ 4096-bit; the service refuses to start otherwise) |
| `IDP_TOKEN_URL` | **yes** (or `HYDRA_TOKEN_URL`) | — | Identity provider token endpoint (Keycloak `.../protocol/openid-connect/token` or Hydra `/oauth2/token`); preferred over `HYDRA_TOKEN_URL` |
| `HYDRA_TOKEN_URL` | **yes**, unless `IDP_TOKEN_URL` is set | — | Hydra public token endpoint (`POST /oauth2/token`); `http` or `https` with a host |
| `KETO_READ_URL` | **yes** (not in `openfga` mode) | — | Keto read API base URL; `http` or `https` with a host |
| `AUTHZ_MODE` | no | `keto` | `keto`, `shadow` (Keto decides, OpenFGA compared in the background, differences logged) or `openfga` |
| `OPENFGA_URL` | in `shadow` and `openfga` | — | OpenFGA store base URL (`.../stores/<id>`) |
| `OPENFGA_KEY` | in `shadow` and `openfga` | — | OpenFGA pre-shared key (Bearer token; never logged) |
| `METRICS_ADDR` | no | `:9102` | Metrics listener (`/metrics`, shadow-comparison counters); keep it off the public Ingress |
| `LOG_LEVEL` | no | `info` | `debug \| info \| warn \| error` |

A rejected URL is reported by its variable name only, never its value: a configured URL can carry a credential, and the message reaches the container log.

## Endpoints

| Endpoint | Description |
| --- | --- |
| `GET /token` | Token endpoint — HTTP Basic auth + `service`/`scope` query params |
| `GET /healthz` | Liveness/readiness probe (`200 {"status":"ok"}`) |

The binary also supports `-healthcheck`, which dials `/healthz` and exits `0`/`1`
(used by the container `HEALTHCHECK` on Docker/Compose; Kubernetes uses its own probes).

## Authorization model (Keto)

Permissions are checked against the `Registry` namespace:

| Relation | Grants |
| --- | --- |
| `pullers` | pull |
| `pushers` | push |
| `admins`  | delete |

Subjects are Hydra `client_id`s. `pushers` and `pullers` are checked independently
(a push token requires a `pushers` grant; it does not imply pull).

**Two-tier object check.** For a `repository:<name>:<action>` scope, the service first
checks the specific repository object (e.g. `meddleware-org/static-server`) and, if that
is not granted, falls back to the **org object** — the path segment before the first `/`
(e.g. `meddleware-org`). This means:

- Grant an identity on the org object once and it can push/pull **every current and
  future repo** in that org — no per-image tuple churn (this is what lets the registry
  mirror new images dynamically).
- Grant an identity on a specific `org/repo` object to scope it to just that repo; the
  repo-level grant is evaluated before the org-level fallback.

Catalog listing (`registry:catalog:*`) is authorized separately via the `listers`
relation on the fixed `catalog` object.

A client requesting `push` that only has `pull` receives a token scoped to `pull` —
never an error, never an escalation.

## Verifying published images

Images are multi-arch, carry an SBOM + SLSA provenance, and are signed with keyless
[cosign](https://docs.sigstore.dev/):

```bash
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/meddleware-hq/registry-token-service/\.github/workflows/docker-publish\.yml@refs/tags/v.*$' \
  quay.io/meddleware/registry-token-service:<tag>

# Inspect provenance / SBOM attestations:
cosign download attestation quay.io/meddleware/registry-token-service:<tag>
```

## Building

```bash
# Local binary
go build -o token-service ./cmd/server

# Container image (reproducible; base pinned by digest)
docker build --build-arg VERSION=v0.1.0 \
  -t quay.io/meddleware/registry-token-service:v0.1.0 .
```

The builder stage runs on the build host and cross-compiles for `--platform`, so a multi-platform build needs no
QEMU emulation. It reads `TARGETOS`/`TARGETARCH` from BuildKit (the default `docker build` and `buildx`) or podman and
fails if they are empty (the legacy builder does not set them).

## Contributing / development

See [CONTRIBUTING.md](CONTRIBUTING.md) to build, test and propose a change, and
[CLAUDE.md](CLAUDE.md) for the package layout, auth-flow detail, testing recipes and the architectural invariants. CI runs
`golangci-lint`, `go vet`, race tests, `govulncheck`, a Trivy filesystem scan and the image
notices check; all must pass before a `v*` tag triggers a signed multi-registry release.
