# registry-token-service

A minimal, security-critical token service that implements the
[CNCF Distribution registry token authentication specification](https://distribution.github.io/distribution/spec/auth/token/).
It sits in front of a Distribution (`registry:3`) instance and answers the token
requests Docker clients make during `docker push` / `docker pull`, delegating
**authentication** to an OAuth 2.0 identity provider's client-credentials grant
([Keycloak](https://www.keycloak.org/) on the platform) and **authorization** to
[OpenFGA](https://openfga.dev/) through its [AuthZEN 1.0](https://openid.net/specs/authorization-api-1_0.html) API,
then issuing short-lived RS256 JWTs the registry validates directly.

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
      1. Validate client_id:client_secret at the identity provider's token endpoint (client_credentials)
      2. Check each requested action in OpenFGA (AuthZEN: resource registry:<repo or org>, action pusher/puller/admin)
      3. Sign an RS256 JWT whose access list = requested ∩ granted
  → Docker:   retry push with the Bearer JWT
  → Registry: verify JWT signature against the configured public key, allow/deny
```

The service is **stateless**: no sessions, no token cache, no refresh. Clients
transparently re-request tokens on expiry.

## Quick start

The service needs a ≥ 4096-bit RSA signing key, a reachable identity provider token endpoint and an OpenFGA store.

```bash
# 1. Generate a signing key (the registry gets the matching public key).
openssl genrsa -out signing.key 4096
openssl rsa -in signing.key -pubout -out signing.pub.pem

# 2. Run the image (see .env.example for every variable).
docker run --rm -p 8080:8080 \
  -e TOKEN_ISSUER=https://token.example.com \
  -e TOKEN_SERVICE=registry.example.com \
  -e IDP_TOKEN_URL=http://keycloak:8080/realms/example/protocol/openid-connect/token \
  -e OPENFGA_URL=http://openfga:8080/stores/<store-id> \
  -e OPENFGA_KEY="$OPENFGA_KEY" \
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
| `IDP_TOKEN_URL` | **yes** | — | Identity provider OAuth2 token endpoint (Keycloak `.../realms/<realm>/protocol/openid-connect/token`); `http` or `https` with a host |
| `OPENFGA_URL` | **yes** | — | OpenFGA store base URL (`.../stores/<id>`); `http` or `https` with a host |
| `OPENFGA_KEY` | **yes** | — | OpenFGA pre-shared key (Bearer token; never logged) |
| `AUTHZ_MODE` | no | — | Only `openfga` is accepted (OpenFGA is the only backend); any other value is refused at start-up |
| `METRICS_ADDR` | no | `:9102` | Metrics listener (`/metrics`: `token_service_authz_checks_total{result=allow\|deny\|error}`); keep it off the public Ingress |
| `LOG_LEVEL` | no | `info` | `debug \| info \| warn \| error` |

A rejected URL is reported by its variable name only, never its value: a configured URL can carry a credential, and the message reaches the container log.

## Endpoints

| Endpoint | Description |
| --- | --- |
| `GET /token` | Token endpoint — HTTP Basic auth + `service`/`scope` query params |
| `GET /healthz` | Liveness/readiness probe (`200 {"status":"ok"}`) |

The binary also supports `-healthcheck`, which dials `/healthz` and exits `0`/`1`
(used by the container `HEALTHCHECK` on Docker/Compose; Kubernetes uses its own probes).

## Authorization model (OpenFGA)

Each registry action is checked as an AuthZEN evaluation of the OpenFGA model (type `registry`, subject type `user`):

| Action | OpenFGA relation | Grants |
| --- | --- | --- |
| pull | `puller` | pull |
| push | `pusher` | push |
| delete | `admin` | delete |
| catalog | `lister` (on the object `catalog`) | listing |

Subjects are the identity provider's `client_id`s. `pusher` and `puller` are checked independently
(a push token requires a `pusher` grant; it does not imply pull).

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
