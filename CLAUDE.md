# CLAUDE.md — registry-token-service

## Identity

This is a security-critical service. It is the authentication and authorization gateway
for all container image pushes and pulls. Mistakes here either lock out CI or grant
unauthorized registry access.

## Architectural invariants (do not violate)

1. **OpenFGA is the source of truth for permissions.** Never skip the OpenFGA check, add
   shortcut allowlists, or hard-code client IDs that bypass the check. If OpenFGA is
   unreachable or answers with an error, return 503 — do not fail open. Repository
   authorization is two-tier (`checkRepoOrOrgPermission`): the specific `org/repo` object
   is checked first, then the `org` object as a fallback. Both are real OpenFGA checks —
   the org fallback is a broad grant, not a bypass; keep it that way.

2. **The identity provider validates credentials — the token service does not.** Never
   implement client secret verification locally. Always delegate to the identity
   provider's token endpoint (`IDP_TOKEN_URL`, Keycloak). If it is unreachable, return
   503 — do not fail open.

3. **Token TTL is non-negotiable.** Respect `TOKEN_TTL`; do not issue tokens
   with longer lifetimes to "help" long-running clients. Docker clients re-fetch
   tokens when they expire.

4. **Only RS256.** The Distribution registry validates JWTs using the RSA public key
   in `rootcertbundle`. Do not switch to HMAC or ECDSA without updating the registry
   config and re-deploying.

5. **The `access` list is a filter, not a passthrough.** Parse the requested scope,
   then intersect with the actions OpenFGA grants. A client requesting `push` that only has
   `pull` in OpenFGA receives `["pull"]` in the token — it does not get an error and it
   does not get `push`.

## Auth flow

The service implements the [Distribution registry token auth specification](https://distribution.github.io/distribution/spec/auth/token/).
The registry answers an unauthenticated push or pull with `401 WWW-Authenticate: Bearer realm=".../token", service=...`.

```text
Docker: GET /token?service=...&scope=repository:myorg/image:push   (Authorization: Basic client_id:client_secret)
Token service:
  1. validate client_id:client_secret at the identity provider's token endpoint (client_credentials grant)
  2. ask OpenFGA, through AuthZEN, for each requested action (resource type registry, repo name, action)
  3. sign an RS256 JWT with the allowed access list (iss, sub, aud, access)
Docker: retry with the Bearer JWT; the registry verifies the signature with the public key and allows or denies.
```

Endpoints: `GET /token` (HTTP Basic, `scope` query parameter) and `GET /healthz` (liveness/readiness).

## Permission model (OpenFGA)

Permissions are checked in OpenFGA through the AuthZEN evaluation API (the identity contract's client,
`github.com/meddleware-hq/identity-contract/authzen`). The resource type is `registry`; the actions are `pusher` (may push),
`puller` (may pull), `admin` (may delete) and `lister` (catalog listing, on the fixed `catalog` object). `pusher` and `puller` are
checked independently (a push grant does not imply pull). The subject is a `user` whose id is the client's `client_id`. The model is
`k8s/base/auth/openfga/model.json` in the deployment repository. Inside the code the actions keep their relation names (`pushers`,
`pullers`, `admins`, `listers`); `internal/authz` maps them, and an unknown one is an error, never a denial.

Two-tier object check (`checkRepoOrOrgPermission` in `cmd/server/main.go`): for a `repository:<name>:<action>` scope the service
checks the specific repo object first (e.g. `meddleware-org/static-server`), then the org object, the segment before the first `/`
(e.g. `meddleware-org`). An org-level grant covers every current and future repo in the org (dynamic mirroring); a repo-level grant
scopes an identity to one repo.

A client with no permission for a repo receives a token with an empty `access` list for that repo (not an error). The AuthZEN
client caches a decision briefly (allow 30 s, deny 5 s), so a revoked grant can outlive its removal by up to 30 s.

## Layout, configuration and commands

```text
cmd/server/main.go          HTTP server, routing, token handler logic
internal/config/config.go   environment configuration + RSA key loading (key must be at least 4096-bit)
internal/idp/client.go      client_credentials validation at the identity provider's token endpoint
internal/authz/authz.go     the Checker interface, PDP (OpenFGA through AuthZEN) and the decision metrics
internal/token/issuer.go    RS256 JWT signing
internal/token/scope.go     parse/filter Distribution scope strings (all repeated `scope` parameters, bounded as a whole)
scripts/                    third-party-licenses.sh (image notices), check-image-notices.sh (CI)
```

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PORT` | no | `8080` | HTTP listen port |
| `TOKEN_ISSUER` | yes | none | `iss` claim (e.g. `https://token.meddleware.co.uk`) |
| `TOKEN_SERVICE` | yes | none | `aud` claim + registry service name |
| `TOKEN_TTL` | no | `300` | Token lifetime in seconds (bounded; out-of-range values are refused at startup) |
| `RSA_PRIVATE_KEY_PATH` | no | `/etc/token-service/signing.key` | PEM RSA private key |
| `IDP_TOKEN_URL` | yes | none | Identity provider token endpoint for the client-credentials check: Keycloak's `/realms/<realm>/protocol/openid-connect/token` (`http` or `https` with a host; a rejected value is never echoed, only its variable name) |
| `OPENFGA_URL` | yes | none | OpenFGA store base URL, `http://openfga.auth.svc.cluster.local:8080/stores/<id>` (`http` or `https` with a host) |
| `OPENFGA_KEY` | yes | none | OpenFGA pre-shared key, sent as a Bearer token; a secret, never logged or put in an error |
| `AUTHZ_MODE` | no | `openfga` | Kept so existing manifests that set it still start: unset or `openfga` only (OpenFGA is the one backend); any other value is refused at startup |
| `METRICS_ADDR` | no | `:9102` | Listen address of the metrics endpoint (`GET /metrics`: `token_service_authz_checks_total{result=allow\|deny\|error}`). A separate listener: the Ingress routes every path of the token host to the main port, so metrics never live there. |
| `LOG_LEVEL` | no | `info` | `debug\|info\|warn\|error` |

```bash
go build -o token-service ./cmd/server
docker build --build-arg VERSION=v0.1.0 -t quay.io/meddleware/registry-token-service:v0.1.0 .
# test keys and a token request (needs the identity provider and OpenFGA up)
openssl genrsa -out signing.key 4096 && openssl rsa -in signing.key -pubout -out signing.pub.pem
curl -su registry-ci-push:$SECRET \
  "http://localhost:8080/token?service=registry.meddleware.co.uk&scope=repository:meddleware-org/static-server:push"
```

Also in the repository: `.golangci.yml` (the default linters plus revive's `exported`, `package-comments` and `comment-spacings`) and `CONTRIBUTING.md` (how to build, test and propose a change).

## Code style

- Match the sibling `registry-auth-proxy`: no global state, structured
  logging via `log/slog`, graceful shutdown, `envOr` for optional config.
- Error paths return immediately; do not swallow errors silently.
- Keep `cmd/server/main.go` thin — routing and handler wiring only. Business logic
  belongs in `internal/`.

## Authorization backend

`internal/authz` holds the `Checker` interface and its one implementation, `PDP`: OpenFGA through the identity contract's AuthZEN
client (2 s timeout, fail closed). Tests use in-process doubles of `Checker` and a fake AuthZEN server. OpenFGA became the one backend in
the identity migration (ADR-0016 stage 3, after a week of shadow checks with no difference); the earlier backend and the shadow mode
were removed (D216, FU-0381). The org-then-repository fallback stays in `checkRepoOrOrgPermission`.

## Documentation rules (workspace documentation standard, D144)

Every file has a header and every identifier a doc comment that starts with its name (the `revive` rules in `.golangci.yml` enforce the exported ones in CI); line comments say why. `node scripts/check-docs.mjs --report registry-token-service` (in the workspace repository) is the gate. See [CONTRIBUTING.md](CONTRIBUTING.md).

## What not to do

- Do not add an in-memory client credential cache. The identity provider already handles this efficiently.
- Do not add token refresh logic. Clients re-request tokens; the service is stateless.
- Do not add endpoints beyond `/token` and `/healthz`. JWKS, discovery, and consent
  flows belong in the identity provider, not here.
- Do not parse or validate the JWT after signing. Sign and return; the registry validates.
