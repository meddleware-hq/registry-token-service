# Security Audit — `registry-token-service`

**Classification:** Internal security review
**Project:** `repos/registry-token-service` — CNCF Distribution token service for `registry.meddleware.co.uk` (Go)
**Project type:** Go service + container image + token issuer (authorization decision point)
**Template:** AUDIT_TEMPLATE.md (2026-11-01) + AUDIT_TEMPLATE_GO.md (2026-10-08) + AUDIT_TEMPLATE_IMG.md (2026-10-08) + AUDIT_TEMPLATE_AUTH.md (2026-10-08)
  - **Added 2026-11-26 (Part B documentation pass):** AUDIT_TEMPLATE_DOCS.md (2026-11-20); AUDIT_TEMPLATE_RFC.md (2026-11-19), ●: HTTP, Basic authentication, JWT and JWK thumbprints, OAuth 2.0 client credentials, the Distribution token format;
    AUDIT_TEMPLATE_IOP.md (2026-11-19), ●: the token API, the build and release dependencies; AUDIT_TEMPLATE_PRIV.md (2026-11-20), ●: the issuance log line, no stored data; AUDIT_TEMPLATE_CONF.md (2026-11-26), ●: eight environment
    variables and one key file.
**Go:** `go 1.26.6`, `toolchain go1.26.9` in `go.mod`; CI uses `go-version-file: go.mod`; builder `golang:1.26.9-bookworm` (digest-pinned, checked against the `go.mod` toolchain in the Dockerfile)
**Modules:** `golang-jwt/jwt/v5` v5.3.1 (RS256 signing), `google/uuid` v1.6.0 (`jti`); everything else is stdlib
**Entry points:** `cmd/server` (listens on `:8080`: `GET /token`, `GET /healthz`; `-healthcheck` flag for the container `HEALTHCHECK`)
**Upstreams:** Hydra public token endpoint `http://hydra.auth.svc.cluster.local:4444/oauth2/token` (the client's own Basic credentials, 10 s); Keto read API `http://keto.auth.svc.cluster.local:4466` (no credential, 5 s). Both in-cluster.
**Images:** `quay.io/meddleware/registry-token-service:0.1.7@sha256:28e733830019a40606ca2e9248deb8d4f967ed9015e6bcf08d9236097e668124` (cosign keyless signature verified 2026-10-18 against the workflow-anchored identity, `verify-digests.sh` 16/16; superseded 0.1.6 was `sha256:1f3d27f4…f033`; also `docker.io/meddleware/registry-token-service`, same digest; best-effort mirror on the self-hosted registry)
**Base images:** build `golang:1.26.9-bookworm@sha256:d9c68c2c…641453c`; runtime `scratch` (binary + CA bundle)
**Runtime user:** `65534:65534`   **Runtime FS:** read-only root; the only mount is the signing-key Secret (read-only, mode 0440)
**Deployed by:** `k8s/base/registry/token-service` through `k8s/clusters/meddleware-org/registry` (digest stamped from `config/images.yaml`)
**Build args:** `VERSION`, `TARGETOS`, `TARGETARCH`, and OCI label strings (`VENDOR`, `DESCRIPTION`, `SOURCE_URL`, `DOCUMENTATION_URL`, `IMAGE_URL`) — none secret
**Auth role(s):** token issuer (Distribution registry bearer tokens) and authorization decision point (asks Keto, never decides itself)
**Identity provider:** Ory Hydra (client-credentials grant at the public token endpoint, used only to validate the client's credentials) and Ory Keto (read API `GET /relation-tuples/check`, namespace `Registry`)
**Token formats:** JWT, RS256, `typ` JWT, `kid` = RFC 7638 thumbprint of the signing key, `aud` a plain JSON string
**Signing / client credentials:** `signing.key` (RSA ≥ 4096-bit, Secret `token-service-keys`, mounted file, no rotation cadence fixed — F14); the service holds no client secret of its own, it forwards the caller's Basic credentials to Hydra
**Authorization model:** Keto namespace `Registry`; relations `pullers`, `pushers`, `admins` (repository, then organisation fallback) and `listers` (object `catalog`)
**Deployment status:** *(Latest, 2026-11-06 follow-up wave: `0.1.10` is released (CI green, signed) and deployed; pinned `sha256:f71650f6…199a` by consensus, the running pods' image digest equals it. The builder image digest refreshed; no code change.)* image `quay.io/meddleware/registry-token-service` 0.1.7 (`sha256:28e73383…8124`; release tag `v0.1.7` = `d54598d`; released and deployed 2026-10-18, cosign signature verified against the workflow-anchored identity, `bootstrap/images/verify-digests.sh` 16/16; the rollout succeeded; 0.1.6 was cosign-verified and deployed 2026-10-09) running in namespace `registry` (`k8s/base/registry/token-service`); public through `token.meddleware.co.uk` (Cloudflare rate-limit rule plus nginx 2 r/s per IP)
**Review date:** 2026-09-18 (first pass) · re-verified 2026-10-03 · re-verified 2026-10-09 · fix wave 2026-10-18 · image build 2026-10-20 (0.1.8) · delta review 2026-11-05 (no finding changed) · 2026-11-07 (local re-check)
**Reviewer:** Internal review
**Severity ceiling:** High — it gates registry push and pull, so a scope escalation or fail-open defect would allow unauthorised image pushes. No Critical or High defect found; realised ceiling Medium (F1, resolved).
**Status:** re-verified 2026-10-18 (fixes in 0.1.7, released and deployed 2026-10-18; signature verified, rollout succeeded)

---

## Executive summary

The service authenticates a client with Hydra (client credentials), asks Keto for each requested
action (repository object first, then its organisation), and signs an RS256 token whose `access`
claim is the intersection of what was requested and what was granted. Every anchor failure answers
503; nothing fails open. It never parses tokens, so algorithm confusion is impossible on this side.

All first-pass findings are resolved, adjudicated or accepted. The 2026-10-03 pass found, and fixed in
0.1.3:

- **F7 (Low)** — `TOKEN_TTL` had no bounds: zero or a negative value minted already-expired tokens and
  a long one issued push credentials that outlived a revoked grant. It must now be 60–3600 seconds
  or the service refuses to start.
- **F8 (Low)** — the trust-boundary packages had no tests (Hydra and Keto clients at 0%, issuer and
  configuration partial), so the fail-closed mapping and the token format were asserted only in
  prose. They are now tested (each above 90%), including the RFC 7638 `kid` against the RFC's own
  example.

The 2026-10-09 re-verification added the AUTH lens (this audit predates it) and the IMG/GO rows, and
recorded the 0.1.5 and 0.1.6 hardening as findings, all RESOLVED: scope bounds and the Distribution
name grammar before Keto (F10), `Cache-Control: no-store` on every token answer (F11), an audit line
of requested versus granted scope (F12), end-to-end handler tests against fake Hydra and Keto (F13),
the key-rotation runbook (F14) and a release that runs full CI and scans the image before signing
(F15). The lens review also found items still open, none above Low and none a fail-open path:

- **F16 (Low)** — only the first `scope` query parameter was read, although the Distribution spec lets
  a client repeat it; extra scopes were dropped (the service under-granted). RESOLVED in 0.1.7.
- **F17 (Low)** — `SECURITY.md` and a runbook described SPIFFE mutual authentication on the Hydra/Keto
  hop, which the platform does not run. RESOLVED in 0.1.7 (documents corrected to decision D18).
- **F18 (Low)** — the MIT and BSD licence notices of the two bundled modules were not shipped in the
  image. RESOLVED in 0.1.7.
- **F22 (Low)** — the published `cosign verify` command accepted any workflow in the repository rather
  than the release workflow. RESOLVED in 0.1.7 (README); the workspace's `verify-digests.sh` default was
  anchored to the release workflow on 2026-10-18, so nothing remains.
- **F19, F20 (Info, ACCEPTED-RISK)** — bounded Hydra/Keto error bodies reach the error log; each
  validation mints and discards a Hydra token. **F21 (Info)** — `.git` was not in `.dockerignore`;
  RESOLVED in 0.1.7.

The 2026-10-18 fix wave (0.1.7, released and deployed 2026-10-18) closed F16, F17, F18, F21 and F22.

The 2026-10-22 toolchain bump (0.1.9, `v0.1.9` = `c23dfde`) found **F24 (Low, RESOLVED)**: Trivy flags the Go 1.26.9 standard library (CVE-2026-111943, fixed in 1.26.10) in the published binary although govulncheck finds it unreachable; resolved by moving to Go 1.26.10.

The 2026-10-20 image-build change (0.1.8) moved the release off QEMU (the builder cross-compiles on the build host) and found **F23 (Low, RESOLVED)**: the published `linux/arm64` image carried the amd64 binary (a `TARGETARCH=amd64` default overrode the platform value); the cluster is amd64, so nothing deployed was affected. Totals: 23 findings — 17 RESOLVED (F1, F3, F4, F7, F8, F10–F18, F21–F23), 2 ADJUDICATED (F2, F9), 3 ACCEPTED-RISK (F5, F19, F20), 0 DEFERRED, 1 Positive (F6).

The signing-key rotation has a written procedure but has not been rehearsed; that stays a
pre-mainnet maintainer item (Section D).

## Threat model / trust boundaries

| Actor | Holds / proves | Can do | Bounded by |
| --- | --- | --- | --- |
| Anonymous | nothing | reach `/token` | Basic auth required before any anchor call |
| Credential holder | Hydra client credentials | request any scope | Keto grants per action; `FilterActions`; `service` must match |
| On-path attacker (Hydra/Keto) | cluster network | delay, error | 503 on any failure; scoped NetworkPolicy; single node (WireGuard between nodes) |
| Registry | the token | enforce `iss`/`aud`/`exp`/`kid`/RS256 | short TTL (F7) |
| Key thief | the RSA key | forge tokens | operator custody: Secret 0440, UID 65534, ≥4096-bit check; rotation runbook (F14) |
| Identity provider (Hydra) | the client's secret check | accept or refuse a credential | 503 when unreachable or unexpected; the service never stores or compares a secret |
| Authorization service (Keto) | the grants | allow or deny each action | deny by default; 503 on anything but an explicit answer; tuples are written only by the setup Job inside the `auth` namespace |
| Relying verifier (the registry) | the public key in `rootcertbundle` | accept any token the key signs | pinned RS256, `iss`, `aud`, `kid`, `exp` on its side; token TTL 300 s |
| Registry client with a valid credential | a Hydra client secret | request tokens for any scope | granted ∩ requested (F10 bounds the request), audit line (F12) |

### Identity & credential matrix

| Authority / credential | Holder | What it confers | Misuse / compromise impact | Rotation / revocation plan |
| --- | --- | --- | --- | --- |
| Token-signing private key | Secret `token-service-keys` (mounted file, 0440, UID 65534) | mints tokens the registry accepts | forged push/pull tokens for any repository until the registry stops trusting the key | rotation with overlap, and the compromise procedure, in `docs/runbooks/key-rotation.md` (F14); not yet rehearsed |
| Hydra client secrets (`registry-ci-push`, `registry-node-pull`, `registry-browser`) | CI secrets, node, `registry-auth-proxy`'s mounted file; never this service | obtain tokens as that client within its Keto grants | impersonating the client | rotated in Hydra and the holder together (`hydra-client-setup` Job re-run); maintainer item (OPERATOR_TASKS.md) |
| Issued access token (bearer) | the Docker client, in transit | the granted scopes for 300 s | replay within the TTL | short TTL (60–3600 s enforced); single audience; `no-store` (F11); never logged |
| Keto tuples | the `auth` setup Job and an operator with Keto write access (port 4467, reachable only inside `auth`) | who may push, pull, list | privilege escalation by a written tuple | inventory in B.AUTH-2; the write port is not reachable from `registry` or `apps` |
| Hydra and Keto admin APIs | platform | create clients, write tuples | full takeover | not exposed beyond the platform (PLATFORM lens) |

## Severity scale

Critical / High / Medium / Low / Info / Positive.

## Scope

- **In scope (0.1.7):** `cmd/server/**`, `internal/{config,hydra,keto,token}/**`, tests, `Dockerfile`, `scripts/*`,
  workflows (`go-ci.yml`, `docker-publish.yml`, `dependabot.yml`), `SECURITY.md`, `docs/runbooks/*`,
  `k8s/base/registry/token-service/*`, `k8s/base/registry/networkpolicy.yaml`, and read-only
  `k8s/base/auth/{networkpolicy,jobs/*}` for the Hydra client and Keto tuple inventory.
- **Out of scope:** Hydra, Keto and the registry themselves; key custody; the registry credential
  inventory (maintainer item, `OPERATOR_TASKS.md` "Image registry credentials", before mainnet).
- **Environment (2026-10-18, 0.1.7 working tree):** `go vet ./...` clean; `gofmt -l` empty;
  `go test -race -cover ./...` green with `GOTOOLCHAIN=go1.26.9`, 33 test functions (57 runs with
  subtests): config 93.0%, hydra 92.6%, keto 88.9%, token 88.7%, `cmd/server` 57.9% (the handler is
  covered; `main`, `healthCheck` and `logRequest` are not). golangci-lint v2.13.0 reports 0 issues and
  govulncheck v1.8.0 reports no vulnerabilities (both run under Go 1.26.9). A rootless podman build of
  the Dockerfile succeeded and `CONTAINER_CLI=podman scripts/check-image-notices.sh` passed. Go CI and
  Publish (Docker) for `v0.1.6` both succeeded 2026-10-09. Live check (2026-10-09, repeated on 0.1.7 on 2026-10-18): `GET
  https://token.meddleware.co.uk/token` without credentials answers 401 with `Cache-Control: no-store` and `WWW-Authenticate: Basic realm="registry token service"`.

## Findings

### F1 — `service` not validated

**Severity:** Medium   **Disposition:** RESOLVED — a `service` other than `TOKEN_SERVICE` is refused
with 400 before any anchor call.
**Remediation / evidence:** `handleToken` (`cmd/server/main.go`); pinned by `TestToken_ServiceMustNameThisService`
and `TestHandleToken_ServiceMismatch` (neither reaches Hydra or Keto).

### F2 — Empty `access` issued with 200

**Severity:** Low   **Disposition:** ADJUDICATED — required by the Distribution token flow.
**Remediation / evidence:** `TestToken_DenyByDefaultAndEmptyAccessIsStillA200` pins the behaviour.

### F3 — No tests for the security-load-bearing code

**Severity:** Low   **Disposition:** RESOLVED (first pass: scope filter and handler 503 paths;
completed by F8 and F13).

### F4 — Plaintext to Hydra and Keto

**Severity:** Low   **Disposition:** RESOLVED (documented and layered) — in-cluster `http`,
fail-fast URL validation, NetworkPolicy admitting only these pods to Hydra and Keto, single-node
traffic; WireGuard encrypts between nodes (D18 corrected the earlier mutual-auth claim).
**Remediation / evidence (2026-10-09):** the policy is `k8s/base/auth/networkpolicy.yaml`: the `auth`
namespace is default-deny and admits the `registry` namespace only for the pod `app: token-service`
on ports 4444 (Hydra public) and 4466 (Keto read). Cilium WireGuard has been live since 2026-10-01
but the cluster has one node, so same-node pod traffic is not encrypted by it; there is no mutual
authentication (decision D18: Cilium deprecated SPIRE mutual auth). The residual risk is a hostile
pod on the node, bounded by the NetworkPolicy. `SECURITY.md` carried the SPIFFE mutual-authentication
claim until 0.1.7 — corrected under F17.

### F5 — No `nbf`, no skew leeway

**Severity:** Info   **Disposition:** ACCEPTED-RISK — the registry applies its own leeway.
**Remediation / evidence:** unchanged; tokens carry `iat` and `exp` (`TestSignClaims` asserts the span).

### F6 — Verified-clean properties

**Severity:** Positive — stdlib Basic auth; `sub` from the authenticated client; JSON-encoded output;
errors never echo the secret. Re-checked 2026-10-09 against 0.1.6: the secret reaches only the Hydra
request; the client id is the only credential-derived value logged.

### F7 — `TOKEN_TTL` unbounded

**Severity:** Low   **Disposition:** RESOLVED (0.1.3)
**Where:** `internal/config/config.go`
**Issue / impact:** any integer was accepted. Zero or negative minted expired tokens (registry
outage); a large value (a typo such as `86400`) issued push tokens valid long after a Keto grant was
removed.
**Remediation / evidence:** 60–3600 seconds or startup fails; the deployment uses 300. Test
`TestLoadRefusesBadSettings`. Fixed in 0.1.3 (commit 68cbb6b).

### F8 — Trust boundaries untested

**Severity:** Low   **Disposition:** RESOLVED (0.1.3)
**Where:** `internal/hydra`, `internal/keto`, `internal/token/issuer.go`, `internal/config`
**Issue / impact:** the rules that keep the service fail-closed (only an explicit "allowed" or an
issued token counts; anything else is an error → 503) and the token format the registry depends on
had no tests; a refactor could have inverted a branch unnoticed.
**Remediation / evidence:** `client_test.go` (Hydra and Keto status and body mapping, credentials
and query values intact, unreachable anchor), `issuer_test.go` (verifies with `jwt.Parse` pinned to
RS256 with `aud` and `iss`; `kid` equals the thumbprint; RFC 7638 §3.1 example vector; string `aud`;
TTL span; access claim), `config_test.go` (PKCS1 and PKCS8, 2048-bit refused, unsupported PEM,
missing file, URL and TTL validation). Commit 68cbb6b (0.1.3). The handler, which this finding left
at 27.2%, is covered by F13.

### F9 — Repository and organisation objects share one Keto namespace

**Severity:** Info   **Disposition:** ADJUDICATED
**Where:** `checkRepoOrOrgPermission`
**Issue / impact:** an organisation's object is its bare name, which is also the object of a
single-segment repository of the same name, so a grant on repository `foo` also grants `foo/*`.
Grants are written only by the maintainer, and every repository here is `org/name`.
**Remediation / evidence:** documented; a distinct object prefix for organisations would need a
migration of the live tuples (Implementation suggestions). Behaviour pinned by
`TestToken_OrgGrantAppliesToItsRepositoriesAndCatalogNeedsListers`. Unchanged 2026-10-09.

### F10 — Token request unbounded and repository names unvalidated

**Severity:** Low   **Disposition:** RESOLVED (0.1.5)
**Where:** `cmd/server/main.go` `handleToken`, `internal/token/scope.go`
**Issue:** the `scope` value had no size or entry limit and a repository name was passed to Keto as the
object verbatim. Each requested action costs up to two sequential Keto checks, so any credential
holder could multiply its work at the authorization service, and a crafted name could address an
object that is not a repository (for example `catalog` with another relation or an organisation
object).
**Impact:** authorization-service load amplification by an authenticated client; Keto objects that
are not repository names. No scope escalation (Keto still decides).
**Remediation / evidence:** at most 16 scope entries and 4096 scope bytes, else 400
(`token.MaxScopeItems`, `token.MaxScopeBytes`); a repository name must match the Distribution name
grammar and 255 bytes (`token.ValidRepositoryName`) or it is never offered to Keto and grants
nothing. Tests `TestToken_RequestsAreBounded` (exactly 16 entries passes, 17 fails, an oversize
scope fails), `TestToken_MalformedRepositoryNamesNeverReachKeto`, `TestValidRepositoryName`. Commit
4a20b33 (0.1.5).

### F11 — Token answers were cacheable

**Severity:** Low   **Disposition:** RESOLVED (0.1.5)
**Where:** `handleToken`
**Issue:** RFC 6749 §5.1 requires `Cache-Control: no-store` and `Pragma: no-cache` on a token
response; the handler set neither.
**Impact:** a shared cache or proxy on the path could store a bearer token.
**Remediation / evidence:** both headers are set at the top of the handler, so every answer to a token
request carries them, errors included. Verified live 2026-10-09: the 401 from
`https://token.meddleware.co.uk/token` returns `cache-control: no-store` and `pragma: no-cache`.
Asserted in `cmd/server/token_flow_test.go`. Commit 4a20b33.

### F12 — No audit trail of what was granted

**Severity:** Low   **Disposition:** RESOLVED (0.1.5)
**Where:** `handleToken`
**Issue:** the success path logged nothing, so a misused credential could not be reconstructed.
**Impact:** no way to answer "which scopes did client X receive, and when" (needed by the compromise
procedure in F14).
**Remediation / evidence:** one `token issued` line per success with `client_id`, `requested` and
`granted` lists (`type:name:actions`), never a credential or token. Bounded by F10.
`TestToken_AuditLineNamesWhatWasGrantedAndNeverTheSecret`. Commit 4a20b33. Refusals are logged at
warn (`invalid client credentials`, `service mismatch`) or error (anchor failure) with the client id.

### F13 — Handler flow untested end to end

**Severity:** Low   **Disposition:** RESOLVED (0.1.5)
**Where:** `cmd/server/main.go`
**Issue:** after F8 the handler was the one trust-boundary component with 27.2% coverage; the
composition of Hydra, Keto, intersection and signing was asserted only in prose.
**Impact:** a refactor could invert a branch of the full flow without a failing test.
**Remediation / evidence:** `cmd/server/token_flow_test.go` (13 tests) runs the real handler against
fake Hydra and Keto servers: no credentials or invalid ones never reach an anchor, granted =
requested ∩ Keto, deny by default with an empty 200, organisation fallback and catalog needing
`listers`, unknown types and actions grant nothing, every anchor failure and an unreachable anchor
are 503, the audit line, the `service` check. Handler package coverage is now 48.3%; the untested
remainder is `main`, `healthCheck` and `logRequest`. Commit 4a20b33.

### F14 — No signing-key rotation or compromise procedure

**Severity:** Low   **Disposition:** RESOLVED (documented, commit 7bb4c8c, released with 0.1.6) —
rehearsal is a maintainer item before mainnet (Section D)
**Where:** `docs/runbooks/key-rotation.md`, `SECURITY.md`
**Issue:** the audit recorded "rotate on suspicion" with no steps; a one-step replacement of the key
and restart leaves a window in which every token is refused, and there was no compromise procedure.
**Impact:** an operator under pressure could lock out all pushes and pulls, or leave a stolen key
trusted.
**Remediation / evidence:** commit 7bb4c8c adds the runbook: a planned rotation with overlap (new
public key added to the registry's `rootcertbundle` first, key Secret replaced, wait one
`TOKEN_TTL`, then the old key removed) and a compromise procedure (trust only the new key at once,
review the `token issued` lines from F12). `SECURITY.md` links it. Not yet rehearsed against the live
registry, and the registry reads one `rootcertbundle` file, so the overlap relies on that file
holding both keys; a rehearsal confirms it. No automated rotation test exists because the
verifier is the registry, outside this repository.

### F15 — Release did not run CI and did not scan the image before signing

**Severity:** Low   **Disposition:** RESOLVED (0.1.6)
**Where:** `.github/workflows/docker-publish.yml`
**Issue:** the release's `verify` job ran only `go vet` and `go test -race`, so a `v*` tag skipped
the branch lint, govulncheck and filesystem scan, and the pushed image was not scanned before it
was signed.
**Impact:** a tag could ship what CI would have refused (IMG-M8, base §B.2 *Release gate equals CI*).
**Remediation / evidence:** the release calls `go-ci.yml` (lint, vet, race tests, govulncheck,
filesystem scan) as a reusable workflow (`verify`, a `needs` of both publish jobs, via
`workflow_call`), and the
`publish-public` job runs a Trivy scan of the pushed digest (fixable CRITICAL/HIGH fail) before
`cosign sign`. Commit a61d989 (0.1.6); the `v0.1.6` Publish run succeeded 2026-10-09. The Go builder
digest is pinned to the `go.mod` toolchain and checked in the Dockerfile (0.1.4, commit ee26f59:
govulncheck found eleven standard-library advisories in 1.26.7).

### F16 — Only the first `scope` parameter is read

**Severity:** Low   **Disposition:** RESOLVED (0.1.7)
**Where:** `cmd/server/main.go` `handleToken` (was `r.URL.Query().Get("scope")`), `internal/token/scope.go`
**Issue:** the Distribution token specification says `scope` is repeated once per entry of the
registry's challenge. `Get` returns the first value only, so later scopes are dropped silently. No
test sends repeated parameters (the helper builds one `scope` value).
**Impact:** a client that requests several scopes in separate parameters (for example a push with a
cross-repository mount: `repository:a:push,pull` and `repository:b:pull`) is granted only the first
entry and fails on the second. It fails closed — the service under-grants, never over-grants — and
the current clients (CI push, node pull, the browser proxy) work because they request one scope at a
time.
**Remediation / evidence:** `handleToken` reads `Query()["scope"]` through `token.ParseScopeParams`,
which evaluates every parameter in order (each may itself hold space-separated entries) and applies the
F10 bounds to the request as a whole: 4096 bytes summed over all values (`ErrScopeTooLong`) and 16
entries over all values (`ErrTooManyScopes`), both 400 before any Keto call. The `access` list is still
requested ∩ granted. Tests: `TestParseScopeParams` (order, several entries per parameter, empty and
malformed values, both bounds spanning parameters, 4097 one-byte parameters),
`TestToken_EveryRepeatedScopeParameterIsEvaluated` (cross-repository mount shape),
`TestToken_RepeatedScopeParametersStayAFilterNeverAPassthrough` (push, delete and ungranted repositories
dropped across parameters), `TestToken_ScopeBoundsApplyAcrossRepeatedParameters` (17 parameters, 17
entries over three parameters, 3 x 2064 bytes, Keto never asked; exactly 16 parameters passes).
Released in `v0.1.7` (`d54598d`, 2026-10-18).

### F17 — `SECURITY.md` and a runbook still claim mutual authentication to Hydra and Keto

**Severity:** Low   **Disposition:** RESOLVED (0.1.7) — `SECURITY.md` ("Transport to Hydra and Keto")
and `docs/runbooks/keto-outage.md` corrected to decision D18
**Where:** `SECURITY.md`, `docs/runbooks/keto-outage.md`
**Issue:** `SECURITY.md` says in-cluster traffic has "SPIFFE-based mutual authentication on the
token-service → Hydra/Keto path". The platform runs no mutual authentication
(`k8s/base/kube-system/cilium/values.yaml`, `k8s/base/auth/kustomization.yaml`, decision D18); F4
already records the correction.
**Impact:** a reader of the security policy would overstate the control on the hop that carries client
secrets in clear text inside the cluster. The real controls are the NetworkPolicy (F4) and, between
nodes, WireGuard.
**Remediation / evidence:** `SECURITY.md` now says the hop is plaintext and not mutually authenticated
(SPIRE mutual-auth withdrawn, D18) and lists the real controls: the Cilium-enforced NetworkPolicy,
Hydra client-secret authentication (Keto's read API takes no credential, so there the NetworkPolicy is
the whole control), and single-node traffic with WireGuard between nodes. The Keto outage runbook no
longer names a mutual-auth policy. No other file in the repository mentions SPIFFE, mutual
authentication or a mesh (grep). Released in `v0.1.7` (`d54598d`, 2026-10-18).

### F18 — Licence notices of bundled modules not shipped

**Severity:** Low   **Disposition:** RESOLVED (0.1.7) — the licence texts of `golang-jwt/jwt` (MIT),
`google/uuid` (BSD-3-Clause) and the Go standard library ship in the image, and CI checks them
**Where:** `Dockerfile` runtime stage (`scratch`, binary and CA bundle only)
**Issue:** the compiled binary contains both modules; the image carries neither licence text. The
`.dockerignore` also excludes the project's own `LICENSE`, which the OCI label (`0BSD`) covers. The
SBOM attestation (`anchore/sbom-action` on the pushed image) lists the modules from the Go build
information, so the dependency list itself is present.
**Impact:** redistribution without the MIT and BSD notices; no security effect.
**Remediation / evidence:** `scripts/third-party-licenses.sh` runs in the builder stage: it lists the
non-main modules of `go list -deps ./cmd/server`, collects each module's `LICENSE`/`COPYING`/`NOTICE`
files (the build fails if a module has none) and appends the Go standard library `LICENSE`. The
runtime stage copies the result and the project's own `LICENSE` to
`/usr/share/doc/registry-token-service/{THIRD_PARTY_LICENSES,LICENSE}`; `LICENSE` is no longer in
`.dockerignore`. `scripts/check-image-notices.sh` builds the image, copies the files out of a created
container and asserts both files are non-empty, every module in `go list -m all` and the standard
library are named, the MIT and BSD texts are present and `LICENSE` matches the repository's; it is the
`image` job of `go-ci.yml`, which the release workflow calls (`verify`), so a tag cannot ship without
it. Run locally with rootless podman (`CONTAINER_CLI=podman`) on the 0.1.7 tree: passed. Released in `v0.1.7`
(`d54598d`, 2026-10-18).

### F19 — Hydra and Keto error bodies reach the error log

**Severity:** Info   **Disposition:** ACCEPTED-RISK — bounded (4096 bytes from Hydra, 1024 from
Keto), only on the unexpected-status path, never returned to the client, never containing the
caller's secret (Hydra's error JSON names the error, not the credential); the text is the main
diagnostic for an anchor outage
**Where:** `internal/hydra/client.go`, `internal/keto/client.go` (`returned HTTP %d: %s`)
**Issue:** the AUTH lens asks that logs never contain identity-provider response bodies. These errors
embed the bounded body and `handleToken` logs them at error level.
**Impact:** an operator-readable log line may contain Hydra or Keto error text. The client sees only a
fixed 503 body.
**Remediation / evidence:** unchanged by decision; `TestToken_AuditLineNamesWhatWasGrantedAndNeverTheSecret`
asserts that the caller's secret never appears in the log.

### F20 — Credential validation mints and discards a Hydra token

**Severity:** Info   **Disposition:** ACCEPTED-RISK — inherent to delegating the check to Hydra's
token endpoint (Hydra has no verify-only endpoint for client secrets); load is bounded by the Cloudflare rule (5 requests
per 10 s per IP) and the nginx limit (2 r/s, burst 20) in front of `/token`
**Where:** `hydra.ValidateClientCredentials`
**Issue:** each `/token` request with a plausible credential performs a client-credentials grant, so
Hydra issues and stores an access token that is thrown away.
**Impact:** token-table growth in Hydra proportional to the request rate; bounded by the limits above
and Hydra's token expiry. The service itself stays stateless.
**Remediation / evidence:** noted; no cache is added because CLAUDE.md forbids an in-memory client
credential cache.

### F21 — `.git` is not excluded from the build context

**Severity:** Info   **Disposition:** RESOLVED (0.1.7) — `.git` is in `.dockerignore`. (Before: the data
only entered the discarded build stage, so no layer of the published image held it.)
**Where:** `.dockerignore` (excludes `.env*`, `.github/`, docs and licence files, not `.git`)
**Issue:** the IMG lens asks that VCS data be kept out of the build context.
**Impact:** none on the image; a local build would send `.git` to the daemon.
**Remediation / evidence:** `.dockerignore` now lists `.git`; the 0.1.7 podman build and notices check
succeed with it. Released in `v0.1.7` (`d54598d`, 2026-10-18).

### F22 — Published `cosign verify` command is repository-wide, not workflow-pinned

**Severity:** Low   **Disposition:** RESOLVED (0.1.7: the `README.md` command is workflow-pinned; 2026-10-18: the workspace
`bootstrap/images/verify-digests.sh` default, which had the same breadth, is now anchored to the release workflow too:
`^https://github\.com/meddleware-hq/${name}/\.github/workflows/docker-publish\.yml@refs/tags/v`, 16/16 deployed and contingency images valid).
**Where:** `README.md` "Verifying" section
**Issue:** `--certificate-identity-regexp 'https://github.com/meddleware-hq/registry-token-service/.*'`
is unanchored and accepts a signature from any workflow in the repository, on any ref (IMG-M8).
**Impact:** a verifier trusts more than the release workflow; the cluster-side check
(`verify-digests.sh`, 16/16 valid on 2026-10-09) had the same breadth until 2026-10-18.
**Remediation / evidence:** the README command now uses
`--certificate-identity-regexp '^https://github\.com/meddleware-hq/registry-token-service/\.github/workflows/docker-publish\.yml@refs/tags/v.*$'`,
the shape `platform-probe`'s README uses. The signing job is `publish-public` in `docker-publish.yml`
(the CI workflow it calls does not sign), so the identity is that workflow on a `v*` tag. Released in `v0.1.7`
(`d54598d`, 2026-10-18). The workspace script's default identity became
`^https://github\.com/meddleware-hq/${name}/\.github/workflows/docker-publish\.yml@refs/tags/v` the same day (`STRICT=0 bash bootstrap/images/verify-digests.sh`: all 16 deployed and contingency
images, this one included, verified valid against it); the README command was re-read and is workflow-pinned. Nothing remains.

### F23 — The published `linux/arm64` image carried an x86-64 binary (found 2026-10-20)

**Severity:** Low   **Disposition:** RESOLVED (0.1.8, commit 8c841f1)
**Where:** `Dockerfile` (`ARG TARGETARCH=amd64`, the `go build` line); `.github/workflows/docker-publish.yml` (QEMU)
**Issue:** the builder declared `ARG TARGETOS=linux` and `ARG TARGETARCH=amd64` and compiled with
`GOARCH=${TARGETARCH}`. The default overrode the platform value BuildKit would have supplied, so the arm64 half of the
multi-arch release (built under QEMU) compiled `GOARCH=amd64` too. Found 2026-10-20 while moving the build off QEMU:
the `linux/arm64` image of the published 0.1.7 (`sha256:28e73383…8124`) holds `/token-service` with the same SHA-256 as the
amd64 image (`f41cbae0…`, ELF x86-64).
**Impact:** the `linux/arm64` image would fail with an exec format error on an arm64 node. The cluster is amd64, so
nothing deployed was affected; the signature, SBOM and scan all verified, because none of them runs the binary.
**Remediation / evidence:** 0.1.8: the builder is `FROM --platform=$BUILDPLATFORM` and cross-compiles; `TARGETOS` and
`TARGETARCH` have no default and the `RUN` aborts if either is empty; a build step asserts with `go version -m`
(reads the binary without running it) that its `GOARCH` equals `${TARGETARCH}`, so a mismatched architecture fails the
build on every platform (checked by hard-coding `GOARCH=amd64` and building `linux/arm64`: `is not built for arm64`);
`setup-qemu-action` is removed from the release. Proof (rootless podman, no binfmt handler registered, so emulation was
impossible): the amd64 image built from the 0.1.7 sources with `VERSION=v0.1.7` is byte-identical to the published
amd64 image (every file); the arm64 image holds an ELF aarch64 binary (`3272d30e…`; `go version -m`: `GOARCH=arm64`,
`GOOS=linux`, `CGO_ENABLED=0`, `-trimpath=true`) and the rest of its tree equals the published one.

### F24 — Trivy flags the Go 1.26.9 standard library (CVE-2026-111943) in the published binary, though govulncheck finds it unreachable (found 2026-10-22)

**Severity:** Low   **Disposition:** RESOLVED (0.1.9, commit `c23dfde`, 2026-10-22)
**Where:** `go.mod` (`toolchain`), `Dockerfile` (builder `golang:<patch>-bookworm@sha256:…`), `docker-publish.yml` (image scan before signing).

**Issue:** CVE-2026-111943 / GO-2026-6809 (`crypto/x509` accepted certificate paths through untrusted intermediates) is fixed in Go 1.26.10. The static binary embeds the 1.26.9 standard library, so Trivy's image scan reports a fixable HIGH finding in the published binary, while `govulncheck`
(code-level reachability) finds no path to the vulnerable function in this service.

**Impact:** none for the service's behaviour, but the scan-before-sign gate refuses to sign an image with a fixable HIGH, so the release would have been blocked.

**Remediation / evidence:** 0.1.9 bumps the toolchain to Go 1.26.10 (`go.mod`, the Dockerfile builder digest; the Dockerfile fails if the builder's Go differs from the `go.mod` toolchain). The gate was not weakened and no ignore entry was added. Proof: the `Publish (Docker)` run 39764355765 for `v0.1.9` succeeded, including the scan before signing (read with `gh`, 2026-10-22); `config/images.yaml` pins `0.1.9@sha256:8f09128b…0c47`.
Related: registry-auth-proxy F24 (the same advisory, reachable there), static-server F13.

### Part B documentation pass (2026-11-26)

Scope: every tracked file read against the workspace's `docs/operations/DOCUMENTATION_STANDARD.md` and annotated (Part B Phase 1, the twenty-fourth repository, the fourth and last of the Go services); the DOCS, RFC, IOP, PRIV
and CONF lenses applied for the first time. Before and after editing: `go vet`, `go test -race` (33 tests before, 34 after; 57.9 % `cmd/server`, 94.7 % config, 92.6 % hydra, 88.9 % keto, 88.7 % token) and `golangci-lint`
2.15.0 (0 issues, with the new revive rules). The only code change is F25 and its test; everything else is comments, documents and configuration comments. The image build and the notices check were not re-run (no container
daemon in this sandbox; CI runs them).

#### B.RFC-1 Standards inventory

| Standard | Where | Evidence |
| --- | --- | --- |
| OAuth 2.0 client credentials grant (RFC 6749 §4.4), used only to check the caller's own credentials at Hydra | `internal/hydra` | `TestValidateClientCredentials` |
| HTTP Basic authentication, RFC 7617: the caller's credentials on `GET /token` and the same credentials passed on to Hydra | `main.go`, `hydra/client.go` | `TestToken_NoCredentialsNeverReachesAnAnchor` (401 with a Basic challenge) |
| JSON Web Token, RFC 7519, signed as JWS RS256 (RFC 7515, RFC 7518); the `kid` is the JWK thumbprint of RFC 7638 | `internal/token/issuer.go` | `TestSignClaims`, `verify` in the flow tests |
| Distribution token authentication (the `access` claim, `aud` as a plain string, the `service` and `scope` parameters): a registry convention, not an IETF standard | `issuer.go`, `scope.go` | recorded as non-final (B.RFC-2) |
| HTTP semantics, RFC 9110: `401` with `WWW-Authenticate`, `400`, `503` | `main.go` | the flow tests |

**B.RFC-2 Non-final standards:** the registry token-authentication format is a de facto specification (the one the Distribution registry and the OCI ecosystem implement); it is the reason the service exists, so it is recorded
here rather than avoided. **B.RFC-3 Deviations:** `aud` is serialised as a plain string, not an array, because the registry's parser requires it (RFC 7519 allows both); documented at `registryClaims`.

#### B.IOP Interoperability, portability and exit

- **Portability and exit:** the service holds no person's data and no state; leaving is pointing the registry at any token service that speaks the same format.
- **Open API:** `GET /token` (the Distribution token-authentication request) and `GET /healthz`; no special access for our own clients.
- **Dependencies (exit register):** Ory Hydra and Ory Keto at run time (the identity layer is under migration, ADR-0016), the `golang` builder image, quay.io, Docker Hub,
  the self-hosted registry, GitHub Actions, Sigstore, Trivy; the build and release dependencies are replaceable by a rebuild from source.
- **Incentives:** no telemetry, no ads, no tracking.

#### B.PRIV Privacy honoured

- **Browser storage:** none (a token API; no cookie is set).
- **Logs:** one issuance line per token (client id, the grant, no secret and no token: tested by `TestToken_AuditLineNamesWhatWasGrantedAndNeverTheSecret`), a warning for each refused credential or service mismatch with the
  client id and the requested service, and an error for each Hydra or Keto failure with the repository name. No address, user agent or password is logged. The client id is an operator-created machine identity, not a person.
- **Data held:** none about a person; the signing key is a mounted Secret.

#### B.CONF Configuration and values

- **Configuration surface:** `config.Load` (eight environment variables and the key file; one typed `Config`), documented in the README, `CLAUDE.md` and `.env.example`.
- **Values that can carry a credential:** `HYDRA_TOKEN_URL` and `KETO_READ_URL` (a URL may carry a user name, password, path token or query key); the signing key is a file, never an environment variable.
- **Echo sweep (2026-11-26):** every `fmt.Errorf`, `errors.New` and `slog` call read. The configuration errors for both URLs repeated the value (F25, fixed); the key errors name the path and never the content. The Hydra and
  Keto clients include the answering service's response body (at most 4 KiB and 1 KiB) in the error for an unexpected status; that is an upstream response, not a configured value, and it is logged only at `error`.
- **Validation:** each value is parsed once at start-up and the process exits with a message naming the variable; the lifetime and key size are range-checked.

### F25 — A rejected `HYDRA_TOKEN_URL` or `KETO_READ_URL` was repeated in the start-up error
**Severity:** Low   **Disposition:** RESOLVED (2026-11-26, unreleased)
**Where:** `internal/config/config.go` `validateHTTPURL`.
**Issue:** the errors quoted the whole value (`invalid HYDRA_TOKEN_URL "…"`, `… got scheme "…" in "…"`, `… must include a host: "…"`), and the parse error quoted it again. A value written as `https://user:password@host/?key=…`,
or mistyped as `user:password@host` (which parses with `user` as the scheme), put its credential in the container log.
**Impact:** a credential in a log; small, because the value is operator-typed and the log is the operator's, but the log can be shipped elsewhere.
**Remediation / evidence:** the errors name the variable and what is wrong ("must be an http(s) URL", "must include a host", "not a valid URL") and repeat nothing of the value, not even its scheme.
`TestURLErrorsNeverEchoTheValue` feeds four values carrying a user name, password, path token and query key and asserts none appears.

### F26 — Documentation drift found by the documentation pass
**Severity:** Low   **Disposition:** RESOLVED (2026-11-26, unreleased)
**Where:** `README.md` (the development section sent readers to `AGENTS.md` for the layout, but `AGENTS.md` is a pointer to `CLAUDE.md`; the notices check was missing from the CI list), `CHANGELOG.md` (no `Unreleased`
section), the tests (nine files with no header, about forty undocumented declarations), the workflows, `.dockerignore` and `dependabot.yml` (few or no comments); there was no `CONTRIBUTING.md` and no lint that checks doc comments.
**Remediation / evidence:** the documents and comments are written; `.golangci.yml` turns on revive's `exported`, `package-comments` and `comment-spacings`; `check-docs` for the repository passes.

## Section A — Invariant verification matrix

| # | Invariant | Enforced at | Proven by | Status |
| --- | --- | --- | --- | --- |
| I1 | Keto decides; any failure is 503 | `keto.CheckPermission`; handler | `keto/client_test.go`; `TestToken_EveryAnchorFailureIsA503`; `TestToken_AnUnreachableAnchorIsA503` | HOLDS |
| I2 | Hydra decides; any failure is 503 | `hydra.ValidateClientCredentials`; handler | `hydra/client_test.go`; the same handler tests | HOLDS |
| I3 | RS256 only; key ≥ 4096 bits | issuer; `config.Load` | `issuer_test.go`; `config_test.go` | HOLDS |
| I4 | `access` = requested ∩ granted | `FilterActions`; handler | `scope_test.go`; `TestToken_GrantIsTheIntersectionOfRequestedAndGranted` | HOLDS |
| I5 | Short-lived, stateless tokens | issuer; TTL bounds | `config_test.go` | HOLDS (F7) |
| I6 | `service` must match | handler | `TestToken_ServiceMustNameThisService`; `TestHandleToken_ServiceMismatch` | HOLDS (F1) |
| I7 | Unauthenticated requests never reach an anchor | handler | `TestToken_NoCredentialsNeverReachesAnAnchor` | HOLDS |
| I8 | A request is bounded (16 entries, 4096 bytes, over all `scope` parameters) | `token.ParseScopeParams` | `TestToken_RequestsAreBounded`; `TestToken_ScopeBoundsApplyAcrossRepeatedParameters` | HOLDS (F10, F16) |
| I9 | Only a well-formed repository name becomes a Keto object | `token.ValidRepositoryName` | `TestToken_MalformedRepositoryNamesNeverReachKeto`; `TestValidRepositoryName` | HOLDS (F10) |
| I10 | Every token answer is `no-store` | top of `handleToken` | handler tests; live 401 on 2026-10-09 | HOLDS (F11) |
| I11 | Each grant is logged with requested and granted scope, never a credential | `handleToken` | `TestToken_AuditLineNamesWhatWasGrantedAndNeverTheSecret` | HOLDS (F12) |
| I12 | Every requested scope entry is evaluated, including repeated `scope` parameters; the bounds span all of them | `token.ParseScopeParams` via `handleToken` | `TestParseScopeParams`; `TestToken_EveryRepeatedScopeParameterIsEvaluated`; `TestToken_RepeatedScopeParametersStayAFilterNeverAPassthrough`; `TestToken_ScopeBoundsApplyAcrossRepeatedParameters` | HOLDS (F16) |
| I13 | Signing key rotates with overlap and has a compromise procedure | `docs/runbooks/key-rotation.md` | not rehearsed | HOLDS (code-only) — F14 |

### Lens categories

| Lens | Category | Status |
| --- | --- | --- |
| GO | HTTP server hygiene | HOLDS (code-only) — `ReadTimeout` 10 s (covers headers; no separate `ReadHeaderTimeout`), `WriteTimeout` 15 s, `IdleTimeout` 60 s, `MaxHeaderBytes` at the net/http default (1 MiB, behind nginx and Cloudflare); `GET`-only routes (the mux answers 405 otherwise); no request body is read; a handler panic is recovered per connection by net/http |
| GO | Outbound calls | HOLDS — Hydra `http.Client` 10 s, body ≤ 4096 B; Keto 5 s, body ≤ 1024 B; in-cluster `http`, no TLS settings to weaken (F4); the default redirect policy is left, the hosts are fixed in-cluster services |
| GO | Input & path handling | HOLDS — no file access; scope size, entry count (over all `scope` parameters) and name grammar are bounded (F10, F16) |
| GO | AuthN / AuthZ | HOLDS — see the AUTH rows; no local secret comparison exists (Hydra checks) |
| GO | Secrets | HOLDS — key from a read-only Secret mount; client secrets only in the Hydra request, never logged (`TestToken_AuditLineNamesWhatWasGrantedAndNeverTheSecret`) |
| GO | Client identity / rate limits | at the ingress: Cloudflare rule (5 per 10 s per IP on `/token`) and nginx 2 r/s burst 20 on the last `X-Forwarded-For` hop (`docs/networking/RATE_LIMITS.md`); the service keys nothing on a client address |
| GO | Concurrency | HOLDS — `go test -race` green; no shared mutable state in the handler |
| GO | Graceful shutdown | HOLDS (code-only) — SIGTERM and SIGINT call `Server.Shutdown` with 10 s |
| GO | Health endpoint | HOLDS — `/healthz` returns `{"status":"ok"}`; there is no `/version` |
| GO | Error handling | HOLDS — fixed JSON error bodies; Hydra/Keto bodies reach only the log (F19) |
| GO | CI (B.GO-1) | HOLDS — `go.sum` committed; `go vet`, golangci-lint v2.13.0, `go test -race`, govulncheck v1.8.0 (pinned) and a Trivy filesystem scan in `go-ci.yml`; build uses `-trimpath`, `CGO_ENABLED=0`, version injected with `-X main.version` |
| IMG | Base images | HOLDS — builder digest-pinned and checked against the `go.mod` toolchain; runtime `scratch` |
| IMG | Build context | HOLDS — `.env*` and `.git` excluded (F21) |
| IMG | Reproducible build stage | HOLDS — `go mod download` from `go.mod`/`go.sum`; no installers; only the binary and CA bundle reach the runtime stage |
| IMG | No secrets in layers | HOLDS — build args are OCI label strings |
| IMG | Build host and emulation | HOLDS (0.1.8, F23) — the builder stage is `FROM --platform=$BUILDPLATFORM` and cross-compiles with `GOOS=$TARGETOS GOARCH=$TARGETARCH` (no default for either; the `RUN` aborts if one is empty; a `go version -m` step asserts the binary's `GOARCH` equals the target); `docker-publish.yml` has no `docker/setup-qemu-action` step, so no privileged binfmt step runs in the release; rootless podman build of both platforms with no binfmt handler: the amd64 image equals the published 0.1.7 in every file, the arm64 image holds an ELF aarch64 binary |
| IMG | Runtime user & filesystem | HOLDS — `USER 65534:65534`; pod: `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, capabilities dropped, `RuntimeDefault` seccomp, `automountServiceAccountToken: false` |
| IMG | Runtime configuration | HOLDS — the image sets only `PORT`; the manifest sets `TOKEN_*`, `HYDRA_TOKEN_URL`, `KETO_READ_URL`, `RSA_PRIVATE_KEY_PATH`, `LOG_LEVEL` |
| IMG | Health & resources | HOLDS — readiness and liveness on `/healthz`; requests 20m/32Mi, limits 200m/128Mi |
| IMG | SBOM & notices | HOLDS — SPDX attestation from the pushed image; licence notices of the bundled modules, the Go standard library and the service's own `LICENSE` in `/usr/share/doc/registry-token-service/`, checked in CI (F18) |
| IMG | Scan before sign | HOLDS — Trivy on the pushed digest before `cosign sign` (F15) |
| IMG | Verification command | HOLDS — the README command is pinned to `docker-publish.yml@refs/tags/v*` (F22); the workspace `verify-digests.sh` default is anchored to the same workflow and tag refs since 2026-10-18 (F22) |
| IMG | Deployment pinning | HOLDS — digest from `config/images.yaml` stamped into the `registry` overlay; cosign-verified 2026-10-09 |
| AUTH | Issuer keys & signing | HOLDS — RS256 fixed in code (`jwt.SigningMethodRS256`); key ≥ 4096-bit from a mounted file; `kid` = RFC 7638 thumbprint (tested against the RFC example); rotation with overlap documented (F14), not rehearsed |
| AUTH | Token claims & lifetime | HOLDS — `iss`, `aud` (string), `sub` (the authenticated client), `exp`, `iat`, `jti` (UUID); no `nbf` (F5); TTL 60–3600 s enforced, 300 s deployed; claims minimal |
| AUTH | Token verification | N/A — the service issues and never parses tokens; the registry verifies |
| AUTH | Credential validation is delegated | HOLDS — Hydra only; no local store or allowlist |
| AUTH | Fail closed | HOLDS — Hydra or Keto down, slow, or unexpected status gives 503 (`TestToken_EveryAnchorFailureIsA503`, `TestToken_AnUnreachableAnchorIsA503`); timeouts on both clients |
| AUTH | Authorization model | HOLDS — deny by default; granted = requested ∩ Keto; repository then organisation fallback is a deliberate broad grant (F9) |
| AUTH | OAuth client configuration | N/A in this repository; the three client-credentials clients are registered by `k8s/base/auth/jobs/hydra-client-setup.yaml` (B.AUTH-2); no redirect URIs apply |
| AUTH | Client-side token caching | N/A — nothing cached; CLAUDE.md forbids a credential cache |
| AUTH | Inbound credential handling | HOLDS — the Basic credential is forwarded only to the configured Hydra URL; the service injects nothing else |
| AUTH | Identity-provider configuration | out of this repository (PLATFORM lens); Hydra client-credentials only, no registration flow involved |
| AUTH | Error & enumeration hygiene | HOLDS — 401 with `WWW-Authenticate: Basic` for missing or invalid credentials, uniform `invalid credentials` body; 400 for bad input; 503 for anchors; the log carries bounded anchor text (F19) |
| AUTH | Abuse limits | HOLDS at the edge — Cloudflare rule plus nginx per-IP limit; the service has none of its own (F20 notes the Hydra cost) |
| AUTH | Transport to identity services | MITIGATED — in-cluster `http`; NetworkPolicy to the single pod, WireGuard between nodes, one node; no mutual authentication, stated in `SECURITY.md` (F4, F17) |
| AUTH | Audit trail | HOLDS — `token issued` line (F12); Hydra and Keto keep their own admin logs |

## Section B — Supply-chain, publish-authority & capability matrix

### B.1 Dependency & CVE risk

| Dependency | Pinned version | Liveness dependency? | CVE / audit status | Notes |
| --- | --- | --- | --- | --- |
| `golang-jwt/jwt/v5` | v5.3.1 (`go.sum`) | signing | govulncheck clean in CI | signing only; no parsing in the service |
| `google/uuid` | v1.6.0 | `jti` | clean | |
| Go toolchain | go1.26.9 (`go.mod` `toolchain`; builder digest `sha256:d9c68c2c…`) | build | 0.1.4 moved off 1.26.7 (eleven stdlib advisories, GO-2026-6607…6617) | the Dockerfile fails if the builder differs from `go.mod` |
| Ory Hydra | v2.3.0 (digest-pinned in `k8s/base/auth`); client-credentials grant at `POST /oauth2/token` | yes — 503 when down (fails closed) | upstream | `docs/runbooks/keto-outage.md` covers Keto; a Hydra outage logs `auth service unavailable` |
| Ory Keto | v0.14.0 (digest-pinned); `GET /relation-tuples/check` on the read port 4466 | yes — 503 when down (fails closed) | upstream | an undefined relation makes Keto reject the check, which becomes 503 |
| Trivy / govulncheck / golangci-lint | v0.74.0 / v1.8.0 / v2.13.0 (pinned in workflows) | CI | | |

### B.2 Publish authority, capabilities & secret custody

| Authority / secret | Where held | Custody | Gates | Rotation |
| --- | --- | --- | --- | --- |
| RSA signing key | k8s Secret `token-service-keys` (0440, SOPS at rest) | maintainer | every registry token | `docs/runbooks/key-rotation.md` (overlap and compromise); not rehearsed — Section D |
| `QUAY_TOKEN`, `DOCKERHUB_TOKEN`, `PRIVATE_REGISTRY_*` | GitHub secrets | robot accounts | image push | inventory (scope, holder, rotation date) is a maintainer item before mainnet — `OPERATOR_TASKS.md` "Image registry credentials"; the self-hosted mirror job is best-effort and fails without its credentials |
| Image signature, SBOM and provenance attestations | `publish-public` job (Sigstore keyless, `id-token: write` on that job only) | GitHub OIDC | what the cluster trusts | n/a |

CI and release integrity (base §B.2): actions pinned by full SHA (`go-ci.yml`, `docker-publish.yml`); an
explicit `permissions:` block (`contents: read`; `id-token` and `attestations` only on `publish-public`);
tag-gated release (`v*`); release gate equals CI (F15); Dependabot weekly and grouped for Docker, Go
modules and GitHub Actions (`.github/dependabot.yml`); no `set -x` or secret echo; no real-funds job;
no test-only build mode. Idempotent publish: a re-run of a tag pushes the same tags again (no
overwrite protection beyond the registry's own); the digest, not the tag, is what the cluster trusts.

### B.IMG-1 Publish & attestation

Each pushed image (quay.io and Docker Hub, multi-arch, signed at the index digest) carries a keyless
cosign signature, an SPDX SBOM attached as a signed attestation (`cosign attest --type spdxjson`) and a
GitHub build-provenance attestation, plus BuildKit `provenance: mode=max`; none of these steps uses
`continue-on-error`. The self-hosted registry copy (`mirror-private`) is a best-effort digest-preserving mirror: it
carries `continue-on-error`, copies the signed public image (no rebuild), and fails without credentials (maintainer item).

### B.AUTH-1 Key & credential inventory

| Key / credential (name only) | Type / algorithm | Where held | Who can read it | Rotation cadence · last rotated | Compromise procedure |
| --- | --- | --- | --- | --- | --- |
| `signing.key` | RSA ≥ 4096-bit, RS256 | Secret `token-service-keys`, mounted 0440 | the token-service pod (UID 65534); the maintainer with cluster access | no fixed cadence; rotated on suspicion; last rotation not recorded in this audit | `docs/runbooks/key-rotation.md`, compromise section (F14) |
| Public half of the signing key | RSA public key | registry `rootcertbundle` (`/etc/registry/certs/token-service.pub.pem`) | the registry | rotates with the key (overlap) | as above |
| `registry-ci-push`, `registry-node-pull`, `registry-browser` client secrets | Hydra client secrets | Secret `hydra-client-secrets` (applied by the setup Job); CI secrets; node; `registry-auth-proxy`'s mounted file | the holders; never this service | on suspicion; re-run `hydra-client-setup` after updating the Secret | rotate the Secret and re-run the Job; review `token issued` lines (F12) |
| `QUAY_TOKEN`, `DOCKERHUB_TOKEN`, `PRIVATE_REGISTRY_*` | registry robot tokens | GitHub secrets | GitHub Actions (publish jobs) | maintainer item — `OPERATOR_TASKS.md` | revoke in the registry console |

### B.AUTH-2 Client & authorization inventory

| OAuth client / relation | Type, grant types, auth method | Redirect URIs | Scopes / relations granted | Owner | Last reviewed |
| --- | --- | --- | --- | --- | --- |
| `registry-ci-push` | confidential; `client_credentials`; Basic (`client_secret_basic`) | none | Hydra scope `registry:push registry:pull`; Keto `pushers` and `pullers` on org `meddleware-org` | maintainer | 2026-10-09 |
| `registry-node-pull` | confidential; `client_credentials`; Basic | none | Hydra scope `registry:pull`; Keto `pullers` on `meddleware-org` | maintainer | 2026-10-09 |
| `registry-browser` | confidential; `client_credentials`; Basic | none | Hydra scope `registry:pull registry:catalog` (`registry:push` removed from the registration 2026-10-22: authored in `hydra-client-setup.yaml`, takes effect when the Job is re-run, applied: see the registry-auth-proxy audit log; the live client carried it before); Keto `pullers` on `meddleware-org`, `listers` on `catalog` (no `pushers` tuple, so the browser cannot push) | maintainer | 2026-10-09 |
| Keto `Registry#pullers` / `#pushers` / `#admins` | tuples on a repository or organisation object; `delete` maps to `admins` | n/a | checked repository first, then organisation | maintainer | 2026-10-09 |
| Keto `Registry:catalog#listers` | tuple | n/a | `registry:catalog:*` | maintainer | 2026-10-09 |

The service requests Hydra's grant without a scope (OQ6), so the Hydra scopes above are not what
limits access; Keto is. Tuples are written by `keto-relations-setup` inside the `auth` namespace,
and the Keto write port (4467) is not reachable from `registry` or `apps` (`networkpolicy.yaml`).

### B.AUTH-3 Protocol conformance

Distribution token authentication specification (Docker Registry v2 token auth), followed as:
`GET /token?service=&scope=` with HTTP Basic credentials; response `{"token","expires_in","issued_at"}`;
JWT header `typ`/`alg` RS256 and `kid` = JWK SHA-256 thumbprint (RFC 7638) matching the registry's
trusted key; claims `iss`, `sub`, `aud` (a plain string, as the Distribution v3 parser expects), `exp`,
`iat`, `jti`, `access` (`type`, `name`, `actions`). Deviations: no `nbf` (F5); the `access` list can
be empty with 200 (F2, as the flow requires); repeated `scope` parameters are honoured (F16);
`offline_token`, `client_id` and `account` are ignored. The wire shape is pinned by `TestSignClaims`
(`aud` string, `kid`, TTL span, access list) and `TestThumbprintMatchesRFC7638`. No RFC 9728 or OIDC
discovery applies.

## Section C — Test-coverage & hermetic/live split

### C.1 Coverage grade — A− (trust-boundary packages above 90%; the handler flow covered end to end by fakes)

| Dimension | Assessment |
| --- | --- |
| Happy-path coverage | covered — intersection, organisation fallback, catalog (`token_flow_test.go`) |
| Error-path coverage | covered — no credentials, invalid credentials, every Hydra and Keto failure mode, unreachable anchors, bad `service`, oversize and over-long scope (also spread over repeated parameters) |
| Boundary / edge cases | covered — exactly 16 entries passes, 17 fails; malformed and 256-byte names; empty scope; unknown types and actions; TTL bounds; 2048-bit key refused |
| Security-relevant coverage | covered — `kid` against the RFC 7638 example; string `aud`; no secret in the log; deny by default. Repeated `scope` parameters, with the bounds across them (F16). Not covered: `main`, shutdown and `logRequest`; rotation (verifier is the registry) |

`go test -race -cover ./...` on 2026-10-18 (0.1.7 tree): 33 test functions (57 runs with subtests), all
passing; `cmd/server` 57.9%, `internal/config` 93.0%, `internal/hydra` 92.6%, `internal/keto` 88.9%,
`internal/token` 88.7%.

### C.2 Hermetic vs. live paths

| Path | Hermetic? | Deferred to | Tracking |
| --- | --- | --- | --- |
| Anchors, issuer, config, scope, handler | yes (fake Hydra and Keto servers) | — | `go test` |
| Live Hydra, Keto and registry; token accepted by the registry | no | cluster | platform-probe's `/v2/_catalog` chain check (status page "registry" check) |
| Key rotation with overlap against the live registry | no | rehearsal | maintainer, before mainnet (Section D) |

## Section D — Deployment-readiness gates

### pre-localnet

- [x] builds; tests, vet, lint, govulncheck green; config fails closed — Go CI green on `main` and on the `v0.1.6` tag, 2026-10-09
- [x] algorithm pinned; keys from a mounted file; nothing secret in source or logs — `jwt.SigningMethodRS256`, `config.Load`, F12 test
- [x] fail-closed tests for Hydra and Keto outages green — `TestToken_EveryAnchorFailureIsA503`, `TestToken_AnUnreachableAnchorIsA503`
- [x] server timeouts, body limits (no body read; request bounded by F10) and outbound client timeouts set
- [x] every `FROM` digest-pinned; `.dockerignore` excludes local env files and `.git` (F21); lockfile install; no secrets in `ARG`/`ENV`/`COPY`/`RUN`

### pre-testnet

- [x] deployed with scoped NetworkPolicy; `SECURITY.md`; key custody documented
- [x] 0.1.7 deployed 2026-10-18 (digest `sha256:28e73383…8124` in `config/images.yaml`, cosign-verified 2026-10-18; 0.1.6 on 2026-10-09); the status page's registry chain check reads operational (re-read 2026-10-18)
- [x] B.AUTH-1 key and credential inventory and B.AUTH-2 client and relation inventory complete (above)
- [x] OAuth clients registered with minimal grants (client-credentials only, no redirect URIs); the browser client has no `pushers` tuple
- [x] non-root runtime; pod security context complete; probes and limits set; deployment by digest from `config/images.yaml`
- [x] documentation matches the platform — F17 (`SECURITY.md` and the Keto runbook state D18), F22 (README `cosign verify` pinned to `docker-publish.yml@refs/tags/v*`), F18 (notices in the image, `scripts/check-image-notices.sh` in CI): 0.1.7, commit `54b7953`
- [x] repeated `scope` parameters evaluated — F16: `token.ParseScopeParams`, bounds across all parameters, four tests (0.1.7, commit `54b7953`)

### pre-mainnet

- [ ] key rotation with overlap rehearsed against the live registry — maintainer item (`docs/runbooks/key-rotation.md` exists, F14)
- [ ] registry credential inventory (`QUAY_TOKEN`, `DOCKERHUB_TOKEN`, `PRIVATE_REGISTRY_*`: scope, holder, rotation date) — maintainer item, `OPERATOR_TASKS.md` "Image registry credentials"
- [x] each published platform's image holds that platform's binary, and the release builds without emulation — F23 (0.1.8: `FROM --platform=$BUILDPLATFORM`, no `TARGETARCH` default, the `go version -m` build step; commit 8c841f1)
- [x] token endpoint rate-limited (Cloudflare rule and nginx per IP); SIGTERM drains in-flight requests; health endpoint reveals nothing sensitive
- [x] signature, SBOM attestation and provenance on every pushed public image, no `continue-on-error` (the self-hosted mirror is listed as best-effort)
- [ ] external review (ADR-0009 gate G4: not a launch gate; covered by redeploy and the audit pass) of the issuing path — mainnet/maintainer item
- [x] no chain dependency; no additional gate

## Cross-project themes

- **Fail closed** — every anchor failure is 503; tests pin it (F8, F13).
- **Supply chain** — two small modules; pinned scanners, actions and builder; signed images with
  SBOM and provenance; release gate equals CI and the image is scanned before signing (F15); Dependabot
  configured; the registry credential inventory is a maintainer item.
- **Wire-format coupling** — the registry's token parser (string `aud`, `kid` thumbprint) is pinned by
  issuer tests; the live chain check exercises the real registry.
- **On-chain-truth boundary** — N/A; no chain involvement.
- **Deployment readiness** — Section D, kept current.
- **Chain-access layering** — N/A.

## Normative requirements (MUST / MUST NOT)

- **GO-M1–GO-M8** — hold (GO-M6 at the ingress; GO-M1 as stated in Section A, the request body is never read).
- **IMG-M1–IMG-M8** — hold: scan before sign, the SBOM, licence notices in the image (F18) and the
  workflow-pinned verification command in the README (F22). The workspace `verify-digests.sh` default
  is anchored to the same workflow and tag refs since 2026-10-18 (F22).
- **AUTH-M1** — N/A (the service does not verify tokens); its issuer side holds: RS256 fixed in code,
  `kid` from the key.
- **AUTH-M2** — holds for the signing key (mounted file); rotation with overlap is written down (F14)
  but not rehearsed.
- **AUTH-M3** — holds: audience-specific, 60–3600 s enforced, minimal claims.
- **AUTH-M4, AUTH-M5** — hold: Hydra validates, fail closed, deny by default, requested ∩ granted.
- **AUTH-M6, AUTH-M7, AUTH-M8, AUTH-M9, AUTH-M11** — N/A (no redirect clients, no browser session, no
  injection, no user tokens, no signed challenge).
- **AUTH-M10** — holds: uniform authentication errors, rate limits at the edge, decisions logged
  without credentials (F12).

## Implementation suggestions (SHOULD / MAY)

- SHOULD give organisation objects a distinct prefix in Keto (e.g. `org:<name>`), with a one-time
  tuple migration, so repository and organisation grants can never coincide (F9).
- ~~SHOULD anchor the default identity regexp of the workspace's `bootstrap/images/verify-digests.sh` to
  each image's release workflow, as the README now does (F22; outside this repository).~~ Done 2026-10-18.
- MAY add a rotation rehearsal script that signs with two keys and checks a registry accepts both.
- MAY add the missing 0.1.1 and 0.1.2 changelog entries.

## Open questions (`OQ#`)

- **OQ1** — Ignore `service` deliberately? (Decided: no — validated; see F1.)
- **OQ2** — (Decided: 200 with empty access — see F2.)
- **OQ3** — Is `registry:catalog` the only `registry:*` scope needed? (Decided: yes — the browser UI
  lists the catalog; nothing else uses `registry:*`.)
- **OQ4** — Does `admins` imply `delete`? (Decided: yes — delete maps to `admins`; push and pull are
  checked independently.)
- **OQ5** — Keto's deny shape? (Decided: 403 and 200-with-false both read as deny; anything else is
  503 — now tested.)
- **OQ6** — Do client-credentials clients need a `scope`? (Decided: no — the grant is requested
  without one, and the live chain check succeeds.)

## Risks

- **Anchor liveness** — Keto or Hydra down halts all pushes and pulls (by design).
- **Key custody** — the signing key forges any token; rotation is documented but unrehearsed.
- **Plaintext hop** — Hydra/Keto traffic is in-cluster `http` with no mutual authentication (stated
  in `SECURITY.md`); on one node, a hostile pod on the node is bounded only by the NetworkPolicy.
- **Supply-chain mutability** — Hydra, Keto and the registry are upstream images; registry robot
  credentials are long-lived until the maintainer inventory is done.

## Re-verification log

- 2026-09-18 — first-pass baseline (F1–F6).
- 2026-10-01 — D18 correction to F4 (NetworkPolicy applied; mutual-auth claim withdrawn).
- 2026-10-03 — re-verified under AUDIT_TEMPLATE.md + GO + IMG (Phase 7): F7, F8 RESOLVED in 0.1.3;
  F9 recorded; OQs decided; govulncheck pinned.
- 2026-10-08 — Lens dates reconciled with the registry (`check-template-dates.mjs`): base 2026-10-08, and SUI_CLIENT/GO 2026-10-08 and TS 2026-10-03 where cited. The changes (AUTH/PLATFORM/MCP/DB registered, the GO token row moved to AUTH, JSR in trusted publishing, layered injection guards) alter no disposition here. The GO AuthN row now points to the AUTH lens; adding AUTH to this audit is part of the alignment step.
- 2026-10-09 — re-verified against 0.1.6 (image `sha256:1f3d27f4…`, cosign-verified, Go CI and
  Publish green): added the AUTH lens (front-matter fields, identity and credential matrix, A rows,
  B.AUTH-1/2/3, Section D) and the IMG/GO rows; IMG date reconciled to 2026-10-08. New findings from
  the 0.1.4–0.1.6 work, all RESOLVED: F10 (scope bounds and name grammar), F11 (`no-store`), F12 (audit
  line), F13 (handler tests, 30 test functions), F14 (rotation runbook), F15 (release runs full CI,
  image scanned before signing). New open findings from the lens review: F16 (repeated `scope`
  parameters, DEFERRED), F17 (stale mutual-authentication claim in `SECURITY.md`, DEFERRED), F18
  (licence notices, DEFERRED), F22 (verify command not workflow-pinned, DEFERRED); F19, F20, F21
  ACCEPTED-RISK. F1–F9 re-checked and annotated with their tests; dispositions unchanged. Totals: 22
  findings — 11 RESOLVED (F1, F3, F4, F7, F8, F10–F15), 2 ADJUDICATED (F2, F9), 4 ACCEPTED-RISK (F5,
  F19, F20, F21), 4 DEFERRED (F16, F17, F18, F22), 1 Positive (F6). The DEFERRED items are
  documentation or one-line code changes for the next patch release, not mainnet-blocked.
- 2026-10-18 — fix wave, 0.1.7 (released and deployed the same day): F16 RESOLVED (`token.ParseScopeParams` evaluates every
  `scope` parameter; the 16-entry and 4096-byte bounds span all of them; four new tests), F17 RESOLVED
  (`SECURITY.md` and the Keto runbook state decision D18), F18 RESOLVED (licence notices of the Go
  modules and the standard library plus `LICENSE` in `/usr/share/doc/registry-token-service/`;
  `scripts/third-party-licenses.sh`, `scripts/check-image-notices.sh`, `image` job in `go-ci.yml`), F21
  RESOLVED (`.git` in `.dockerignore`), F22 RESOLVED for the README (the workspace `verify-digests.sh`
  default is a platform item). F19, F20 stay ACCEPTED-RISK (the Hydra token and bounded log text are
  inherent to delegating to Hydra), F5 stays ACCEPTED-RISK (the registry applies its own leeway), F9
  stays ADJUDICATED (an organisation prefix needs a live tuple migration). The key-rotation rehearsal,
  the registry credential inventory and the external review remain maintainer items. Totals: 22
  findings — 16 RESOLVED (F1, F3, F4, F7, F8, F10–F18, F21, F22), 2 ADJUDICATED (F2, F9), 3
  ACCEPTED-RISK (F5, F19, F20), 0 DEFERRED, 1 Positive (F6). golangci-lint v2.13.0, govulncheck v1.8.0,
  `go vet`, `gofmt`, `go test -race` and a rootless podman build all clean.
- 2026-10-18 — released and deployed (`v0.1.7` = `d54598d`, `0.1.7@sha256:28e733830019a40606ca2e9248deb8d4f967ed9015e6bcf08d9236097e668124`), verified live. Cosign keyless signature verified against the workflow-anchored identity (`verify-digests.sh` 16/16); rollout (`kubectl apply -k`, registry overlay) succeeded; unauthenticated `GET /token` answers 401 `no-store` and the status page reads the registry chain operational (re-read 2026-10-18). Key-rotation rehearsal, credential inventory and external review remain maintainer items.
- 2026-10-18 — F22 (cosign identity) fully RESOLVED: the default identity in `bootstrap/images/verify-digests.sh` is now workflow-anchored (`^https://github\.com/meddleware-hq/${name}/\.github/workflows/docker-publish\.yml@refs/tags/v`); all 16 deployed and contingency images verified valid against it (`STRICT=0 bash bootstrap/images/verify-digests.sh`), and the README `cosign verify` command is workflow-pinned (checked). The earlier note that the script default was a platform item is superseded; disposition RESOLVED, nothing remains.
- 2026-10-19 — dependency-bot status checked (read-only): `.github/dependabot.yml` carries the `ignore` rules and the repository has no open Dependabot pull requests (`gh pr list`, 2026-10-19). Versions, findings and gates were not re-examined in this pass.
  - Dependabot policy encoded in .github/dependabot.yml (majors declined); open PRs merged 2026-10-19
  - `docker-publish.yml`: the private rebuild jobs are replaced by one `mirror-private` job that copies the published quay.io image (and its cosign artifacts) to the self-hosted registry by digest and fails unless the digest and the signature match (build once, promote by digest; committed locally, not yet released; the `PRIVATE_REGISTRY_*` credentials are still unset).
- 2026-10-20 — image build moved off QEMU in 0.1.8 (commit 8c841f1): the builder stage is `FROM --platform=$BUILDPLATFORM` and cross-compiles with `GOOS=$TARGETOS GOARCH=$TARGETARCH` (no default for either; the `RUN` aborts if one is empty; a `go version -m` step asserts the binary's `GOARCH` equals the target); `docker-publish.yml` has no `docker/setup-qemu-action` step, so no privileged binfmt step runs in the release. Proof with rootless podman (builder pinned by digest, no binfmt handler registered): the amd64 image built from the 0.1.7 sources equals the published 0.1.7 in every file; the arm64 image differs by design (F23). New: F23 RESOLVED (the published arm64 image held an x86-64 binary; the cluster is amd64, so nothing deployed was affected). Checks: `go vet`, `go test -race` on go1.26.9, `scripts/check-image-notices.sh` with podman where the repo has it. No other disposition changed.
- 2026-10-22 — cross-reference only (no change to this service): the `registry-browser` Hydra client registration drops `registry:push` (registry-auth-proxy F21/S9/OQ7, platform manifest authored, applied: see that audit's log). The token service requests no client scope when it asks Hydra for a token (OQ6 above), so the narrower registration needs no code change here; B.AUTH-2 updated.
- 2026-10-22 (audit close-out) — F24 added (RESOLVED): Trivy flags the Go 1.26.9 standard library (CVE-2026-111943, HIGH, fixed in 1.26.10) in the published binary, although govulncheck found it unreachable; the scan-before-sign gate would block the release. Resolved by the Go 1.26.10 bump in 0.1.9 (`v0.1.9` = `c23dfde`, `Publish (Docker)` run 39764355765 succeeded; pinned in `config/images.yaml`). Counts: 24 findings — 18 RESOLVED, 2 ADJUDICATED, 3 ACCEPTED-RISK, 0 DEFERRED, 1 Positive (F23 and F24 added since 2026-10-18). Not re-run here: the Go tests and the scans.
- 2026-11-05 — delta review against the code since the 2026-10-22 close-out (`f99e4ba`): only the Dependabot Actions bump (`docker/login-action` 4.6.0 → 4.7.0, `oras-project/setup-oras` 2.0.1 → 2.0.2; pinned by commit SHA with a version comment; no `permissions` or trigger change) and nothing else (`git diff f99e4ba..HEAD --stat` shows only `docker-publish.yml`). Ran `go vet ./...`, `go test -race -count=1 ./...` (cmd/server, config, hydra, keto, token pass) and `govulncheck v1.8.0 ./...` (no vulnerabilities; run on the local Go 1.27.3 standard library — the 1.26.10 toolchain is pinned in `go.mod`, F24). No source change, so no finding changed and none was added. The OAuth client table (Section on clients) was not re-read against the live Hydra: its `Last reviewed` column stays at the dates it shows. Lens check: A11Y (2026-11-01) not triggered — no UI. Base date re-cited to the 2026-11-01 registry (the base gained the A11Y code only). Pin: `config/images.yaml` names 0.1.9; the live digest is compared at the next deploy.
- 2026-11-07 — mainnet-readiness sweep, local re-check (no code change): `govulncheck ./...` (rebuilt with Go 1.27.3 so it matches the toolchain) reports no vulnerabilities, and `golangci-lint run ./...` (2.15.0, the repository's configuration) reports 0 issues. This closes the "not run locally" rows for the Go checks. No finding changed.
- 2026-11-26 — Part B documentation pass and first application of the DOCS, RFC, IOP, PRIV and CONF lenses (above, "Part B documentation pass"). Baseline before editing: `go vet`, `go test -race` (33 tests). Every tracked file annotated
  to the documentation standard; `CONTRIBUTING.md` and `.golangci.yml` added; README and CLAUDE.md corrected. Found and fixed **F25** (a rejected URL repeated in the start-up error) and **F26** (documentation drift).
  Re-run after editing: `go vet`, `go test -race` (34 tests), golangci-lint 2.15.0 (0 issues). Counts: F1 to F26.
