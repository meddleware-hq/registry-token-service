# Security Policy

## Scope

This policy covers security issues in:

- The Go binary (`cmd/server`, `internal/*`) — authentication/authorization bypass,
  token forgery, scope escalation, header/JWT injection, or similar
- The container image build (`Dockerfile`) — issues arising from the base image or
  build configuration
- The published images at `quay.io/meddleware/registry-token-service` and
  `docker.io/meddleware/registry-token-service`

It does not cover:

- The security of the identity provider (Keycloak) or of OpenFGA themselves (report those upstream to their projects)
- Vulnerabilities in the Go standard library (report to the [Go security team](https://go.dev/security))
- Misconfiguration of the operator's registry, Kubernetes, or Docker deployment
  (e.g. an under-sized signing key — the service refuses keys below 4096-bit, but
  the operator is responsible for key generation and storage)

## Security model (invariants)

These invariants are load-bearing. A report demonstrating that any is violated is
in scope and treated as high severity:

1. **OpenFGA is the source of truth for permissions.** The service never bypasses the
   OpenFGA check. If OpenFGA is unreachable or answers with an error it returns `503`:
   it never fails open.
2. **The identity provider validates credentials; the service never does.** Client secrets
   are validated by the identity provider's token endpoint (`IDP_TOKEN_URL`) only. If it is
   unreachable the service returns `503`.
3. **RS256 only, ≥ 4096-bit key.** The service refuses to start with a weaker key.
4. **The `access` list is a filter, not a passthrough.** Requested scope is
   intersected with the actions OpenFGA grants; a client never receives more than it is
   granted.
5. **Stateless, TTL-bound tokens.** No token caching or refresh; `TOKEN_TTL` is honored.
6. **`service` is validated.** The request's `service` parameter must equal `TOKEN_SERVICE`
   (the JWT `aud`); a mismatch is rejected with `400` rather than minting a token for the
   wrong audience.

## Transport to the identity provider and OpenFGA

The service calls the identity provider (`IDP_TOKEN_URL`, Keycloak:
`http://keycloak.auth.svc.cluster.local:8080/realms/<realm>/protocol/openid-connect/token`) and OpenFGA
(`OPENFGA_URL`, `http://openfga.auth.svc.cluster.local:8080/stores/<id>`) over **in-cluster HTTP**
(ClusterIP services in the `auth` namespace). `config.Load` validates both are well-formed `http(s)` URLs
with a host and fails fast otherwise. The hop is plaintext and **not mutually authenticated**: the platform
runs no SPIFFE/SPIRE mutual authentication (withdrawn, decision D18: Cilium deprecated the feature, and its
successor cannot serve traffic between enrolled and non-enrolled pods). The controls that bound it are:

- **NetworkPolicy.** The `auth` namespace runs default-deny ingress; the `token-service` pod (in the
  `registry` namespace) is one of the few named peers that may reach Keycloak `:8080` and OpenFGA `:8080`
  (`k8s/base/auth/networkpolicy-identity.yaml` in the deployment repository), enforced by Cilium. A pod
  elsewhere in the same namespaces cannot reach them.
- **Client-secret authentication at the identity provider.** Keycloak issues a token only for a valid
  client secret; a peer that reaches it without one is refused.
- **OpenFGA pre-shared key.** OpenFGA answers only requests that carry its pre-shared key (`OPENFGA_KEY`,
  sent as a Bearer token, never logged); the key comes from a Kubernetes Secret in the `registry` namespace.
- **Single-node traffic.** On the current single-node cluster the traffic never leaves the host.
  Between nodes it would be encrypted by Cilium WireGuard transparent encryption (applied to the live
  release; no peers yet).

Application-level mTLS is intentionally **not** implemented here, and the service does not
authenticate its peers: a hostile pod on the same node is bounded by the NetworkPolicy and, for
OpenFGA, the pre-shared key.

## Signing-key custody

The RS256 JWT signing key is the single highest-value secret this service holds: whoever holds the
private key can mint tokens the registry will trust. Custody controls (the "proof" record for an
audit):

- **Never in the image or env.** The key is read from a file at `RSA_PRIVATE_KEY_PATH`
  (default `/etc/token-service/signing.key`); it is never baked into the image, passed as an env
  var, or logged.
- **Kubernetes Secret, tight mount.** The file is projected from a Kubernetes `Secret`
  (`token-service-keys`, key `signing.key`) mounted **read-only at mode `0440`**. The pod runs as
  `runAsUser: 65534` with `fsGroup: 65534`, so only the non-root service account can read it; the
  image itself sets `USER 65534:65534`.
- **Strength enforced at startup.** `config.Load` rejects any key `< 4096-bit` (`minRSABits`),
  failing closed rather than signing with a weak key.
- **Rotation with overlap.** Add the new public key to the registry's `rootcertbundle` first, then
  replace the `Secret` and restart the Deployment, then drop the old public key once one `TOKEN_TTL`
  (at most 3600 s) has passed. A suspected compromise skips the overlap: trust only the new key at
  once. Steps in [docs/runbooks/key-rotation.md](docs/runbooks/key-rotation.md).
- **Optional hardening (infra-dependent, not in this repo):** encrypt the Secret at rest with SOPS
  or a KMS-backed sealed-secret. The mount/permission model above is unchanged either way.

## Runbooks

- [Key rotation](docs/runbooks/key-rotation.md) — planned rotation with overlap, and the compromise procedure.
- [Authorization outage](docs/runbooks/authz-outage.md) — what happens when OpenFGA is unreachable
  (registry-wide push/pull halt, fail-closed by design) and how to detect, mitigate, and recover.

## Supported versions

Only the latest published image tag receives security fixes.

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report vulnerabilities by emailing **<security@meddleware.co.uk>**. Include:

- A description of the vulnerability and its impact
- Steps to reproduce or a proof-of-concept (if available)
- The image tag or commit SHA you tested against

You will receive an acknowledgement within **3 business days** and a resolution plan
within **14 days** for confirmed issues. Critical issues (CVSS ≥ 9.0) are prioritised
for same-day acknowledgement.

## Disclosure

Once a fix is released, a security advisory will be published on the GitHub
repository. Reporters may be credited by name unless they prefer to remain anonymous.
