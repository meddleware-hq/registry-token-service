// Package config loads server configuration from environment variables.
package config

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// minRSABits is the minimum accepted RSA modulus size for the JWT signing key.
// The Distribution registry validates RS256 tokens; a key below this size weakens
// every issued token, so the service refuses to start with a smaller key.
const minRSABits = 4096

// Bounds on TOKEN_TTL, in seconds.
const (
	minTTLSeconds = 60
	maxTTLSeconds = 3600
)

// Config holds all runtime configuration for the token service.
type Config struct {
	// Port is the HTTP listen port.
	Port string

	// TokenIssuer is the iss claim placed in issued JWTs (e.g. "https://token.meddleware.co.uk").
	TokenIssuer string

	// TokenService is the aud claim and the registry service name the token targets
	// (e.g. "registry.meddleware.co.uk").
	TokenService string

	// TokenTTL is the lifetime of issued tokens.
	TokenTTL time.Duration

	// PrivateKey is the RSA private key used to sign JWTs.
	PrivateKey *rsa.PrivateKey

	// IDPTokenURL is the identity provider's OAuth2 token endpoint (IDP_TOKEN_URL), used to validate client credentials with a client_credentials grant
	// (e.g. Keycloak's "http://keycloak.auth.svc.cluster.local:8080/realms/meddleware/protocol/openid-connect/token").
	IDPTokenURL string

	// OpenFGAURL is the base URL of the OpenFGA store (e.g. "http://openfga.auth.svc.cluster.local:8080/stores/<id>"), the only authorization backend.
	OpenFGAURL string

	// OpenFGAKey is the pre-shared key sent to OpenFGA as a Bearer token. It is a secret: it is never logged or put in an error.
	OpenFGAKey string

	// LogLevel is the log verbosity ("info", "debug", "warn", "error").
	LogLevel string
}

// Load reads configuration from environment variables and returns a Config.
// Returns an error if any required value is missing or invalid.
func Load() (*Config, error) {
	// Collect all missing required vars before returning so the operator sees
	// all problems in one startup message rather than one-at-a-time.
	var missing []string
	requireEnv := func(key string) string {
		v := os.Getenv(key)
		if v == "" {
			missing = append(missing, key)
		}
		return v
	}

	port := envOr("PORT", "8080")
	tokenIssuer := requireEnv("TOKEN_ISSUER")
	tokenService := requireEnv("TOKEN_SERVICE")
	// The identity provider's token endpoint.
	idpTokenURL := requireEnv("IDP_TOKEN_URL")
	logLevel := envOr("LOG_LEVEL", "info")

	// OpenFGA is the only authorization backend. AUTHZ_MODE once chose between backends; a deployment may still set it to "openfga", and any other
	// value names a backend this service no longer has, so it is refused rather than silently ignored.
	if mode := os.Getenv("AUTHZ_MODE"); mode != "" && mode != "openfga" {
		return nil, fmt.Errorf("AUTHZ_MODE may only be openfga (the only authorization backend); unset it")
	}
	openFGAURL := requireEnv("OPENFGA_URL")
	openFGAKey := requireEnv("OPENFGA_KEY")

	ttlSec, err := strconv.Atoi(envOr("TOKEN_TTL", "300"))
	if err != nil {
		return nil, fmt.Errorf("TOKEN_TTL must be an integer: %w", err)
	}
	// Registry tokens are bearer credentials for push and pull: keep them short-lived. A zero or
	// negative TTL would mint already-expired tokens; a long one would outlive a revoked grant.
	if ttlSec < minTTLSeconds || ttlSec > maxTTLSeconds {
		return nil, fmt.Errorf("TOKEN_TTL must be between %d and %d seconds, got %d", minTTLSeconds, maxTTLSeconds, ttlSec)
	}

	if len(missing) > 0 {
		return nil, fmt.Errorf("required environment variables not set: %s", strings.Join(missing, ", "))
	}

	// Fail fast on a malformed identity provider or OpenFGA URL rather than surfacing an opaque request error at the
	// first token request. Both are in-cluster ClusterIP services over http, so `http` is allowed;
	// only unparseable, host-less, or non-http(s) values are rejected. (Transport encryption for
	// these hops is provided at the platform layer — see the registry-token-service audit F4.)
	if err := validateHTTPURL("IDP_TOKEN_URL", idpTokenURL); err != nil {
		return nil, err
	}
	if err := validateHTTPURL("OPENFGA_URL", openFGAURL); err != nil {
		return nil, err
	}

	keyPath := envOr("RSA_PRIVATE_KEY_PATH", "/etc/token-service/signing.key")
	key, err := loadPrivateKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("load RSA private key from %s: %w", keyPath, err)
	}
	// Enforce the minimum modulus size. The registry token-signing key MUST be at
	// least 4096-bit — a weaker key silently degrades the security of every issued
	// token. Fail closed at startup rather than sign with a weak key.
	if bits := key.N.BitLen(); bits < minRSABits {
		return nil, fmt.Errorf("RSA signing key is %d-bit; minimum is %d-bit", bits, minRSABits)
	}

	return &Config{
		Port:         port,
		TokenIssuer:  tokenIssuer,
		TokenService: tokenService,
		TokenTTL:     time.Duration(ttlSec) * time.Second,
		PrivateKey:   key,
		IDPTokenURL:  idpTokenURL,
		OpenFGAURL:   openFGAURL,
		OpenFGAKey:   openFGAKey,
		LogLevel:     logLevel,
	}, nil
}

// envOr returns the environment variable key, or fallback when it is unset or empty.
func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// validateHTTPURL rejects a value that is not a well-formed http(s) URL with a host. It does not
// require https: the identity provider and OpenFGA are reached over in-cluster http (encryption is a platform concern).
//
// The errors name the variable and what is wrong, never the value (and not its scheme either, because a mistyped
// "user:password@host" parses with "user" as the scheme): a configured URL can carry a user name, password or key,
// and the message reaches the container log (CONF lens).
func validateHTTPURL(name, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid %s: not a valid URL", name)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%s must be an http(s) URL", name)
	}
	if u.Host == "" {
		return fmt.Errorf("%s must include a host", name)
	}
	return nil
}

// loadPrivateKey reads the PEM file at path and returns the RSA key, accepting PKCS#1 and PKCS#8; any other block type is refused.
func loadPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("PKCS8 key is not RSA")
		}
		return rsaKey, nil
	default:
		return nil, fmt.Errorf("unsupported PEM block type: %s", block.Type)
	}
}
