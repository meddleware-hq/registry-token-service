// client.go checks client credentials with the identity provider by attempting a client_credentials grant, and reports only whether they are valid.

// Package idp provides a minimal client for validating OAuth2 client credentials against the identity provider's token endpoint
// (Keycloak's /realms/<realm>/protocol/openid-connect/token, or any OAuth 2.0 server that supports the client_credentials grant).
package idp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client calls the identity provider's token endpoint to validate client credentials.
type Client struct {
	// tokenURL is the OAuth2 token endpoint.
	tokenURL string
	// httpClient bounds every request with a timeout.
	httpClient *http.Client
}

// NewClient constructs a Client targeting the given token endpoint
// (e.g. "http://keycloak.auth.svc.cluster.local:8080/realms/meddleware/protocol/openid-connect/token").
func NewClient(tokenURL string) *Client {
	return &Client{
		tokenURL:   tokenURL,
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
}

// tokenResponse is the subset of the OAuth2 token response we need.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	Error       string `json:"error"`
	ErrorDesc   string `json:"error_description"`
}

// ValidateClientCredentials performs a client_credentials grant against the identity provider
// using the provided clientID and clientSecret. Returns true if it issues a
// token (credentials valid), false if it rejects them.
// Returns an error only for transport or server-side failures.
func (c *Client) ValidateClientCredentials(ctx context.Context, clientID, clientSecret string) (bool, error) {
	// The OAuth2 client-credentials grant: the request is a form post carrying only the grant type.
	body := url.Values{}
	body.Set("grant_type", "client_credentials")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL,
		strings.NewReader(body.Encode()))
	if err != nil {
		return false, fmt.Errorf("build token request: %w", err)
	}
	// The client authenticates with HTTP Basic credentials, as the grant requires; the secret is never logged.
	req.SetBasicAuth(clientID, clientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("token request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	// The answer is capped at 4 KiB: a token or error response is small, so more is hostile or broken.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return false, fmt.Errorf("read token response: %w", err)
	}

	// The identity provider refusing the credentials is a valid answer ("not valid"), not an error.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return false, nil
	}
	// Any other status is a failure of the identity provider itself, so the caller must fail closed (503), not treat the client as invalid.
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("identity provider returned HTTP %d: %s", resp.StatusCode, raw)
	}

	var tok tokenResponse
	if err := json.Unmarshal(raw, &tok); err != nil {
		return false, fmt.Errorf("decode token response: %w", err)
	}
	// An OAuth error in a 200 body also means the credentials were not accepted.
	if tok.Error != "" {
		return false, nil
	}
	return tok.AccessToken != "", nil
}
