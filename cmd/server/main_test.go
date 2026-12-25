// Tests for the service's HTTP layer: the organisation fallback, the fail-closed paths when the identity provider or OpenFGA is down, and the service check, against
// httptest doubles of both (OpenFGA through its AuthZEN API, so the real PDP client is exercised).

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/meddleware-hq/registry-token-service/internal/authz"
	"github.com/meddleware-hq/registry-token-service/internal/config"
	"github.com/meddleware-hq/registry-token-service/internal/idp"
)

// TestOrgOf checks the organisation is the repository path's first segment, and empty when there is none.
func TestOrgOf(t *testing.T) {
	tests := []struct {
		repo string
		want string
	}{
		{"meddleware-org/registry-auth-proxy", "meddleware-org"},
		{"meddleware-org/static-server", "meddleware-org"},
		{"a/b/c", "a"},
		{"noslash", ""},
		{"", ""},
		{"/leading", ""}, // no org segment before the first slash
	}
	for _, tt := range tests {
		if got := orgOf(tt.repo); got != tt.want {
			t.Errorf("orgOf(%q) = %q, want %q", tt.repo, got, tt.want)
		}
	}
}

// relationOf maps an AuthZEN action of the OpenFGA model back to the token service's relation name, so the fakes key their grants on the names the
// handler uses ("object#pushers@subject").
var relationOf = map[string]string{"pusher": "pushers", "puller": "pullers", "admin": "admins", "lister": "listers"}

// authzenRequest is the part of an AuthZEN evaluation request the fakes read.
type authzenRequest struct {
	// Subject, Resource and Action carry the client, the registry object and the OpenFGA action.
	Subject  struct{ ID string }   `json:"subject"`
	Resource struct{ ID string }   `json:"resource"`
	Action   struct{ Name string } `json:"action"`
}

// pdpServer starts a fake AuthZEN policy decision point that grants the given "object#relation@subject" tuples and denies everything else, or
// answers 500 to every request when down is set. It counts the evaluation requests so tests can assert the organisation fallback only fires when needed.
func pdpServer(t *testing.T, granted map[string]bool, down bool, calls *int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls != nil {
			*calls++
		}
		if down {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var req authzenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		decision := granted[req.Resource.ID+"#"+relationOf[req.Action.Name]+"@"+req.Subject.ID]
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"decision": decision})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// fakePDP returns the real PDP client pointed at a fake decision point that grants the given tuples (see pdpServer).
func fakePDP(t *testing.T, granted map[string]bool, calls *int) authz.Checker {
	t.Helper()
	p, err := authz.NewPDP(pdpServer(t, granted, false, calls).URL, "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestCheckRepoOrOrgPermission checks a repository-level grant wins without a second call, an organisation-level grant is the fallback, and neither means no access.
func TestCheckRepoOrOrgPermission(t *testing.T) {
	// A fixed client id; the fake decision point keys its grants on it.
	const client = "registry-ci-push"

	t.Run("repo-level grant wins without hitting org fallback", func(t *testing.T) {
		var calls int
		kc := fakePDP(t, map[string]bool{
			"meddleware-org/foo#pushers@" + client: true,
		}, &calls)
		ok, err := checkRepoOrOrgPermission(context.Background(), kc, "meddleware-org/foo", "pushers", client)
		if err != nil || !ok {
			t.Fatalf("got (%v, %v), want (true, nil)", ok, err)
		}
		if calls != 1 {
			t.Errorf("decision calls = %d, want 1 (repo-level hit should skip org fallback)", calls)
		}
	})

	t.Run("org-level fallback grants a repo with no specific tuple", func(t *testing.T) {
		var calls int
		kc := fakePDP(t, map[string]bool{
			"meddleware-org#pushers@" + client: true,
		}, &calls)
		ok, err := checkRepoOrOrgPermission(context.Background(), kc, "meddleware-org/brand-new-image", "pushers", client)
		if err != nil || !ok {
			t.Fatalf("got (%v, %v), want (true, nil)", ok, err)
		}
		if calls != 2 {
			t.Errorf("decision calls = %d, want 2 (repo miss then org hit)", calls)
		}
	})

	t.Run("denied at both levels", func(t *testing.T) {
		kc := fakePDP(t, map[string]bool{}, nil)
		ok, err := checkRepoOrOrgPermission(context.Background(), kc, "meddleware-org/foo", "pushers", client)
		if err != nil || ok {
			t.Fatalf("got (%v, %v), want (false, nil)", ok, err)
		}
	})

	t.Run("repo without org segment checks repo level only", func(t *testing.T) {
		var calls int
		kc := fakePDP(t, map[string]bool{}, &calls)
		ok, err := checkRepoOrOrgPermission(context.Background(), kc, "noslash", "pullers", client)
		if err != nil || ok {
			t.Fatalf("got (%v, %v), want (false, nil)", ok, err)
		}
		if calls != 1 {
			t.Errorf("decision calls = %d, want 1 (no org fallback for a repo without a slash)", calls)
		}
	})
}

// fakeIDP returns an idp.Client pointed at a test server. `status` is what the fake token
// endpoint returns: 200 grants (valid creds), 401 rejects (invalid creds), 500 simulates an
// outage (→ transport-level error → 503 from the handler).
func fakeIDP(t *testing.T, status int) *idp.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(`{"access_token":"t","token_type":"bearer"}`))
			return
		}
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
	}))
	t.Cleanup(srv.Close)
	return idp.NewClient(srv.URL)
}

// fakePDPError returns a PDP whose decision point always answers 500, so a permission check returns an
// error (the handler must then fail closed with 503, never fail open).
func fakePDPError(t *testing.T) authz.Checker {
	t.Helper()
	p, err := authz.NewPDP(pdpServer(t, nil, true, nil).URL, "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// tokenRequest builds an authenticated GET /token request for a service and scope.
func tokenRequest(service, scope string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/token?service="+url.QueryEscape(service)+"&scope="+url.QueryEscape(scope), nil)
	req.SetBasicAuth("registry-ci", "secret")
	return req
}

// TestHandleToken_ServiceMismatch checks a request naming another service is refused with 400 before any credential is checked.
func TestHandleToken_ServiceMismatch(t *testing.T) {
	h := handleToken(fakeIDP(t, http.StatusOK), fakePDP(t, nil, nil), nil, "registry.meddleware.co.uk")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, tokenRequest("evil.example.com", "repository:a/b:pull"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for a service mismatch", rec.Code)
	}
}

// TestHandleToken_IDPUnavailableReturns503 checks an identity provider failure fails closed: 503, never a token.
func TestHandleToken_IDPUnavailableReturns503(t *testing.T) {
	h := handleToken(fakeIDP(t, http.StatusInternalServerError), fakePDP(t, nil, nil), nil, "reg")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, tokenRequest("reg", "repository:a/b:pull"))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 when the identity provider is unavailable (must fail closed)", rec.Code)
	}
}

// TestHandleToken_PDPUnavailableReturns503 checks an authorization backend failure fails closed: 503, never a token.
func TestHandleToken_PDPUnavailableReturns503(t *testing.T) {
	h := handleToken(fakeIDP(t, http.StatusOK), fakePDPError(t), nil, "reg")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, tokenRequest("reg", "repository:meddleware-org/foo:pull"))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 when the authorization backend is unavailable (must fail closed)", rec.Code)
	}
}

// TestBuildChecker checks the configured backend is OpenFGA through the AuthZEN client.
func TestBuildChecker(t *testing.T) {
	c, err := buildChecker(&config.Config{OpenFGAURL: "http://openfga:8080/stores/x", OpenFGAKey: "k"})
	if _, ok := c.(*authz.PDP); err != nil || !ok {
		t.Errorf("got %T %v, want *authz.PDP", c, err)
	}
}
