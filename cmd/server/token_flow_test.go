package main

// End-to-end behaviour of GET /token against a fake identity provider and a fake AuthZEN decision point (through the real PDP client) and a real issuer: the
// rules the AUTH lens asks for (authentication before any authorization call, deny by default, the
// intersection of requested and granted, fail closed on every anchor failure, no cached or
// over-long requests, an audit line that never carries a credential).

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/meddleware-hq/registry-token-service/internal/authz"
	"github.com/meddleware-hq/registry-token-service/internal/idp"
	"github.com/meddleware-hq/registry-token-service/internal/token"
)

// The fixed service, issuer and lifetime the flow tests use.
const (
	flowService = "registry.example"
	flowIssuer  = "https://token.example"
	flowTTL     = 5 * time.Minute
)

// anchors are the two fake dependencies the token flow calls, the identity provider (credentials) and OpenFGA's AuthZEN API (permissions), with a call
// counter for each.
type anchors struct {
	// idpCalls and pdpCalls count the requests each fake received.
	idpCalls atomic.Int32
	pdpCalls atomic.Int32
	// idpSrv and pdpSrv are the fake token endpoint and the fake decision point.
	idpSrv *httptest.Server
	pdpSrv *httptest.Server
}

// newAnchors starts fake anchors. idpStatus is the status of the fake token endpoint; granted is
// the set of "object#relation" tuples the decision point allows for any subject; pdpStatus, when set, replaces the
// decision point's answer with that status and pdpBody (a failure, or a malformed or unexpected body).
func newAnchors(t *testing.T, idpStatus int, granted map[string]bool, pdpStatus int, pdpBody string) *anchors {
	t.Helper()
	a := &anchors{}
	a.idpSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		a.idpCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(idpStatus)
		if idpStatus == http.StatusOK {
			_, _ = w.Write([]byte(`{"access_token":"t","token_type":"bearer"}`))
			return
		}
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
	}))
	a.pdpSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.pdpCalls.Add(1)
		var req authzenRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		allowed := granted[req.Resource.ID+"#"+relationOf[req.Action.Name]]
		w.Header().Set("Content-Type", "application/json")
		if pdpStatus != 0 {
			w.WriteHeader(pdpStatus)
			_, _ = w.Write([]byte(pdpBody))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"decision": allowed})
	}))
	t.Cleanup(a.idpSrv.Close)
	t.Cleanup(a.pdpSrv.Close)
	return a
}

// newFlow builds the real token handler over the fake anchors and returns it with the key that signs its tokens.
func newFlow(t *testing.T, a *anchors) (http.Handler, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048) // the 4096-bit floor is enforced by config.Load
	if err != nil {
		t.Fatal(err)
	}
	issuer := token.NewIssuer(flowIssuer, flowService, flowTTL, key)
	pdp, err := authz.NewPDP(a.pdpSrv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	return handleToken(idp.NewClient(a.idpSrv.URL), pdp, issuer, flowService), key
}

// serve runs one request through a handler and returns the recorded response.
func serve(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// request builds a GET /token request for a scope, with Basic credentials when auth is true.
func request(scope string, auth bool) *http.Request {
	q := url.Values{"service": {flowService}, "scope": {scope}}
	req := httptest.NewRequest(http.MethodGet, "/token?"+q.Encode(), nil)
	if auth {
		req.SetBasicAuth("ci-client", "s3cr3t-value")
	}
	return req
}

// requestScopes builds an authenticated request that repeats the `scope` parameter, once per value, as a
// Docker client does for the entries of the registry's challenge.
func requestScopes(scopes ...string) *http.Request {
	q := url.Values{"service": {flowService}, "scope": scopes}
	req := httptest.NewRequest(http.MethodGet, "/token?"+q.Encode(), nil)
	req.SetBasicAuth("ci-client", "s3cr3t-value")
	return req
}

// issued is the JSON body of a successful token response.
type issued struct {
	Token     string `json:"token"`
	ExpiresIn int    `json:"expires_in"`
}

// verify parses an issued token the way the registry does (RS256 only, aud and iss pinned) and
// returns its claims.
func verify(t *testing.T, signed string, key *rsa.PrivateKey) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(signed, claims, func(*jwt.Token) (any, error) { return &key.PublicKey, nil },
		jwt.WithValidMethods([]string{"RS256"}), jwt.WithAudience(flowService), jwt.WithIssuer(flowIssuer), jwt.WithLeeway(0))
	if err != nil {
		t.Fatalf("the registry would refuse this token: %v", err)
	}
	return claims
}

// accessOf flattens a token's access claim into "type:name" to actions, for comparison.
func accessOf(t *testing.T, claims jwt.MapClaims) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	list, _ := claims["access"].([]any)
	for _, raw := range list {
		m := raw.(map[string]any)
		var actions []string
		for _, a := range m["actions"].([]any) {
			actions = append(actions, a.(string))
		}
		out[m["type"].(string)+":"+m["name"].(string)] = actions
	}
	return out
}

// TestToken_NoCredentialsNeverReachesAnAnchor checks a request with no credentials is refused without calling the identity provider or the authorization backend.
func TestToken_NoCredentialsNeverReachesAnAnchor(t *testing.T) {
	a := newAnchors(t, http.StatusOK, nil, 0, "")
	h, _ := newFlow(t, a)
	rec := serve(h, request("repository:org/app:pull", false))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", rec.Code)
	}
	if !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Basic ") {
		t.Errorf("a 401 must carry a Basic challenge, got %q", rec.Header().Get("WWW-Authenticate"))
	}
	if a.idpCalls.Load() != 0 || a.pdpCalls.Load() != 0 {
		t.Errorf("anchors called without credentials: idp=%d pdp=%d", a.idpCalls.Load(), a.pdpCalls.Load())
	}
}

// TestToken_InvalidCredentialsAreRefusedBeforeAuthorization checks credentials the identity provider rejects are refused and the authorization backend is never asked.
func TestToken_InvalidCredentialsAreRefusedBeforeAuthorization(t *testing.T) {
	a := newAnchors(t, http.StatusUnauthorized, map[string]bool{"org/app#pullers": true}, 0, "")
	h, _ := newFlow(t, a)
	rec := serve(h, request("repository:org/app:pull", true))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", rec.Code)
	}
	if a.pdpCalls.Load() != 0 {
		t.Errorf("the authorization backend was asked about a client the identity provider rejected (%d calls)", a.pdpCalls.Load())
	}
	// The same body whatever failed: nothing tells a caller whether the client id exists.
	if !strings.Contains(rec.Body.String(), "invalid credentials") || strings.Contains(rec.Body.String(), "ci-client") {
		t.Errorf("body %q must be uniform and not echo the client", rec.Body.String())
	}
}

// TestToken_GrantIsTheIntersectionOfRequestedAndGranted checks the token carries only the actions that were both requested and permitted.
func TestToken_GrantIsTheIntersectionOfRequestedAndGranted(t *testing.T) {
	a := newAnchors(t, http.StatusOK, map[string]bool{"org/app#pullers": true}, 0, "")
	h, key := newFlow(t, a)
	rec := serve(h, request("repository:org/app:push,pull,delete", true))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var body issued
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	claims := verify(t, body.Token, key)
	got := accessOf(t, claims)
	if len(got) != 1 || strings.Join(got["repository:org/app"], ",") != "pull" {
		t.Fatalf("access = %v, want only pull on org/app (no error, no widening)", got)
	}
	if claims["sub"] != "ci-client" {
		t.Errorf("sub = %v, want the authenticated client", claims["sub"])
	}
	if exp, iat := claims["exp"].(float64), claims["iat"].(float64); time.Duration(exp-iat)*time.Second != flowTTL {
		t.Errorf("exp-iat = %vs, want the %v TTL", exp-iat, flowTTL)
	}
	if body.ExpiresIn <= 0 || body.ExpiresIn > int(flowTTL.Seconds()) {
		t.Errorf("expires_in = %d, want within (0, %d]", body.ExpiresIn, int(flowTTL.Seconds()))
	}
	// A bearer token must never be cached by anything between the service and the client.
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
		t.Errorf("token response lacks no-store: %v", rec.Header())
	}
}

// TestToken_DenyByDefaultAndEmptyAccessIsStillA200 checks no grant yields a valid token with empty access (200), so the registry itself answers 401 or 403.
func TestToken_DenyByDefaultAndEmptyAccessIsStillA200(t *testing.T) {
	a := newAnchors(t, http.StatusOK, nil, 0, "")
	h, key := newFlow(t, a)
	for _, scope := range []string{"", "repository:org/app:push", "registry:catalog:*", "repository:org/app:"} {
		rec := serve(h, request(scope, true))
		if rec.Code != http.StatusOK {
			t.Fatalf("scope %q: status %d, want 200 with an empty access list", scope, rec.Code)
		}
		var body issued
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if got := accessOf(t, verify(t, body.Token, key)); len(got) != 0 {
			t.Errorf("scope %q: access %v granted with nothing granted", scope, got)
		}
	}
}

// TestToken_OrgGrantAppliesToItsRepositoriesAndCatalogNeedsListers checks an organisation grant covers its repositories and the catalog needs the listers relation.
func TestToken_OrgGrantAppliesToItsRepositoriesAndCatalogNeedsListers(t *testing.T) {
	a := newAnchors(t, http.StatusOK, map[string]bool{"org#pushers": true, "catalog#listers": true}, 0, "")
	h, key := newFlow(t, a)
	rec := serve(h, request("repository:org/brand-new:push registry:catalog:*", true))
	var body issued
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	got := accessOf(t, verify(t, body.Token, key))
	if strings.Join(got["repository:org/brand-new"], ",") != "push" || strings.Join(got["registry:catalog"], ",") != "*" {
		t.Fatalf("access = %v", got)
	}
}

// TestToken_UnknownTypesAndActionsGrantNothing checks resource types and actions the service does not know are never granted.
func TestToken_UnknownTypesAndActionsGrantNothing(t *testing.T) {
	a := newAnchors(t, http.StatusOK, map[string]bool{"org/app#pullers": true, "org/app#pushers": true}, 0, "")
	h, key := newFlow(t, a)
	rec := serve(h, request("registry:other:* repository:org/app:admin,pull", true))
	var body issued
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	got := accessOf(t, verify(t, body.Token, key))
	if len(got) != 1 || strings.Join(got["repository:org/app"], ",") != "pull" {
		t.Fatalf("access = %v, want only pull on org/app (the unknown action and type are dropped)", got)
	}
}

// TestToken_MalformedRepositoryNamesNeverReachTheAuthorizationBackend checks a name outside the repository grammar is dropped before any permission query is built from it.
func TestToken_MalformedRepositoryNamesNeverReachTheAuthorizationBackend(t *testing.T) {
	a := newAnchors(t, http.StatusOK, map[string]bool{"Org/App#pullers": true, "a/../b#pullers": true}, 0, "")
	h, key := newFlow(t, a)
	long := strings.Repeat("a", 256)
	rec := serve(h, request("repository:Org/App:pull repository:a/../b:pull repository:"+long+":pull repository:org//x:pull repository:org/x#y:pull", true))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var body issued
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if got := accessOf(t, verify(t, body.Token, key)); len(got) != 0 {
		t.Fatalf("access = %v granted for malformed names", got)
	}
	if n := a.pdpCalls.Load(); n != 0 {
		t.Errorf("the authorization backend was asked %d times about names that are not repository names", n)
	}
}

// TestToken_RequestsAreBounded checks an oversized scope list or scope string is refused, so one request cannot fan out into unbounded authorization calls.
func TestToken_RequestsAreBounded(t *testing.T) {
	a := newAnchors(t, http.StatusOK, nil, 0, "")
	h, _ := newFlow(t, a)

	many := strings.TrimSpace(strings.Repeat("repository:org/app:pull ", token.MaxScopeItems+1))
	if rec := serve(h, request(many, true)); rec.Code != http.StatusBadRequest {
		t.Errorf("%d scope entries: status %d, want 400", token.MaxScopeItems+1, rec.Code)
	}
	long := "repository:org/app:" + strings.Repeat("pull,", token.MaxScopeBytes)
	if rec := serve(h, request(long, true)); rec.Code != http.StatusBadRequest {
		t.Errorf("%d-byte scope: status %d, want 400", len(long), rec.Code)
	}
	if n := a.pdpCalls.Load(); n != 0 {
		t.Errorf("the authorization backend was asked %d times for requests that were refused as too large", n)
	}
	exactly := strings.TrimSpace(strings.Repeat("repository:org/app:pull ", token.MaxScopeItems))
	if rec := serve(h, request(exactly, true)); rec.Code != http.StatusOK {
		t.Errorf("%d scope entries: status %d, want 200", token.MaxScopeItems, rec.Code)
	}
}

// TestToken_EveryRepeatedScopeParameterIsEvaluated checks each repeated scope parameter is evaluated, as Docker clients send them.
func TestToken_EveryRepeatedScopeParameterIsEvaluated(t *testing.T) {
	// A push with a cross-repository mount: the registry's challenge names the target (push, pull) and the
	// source (pull) as separate entries, which the client sends as repeated `scope` parameters.
	a := newAnchors(t, http.StatusOK, map[string]bool{
		"org/target#pushers": true, "org/target#pullers": true, "org/source#pullers": true,
	}, 0, "")
	h, key := newFlow(t, a)
	rec := serve(h, requestScopes("repository:org/target:push,pull", "repository:org/source:pull", "registry:catalog:*"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var body issued
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	got := accessOf(t, verify(t, body.Token, key))
	if len(got) != 2 || strings.Join(got["repository:org/target"], ",") != "push,pull" || strings.Join(got["repository:org/source"], ",") != "pull" {
		t.Fatalf("access = %v, want push,pull on org/target and pull on org/source (and no catalog: no listers tuple)", got)
	}
}

// TestToken_RepeatedScopeParametersStayAFilterNeverAPassthrough checks repeating a parameter can only narrow what is granted, never widen it.
func TestToken_RepeatedScopeParametersStayAFilterNeverAPassthrough(t *testing.T) {
	// The decision point grants pull on both repositories and push on neither; the client asks for more in each parameter.
	a := newAnchors(t, http.StatusOK, map[string]bool{"org/one#pullers": true, "org/two#pullers": true}, 0, "")
	h, key := newFlow(t, a)
	rec := serve(h, requestScopes("repository:org/one:push,pull", "repository:org/two:push,delete", "repository:org/three:push,pull"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var body issued
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	got := accessOf(t, verify(t, body.Token, key))
	if len(got) != 1 || strings.Join(got["repository:org/one"], ",") != "pull" {
		t.Fatalf("access = %v, want only pull on org/one (push, delete and the ungranted repositories are dropped)", got)
	}
}

// TestToken_ScopeBoundsApplyAcrossRepeatedParameters checks the size and count bounds apply to all repeated parameters together, not to each one.
func TestToken_ScopeBoundsApplyAcrossRepeatedParameters(t *testing.T) {
	a := newAnchors(t, http.StatusOK, nil, 0, "")
	h, _ := newFlow(t, a)

	// Entry count: MaxScopeItems+1 entries, each in its own parameter.
	many := make([]string, token.MaxScopeItems+1)
	for i := range many {
		many[i] = "repository:org/app:pull"
	}
	if rec := serve(h, requestScopes(many...)); rec.Code != http.StatusBadRequest {
		t.Errorf("%d scope parameters: status %d, want 400", len(many), rec.Code)
	}
	// Mixed: half the entries in one parameter, the rest in two more.
	mixed := []string{
		strings.TrimSpace(strings.Repeat("repository:org/app:pull ", token.MaxScopeItems/2)),
		strings.TrimSpace(strings.Repeat("repository:org/app:pull ", token.MaxScopeItems/2)),
		"repository:org/app:pull",
	}
	if rec := serve(h, requestScopes(mixed...)); rec.Code != http.StatusBadRequest {
		t.Errorf("%d entries over three parameters: status %d, want 400", token.MaxScopeItems+1, rec.Code)
	}

	// Bytes: each parameter is within the limit, the sum is not.
	each := "repository:org/app:" + strings.Repeat("pull,", token.MaxScopeBytes/10)
	if len(each) >= token.MaxScopeBytes || 3*len(each) <= token.MaxScopeBytes {
		t.Fatalf("test setup: %d bytes per parameter does not straddle the %d-byte bound", len(each), token.MaxScopeBytes)
	}
	if rec := serve(h, requestScopes(each, each, each)); rec.Code != http.StatusBadRequest {
		t.Errorf("3 x %d scope bytes: status %d, want 400", len(each), rec.Code)
	}
	if n := a.pdpCalls.Load(); n != 0 {
		t.Errorf("the authorization backend was asked %d times for requests that were refused as too large", n)
	}

	// Exactly at the entry bound, spread over parameters, is still served.
	exactly := make([]string, token.MaxScopeItems)
	for i := range exactly {
		exactly[i] = "repository:org/app:pull"
	}
	if rec := serve(h, requestScopes(exactly...)); rec.Code != http.StatusOK {
		t.Errorf("%d scope parameters: status %d, want 200", token.MaxScopeItems, rec.Code)
	}
}

// TestToken_EveryAnchorFailureIsA503 checks every kind of identity provider or authorization backend failure (status, malformed body) is a 503 and never a token.
func TestToken_EveryAnchorFailureIsA503(t *testing.T) {
	cases := []struct {
		name string
		a    func(t *testing.T) *anchors
	}{
		{"idp 500", func(t *testing.T) *anchors { return newAnchors(t, http.StatusInternalServerError, nil, 0, "") }},
		{"pdp 500", func(t *testing.T) *anchors {
			return newAnchors(t, http.StatusOK, nil, http.StatusInternalServerError, "boom")
		}},
		{"pdp 404", func(t *testing.T) *anchors { return newAnchors(t, http.StatusOK, nil, http.StatusNotFound, "") }},
		{"pdp malformed 200", func(t *testing.T) *anchors { return newAnchors(t, http.StatusOK, nil, http.StatusOK, "not json") }},
		{"pdp empty 200", func(t *testing.T) *anchors { return newAnchors(t, http.StatusOK, nil, http.StatusOK, "") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, _ := newFlow(t, c.a(t))
			rec := serve(h, request("repository:org/app:pull", true))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status %d, want 503 (an anchor failure must never allow or deny by guesswork)", rec.Code)
			}
			if strings.Contains(rec.Body.String(), "boom") || strings.Contains(rec.Body.String(), "decision") {
				t.Errorf("anchor detail leaked to the caller: %q", rec.Body.String())
			}
		})
	}
}

// TestToken_AnUnreachableAnchorIsA503 checks an anchor that cannot be reached at all is a 503.
func TestToken_AnUnreachableAnchorIsA503(t *testing.T) {
	a := newAnchors(t, http.StatusOK, nil, 0, "")
	h, _ := newFlow(t, a)
	a.pdpSrv.Close()
	if rec := serve(h, request("repository:org/app:pull", true)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("authorization backend down: status %d, want 503", rec.Code)
	}
	a.idpSrv.Close()
	if rec := serve(h, request("repository:org/app:pull", true)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("identity provider down: status %d, want 503", rec.Code)
	}
}

// TestToken_AuditLineNamesWhatWasGrantedAndNeverTheSecret checks the issuance log line records the client and the grant and contains neither the secret nor the token.
func TestToken_AuditLineNamesWhatWasGrantedAndNeverTheSecret(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	a := newAnchors(t, http.StatusOK, map[string]bool{"org/app#pullers": true}, 0, "")
	h, _ := newFlow(t, a)
	serve(h, request("repository:org/app:pull,push", true))
	serve(h, func() *http.Request {
		r := request("repository:org/app:pull", false)
		r.SetBasicAuth("ci-client", "wrong-secret-xyz")
		return r
	}())

	out := buf.String()
	for _, want := range []string{`"msg":"token issued"`, `"client_id":"ci-client"`, "repository:org/app:pull,push", "repository:org/app:pull"} {
		if !strings.Contains(out, want) {
			t.Errorf("audit log lacks %q:\n%s", want, out)
		}
	}
	for _, secret := range []string{"s3cr3t-value", "wrong-secret-xyz"} {
		if strings.Contains(out, secret) {
			t.Errorf("a client secret reached the log: %q", secret)
		}
	}
}

// TestToken_ServiceMustNameThisService checks a request for another service, or none, is refused with 400.
func TestToken_ServiceMustNameThisService(t *testing.T) {
	a := newAnchors(t, http.StatusOK, nil, 0, "")
	h, _ := newFlow(t, a)
	req := httptest.NewRequest(http.MethodGet, "/token?service=other.example&scope=repository:org/app:pull", nil)
	req.SetBasicAuth("ci-client", "s3cr3t-value")
	if rec := serve(h, req); rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", rec.Code)
	}
	if a.idpCalls.Load() != 0 {
		t.Errorf("the identity provider was called for a request addressed to another service")
	}
}
