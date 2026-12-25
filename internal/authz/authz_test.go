// authz_test.go proves the PDP maps the token service's relation names to the OpenFGA model, fails closed, and counts its decisions.

package authz

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestPDPMapsRelationsToTheModel checks the request the PDP receives: resource type registry, the relation as the action, the subject as a user, the key as a Bearer token.
func TestPDPMapsRelationsToTheModel(t *testing.T) {
	// What the fake PDP saw: the decoded request body and the Authorization header.
	var body map[string]map[string]string
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(`{"decision":true}`))
	}))
	defer srv.Close()
	// The key "k" must arrive as a Bearer token.
	p, err := NewPDP(srv.URL, "k")
	if err != nil {
		t.Fatal(err)
	}
	ok, err := p.CheckPermission(context.Background(), "Registry", "meddleware-org", "pushers", "registry-ci-push")
	if err != nil || !ok {
		t.Fatalf("got %v %v", ok, err)
	}
	if auth != "Bearer k" || body["subject"]["type"] != "user" || body["subject"]["id"] != "registry-ci-push" ||
		body["resource"]["type"] != "registry" || body["resource"]["id"] != "meddleware-org" || body["action"]["name"] != "pusher" {
		t.Errorf("request: auth=%q body=%v", auth, body)
	}
}

// TestPDPRefusesWhatTheModelDoesNotKnow: an unknown namespace or relation is an error, not a denial.
func TestPDPRefusesWhatTheModelDoesNotKnow(t *testing.T) {
	p, err := NewPDP("http://127.0.0.1:1", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.CheckPermission(context.Background(), "Other", "o", "pushers", "c"); err == nil {
		t.Error("unknown namespace accepted")
	}
	if _, err := p.CheckPermission(context.Background(), "Registry", "o", "owners", "c"); err == nil {
		t.Error("unknown relation accepted")
	}
}

// TestPDPFailsClosedWhenUnreachable: nobody listening is an error (the caller answers 503), never an allow.
func TestPDPFailsClosedWhenUnreachable(t *testing.T) {
	p, _ := NewPDP("http://127.0.0.1:1", "")
	if ok, err := p.CheckPermission(context.Background(), "Registry", "o", "pullers", "c"); ok || err == nil {
		t.Errorf("got %v %v", ok, err)
	}
}

// TestMetricsCountTheDecisions: the handler reports allow, deny and error as they happen (the counters are process-wide, so the test compares deltas).
func TestMetricsCountTheDecisions(t *testing.T) {
	// A fake PDP that allows the object "yes", denies any other, and fails (500) for the object "down".
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch body["resource"]["id"] {
		case "down":
			w.WriteHeader(http.StatusInternalServerError)
		case "yes":
			_, _ = w.Write([]byte(`{"decision":true}`))
		default:
			_, _ = w.Write([]byte(`{"decision":false}`))
		}
	}))
	defer srv.Close()
	p, err := NewPDP(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	// The counters are process-wide: remember them and check the change.
	before := [3]uint64{decisionAllow.Load(), decisionDeny.Load(), decisionError.Load()}
	// One decision of each kind: allow, deny, no answer.
	for _, object := range []string{"yes", "no", "down"} {
		_, _ = p.CheckPermission(context.Background(), "Registry", object, "pushers", "c")
	}
	if decisionAllow.Load() != before[0]+1 || decisionDeny.Load() != before[1]+1 || decisionError.Load() != before[2]+1 {
		t.Errorf("counters moved by %d %d %d, want 1 1 1", decisionAllow.Load()-before[0], decisionDeny.Load()-before[1], decisionError.Load()-before[2])
	}
	rec := httptest.NewRecorder()
	MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range []string{`result="allow"`, `result="deny"`, `result="error"`, "# TYPE token_service_authz_checks_total counter"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("metrics lack %q", want)
		}
	}
}
