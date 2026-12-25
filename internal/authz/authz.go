// authz.go asks the authorization backend, OpenFGA through the platform's AuthZEN 1.0 client, whether a client may act on a registry object.

// Package authz holds the permission check the token service depends on: an interface and its only implementation, OpenFGA through the identity
// contract's AuthZEN client, with decision counters served on the metrics port.
package authz

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/meddleware-hq/identity-contract/authzen"
)

// Checker answers whether a subject holds a relation on an object. PDP implements it; the tests use in-process doubles.
type Checker interface {
	// CheckPermission returns true when subjectID holds relation on object in namespace. An error means no answer: the caller must fail closed.
	CheckPermission(ctx context.Context, namespace, object, relation, subjectID string) (bool, error)
}

// relations maps the token service's relation names (one per registry action) to the OpenFGA relation, which is also the AuthZEN action name, of
// k8s/base/auth/openfga/model.json in the workspace.
var relations = map[string]string{"pushers": "pusher", "pullers": "puller", "admins": "admin", "listers": "lister"}

// The decision counters, exposed by MetricsHandler: how many checks allowed, denied, or got no answer (each of the last is a 503 to the client).
var (
	// decisionAllow counts checks the PDP allowed.
	decisionAllow atomic.Uint64
	// decisionDeny counts checks the PDP denied.
	decisionDeny atomic.Uint64
	// decisionError counts checks that got no answer.
	decisionError atomic.Uint64
)

// PDP is a Checker backed by an AuthZEN policy decision point (OpenFGA).
type PDP struct {
	// client is the contract's AuthZEN client: it caches decisions (allow 30 s, deny 5 s) and fails closed.
	client *authzen.Client
}

// NewPDP makes a PDP for the store at base (for example http://openfga.auth.svc.cluster.local:8080/stores/<id>), sending key as a Bearer token when it is not empty.
func NewPDP(base, key string) (*PDP, error) {
	var opts []authzen.Option
	if key != "" {
		opts = append(opts, authzen.WithToken(func(context.Context) (string, error) { return key, nil }))
	}
	c, err := authzen.New(base, &http.Client{Timeout: 2 * time.Second}, opts...)
	if err != nil {
		return nil, fmt.Errorf("authzen client: %w", err)
	}
	return &PDP{client: c}, nil
}

// CheckPermission asks the PDP. The namespace `Registry` becomes the resource type `registry`, the relation becomes the action, and the subject is a `user`. A relation the
// model does not know is an error (no answer), never a denial that could be mistaken for a decision.
func (p *PDP) CheckPermission(ctx context.Context, namespace, object, relation, subjectID string) (bool, error) {
	if namespace != "Registry" {
		decisionError.Add(1)
		return false, fmt.Errorf("authz: unknown namespace %q", namespace)
	}
	action, ok := relations[relation]
	if !ok {
		decisionError.Add(1)
		return false, fmt.Errorf("authz: unknown relation %q", relation)
	}
	allowed, err := p.client.Evaluate(ctx, authzen.Request{
		Subject:  authzen.Entity{Type: "user", ID: subjectID},
		Resource: authzen.Entity{Type: "registry", ID: object},
		Action:   authzen.Action{Name: action},
	})
	switch {
	case err != nil:
		decisionError.Add(1)
	case allowed:
		decisionAllow.Add(1)
	default:
		decisionDeny.Add(1)
	}
	return allowed, err
}

// MetricsHandler serves the decision counters in the Prometheus text format. It is served on its own port, never on the public one.
func MetricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = fmt.Fprintf(w, "# HELP token_service_authz_checks_total Permission checks asked of the authorization backend, by result.\n"+
			"# TYPE token_service_authz_checks_total counter\n"+
			"token_service_authz_checks_total{result=\"allow\"} %d\n"+
			"token_service_authz_checks_total{result=\"deny\"} %d\n"+
			"token_service_authz_checks_total{result=\"error\"} %d\n", decisionAllow.Load(), decisionDeny.Load(), decisionError.Load())
	})
}
