package httpapi_test

import (
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/aurimasniekis/go-hallpass/internal/httpapi"
	"github.com/aurimasniekis/go-hallpass/internal/opauth"
)

// egressBody is GET /system/egress as the console reads it.
type egressBody struct {
	AllowCIDRs        []string `json:"allow_cidrs"`
	AllowSpecialCIDRs []string `json:"allow_special_cidrs"`
	SourceAddresses   []string `json:"source_addresses"`
	GitLFS            struct {
		Enabled   bool     `json:"enabled"`
		AllowCIDR []string `json:"allow_cidrs"`
	} `json:"git_lfs"`
	APIProxy struct {
		Enabled   bool     `json:"enabled"`
		AllowCIDR []string `json:"allow_cidrs"`
	} `json:"api_proxy"`
	Reload map[string]any `json:"reload"`
}

// The endpoint serves what the source returns at each request (the running guards), not a copy taken at start, and
// the reload block carries an error class and key path only.
func TestGetEgressServesLiveStateAndReload(t *testing.T) {
	var mu sync.Mutex
	loaded := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	st := httpapi.EgressState{
		Egress:          httpapi.EgressLists{AllowCIDRs: []string{"198.51.100.0/24"}},
		SourceAddresses: []string{"203.0.113.1"},
		GitLFS:          httpapi.EgressGuardState{Enabled: true},
		Reload:          httpapi.EgressReload{Generation: 1, LoadedAt: loaded},
	}
	h := newHarnessWith(t, harnessOptions{egress: func() httpapi.EgressState {
		mu.Lock()
		defer mu.Unlock()
		return st
	}})
	admin := h.principalClient([]string{opauth.RoleAdministrator}, opauth.MethodOIDC)

	var before egressBody
	r := admin.ok("getEgress", 200, "GET", "/api/v1/system/egress", nil)
	r.json(t, &before)
	h.spec.validate(t, "getEgress", r)
	if len(before.AllowCIDRs) != 1 || before.AllowCIDRs[0] != "198.51.100.0/24" || before.AllowSpecialCIDRs == nil ||
		!before.GitLFS.Enabled || before.APIProxy.Enabled || before.APIProxy.AllowCIDR == nil {
		t.Fatalf("before: %s", r.body)
	}
	if before.Reload["generation"] != float64(1) || before.Reload["last_result"] != nil || before.Reload["last_error"] != nil ||
		before.Reload["last_attempt_at"] != nil || before.Reload["last_applied_at"] != nil {
		t.Fatalf("reload before: %s", r.body)
	}

	// A rejected attempt, then an applied one.
	at, res, e := loaded.Add(time.Minute), "rejected", "restart_required: ssh.dial_timeout"
	mu.Lock()
	st.Reload.Attempt, st.Reload.LastAttemptAt, st.Reload.LastResult, st.Reload.LastError = 1, &at, &res, &e
	mu.Unlock()
	r = admin.ok("getEgress", 200, "GET", "/api/v1/system/egress", nil)
	var rej egressBody
	r.json(t, &rej)
	if rej.Reload["last_result"] != "rejected" || rej.Reload["last_error"] != "restart_required: ssh.dial_timeout" ||
		rej.Reload["last_applied_at"] != nil || rej.Reload["generation"] != float64(1) {
		t.Fatalf("after rejected: %s", r.body)
	}

	at2, res2 := loaded.Add(2*time.Minute), "applied"
	mu.Lock()
	st.Egress.AllowCIDRs = []string{"198.18.0.0/15", "198.51.100.0/24"}
	st.Reload.Generation, st.Reload.Attempt = 2, 2
	st.Reload.LastAttemptAt, st.Reload.LastResult, st.Reload.LastError, st.Reload.LastAppliedAt = &at2, &res2, nil, &at2
	mu.Unlock()
	r = admin.ok("getEgress", 200, "GET", "/api/v1/system/egress", nil)
	var after egressBody
	r.json(t, &after)
	if len(after.AllowCIDRs) != 2 || after.Reload["generation"] != float64(2) || after.Reload["last_result"] != "applied" ||
		after.Reload["last_error"] != nil || after.Reload["last_applied_at"] == nil {
		t.Fatalf("after applied: %s", r.body)
	}
}

// There is no write operation on egress (ADR-0059, ADR-0069 §5): the generated router answers an undeclared
// method with the status pinned here, and the specification declares only GET on the path.
func TestEgressHasNoWriteOperation(t *testing.T) {
	// The router has no route for an undeclared method, so it answers like any unknown endpoint.
	const wantUndeclared = http.StatusNotFound
	h := newHarness(t)
	admin := h.principalClient([]string{opauth.RoleAdministrator}, opauth.MethodOIDC)
	for _, m := range []string{"PUT", "POST", "PATCH", "DELETE"} {
		r := admin.do(m, "/api/v1/system/egress", map[string]any{"allow_cidrs": []string{"0.0.0.0/0"}})
		if r.status != wantUndeclared {
			t.Errorf("%s /system/egress: status %d %s, want %d", m, r.status, r.body, wantUndeclared)
		}
	}
	// And nothing changed.
	var body egressBody
	admin.ok("getEgress", 200, "GET", "/api/v1/system/egress", nil).json(t, &body)
	if len(body.AllowCIDRs) != 1 || body.AllowCIDRs[0] != "10.0.0.0/8" {
		t.Fatalf("egress changed: %+v", body)
	}
}

func TestOpenAPIDeclaresNoEgressWrite(t *testing.T) {
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for p, item := range doc.Paths {
		if !strings.HasPrefix(p, "/api/v1/system/egress") {
			continue
		}
		for method := range item {
			if method != "get" && method != "parameters" {
				t.Errorf("%s declares %q: egress has no write operation", p, method)
			}
		}
	}
	if _, ok := doc.Paths["/api/v1/system/egress"]["get"]; !ok {
		t.Fatal("GET /api/v1/system/egress is not declared")
	}
}

// Without a live source the generation is still at least 1.
func TestGetEgressGenerationAtLeastOne(t *testing.T) {
	h := newHarnessWith(t, harnessOptions{})
	admin := h.principalClient([]string{opauth.RoleAdministrator}, opauth.MethodOIDC)
	var b egressBody
	r := admin.ok("getEgress", 200, "GET", "/api/v1/system/egress", nil)
	r.json(t, &b)
	h.spec.validate(t, "getEgress", r)
	if b.Reload["generation"] != float64(1) {
		t.Fatalf("generation: %s", r.body)
	}
}
